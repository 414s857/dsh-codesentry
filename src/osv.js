import { readFile, writeFile, rename } from 'node:fs/promises'
import { join } from 'node:path'

/**
 * Online dependency vulnerability lookup against OSV (https://osv.dev).
 *
 * The built-in VULN_DB in sca.js is a curated floor: ~20 advisories, offline,
 * never updated. Real projects carry dependencies far outside that list, so a
 * clean SCA result there means "nothing in our small DB matched", not "no known
 * vulnerabilities". This module closes that gap by querying OSV, which aggregates
 * GHSA / PyPA / Go / OSS-Fuzz advisories and is keyed by the exact
 * (ecosystem, package, version) triple we already parse from manifests.
 *
 * Design constraints:
 * - Never blocks or fails a run: every network error degrades to "no online
 *   results", the built-in DB result still stands.
 * - Never hammers the API: one batch request per 100 dependencies for the id
 *   list, then detail fetches with bounded concurrency and a hard cap.
 * - Caches per (ecosystem, package, version) on disk so repeated audits of the
 *   same repository cost nothing.
 */

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch'
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/'

const BATCH_SIZE = 100
const MAX_DEPS = 400
const MAX_DETAIL_FETCHES = 150
const MAX_ADVISORIES_PER_DEP = 8
const DETAIL_CONCURRENCY = 8
const REQUEST_TIMEOUT_MS = 8_000
const TOTAL_BUDGET_MS = 20_000
const CACHE_TTL_MS = 24 * 60 * 60 * 1000
const CACHE_FILE = 'osv-cache.json'
const CACHE_VERSION = 1

/** OSV ecosystem names, keyed by the labels our parsers emit. */
const ECOSYSTEMS = {
  npm: 'npm',
  pypi: 'PyPI',
  maven: 'Maven',
  go: 'Go',
}

const SEVERITY_MAP = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MODERATE: 'medium',
  MEDIUM: 'medium',
  LOW: 'low',
}

/** Does this dependency carry enough information to be queried? */
function queryable(dep) {
  if (!dep || !dep.package || !dep.version) return false
  return Boolean(ECOSYSTEMS[String(dep.ecosystem ?? '').toLowerCase()])
}

/**
 * Go modules are published with a "v" prefix and OSV keys them that way, while
 * our parser already strips it. Maven needs "groupId:artifactId" and our parser
 * supplies that as `package`.
 */
function osvVersion(dep) {
  const version = String(dep.version)
  if (String(dep.ecosystem).toLowerCase() === 'go' && !version.startsWith('v')) return `v${version}`
  return version
}

function cacheKey(dep) {
  return `${String(dep.ecosystem).toLowerCase()}|${dep.package}@${dep.version}`
}

/** Normalise an OSV severity into our five-level scale. */
export function mapSeverity(vuln) {
  const dbSeverity = vuln?.database_specific?.severity
  if (dbSeverity) {
    const mapped = SEVERITY_MAP[String(dbSeverity).toUpperCase()]
    if (mapped) return mapped
  }
  // Fall back to the CVSS vector's base score, which OSV exposes as a string.
  for (const entry of vuln?.severity ?? []) {
    const score = String(entry?.score ?? '')
    const cvss = score.match(/(?:CVSS:[\d.]+\/)?AV:.*/)
    if (!cvss) continue
    const numeric = Number(entry?.score)
    if (Number.isFinite(numeric) && numeric > 0) {
      if (numeric >= 9) return 'critical'
      if (numeric >= 7) return 'high'
      if (numeric >= 4) return 'medium'
      return 'low'
    }
    // Without a numeric score, keep the vector out of severity guessing and
    // report it as medium rather than silently downgrading a real advisory.
    return 'medium'
  }
  return 'medium'
}

/** Prefer a CVE alias over the GHSA/PYSEC id so reports stay recognisable. */
function advisoryId(vuln) {
  const aliases = Array.isArray(vuln?.aliases) ? vuln.aliases : []
  const cve = aliases.find(alias => /^CVE-\d{4}-\d+$/i.test(String(alias)))
  return cve ? String(cve) : String(vuln?.id ?? '')
}

/** All ids worth showing for one advisory (primary CVE + OSV id). */
function advisoryIds(vuln) {
  const primary = advisoryId(vuln)
  const osvId = String(vuln?.id ?? '')
  return osvId && osvId !== primary ? `${primary} / ${osvId}` : primary
}

/** Compare two dotted versions numerically; enough for picking a fix target. */
function compareVersions(a, b) {
  const left = String(a).replace(/^v/i, '').split(/[.+-]/)
  const right = String(b).replace(/^v/i, '').split(/[.+-]/)
  for (let i = 0; i < Math.max(left.length, right.length); i += 1) {
    const l = left[i] ?? '0'
    const r = right[i] ?? '0'
    const ln = Number.parseInt(l, 10)
    const rn = Number.parseInt(r, 10)
    if (Number.isFinite(ln) && Number.isFinite(rn)) {
      if (ln !== rn) return ln < rn ? -1 : 1
      continue
    }
    if (l !== r) return l < r ? -1 : 1
  }
  return 0
}

function fixedVersionFor(vuln, dep) {
  const wanted = new Set([String(dep.package).toLowerCase()])
  if (dep.artifactId) wanted.add(String(dep.artifactId).toLowerCase())
  const fixes = []
  for (const affected of vuln?.affected ?? []) {
    const name = String(affected?.package?.name ?? '').toLowerCase()
    if (!wanted.has(name)) continue
    for (const range of affected?.ranges ?? []) {
      for (const event of range?.events ?? []) {
        if (event?.fixed) fixes.push(String(event.fixed))
      }
    }
  }
  if (fixes.length === 0) return ''
  // The smallest fix *above* the installed version is the actionable one; a
  // "fixed" event below it belongs to an older, unrelated range branch.
  const above = fixes
    .filter(fix => compareVersions(fix, dep.version) > 0)
    .sort((a, b) => compareVersions(a, b))
  if (above.length) return above[0]
  return fixes.sort((a, b) => compareVersions(a, b))[fixes.length - 1]
}

function cweFor(vuln) {
  const cwes = vuln?.database_specific?.cwe_ids
  if (Array.isArray(cwes) && cwes.length) return String(cwes[0])
  return ''
}

/**
 * Convert one OSV advisory into the finding-shaped object the runner already
 * knows how to record (same shape as `matchVulnerabilities`).
 */
export function osvVulnToFinding(vuln, dep) {
  const id = advisoryIds(vuln)
  const fixed = fixedVersionFor(vuln, dep)
  const summary = String(vuln?.summary ?? '').trim()
  const details = String(vuln?.details ?? '').trim()
  const cwe = cweFor(vuln)
  const ecosystem = ECOSYSTEMS[String(dep.ecosystem).toLowerCase()]
  return {
    ecosystem,
    package: dep.package,
    version: dep.version,
    manifest: dep.manifest,
    file_path: dep.manifest,
    cve: id,
    osv_id: String(vuln?.id ?? ''),
    severity: mapSeverity(vuln),
    cwe,
    title: `依赖组件已知漏洞：${dep.package}@${dep.version}（${id}）`,
    description: [
      summary || details || '该版本命中公开漏洞库记录。',
      fixed ? `修复版本：${fixed} 或更高。` : '官方尚未给出修复版本，建议评估替换该依赖。',
      `当前声明版本：${dep.version}（来源 ${dep.manifest}）。`,
      details && details !== summary ? `详情：${details.slice(0, 800)}` : '',
    ].filter(Boolean).join('\n'),
    evidence: `${dep.manifest} 中声明 ${dep.package}@${dep.version}；OSV 漏洞库 ${ecosystem} 生态命中 ${id}。`,
    recommendation: fixed
      ? `升级 ${dep.package} 到 ${fixed} 或更高版本。`
      : `该依赖暂无已知修复版本，建议替换或移除。`,
    source: 'osv',
  }
}

async function fetchJson(url, { timeoutMs = REQUEST_TIMEOUT_MS, body } = {}) {
  const response = await fetch(url, {
    method: body ? 'POST' : 'GET',
    headers: body ? { 'content-type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeoutMs),
  })
  if (!response.ok) throw new Error(`OSV responded ${response.status}`)
  return response.json()
}

function chunk(list, size) {
  const out = []
  for (let i = 0; i < list.length; i += size) out.push(list.slice(i, i + size))
  return out
}

/** Run `worker` over `items` with at most `limit` in flight. */
async function pool(items, limit, worker) {
  const results = new Array(items.length)
  let cursor = 0
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor
      cursor += 1
      results[index] = await worker(items[index], index)
    }
  })
  await Promise.all(runners)
  return results
}

async function readCache(file) {
  if (!file) return { entries: {} }
  try {
    const parsed = JSON.parse(await readFile(file, 'utf8'))
    if (parsed?.version !== CACHE_VERSION || typeof parsed.entries !== 'object') return { entries: {} }
    return parsed
  } catch {
    return { entries: {} }
  }
}

async function writeCache(file, cache) {
  if (!file) return
  try {
    const tmp = `${file}.tmp`
    await writeFile(tmp, JSON.stringify(cache), 'utf8')
    await rename(tmp, file)
  } catch {
    // A read-only data dir must not fail the scan.
  }
}

/**
 * Look every dependency up in OSV.
 *
 * Returns `{ vulns, stats }` where `vulns` is a Map of cacheKey -> finding list
 * and `stats` describes what actually happened (`fetched`, `cached`, `failed`,
 * `skipped`, `online`). Never throws.
 */
export async function queryOsv(deps, { dataDir = '', timeoutMs = REQUEST_TIMEOUT_MS, log = () => {} } = {}) {
  const stats = { candidates: 0, fetched: 0, cached: 0, failed: 0, skipped: 0, advisories: 0, online: false }
  const result = new Map()
  const targets = (deps ?? []).filter(queryable)
  stats.skipped = (deps ?? []).length - targets.length
  if (targets.length === 0) return { vulns: result, stats }

  // Deduplicate by cache key: one lookup per (ecosystem, package, version).
  const unique = new Map()
  for (const dep of targets) {
    const key = cacheKey(dep)
    if (!unique.has(key)) unique.set(key, dep)
  }
  const entries = [...unique.entries()].slice(0, MAX_DEPS)
  stats.candidates = entries.length

  const cacheFile = dataDir ? join(dataDir, CACHE_FILE) : ''
  const cache = await readCache(cacheFile)
  const now = Date.now()

  const pending = []
  for (const [key, dep] of entries) {
    const hit = cache.entries[key]
    if (hit && Array.isArray(hit.vulns) && now - Number(hit.at ?? 0) < CACHE_TTL_MS) {
      result.set(key, hit.vulns.slice(0, MAX_ADVISORIES_PER_DEP).map(vuln => osvVulnToFinding(vuln, dep)))
      stats.cached += 1
      // A cache hit still means "this run's SCA result includes OSV data", so
      // the prompt must say so even though no request was made this time.
      stats.online = true
    } else {
      pending.push([key, dep])
    }
  }

  if (pending.length > 0) {
    // Hard wall-clock budget for the whole lookup: a run start must not wait
    // minutes on a slow advisory API. Whatever has not arrived by then is
    // simply not reported this round (and not cached, so the next run retries).
    const deadline = Date.now() + TOTAL_BUDGET_MS
    const expired = () => Date.now() >= deadline
    // Step 1: batch id lookup (one request per 100 deps, no details).
    const idHits = new Map() // cacheKey -> [ids]
    let batchFailed = false
    for (const group of chunk(pending, BATCH_SIZE)) {
      if (batchFailed || expired()) break
      try {
        const payload = {
          queries: group.map(([, dep]) => ({
            package: { name: dep.package, ecosystem: ECOSYSTEMS[String(dep.ecosystem).toLowerCase()] },
            version: osvVersion(dep),
          })),
        }
        const data = await fetchJson(OSV_BATCH_URL, { timeoutMs, body: payload })
        const results = Array.isArray(data?.results) ? data.results : []
        group.forEach(([key], index) => {
          const ids = (results[index]?.vulns ?? []).map(vuln => String(vuln?.id ?? '')).filter(Boolean)
          idHits.set(key, ids)
        })
        stats.online = true
        stats.fetched += group.length
      } catch (error) {
        // Network down / rate limited: stop issuing more batches for this run
        // and let the built-in DB result stand on its own.
        batchFailed = true
        stats.failed += group.length
        log(`OSV 查询失败，本轮跳过在线漏洞库：${String(error?.message ?? error)}`)
      }
    }

    // Step 2: fetch details for the ids we have not seen yet. One popular
    // package can carry a dozen advisories, so the id list is capped before
    // fetching rather than after.
    const wantedIds = [...new Set([...idHits.values()].flat())]
    const detailCache = new Map()
    const toFetch = wantedIds.slice(0, MAX_DETAIL_FETCHES)
    await pool(toFetch, DETAIL_CONCURRENCY, async id => {
      if (expired()) return
      try {
        detailCache.set(id, await fetchJson(`${OSV_VULN_URL}${encodeURIComponent(id)}`, { timeoutMs }))
      } catch {
        detailCache.set(id, null)
      }
    })

    for (const [key, dep] of pending) {
      const ids = idHits.get(key)
      if (!ids) continue
      const resolved = ids.map(id => detailCache.get(id)).filter(Boolean)
      // A capped id list or a failed detail fetch means this answer is
      // partial; report what we have but never cache it for 24 hours.
      const complete = resolved.length === ids.length
      const findings = resolved.slice(0, MAX_ADVISORIES_PER_DEP).map(vuln => osvVulnToFinding(vuln, dep))
      result.set(key, findings)
      stats.advisories += findings.length
      // Cache the full advisory list, not the per-run display cap, so a later
      // run with a higher cap is not silently limited by this one.
      if (complete) cache.entries[key] = { at: now, vulns: resolved }
    }

    if (stats.online) {
      // Drop stale entries so the file cannot grow without bound.
      for (const [key, entry] of Object.entries(cache.entries)) {
        if (now - Number(entry?.at ?? 0) >= CACHE_TTL_MS) delete cache.entries[key]
      }
      await writeCache(cacheFile, { version: CACHE_VERSION, entries: cache.entries })
    }
  }

  return { vulns: result, stats }
}

/** Flatten the per-dependency map into one ordered finding list. */
export function flattenOsvVulns(vulns) {
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
  const seen = new Set()
  const out = []
  for (const findings of vulns?.values?.() ?? []) {
    for (const finding of findings ?? []) {
      const key = `${finding.file_path}|${finding.package}@${finding.version}|${finding.cve}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push(finding)
    }
  }
  return out.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || a.package.localeCompare(b.package))
}

export { CACHE_TTL_MS, MAX_DEPS }
