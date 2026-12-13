import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import {
  mapSeverity,
  osvVulnToFinding,
  flattenOsvVulns,
  queryOsv,
} from '../src/osv.js'
import {
  matchVulnerabilities,
  parseManifests,
  scanDependenciesAsync,
  formatScaSection,
} from '../src/sca.js'

/** Build a throwaway tree from a { relativePath: contents } map. */
function makeRepo(files) {
  const root = mkdtempSync(join(tmpdir(), 'audit-osv-'))
  for (const [rel, contents] of Object.entries(files)) {
    const full = join(root, rel)
    mkdirSync(join(full, '..'), { recursive: true })
    writeFileSync(full, contents)
  }
  return root
}

function cleanup(root) {
  rmSync(root, { recursive: true, force: true })
}

/** Replace global fetch for the duration of `fn`, restoring it afterwards. */
async function withFetch(handler, fn) {
  const original = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, options = {}) => {
    calls.push({ url: String(url), body: options.body ? JSON.parse(options.body) : null })
    return handler(String(url), options)
  }
  try {
    return await fn(calls)
  } finally {
    globalThis.fetch = original
  }
}

function jsonResponse(payload) {
  return { ok: true, status: 200, async json() { return payload } }
}

const LODASH_ADVISORY = {
  id: 'GHSA-29mw-wpgm-hmr9',
  aliases: ['CVE-2020-28500'],
  summary: 'Regular Expression Denial of Service (ReDoS) in lodash',
  details: 'lodash versions prior to 4.17.21 are vulnerable to ReDoS via toNumber.',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' }],
  database_specific: { severity: 'MODERATE', cwe_ids: ['CWE-1333', 'CWE-400'] },
  affected: [{
    package: { name: 'lodash', ecosystem: 'npm' },
    ranges: [{ type: 'SEMVER', events: [{ introduced: '4.0.0' }, { fixed: '4.17.21' }] }],
  }],
}

// ------------------------------------------------------------ severity / shape

test('mapSeverity prefers the advisory database severity label', () => {
  assert.equal(mapSeverity({ database_specific: { severity: 'CRITICAL' } }), 'critical')
  assert.equal(mapSeverity({ database_specific: { severity: 'MODERATE' } }), 'medium')
  assert.equal(mapSeverity({ database_specific: { severity: 'LOW' } }), 'low')
})

test('mapSeverity falls back to the CVSS vector instead of guessing low', () => {
  const vuln = { severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }
  // A vector without a numeric base score must not be downgraded silently.
  assert.equal(mapSeverity(vuln), 'medium')
})

test('mapSeverity defaults to medium when the advisory carries nothing', () => {
  assert.equal(mapSeverity({}), 'medium')
  assert.equal(mapSeverity(null), 'medium')
})

test('osvVulnToFinding prefers the CVE alias and extracts the fixed version', () => {
  const dep = { package: 'lodash', version: '4.17.15', manifest: 'package-lock.json', ecosystem: 'npm' }
  const finding = osvVulnToFinding(LODASH_ADVISORY, dep)
  assert.equal(finding.cve, 'CVE-2020-28500 / GHSA-29mw-wpgm-hmr9')
  assert.equal(finding.severity, 'medium')
  assert.equal(finding.cwe, 'CWE-1333')
  assert.equal(finding.file_path, 'package-lock.json')
  assert.match(finding.description, /修复版本：4\.17\.21/)
  assert.match(finding.recommendation, /升级 lodash 到 4\.17\.21/)
  assert.equal(finding.source, 'osv')
})

test('osvVulnToFinding reports a missing fix instead of inventing one', () => {
  const dep = { package: 'leftpad', version: '1.0.0', manifest: 'package-lock.json', ecosystem: 'npm' }
  const finding = osvVulnToFinding({ id: 'GHSA-x', aliases: [], summary: 'bad', affected: [] }, dep)
  assert.equal(finding.cve, 'GHSA-x')
  assert.match(finding.description, /尚未给出修复版本/)
  assert.match(finding.recommendation, /替换或移除/)
})

test('osvVulnToFinding picks the fix above the installed version, not the lowest', () => {
  const dep = { package: 'pkg', version: '2.5.0', manifest: 'package-lock.json', ecosystem: 'npm' }
  // Two range branches: the older one fixes at 1.2.0 (below what is installed),
  // the relevant one fixes at 2.6.0. Comparing as strings would pick 1.2.0.
  const vuln = {
    id: 'GHSA-multi',
    affected: [{
      package: { name: 'pkg' },
      ranges: [
        { events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] },
        { events: [{ introduced: '2.0.0' }, { fixed: '2.6.0' }] },
        { events: [{ introduced: '2.0.0' }, { fixed: '10.0.0' }] },
      ],
    }],
  }
  const finding = osvVulnToFinding(vuln, dep)
  assert.match(finding.description, /修复版本：2\.6\.0/)
})

test('flattenOsvVulns deduplicates and orders by severity', () => {
  const map = new Map([
    ['a', [
      { package: 'z', version: '1', file_path: 'p.json', cve: 'C1', severity: 'low' },
      { package: 'a', version: '1', file_path: 'p.json', cve: 'C2', severity: 'critical' },
    ]],
    ['b', [
      { package: 'a', version: '1', file_path: 'p.json', cve: 'C2', severity: 'critical' },
    ]],
  ])
  const out = flattenOsvVulns(map)
  assert.equal(out.length, 2)
  assert.equal(out[0].cve, 'C2')
  assert.equal(out[1].cve, 'C1')
})

// -------------------------------------------------------------- ecosystem fix

test('an npm package is never matched against a PyPI advisory of the same name', () => {
  const hits = matchVulnerabilities([
    { package: 'requests', version: '2.19.0', manifest: 'package-lock.json', ecosystem: 'npm' },
  ])
  assert.equal(hits.length, 0)
})

test('the same package name still matches inside its own ecosystem', () => {
  const hits = matchVulnerabilities([
    { package: 'requests', version: '2.19.0', manifest: 'requirements.txt', ecosystem: 'PyPI' },
  ])
  assert.equal(hits.length, 1)
  assert.equal(hits[0].cve, 'CVE-2023-32681')
})

test('an npm and a PyPI dependency of the same name are both kept', () => {
  const root = makeRepo({
    'package.json': JSON.stringify({ dependencies: { requests: '2.19.0' } }),
    'requirements.txt': 'requests==2.19.0\n',
  })
  try {
    const { deps } = parseManifests(root)
    // Collapsing them by name@version would drop one of the two real deps.
    assert.equal(deps.length, 2)
    assert.deepEqual(deps.map(dep => dep.ecosystem).sort(), ['PyPI', 'npm'])
    // Only the PyPI one is actually vulnerable.
    const hits = matchVulnerabilities(deps)
    assert.equal(hits.length, 1)
    assert.equal(hits[0].ecosystem, 'pypi')
  } finally {
    cleanup(root)
  }
})

test('ecosystem comparison is case-insensitive', () => {
  const hits = matchVulnerabilities([
    { package: 'requests', version: '2.19.0', manifest: 'requirements.txt', ecosystem: 'pypi' },
  ])
  assert.equal(hits.length, 1)
})

test('a Maven dependency matches on its bare artifactId as well as full coordinates', () => {  const pom = `<project><dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies></project>`
  const root = makeRepo({ 'pom.xml': pom })
  try {
    const { deps } = parseManifests(root)
    assert.equal(deps.length, 1)
    assert.equal(deps[0].package, 'org.apache.logging.log4j:log4j-core')
    assert.equal(deps[0].artifactId, 'log4j-core')
    assert.equal(deps[0].ecosystem, 'Maven')
    const hits = matchVulnerabilities(deps)
    assert.equal(hits.length, 1)
    assert.equal(hits[0].cve, 'CVE-2021-44228')
  } finally {
    cleanup(root)
  }
})

// ---------------------------------------------------------------- queryOsv

test('queryOsv returns findings from a batched lookup and caches them', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-osv-cache-'))
  try {
    const deps = [{ package: 'lodash', version: '4.17.15', manifest: 'package-lock.json', ecosystem: 'npm' }]
    await withFetch((url) => {
      if (url.includes('/querybatch')) return jsonResponse({ results: [{ vulns: [{ id: 'GHSA-29mw-wpgm-hmr9' }] }] })
      return jsonResponse(LODASH_ADVISORY)
    }, async (calls) => {
      const { vulns, stats } = await queryOsv(deps, { dataDir: dir })
      assert.equal(stats.online, true)
      assert.equal(stats.fetched, 1)
      const findings = [...vulns.values()][0]
      assert.equal(findings.length, 1)
      assert.equal(findings[0].cve, 'CVE-2020-28500 / GHSA-29mw-wpgm-hmr9')
      // One batch call plus one detail call.
      assert.equal(calls.length, 2)
      assert.equal(calls[0].body.queries[0].package.ecosystem, 'npm')
      assert.equal(calls[0].body.queries[0].version, '4.17.15')
    })
    // The cache file must exist so the next run needs no network.
    assert.ok(existsSync(join(dir, 'osv-cache.json')))
    const cached = JSON.parse(readFileSync(join(dir, 'osv-cache.json'), 'utf8'))
    assert.equal(Object.keys(cached.entries).length, 1)

    await withFetch(() => { throw new Error('network must not be touched') }, async (calls) => {
      const { vulns, stats } = await queryOsv(deps, { dataDir: dir })
      assert.equal(stats.cached, 1)
      assert.equal(calls.length, 0)
      assert.equal([...vulns.values()][0].length, 1)
      // A cache hit still counts as online data for the prompt wording.
      assert.equal(stats.online, true)
    })
  } finally {
    cleanup(dir)
  }
})

test('queryOsv degrades to nothing when the network fails', async () => {
  const logs = []
  await withFetch(() => { throw new Error('ECONNREFUSED') }, async () => {
    const { vulns, stats } = await queryOsv(
      [{ package: 'lodash', version: '4.17.15', manifest: 'package-lock.json', ecosystem: 'npm' }],
      { log: message => logs.push(message) },
    )
    assert.equal(stats.online, false)
    assert.equal(stats.failed, 1)
    assert.equal(vulns.size, 0)
    assert.equal(logs.length, 1)
    assert.match(logs[0], /OSV 查询失败/)
  })
})

test('queryOsv skips dependencies whose ecosystem it cannot map', async () => {
  await withFetch(() => { throw new Error('must not be called') }, async (calls) => {
    const { vulns, stats } = await queryOsv([
      { package: 'weird', version: '1.0.0', manifest: 'composer.json', ecosystem: 'packagist' },
    ])
    assert.equal(calls.length, 0)
    assert.equal(stats.skipped, 1)
    assert.equal(vulns.size, 0)
  })
})

test('queryOsv queries each unique dependency once', async () => {
  await withFetch((url) => {
    if (url.includes('/querybatch')) return jsonResponse({ results: [{ vulns: [] }, { vulns: [] }] })
    return jsonResponse({})
  }, async (calls) => {
    await queryOsv([
      { package: 'lodash', version: '4.17.15', manifest: 'package-lock.json', ecosystem: 'npm' },
      { package: 'lodash', version: '4.17.15', manifest: 'package.json', ecosystem: 'npm' },
      { package: 'lodash', version: '4.17.15', manifest: 'pnpm-lock.yaml', ecosystem: 'npm' },
    ])
    assert.equal(calls.length, 1)
    assert.equal(calls[0].body.queries.length, 1)
  })
})

test('Go modules are queried with the v prefix OSV expects', async () => {
  await withFetch((url) => {
    if (url.includes('/querybatch')) return jsonResponse({ results: [{ vulns: [] }] })
    return jsonResponse({})
  }, async (calls) => {
    await queryOsv([{ package: 'github.com/gin-gonic/gin', version: '1.9.0', manifest: 'go.mod', ecosystem: 'Go' }])
    assert.equal(calls[0].body.queries[0].version, 'v1.9.0')
    assert.equal(calls[0].body.queries[0].package.ecosystem, 'Go')
  })
})

// ------------------------------------------------------- scanDependenciesAsync

test('scanDependenciesAsync merges online advisories with the built-in DB', async () => {
  const root = makeRepo({
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/lodash': { version: '4.17.15' },
        'node_modules/tiny-inflate': { version: '1.0.3' },
      },
    }),
  })
  try {
    await withFetch((url) => {
      if (url.includes('/querybatch')) {
        return jsonResponse({ results: [{ vulns: [] }, { vulns: [{ id: 'GHSA-tiny' }] }] })
      }
      return jsonResponse({
        id: 'GHSA-tiny',
        aliases: ['CVE-2099-0001'],
        summary: 'tiny-inflate issue',
        database_specific: { severity: 'HIGH', cwe_ids: ['CWE-400'] },
        affected: [{ package: { name: 'tiny-inflate' }, ranges: [{ events: [{ fixed: '1.0.4' }] }] }],
      })
    }, async () => {
      const scan = await scanDependenciesAsync(root, { dataDir: '' })
      assert.equal(scan.online, true)
      const ids = scan.vulns.map(vuln => vuln.cve)
      // Built-in DB still contributes lodash; OSV contributes the unknown package.
      assert.ok(ids.some(id => id.includes('CVE-2021-23337')))
      assert.ok(ids.some(id => id.includes('CVE-2099-0001')))
    })
  } finally {
    cleanup(root)
  }
})

test('scanDependenciesAsync deduplicates an advisory both sources report', async () => {
  const root = makeRepo({
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: { 'node_modules/lodash': { version: '4.17.15' } },
    }),
  })
  try {
    await withFetch((url) => {
      if (url.includes('/querybatch')) return jsonResponse({ results: [{ vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] }] })
      // Same advisory the built-in DB already carries, but OSV renders the id
      // as "CVE-2021-23337 / GHSA-35jh-r3h4-6jhm" instead of the bare CVE.
      return jsonResponse({
        id: 'GHSA-35jh-r3h4-6jhm',
        aliases: ['CVE-2021-23337'],
        summary: 'Command injection in lodash',
        database_specific: { severity: 'HIGH', cwe_ids: ['CWE-77'] },
        affected: [{ package: { name: 'lodash' }, ranges: [{ events: [{ fixed: '4.17.21' }] }] }],
      })
    }, async () => {
      const scan = await scanDependenciesAsync(root, { dataDir: '' })
      // The built-in DB already reports CVE-2021-23337 for this lodash version;
      // the OSV copy must not produce a second finding for the same advisory.
      const matching = scan.vulns.filter(vuln => String(vuln.cve).includes('CVE-2021-23337'))
      assert.equal(matching.length, 1)
      const keys = scan.vulns.map(vuln => `${vuln.package}@${vuln.version}|${vuln.cve}`)
      assert.equal(new Set(keys).size, keys.length)
    })
  } finally {
    cleanup(root)
  }
})

test('scanDependenciesAsync keeps working with the online lookup disabled', async () => {
  const root = makeRepo({
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: { 'node_modules/lodash': { version: '4.17.15' } },
    }),
  })
  try {
    await withFetch(() => { throw new Error('must not be called') }, async (calls) => {
      const scan = await scanDependenciesAsync(root, { online: false })
      assert.equal(calls.length, 0)
      assert.equal(scan.online, false)
      // lodash 4.17.15 carries two built-in advisories (CVE-2021-23337,
      // CVE-2020-8203); the offline path must report both without any network.
      assert.equal(scan.vulns.length, 2)
      assert.ok(scan.vulns.every(vuln => vuln.package === 'lodash'))
    })
  } finally {
    cleanup(root)
  }
})

test('scanDependenciesAsync survives a broken OSV module', async () => {
  const root = makeRepo({
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: { 'node_modules/lodash': { version: '4.17.15' } },
    }),
  })
  try {
    await withFetch(() => { throw new Error('offline') }, async () => {
      const scan = await scanDependenciesAsync(root, { dataDir: '' })
      // Built-in matches must still be reported when the network path dies.
      assert.equal(scan.vulns.length, 2)
      assert.equal(scan.online, false)
      assert.ok(scan.vulns.every(vuln => vuln.source === undefined))
    })
  } finally {
    cleanup(root)
  }
})

// ------------------------------------------------------------ prompt section

test('formatScaSection names the online source and caps the table', () => {
  const vulns = Array.from({ length: 45 }, (_, index) => ({
    package: `pkg${index}`,
    version: '1.0.0',
    cve: `CVE-2099-${String(index).padStart(4, '0')}`,
    severity: 'high',
    cwe: 'CWE-400',
    recommendation: '升级 | 到 1.0.1',
  }))
  const section = formatScaSection({ vulns, manifests: ['package-lock.json'], depCount: 120, online: true })
  assert.match(section, /OSV 在线漏洞库/)
  assert.match(section, /共 120 个组件/)
  assert.match(section, /本次共匹配 45 条/)
  // A pipe in a recommendation must not break the markdown table.
  assert.match(section, /升级 \\\| 到 1\.0\.1/)
  const rows = section.split('\n').filter(line => line.startsWith('| ') && !line.startsWith('| #') && !line.startsWith('| ---'))
  assert.equal(rows.length, 40)
})

test('formatScaSection stays empty when nothing matched', () => {
  assert.equal(formatScaSection({ vulns: [], manifests: ['package.json'], depCount: 3 }), '')
  assert.equal(formatScaSection(null), '')
})

// ------------------------------------------------- dependency finding storage

/** Minimal store stub capturing what recordDependencyFindings writes. */
function dependencyStore() {
  const findings = new Map()
  return {
    findings,
    addFinding(taskId, input) {
      const existing = findings.get(input.fingerprint)
      if (existing) return { finding: existing, created: false }
      const finding = { id: `f-${findings.size + 1}`, task_id: taskId, ...input }
      findings.set(input.fingerprint, finding)
      return { finding, created: true }
    },
    countFindingsForRun: () => findings.size,
    updateRun: () => {},
    getSetting: (_key, fallback) => fallback,
  }
}

test('recordDependencyFindings keys the fingerprint on the stable advisory id', async () => {
  const { AuditRunner } = await import('../src/runner.js')
  const store = dependencyStore()
  const runner = Object.create(AuditRunner.prototype)
  runner.store = store
  runner.active = new Map()
  const base = {
    package: 'lodash',
    version: '4.17.15',
    manifest: 'package-lock.json',
    file_path: 'package-lock.json',
    title: 'lodash advisory',
    severity: 'high',
    cwe: 'CWE-1333',
    description: 'x',
    evidence: 'y',
    recommendation: 'z',
  }
  // Same advisory, first without a CVE alias then with one — the display label
  // changes but the OSV id does not, so it must update rather than duplicate.
  runner.recordDependencyFindings('run-1', 'task-1', [
    { ...base, cve: 'GHSA-29mw-wpgm-hmr9', osv_id: 'GHSA-29mw-wpgm-hmr9' },
  ])
  runner.recordDependencyFindings('run-1', 'task-1', [
    { ...base, cve: 'CVE-2020-28500 / GHSA-29mw-wpgm-hmr9', osv_id: 'GHSA-29mw-wpgm-hmr9' },
  ])
  assert.equal(store.findings.size, 1)
})

test('recordDependencyFindings separates genuinely different advisories', async () => {
  const { AuditRunner } = await import('../src/runner.js')
  const store = dependencyStore()
  const runner = Object.create(AuditRunner.prototype)
  runner.store = store
  runner.active = new Map()
  const base = {
    package: 'lodash',
    version: '4.17.15',
    manifest: 'package-lock.json',
    file_path: 'package-lock.json',
    title: 'lodash advisory',
    severity: 'high',
    cwe: '',
    description: '',
    evidence: '',
    recommendation: '',
  }
  runner.recordDependencyFindings('run-1', 'task-1', [
    { ...base, cve: 'CVE-2021-23337' },
    { ...base, cve: 'CVE-2020-8203' },
  ])
  assert.equal(store.findings.size, 2)
})
