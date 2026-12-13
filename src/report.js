import { escapeHtml, REVIEW_STATUSES, SEVERITIES } from './util.js'
import { SHARD_STATUS_LABELS, planShards } from './sharding.js'
import { CHAIN_STATUS_LABELS } from './chain.js'
import { buildSarifReport } from './sarif.js'

const SEVERITY_LABELS = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '提示',
}

const SEVERITY_WEIGHTS = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }

const STATUS_LABELS = {
  open: '待确认',
  verified: '已确认',
  ignored: '已忽略',
  false_positive: '误报',
  fixed: '已修复',
}

const CONFIDENCE_LABELS = {
  high: '高（有明确证据链）',
  medium: '中（推断成分，需复核）',
  low: '低（疑似问题）',
}

const REVIEW_STATUS_LABELS = {
  pending: '待复核',
  confirmed: '复核确认',
  'needs-review': '需人工复核',
  rejected: '复核否决',
}

/** Findings that passed independent review — the main report only includes these. */
function hasReviewData(findings) {
  return findings.some(finding => finding.review_status && finding.review_status !== 'pending')
}

const TASK_STATUS_LABELS = {
  draft: '草稿',
  scheduled: '已排期',
  running: '运行中',
  paused: '已暂停',
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
}

const RUN_STATUS_LABELS = {
  running: '运行中',
  paused: '已暂停',
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
}

const TRIGGER_LABELS = {
  manual: '手动触发',
  schedule: '定时触发',
  tool: 'Agent 工具触发',
}

const COVERAGE_LABELS = {
  running: '审计中',
  completed: '已完成',
  partial: '部分完成',
  pending: '未审计',
}

/** Build an exportable audit report for one task. */
export function buildTaskReport(store, taskId, format = 'markdown', { type = 'standard' } = {}) {
  const task = store.getTask(taskId)
  if (!task) throw new Error('审计任务不存在')
  const normalized = format === 'md' ? 'markdown' : format
  const stamp = new Date().toISOString().slice(0, 10)
  if (type === 'skill') return buildSkillReport(store, task, normalized, stamp)
  const runs = store.listRuns(taskId, 200)
  const findings = store.listFindings({ taskId })
  const coverage = buildCoverage(store, task, findings)
  const meta = buildReportMeta(store, task, runs, findings)
  const shards = buildShardCoverage(store, runs[0])
  const runComparison = buildRunComparison(store, taskId, runs, findings)
  const fileCoverage = buildFileCoverage(store, task, runs, shards, findings)
  const chains = buildChains(store, taskId, findings)
  const baseName = `codesentry-report-${task.id.slice(-6)}-${stamp}`

  if (normalized === 'sarif') {
    const sarifFindings = hasReviewData(findings)
      ? findings.filter(finding => finding.review_status !== 'rejected')
      : findings
    return {
      filename: `${baseName}.sarif`,
      mime: 'application/json; charset=utf-8',
      content: JSON.stringify(buildSarifReport(task, sarifFindings), null, 2),
    }
  }
  if (normalized === 'json') {
    return {
      filename: `${baseName}.json`,
      mime: 'application/json; charset=utf-8',
      content: JSON.stringify(
        { report: { ...meta, runComparison, fileCoverage, chains }, task, runs, findings, coverage, shards, runComparison, fileCoverage, chains, generatedAt: meta.generatedAt },
        null,
        2,
      ),
    }
  }
  if (normalized === 'html') {
    return {
      filename: `${baseName}.html`,
      mime: 'text/html; charset=utf-8',
      content: renderHtmlReport(task, runs, findings, coverage, meta, shards, runComparison, fileCoverage, chains),
    }
  }
  return {
    filename: `${baseName}.md`,
    mime: 'text/markdown; charset=utf-8',
    content: renderMarkdownReport(task, runs, findings, coverage, meta, shards, runComparison, fileCoverage, chains),
  }
}

/**
 * Combination chains for the report.
 *
 * Only chains whose members still exist as findings are shown: a chain whose
 * member was deleted would otherwise describe code that is no longer reported.
 * Rejected chains are dropped from the main view (they are noise once a human
 * or the reviewer has said "this does not compose"), but confirmed and
 * needs-review chains stay, with their member numbers resolved by the caller.
 */
function buildChains(store, taskId, findings) {
  const rows = store.listChains({ taskId })
  if (rows.length === 0) return []
  const known = new Set(findings.map(finding => finding.id))
  return rows
    .filter(chain => chain.status !== 'rejected')
    .map(chain => ({ ...chain, members: chain.members.filter(id => known.has(id)) }))
    .filter(chain => chain.members.length >= 2)
    .sort((left, right) => {
      const byStatus = (left.status === 'confirmed' ? 0 : 1) - (right.status === 'confirmed' ? 0 : 1)
      if (byStatus !== 0) return byStatus
      return (SEVERITY_WEIGHTS[right.severity] ?? 0) - (SEVERITY_WEIGHTS[left.severity] ?? 0)
    })
}

/**
 * Cross-run comparison driven by the per-run fingerprint ledger
 * (run_findings): a fingerprint present in the previous run but absent now
 * means the issue was fixed; one present only now is new; both means it
 * persists. Fingerprints survive upserts across runs (unique per task), so
 * the ledger sets are directly comparable and immune to title wording.
 */
function buildRunComparison(store, taskId, runs, findings) {
  if (runs.length < 2) return null
  const previous = runs[1]
  const current = runs[0]
  const previousPrints = new Set(store.listRunFingerprints(previous.id))
  const currentPrints = new Set(store.listRunFingerprints(current.id))
  const previousCount = previousPrints.size
  const currentCount = currentPrints.size
  if (previousCount === 0 && currentCount === 0) return null
  const knownByFingerprint = new Map(findings.map(finding => [finding.fingerprint, finding]))
  const fixed = []
  for (const fingerprint of previousPrints) {
    if (!currentPrints.has(fingerprint)) {
      const row = knownByFingerprint.get(fingerprint)
      fixed.push(row
        ? { title: row.title, file_path: row.file_path, line_start: row.line_start }
        : { title: fingerprint, file_path: '', line_start: null })
    }
  }
  const newFindings = findings.filter(finding =>
    currentPrints.has(finding.fingerprint) && !previousPrints.has(finding.fingerprint))
  const persistingCount = [...currentPrints].filter(fingerprint => previousPrints.has(fingerprint)).length
  if (fixed.length === 0 && newFindings.length === 0 && persistingCount === 0) return null
  return {
    previousRunId: previous.id,
    currentRunId: current.id,
    previousCount,
    currentCount,
    newCount: newFindings.length,
    persistingCount,
    fixedCount: fixed.length,
    fixed,
    newFindings: newFindings.map(finding => ({ title: finding.title, file_path: finding.file_path, line_start: finding.line_start })),
  }
}

/**
 * File-level coverage, split into two honest metrics:
 *
 * - auditCoveragePct: files the latest run actually READ ÷ files it was asked
 *   to audit (files ∩ files_read). This is real audit coverage.
 * - findingsFilePct: files with ≥1 reported finding ÷ audit-scope files. This
 *   is "share of files that yielded findings" — NOT how much was audited. The
 *   old single `coveragePct` conflated the two and its numerator/denominator
 *   came from different sets (any finding ever, any planned file), so it could
 *   even exceed 100%.
 *
 * Planned files and read files are persisted on the run row (files_json /
 * files_read_json). Legacy runs without that data fall back to the old
 * re-plan-at-export behaviour and report audit coverage as unavailable.
 */
const UNREAD_FILES_CAP = 200

function buildFileCoverage(store, task, runs, shards, findings) {
  const norm = (value) => String(value ?? '').replaceAll('\\', '/')
  const latest = runs[0]
  let files = []
  let readFiles = []
  let readDataAvailable = false
  try {
    // Preferred source: the latest run's persisted plan + read ledger.
    if (latest && Array.isArray(latest.files) && latest.files.length) {
      files = [...new Set(latest.files.map(norm).filter(Boolean))]
      readFiles = (Array.isArray(latest.files_read) ? latest.files_read : []).map(norm).filter(Boolean)
      readDataAvailable = true
    } else if (shards.length > 0 && latest) {
      const seen = new Set()
      for (const shard of store.listShards(latest.id)) {
        for (const file of shard.files ?? []) {
          const normalized = norm(file)
          if (normalized && !seen.has(normalized)) { seen.add(normalized); files.push(normalized) }
        }
        for (const file of shard.files_read ?? []) {
          const normalized = norm(file)
          if (normalized) readFiles.push(normalized)
        }
      }
      readDataAvailable = readFiles.length > 0
    } else {
      // Legacy fallback: re-plan now (may drift from what was actually audited).
      files = (planShards(task.repo_path)?.shards?.[0]?.files ?? []).map(norm).filter(Boolean)
    }
  } catch {
    files = []
  }
  const fileSet = new Set(files)
  const totalFiles = files.length

  // Real audit coverage: read files that fall inside the audit scope.
  const readInScope = new Set(readFiles.filter(file => fileSet.has(file)))
  const auditCoveragePct = totalFiles > 0 && readDataAvailable
    ? Math.min(100, Math.round((readInScope.size / totalFiles) * 100))
    : null

  // Findings-side metric: scope files that produced at least one finding.
  const findingsCountByFile = new Map()
  for (const finding of findings) {
    const file = norm(finding.file_path)
    if (!file || !fileSet.has(file)) continue
    findingsCountByFile.set(file, (findingsCountByFile.get(file) ?? 0) + 1)
  }
  const filesWithFindings = findingsCountByFile.size
  const findingsFilePct = totalFiles > 0 ? Math.round((filesWithFindings / totalFiles) * 100) : 0
  const byFile = [...findingsCountByFile.entries()]
    .map(([file, count]) => ({ file, findings: count }))
    .sort((left, right) => right.findings - left.findings)
    .slice(0, 20)

  // Unread files: the actionable gap list — scope files with no read recorded.
  const unreadAll = files.filter(file => !readInScope.has(file)).sort()
  return {
    totalFiles,
    readFileCount: readInScope.size,
    readDataAvailable,
    auditCoveragePct,
    filesWithFindings,
    findingsFilePct,
    // Backwards-compatible alias (older consumers / JSON shape).
    coveragePct: findingsFilePct,
    byFile,
    unreadCount: unreadAll.length,
    unreadFiles: unreadAll.slice(0, UNREAD_FILES_CAP),
    unreadTruncated: unreadAll.length > UNREAD_FILES_CAP,
  }
}

/**
 * Slice coverage of the most recent run. A run audited in one session has no
 * shard records and therefore no slice section in the report.
 */
function buildShardCoverage(store, latestRun) {
  if (!latestRun) return []
  return store.listShards(latestRun.id).map(shard => {
    const readCount = shard.files_read?.length ?? 0
    const total = shard.file_count || 0
    return {
      index: shard.index,
      name: shard.name,
      path: shard.path,
      fileCount: total,
      readCount,
      coverage: total > 0 ? Math.min(100, Math.round((readCount / total) * 100)) : 0,
      status: shard.status,
      statusLabel: SHARD_STATUS_LABELS[shard.status] ?? shard.status,
      summary: shard.summary || '',
      error: shard.error || '',
    }
  })
}

/** Per-type audit coverage so partial runs still export clear empty sections. */
function buildCoverage(store, task, findings) {
  const taskState = task.status === 'running'
    ? 'running'
    : task.status === 'completed'
      ? 'completed'
      : task.status === 'failed' || task.status === 'cancelled'
        ? 'partial'
        : 'pending'
  if (task.audit_mode === 'skill') {
    const skill = task.skill_id ? store.getSkill(task.skill_id) : undefined
    if (!skill) {
      return [{
        id: task.skill_id,
        name: '（审计 Skill 已删除）',
        category: '',
        severity: '',
        findings: 0,
        state: 'pending',
        stateLabel: COVERAGE_LABELS.pending,
        note: '任务引用的审计 Skill 已删除，请编辑任务重新选择',
      }]
    }
    const count = findings.filter(finding => finding.skill_id === skill.id).length
    const state = taskState === 'running' && count > 0 ? 'partial' : taskState
    return [{
      id: skill.id,
      name: skill.name,
      category: skill.category || '',
      severity: '',
      findings: count,
      state,
      stateLabel: COVERAGE_LABELS[state],
      note: state === 'pending'
        ? '该 Skill 尚未审计'
        : count > 0
          ? `已记录 ${count} 个漏洞`
          : taskState === 'completed'
            ? '已完成，未发现问题'
            : '尚在审计或未完成，暂无发现',
    }]
  }
  const prompts = task.prompt_ids.map(id => store.getPrompt(id)).filter(Boolean)
  return prompts.map(prompt => {
    const count = findings.filter(finding => finding.prompt_id === prompt.id).length
    let state = taskState
    if (taskState === 'running' && count > 0) state = 'partial'
    return {
      id: prompt.id,
      name: prompt.name,
      category: prompt.category || '',
      severity: prompt.default_severity,
      findings: count,
      state,
      stateLabel: COVERAGE_LABELS[state],
      note: state === 'pending'
        ? '该类型尚未审计'
        : count > 0
          ? `已记录 ${count} 个漏洞`
          : taskState === 'completed'
            ? '已完成，未发现问题'
            : '尚在审计或未完成，暂无发现',
    }
  })
}

function buildReportMeta(store, task, runs, findings) {
  const generated = new Date()
  const latestRun = runs[0]
  const auditMode = task.audit_mode === 'skill' ? 'skill' : 'prompts'
  const skill = auditMode === 'skill' && task.skill_id ? store.getSkill(task.skill_id) : undefined
  // Single pass over findings instead of one full filter per bucket. Findings are
  // counted into all three tallies at once; unknown keys are ignored (matching
  // the previous filter semantics, which only matched the canonical values).
  const severityCounts = Object.fromEntries(SEVERITIES.map(severity => [severity, 0]))
  const statusCounts = Object.fromEntries(Object.keys(STATUS_LABELS).map(status => [status, 0]))
  const reviewCounts = Object.fromEntries(REVIEW_STATUSES.map(status => [status, 0]))
  for (const finding of findings) {
    if (Object.hasOwn(severityCounts, finding.severity)) severityCounts[finding.severity] += 1
    if (Object.hasOwn(statusCounts, finding.status)) statusCounts[finding.status] += 1
    if (Object.hasOwn(reviewCounts, finding.review_status)) reviewCounts[finding.review_status] += 1
  }
  const reviewTotal = REVIEW_STATUSES
    .filter(status => status !== 'pending')
    .reduce((sum, status) => sum + reviewCounts[status], 0)
  const reportNo = `CA-${generated.getFullYear()}${pad(generated.getMonth() + 1)}${pad(generated.getDate())}-${String(task.id).slice(-6).toUpperCase()}`
  return {
    reportNo,
    generatedAt: fmtDate(generated),
    generatedIso: generated.toISOString(),
    taskName: task.name,
    repoPath: task.repo_path,
    description: task.description || '',
    status: task.status,
    statusLabel: TASK_STATUS_LABELS[task.status] ?? task.status,
    auditMode,
    skillName: skill?.name ?? '',
    promptCount: auditMode === 'skill' ? 1 : task.prompt_ids.length,
    total: findings.length,
    severityCounts,
    statusCounts,
    reviewCounts,
    reviewTotal,
    latestRun: latestRun
      ? {
          id: latestRun.id,
          statusLabel: RUN_STATUS_LABELS[latestRun.status] ?? latestRun.status,
          triggerLabel: TRIGGER_LABELS[latestRun.trigger] ?? latestRun.trigger,
          startedAt: fmtDate(latestRun.started_at),
          finishedAt: latestRun.finished_at ? fmtDate(latestRun.finished_at) : '—',
          duration: fmtDuration(latestRun.started_at, latestRun.finished_at),
          summary: latestRun.summary || '',
        }
      : null,
    topSeverity: [...SEVERITIES].sort((a, b) => SEVERITY_WEIGHTS[b] - SEVERITY_WEIGHTS[a])
      .find(severity => severityCounts[severity] > 0),
  }
}

function orderedFindings(findings) {
  return [...findings].sort((left, right) => {
    const bySeverity = SEVERITIES.indexOf(left.severity) - SEVERITIES.indexOf(right.severity)
    if (bySeverity !== 0) return bySeverity
    return String(left.created_at ?? '').localeCompare(String(right.created_at ?? ''))
  })
}

function findingNumber(index) {
  return `VULN-${String(index + 1).padStart(3, '0')}`
}

/**
 * Assign each finding in the main report a stable, 1-based VULN number.
 * The number is the finding's position in the same order the detail section
 * renders (severity groups over `mainFindings`), so the 重点漏洞 summary and the
 * 漏洞详情 headings never disagree. Keyed by object reference — immune to
 * duplicate/missing `id` — and mirroring the review filter exactly.
 */
function buildFindingNumberMap(findings) {
  const sorted = orderedFindings(findings)
  const reviewActive = hasReviewData(findings)
  const mainFindings = reviewActive
    ? sorted.filter(finding => finding.review_status === 'confirmed')
    : sorted
  const numbers = new Map()
  let n = 0
  for (const severity of SEVERITIES) {
    for (const finding of mainFindings) {
      if (finding.severity !== severity) continue
      n += 1
      numbers.set(finding, n)
    }
  }
  return numbers
}

/** Number badge for a finding, falling back to a dash when it is not in the main body. */
function findingNumberOf(numbers, finding) {
  const n = numbers.get(finding)
  return n === undefined ? '—' : findingNumber(n - 1)
}

function findingLocation(finding) {
  const start = finding.line_start ?? '-'
  const end = finding.line_end && finding.line_end !== finding.line_start ? `-${finding.line_end}` : ''
  return `${finding.file_path || '未知文件'}:${start}${end}`
}

function severitySummary(meta) {
  return SEVERITIES
    .filter(severity => meta.severityCounts[severity] > 0)
    .map(severity => `${SEVERITY_LABELS[severity]} ${meta.severityCounts[severity]} 个`)
    .join('、')
}

function executiveSummary(meta) {
  const scope = meta.auditMode === 'skill'
    ? `本次审计按 Skill「${meta.skillName || '已删除的 Skill'}」执行`
    : `本次审计覆盖 ${meta.promptCount} 个漏洞类型`
  if (meta.total === 0) {
    return `${scope}，未发现符合条件的安全问题。`
  }
  const parts = [
    `${scope}，共发现 ${meta.total} 个问题`,
    severitySummary(meta),
    `待确认 ${meta.statusCounts.open ?? 0} 个，已确认 ${meta.statusCounts.verified ?? 0} 个`,
  ]
  let summary = `${parts.join('，')}。建议优先处理${meta.topSeverity ? SEVERITY_LABELS[meta.topSeverity] : '高危'}及以上风险。`
  if (meta.reviewTotal > 0) {
    const counts = meta.reviewCounts
    summary += `独立复核已完成：确认 ${counts.confirmed ?? 0} 个，需人工复核 ${counts['needs-review'] ?? 0} 个，否决 ${counts.rejected ?? 0} 个；主报告仅收录复核确认的问题。`
  }
  return summary
}

function pad(value) {
  return String(value).padStart(2, '0')
}

function fmtDate(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return String(value)
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

function fmtDuration(start, end) {
  const from = Date.parse(start ?? '')
  const to = end ? Date.parse(end) : Date.now()
  if (Number.isNaN(from) || Number.isNaN(to) || to < from) return '—'
  const seconds = Math.round((to - from) / 1000)
  if (seconds < 60) return `${seconds} 秒`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} 分 ${pad(seconds % 60)} 秒`
  return `${Math.floor(minutes / 60)} 小时 ${minutes % 60} 分`
}

function coverageSeverityLabel(item) {
  return item.severity ? SEVERITY_LABELS[item.severity] ?? item.severity : '—'
}

function escapeCell(value) {
  return String(value ?? '').replaceAll('|', '\\|').replaceAll('\n', '<br>')
}

function mdBlock(value) {
  return String(value ?? '').replace(/\r\n/g, '\n').replace(/\n+$/g, '')
}

/** Single-line excerpt for table cells. */
function clipText(value, max) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim()
  return text.length > max ? `${text.slice(0, max)}…` : text
}

function htmlText(value) {
  return escapeHtml(value).replaceAll('\n', '<br>')
}

function renderMarkdownReport(task, runs, findings, coverage, meta, shards = [], runComparison = null, fileCoverage = null, chains = []) {
  const sorted = orderedFindings(findings)
  const lines = []
  lines.push(`# ${task.name} 代码审计报告`)
  lines.push('')
  lines.push(`> 报告编号：${meta.reportNo} ｜ 生成时间：${meta.generatedAt}`)
  lines.push('')
  lines.push('## 一、报告信息')
  lines.push('')
  lines.push('| 项目 | 内容 |')
  lines.push('| --- | --- |')
  lines.push(`| 任务名称 | ${escapeCell(task.name)} |`)
  lines.push(`| 审计目录 | \`${escapeCell(task.repo_path)}\` |`)
  lines.push(`| 任务说明 | ${escapeCell(task.description || '—')} |`)
  lines.push(`| 任务状态 | ${escapeCell(meta.statusLabel)} |`)
  lines.push(`| 审计类型 | ${meta.auditMode === 'skill' ? `审计 Skill：${escapeCell(meta.skillName || '已删除')}` : `${meta.promptCount} 个`} |`)
  lines.push(`| 漏洞总数 | ${meta.total} 个 |`)
  lines.push(`| 最近运行 | ${meta.latestRun ? `${escapeCell(meta.latestRun.startedAt)}（${escapeCell(meta.latestRun.statusLabel)}，${escapeCell(meta.latestRun.duration)}）` : '暂无运行记录'} |`)
  if (task.next_run_at) lines.push(`| 下次执行 | ${escapeCell(fmtDate(task.next_run_at))} |`)
  lines.push('')

  lines.push('## 二、执行摘要')
  lines.push('')
  lines.push(executiveSummary(meta))
  lines.push('')
  lines.push('### 风险分布')
  lines.push('')
  lines.push('| 严重级别 | 数量 | 占比 |')
  lines.push('| --- | --- | --- |')
  for (const severity of SEVERITIES) {
    const count = meta.severityCounts[severity]
    const ratio = meta.total ? `${Math.round((count / meta.total) * 100)}%` : '0%'
    lines.push(`| ${SEVERITY_LABELS[severity]} | ${count} | ${ratio} |`)
  }
  lines.push(`| **合计** | **${meta.total}** | **100%** |`)
  lines.push('')
  if (meta.total > 0) {
    lines.push('### 重点漏洞')
    lines.push('')
    const numbers = buildFindingNumberMap(findings)
    const topFindings = hasReviewData(findings)
      ? sorted.filter(finding => finding.review_status === 'confirmed').slice(0, 5)
      : sorted.slice(0, 5)
    for (const finding of topFindings) {
      lines.push(`${findingNumberOf(numbers, finding)}｜**${escapeCell(finding.title)}** — ${SEVERITY_LABELS[finding.severity] ?? finding.severity}（${STATUS_LABELS[finding.status] ?? finding.status}），\`${escapeCell(findingLocation(finding))}\``)
    }
    lines.push('')
  }

  if (chains.length > 0) {
    const numbers = buildFindingNumberMap(findings)
    const byId = new Map(findings.map(finding => [finding.id, finding]))
    lines.push('### 组合利用链')
    lines.push('')
    lines.push('> 单条漏洞可能只是「中危、需要前置条件」，但两条缺陷串起来常常是另一回事。下表是把本次发现两两配对后得出的组合路径；只有复核确认的链才作为结论，其余标注状态供人工判断。')
    lines.push('')
    for (const chain of chains) {
      const label = CHAIN_STATUS_LABELS[chain.status] ?? chain.status
      lines.push(`#### ${escapeCell(chain.title)}（${SEVERITY_LABELS[chain.severity] ?? chain.severity}，${label}）`)
      lines.push('')
      lines.push('| 项目 | 内容 |')
      lines.push('| --- | --- |')
      lines.push(`| 组合类型 | ${escapeCell(chain.kind || '—')} |`)
      const memberText = chain.members
        .map((id) => {
          const finding = byId.get(id)
          if (!finding) return id
          // A member that is not in the main body (rejected, or only in the
          // needs-review list) has no VULN number; naming the title keeps the
          // row readable instead of printing a bare dash.
          const number = findingNumberOf(numbers, finding)
          const label = number === '—' ? `「${escapeCell(finding.title)}」` : number
          return `${label}（\`${escapeCell(findingLocation(finding))}\`）`
        })
        .join(' + ')
      lines.push(`| 涉及漏洞 | ${memberText} |`)
      lines.push(`| 状态 | ${label} |`)
      if (chain.rationale) lines.push(`| 为什么可能是链 | ${escapeCell(chain.rationale)} |`)
      if (chain.verify) lines.push(`| 需要确认 | ${escapeCell(chain.verify)} |`)
      if (chain.note) lines.push(`| 复核意见 | ${escapeCell(chain.note)} |`)
      lines.push('')
    }
  }

  if (runComparison) {
    lines.push('### 与上一轮运行对比')
    lines.push('')
    lines.push(`> 上一轮运行 ${runComparison.previousRunId} 发现 ${runComparison.previousCount} 个漏洞，本轮 ${runComparison.currentRunId} 发现 ${runComparison.currentCount} 个。对比依据是漏洞指纹（同任务内跨运行唯一），不受标题措辞变化影响。`)
    lines.push('')
    lines.push('| 对比结果 | 数量 |')
    lines.push('| --- | --- |')
    lines.push(`| 🆕 本轮新增 | ${runComparison.newCount} |`)
    lines.push(`| ♻️ 仍然存在 | ${runComparison.persistingCount} |`)
    lines.push(`| ✅ 较上轮消失（可能已修复） | ${runComparison.fixedCount} |`)
    lines.push('')
    if (runComparison.fixed.length > 0) {
      lines.push('较上轮消失的漏洞（人工确认是否确实修复，也可能是上轮误报）：')
      lines.push('')
      for (const finding of runComparison.fixed.slice(0, 10)) {
        lines.push(`- ${finding.title}（\`${escapeCell(findingLocation(finding))}\`）`)
      }
      lines.push('')
    }
  }

  lines.push('## 三、审计范围与方法')
  lines.push('')
  lines.push(`- 审计对象：\`${task.repo_path}\``)
  lines.push(meta.auditMode === 'skill'
    ? `- 审计方式：按审计 Skill「${meta.skillName || '已删除的 Skill'}」的规定执行，Agent 以只读方式访问代码目录。`
    : `- 审计方式：按任务启用的 ${meta.promptCount} 个漏洞审计提示词逐类执行，Agent 以只读方式访问代码目录。`)
  lines.push('- 证据要求：每个漏洞均需给出代码位置、成因、触发路径与修复建议；可远程利用的漏洞应附 PoC 请求包。')
  if (meta.latestRun) {
    lines.push(`- 最近一次运行：${meta.latestRun.id}（${meta.latestRun.triggerLabel}，${meta.latestRun.startedAt} 至 ${meta.latestRun.finishedAt}，耗时 ${meta.latestRun.duration}）`)
  }
  lines.push('')

  lines.push('## 四、审计覆盖')
  lines.push('')
  lines.push('> 审计进行中或中断时，报告只包含已完成的发现；未审计的提示词以空章节保留。')
  lines.push('')
  lines.push('| 审计类型 | 默认级别 | 状态 | 发现数 | 说明 |')
  lines.push('| --- | --- | --- | --- | --- |')
  for (const item of coverage) {
    lines.push(`| ${escapeCell(item.name)} | ${escapeCell(coverageSeverityLabel(item))} | ${escapeCell(item.stateLabel)} | ${item.findings} | ${escapeCell(item.note)} |`)
  }
  if (coverage.length === 0) lines.push('| — | — | — | — | 未配置审计提示词 |')
  lines.push('')

  if (shards.length > 0) {
    const readTotal = shards.reduce((sum, shard) => sum + shard.readCount, 0)
    const fileTotal = shards.reduce((sum, shard) => sum + shard.fileCount, 0)
    lines.push('### 切片覆盖明细')
    lines.push('')
    lines.push(`> 本次运行把仓库切成 ${shards.length} 个切片，每个切片由独立会话审计。已上报已读文件 ${readTotal} / ${fileTotal} 个（${fileTotal > 0 ? Math.min(100, Math.round((readTotal / fileTotal) * 100)) : 0}%）。`)
    lines.push('')
    lines.push('| # | 切片 | 路径 | 文件数 | 已读 | 覆盖率 | 状态 | 摘要 |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |')
    for (const shard of shards) {
      const summary = escapeCell(clipText(shard.summary, 160) || shard.error || '—')
      lines.push(`| ${shard.index + 1} | ${escapeCell(shard.name)} | \`${escapeCell(shard.path)}\` | ${shard.fileCount} | ${shard.readCount} | ${shard.coverage}% | ${escapeCell(shard.statusLabel)} | ${summary} |`)
    }
    lines.push('')
    const unread = shards.filter(shard => shard.readCount < shard.fileCount)
    if (unread.length > 0) {
      lines.push(`> 注意：有 ${unread.length} 个切片未上报全部已读文件，这些切片可能存在未审计的文件。`)
      lines.push('')
    }
  }

  if (fileCoverage && fileCoverage.totalFiles > 0) {
    lines.push('### 按文件覆盖')
    lines.push('')
    if (fileCoverage.readDataAvailable && fileCoverage.auditCoveragePct !== null) {
      lines.push(`> 真实审计覆盖率：审计范围内共 ${fileCoverage.totalFiles} 个文件，已读取审计 ${fileCoverage.readFileCount} 个（${fileCoverage.auditCoveragePct}%），未读 ${fileCoverage.unreadCount} 个。`)
    } else {
      lines.push(`> 审计范围内共 ${fileCoverage.totalFiles} 个文件（本轮未记录文件读取台账，无法计算真实审计覆盖率）。`)
    }
    lines.push(`> 另有 ${fileCoverage.filesWithFindings} 个文件上报了漏洞（占有发现的文件比对口径 ${fileCoverage.findingsFilePct}%）。有发现不等于已充分审计。`)
    lines.push('')
    lines.push('| 文件 | 上报漏洞数 |')
    lines.push('| --- | --- |')
    for (const item of fileCoverage.byFile) {
      lines.push(`| \`${escapeCell(item.file)}\` | ${item.findings} |`)
    }
    if (fileCoverage.filesWithFindings > fileCoverage.byFile.length) {
      lines.push(`| …（其余 ${fileCoverage.filesWithFindings - fileCoverage.byFile.length} 个文件见漏洞详情） | … |`)
    }
    lines.push('')
    // Unread file list — the actionable gap: files in scope never opened.
    if (fileCoverage.readDataAvailable && fileCoverage.unreadCount > 0) {
      lines.push(`### 未读文件清单（${fileCoverage.unreadCount} 个，按路径排序）`)
      lines.push('')
      lines.push('> 以下文件在最新一轮审计中未被读取，可能未被审计。下一轮可针对此清单补审。')
      lines.push('')
      for (const file of fileCoverage.unreadFiles) lines.push(`- \`${file}\``)
      if (fileCoverage.unreadTruncated) {
        lines.push(`- …（仅列出前 ${fileCoverage.unreadFiles.length} 个，共 ${fileCoverage.unreadCount} 个）`)
      }
      lines.push('')
    }
  }

  lines.push('## 五、漏洞详情')
  lines.push('')
  if (sorted.length === 0) {
    lines.push('本次审计未发现符合条件的安全问题。')
    lines.push('')
  }
  const reviewActive = hasReviewData(findings)
  const mainFindings = reviewActive
    ? sorted.filter(finding => finding.review_status === 'confirmed')
    : sorted
  const needsReviewFindings = sorted.filter(finding => finding.review_status === 'needs-review')
  const rejectedFindings = sorted.filter(finding => finding.review_status === 'rejected')
  if (reviewActive) {
    lines.push(`> 独立复核已完成：${meta.reviewCounts.confirmed ?? 0} 个确认进入主报告，${meta.reviewCounts['needs-review'] ?? 0} 个需人工复核，${meta.reviewCounts.rejected ?? 0} 个被否决（详见「六」之后的复核小节）。`)
    lines.push('')
  }
  const numbers = buildFindingNumberMap(findings)
  for (const severity of SEVERITIES) {
    const group = mainFindings.filter(finding => finding.severity === severity)
    if (group.length === 0) continue
    lines.push(`### ${SEVERITY_LABELS[severity]}（${group.length}）`)
    lines.push('')
    for (const finding of group) {
      lines.push(`#### ${findingNumberOf(numbers, finding)}｜${escapeCell(finding.title)}`)
      lines.push('')
      lines.push('| 项目 | 内容 |')
      lines.push('| --- | --- |')
      lines.push(`| 风险等级 | ${SEVERITY_LABELS[finding.severity] ?? finding.severity} |`)
      lines.push(`| 处理状态 | ${STATUS_LABELS[finding.status] ?? finding.status} |`)
      lines.push(`| 分类 | ${escapeCell(finding.category || '未分类')} |`)
      if (finding.cwe_id) lines.push(`| CWE | ${escapeCell(finding.cwe_id)} |`)
      if (finding.confidence) lines.push(`| 置信度 | ${escapeCell(CONFIDENCE_LABELS[finding.confidence] ?? finding.confidence)} |`)
      if (reviewActive) lines.push(`| 复核结论 | ${REVIEW_STATUS_LABELS[finding.review_status] ?? finding.review_status} |`)
      lines.push(`| 位置 | \`${escapeCell(findingLocation(finding))}\` |`)
      lines.push(`| 发现时间 | ${escapeCell(fmtDate(finding.created_at))} |`)
      if (finding.status_note) lines.push(`| 处理备注 | ${escapeCell(finding.status_note)} |`)
      lines.push('')
      if (reviewActive && finding.review_note) {
        lines.push('**复核意见**')
        lines.push('')
        lines.push(mdBlock(finding.review_note))
        lines.push('')
      }
      if (finding.description) {
        lines.push('**漏洞描述**')
        lines.push('')
        lines.push(mdBlock(finding.description))
        lines.push('')
      }
      if (finding.evidence) {
        lines.push('**触发路径 / 数据流**')
        lines.push('')
        lines.push(mdBlock(finding.evidence))
        lines.push('')
      }
      if (finding.code_snippet) {
        lines.push('**证据代码**')
        lines.push('')
        lines.push('```')
        lines.push(mdBlock(finding.code_snippet))
        lines.push('```')
        lines.push('')
      }
      lines.push('**PoC 请求包 / 复现示例**')
      lines.push('')
      if (finding.poc) {
        lines.push('```http')
        lines.push(mdBlock(finding.poc))
        lines.push('```')
      } else {
        lines.push('该漏洞未附 PoC 请求包，通常属于需本地条件、依赖内部状态或需人工构造请求的场景。请结合「触发路径」与证据代码进行复现验证。')
      }
      lines.push('')
      if (finding.recommendation) {
        lines.push('**修复建议**')
        lines.push('')
        lines.push(mdBlock(finding.recommendation))
        lines.push('')
      }
    }
  }
  if (reviewActive && mainFindings.length === 0 && sorted.length > 0) {
    lines.push('本次审计发现的问题均未通过独立复核确认，主报告暂不收录，请查看下方复核小节。')
    lines.push('')
  }

  if (needsReviewFindings.length > 0 || rejectedFindings.length > 0) {
    lines.push('## 独立复核明细')
    lines.push('')
    lines.push('> 以下问题由二次复核 Agent 逐条反向验证后给出结论，未进入主报告漏洞详情，处理前请先人工判断。')
    lines.push('')
  }
  if (needsReviewFindings.length > 0) {
    lines.push('### 需人工复核（needs-review）')
    lines.push('')
    lines.push('| # | 标题 | 级别 | 位置 | 复核意见 |')
    lines.push('| --- | --- | --- | --- | --- |')
    for (const [index, finding] of needsReviewFindings.entries()) {
      lines.push(`| ${index + 1} | ${escapeCell(finding.title)} | ${SEVERITY_LABELS[finding.severity] ?? finding.severity} | \`${escapeCell(findingLocation(finding))}\` | ${escapeCell(clipText(finding.review_note, 160) || '—')} |`)
    }
    lines.push('')
  }
  if (rejectedFindings.length > 0) {
    lines.push('### 已否决（rejected）')
    lines.push('')
    lines.push('| # | 标题 | 级别 | 位置 | 否决理由 |')
    lines.push('| --- | --- | --- | --- | --- |')
    for (const [index, finding] of rejectedFindings.entries()) {
      lines.push(`| ${index + 1} | ${escapeCell(finding.title)} | ${SEVERITY_LABELS[finding.severity] ?? finding.severity} | \`${escapeCell(findingLocation(finding))}\` | ${escapeCell(clipText(finding.review_note, 160) || '—')} |`)
    }
    lines.push('')
  }

  const emptyCoverage = coverage.filter(item => item.findings === 0)
  if (emptyCoverage.length > 0) {
    lines.push('## 六、未发现问题或未完成的类型')
    lines.push('')
    lines.push('| 审计类型 | 状态 | 说明 |')
    lines.push('| --- | --- | --- |')
    for (const item of emptyCoverage) {
      lines.push(`| ${escapeCell(item.name)} | ${escapeCell(item.stateLabel)} | ${escapeCell(item.note)} |`)
    }
    lines.push('')
  }

  lines.push('## 七、运行历史')
  lines.push('')
  const hasTokens = runs.some(run => (run.progress?.tokensIn ?? 0) + (run.progress?.tokensOut ?? 0) > 0)
  lines.push(`| 运行 ID | 状态 | 触发方式 | 开始时间 | 结束时间 | 耗时 | 漏洞数 |${hasTokens ? ' Token 用量 |' : ''}`)
  lines.push(`| --- | --- | --- | --- | --- | --- | --- |${hasTokens ? ' --- |' : ''}`)
  for (const run of runs) {
    const tokens = run.progress?.tokensIn ?? 0
    const tokensOut = run.progress?.tokensOut ?? 0
    const tokenCell = tokens + tokensOut > 0
      ? `${(tokens + tokensOut).toLocaleString('en-US')}${run.progress?.estCostUsd ? `（≈$${run.progress.estCostUsd.toFixed(4)}）` : ''}`
      : '—'
    lines.push(`| ${run.id} | ${RUN_STATUS_LABELS[run.status] ?? run.status} | ${TRIGGER_LABELS[run.trigger] ?? run.trigger} | ${fmtDate(run.started_at)} | ${run.finished_at ? fmtDate(run.finished_at) : '—'} | ${fmtDuration(run.started_at, run.finished_at)} | ${run.findings_count} |${hasTokens ? ` ${tokenCell} |` : ''}`)
  }
  if (runs.length === 0) lines.push(`| — | — | — | — | — | — | — |${hasTokens ? ' — |' : ''}`)
  lines.push('')

  if (meta.latestRun?.summary) {
    lines.push('## 八、最近一次运行总结')
    lines.push('')
    lines.push(mdBlock(meta.latestRun.summary))
    lines.push('')
  }

  lines.push('## 九、说明与免责声明')
  lines.push('')
  lines.push('- 本报告由 dsh-codesentry 基于静态代码分析与 Agent 审计会话自动生成，结果可能包含误报或遗漏。')
  lines.push('- 报告中的 PoC 请求包仅用于授权范围内的安全验证，请勿用于未授权系统。')
  lines.push('- 建议在修复后重新执行审计，并人工复核风险等级与修复效果。')
  lines.push('')
  return lines.join('\n')
}

function renderHtmlReport(task, runs, findings, coverage, meta, shards = [], runComparison = null, fileCoverage = null, chains = []) {
  const sorted = orderedFindings(findings)
  const reviewActive = hasReviewData(findings)
  const mainFindings = reviewActive
    ? sorted.filter(finding => finding.review_status === 'confirmed')
    : sorted
  const needsReviewFindings = sorted.filter(finding => finding.review_status === 'needs-review')
  const rejectedFindings = sorted.filter(finding => finding.review_status === 'rejected')
  // Reference-keyed so duplicate/missing ids can never collapse two findings
  // onto one number; `mainFindings` is already in the render order.
  const findingNumbers = new Map(mainFindings.map((finding, index) => [finding, index + 1]))
  const findingNumberById = finding => {
    const n = findingNumbers.get(finding)
    return n === undefined ? '—' : findingNumber(n - 1)
  }

  const severityTiles = SEVERITIES
    .map(severity => `<div class="tile sev-tile ${severity}"><span>${SEVERITY_LABELS[severity]}</span><b>${meta.severityCounts[severity]}</b></div>`)
    .join('')

  const coverageRows = coverage.map(item =>
    `<tr><td>${escapeHtml(item.name)}</td><td>${item.severity ? `<span class="sev ${escapeHtml(item.severity)}">${escapeHtml(SEVERITY_LABELS[item.severity] ?? item.severity)}</span>` : '—'}</td><td>${escapeHtml(item.stateLabel)}</td><td>${item.findings}</td><td>${escapeHtml(item.note)}</td></tr>`,
  ).join('') || '<tr><td colspan="5">未配置审计提示词</td></tr>'

  const hasTokens = runs.some(run => (run.progress?.tokensIn ?? 0) + (run.progress?.tokensOut ?? 0) > 0)
  const tokenCellHtml = run => {
    const tokensIn = run.progress?.tokensIn ?? 0
    const tokensOut = run.progress?.tokensOut ?? 0
    if (tokensIn + tokensOut <= 0) return '<td>—</td>'
    const cost = run.progress?.estCostUsd
    return `<td>${escapeHtml((tokensIn + tokensOut).toLocaleString('en-US'))}${cost ? `<span class="muted">（≈$${escapeHtml(cost.toFixed(4))}）</span>` : ''}</td>`
  }
  const runRows = runs.map(run =>
    `<tr><td><span class="mono">${escapeHtml(run.id)}</span></td><td>${escapeHtml(RUN_STATUS_LABELS[run.status] ?? run.status)}</td><td>${escapeHtml(TRIGGER_LABELS[run.trigger] ?? run.trigger)}</td><td>${escapeHtml(fmtDate(run.started_at))}</td><td>${run.finished_at ? escapeHtml(fmtDate(run.finished_at)) : '—'}</td><td>${escapeHtml(fmtDuration(run.started_at, run.finished_at))}</td><td>${run.findings_count}</td>${hasTokens ? tokenCellHtml(run) : ''}</tr>`,
  ).join('') || `<tr><td colspan="${hasTokens ? 8 : 7}">暂无运行记录</td></tr>`

  const findingCards = mainFindings.map(finding => {
    const sev = SEVERITIES.includes(finding.severity) ? finding.severity : 'info'
    const id = findingNumberById(finding)
    const poc = finding.poc
      ? `<pre class="poc"><code>${escapeHtml(mdBlock(finding.poc))}</code></pre>`
      : '<p class="muted">该漏洞未附 PoC 请求包，通常属于需本地条件、依赖内部状态或需人工构造请求的场景。请结合「触发路径」与证据代码进行复现验证。</p>'
    return `<article class="finding" id="vuln-${id}">
  <header class="finding-head">
    <span class="vuln-id">${id}</span>
    <h3>${escapeHtml(finding.title)}</h3>
    <span class="sev ${sev}">${SEVERITY_LABELS[sev] ?? escapeHtml(sev)}</span>
    <span class="status">${escapeHtml(STATUS_LABELS[finding.status] ?? finding.status)}</span>
  </header>
  <div class="finding-meta">
    <div><span>位置</span><code>${escapeHtml(findingLocation(finding))}</code></div>
    <div><span>分类</span>${escapeHtml(finding.category || '未分类')}</div>
    ${finding.cwe_id ? `<div><span>CWE</span><code>${escapeHtml(finding.cwe_id)}</code></div>` : ''}
    ${finding.confidence ? `<div><span>置信度</span>${escapeHtml(CONFIDENCE_LABELS[finding.confidence] ?? finding.confidence)}</div>` : ''}
    ${reviewActive ? `<div><span>复核结论</span>${escapeHtml(REVIEW_STATUS_LABELS[finding.review_status] ?? finding.review_status)}</div>` : ''}
    <div><span>发现时间</span>${escapeHtml(fmtDate(finding.created_at))}</div>
    ${finding.status_note ? `<div><span>处理备注</span>${escapeHtml(finding.status_note)}</div>` : ''}
  </div>
  ${reviewActive && finding.review_note ? `<h4>复核意见</h4><p>${htmlText(finding.review_note)}</p>` : ''}
  ${finding.description ? `<h4>漏洞描述</h4><p>${htmlText(finding.description)}</p>` : ''}
  ${finding.evidence ? `<h4>触发路径 / 数据流</h4><p>${htmlText(finding.evidence)}</p>` : ''}
  ${finding.code_snippet ? `<h4>证据代码</h4><pre><code class="code">${escapeHtml(mdBlock(finding.code_snippet))}</code></pre>` : ''}
  <h4>PoC 请求包 / 复现示例</h4>
  ${poc}
  ${finding.recommendation ? `<h4>修复建议</h4><p>${htmlText(finding.recommendation)}</p>` : ''}
</article>`
  })

  const cardByFinding = new Map(mainFindings.map((finding, index) => [finding, findingCards[index]]))

  const groupedFindings = SEVERITIES.map(severity => {
    const group = mainFindings.filter(finding => finding.severity === severity)
    if (group.length === 0) return ''
    const cards = group.map(finding => cardByFinding.get(finding)).join('\n')
    return `<div class="sev-group ${severity}"><h3 class="group-title"><span class="sev ${severity}">${SEVERITY_LABELS[severity]}</span>${group.length} 个漏洞</h3>${cards}</div>`
  }).join('\n')

  const emptyCoverage = coverage.filter(item => item.findings === 0)
  const emptyRows = emptyCoverage.map(item =>
    `<tr><td>${escapeHtml(item.name)}</td><td>${escapeHtml(item.stateLabel)}</td><td>${escapeHtml(item.note)}</td></tr>`,
  ).join('')

  const topFindings = mainFindings.slice(0, 5).map(finding => {
    const sev = SEVERITIES.includes(finding.severity) ? finding.severity : 'info'
    const num = findingNumberById(finding)
    return `<li><a href="#vuln-${num}"><span class="mono">${num}</span> ${escapeHtml(finding.title)}</a><span class="sev ${sev}">${SEVERITY_LABELS[sev] ?? escapeHtml(sev)}</span><code>${escapeHtml(findingLocation(finding))}</code></li>`
  }).join('')

  const severityRows = SEVERITIES.map(severity => {
    const count = meta.severityCounts[severity]
    const ratio = meta.total ? Math.round((count / meta.total) * 100) : 0
    return `<tr><td><span class="sev ${severity}">${SEVERITY_LABELS[severity]}</span></td><td>${count}</td><td><div class="bar"><span style="width:${ratio}%"></span></div>${ratio}%</td></tr>`
  }).join('')

  const shardRows = shards.map(shard =>
    `<tr><td>${shard.index + 1}</td><td>${escapeHtml(shard.name)}</td><td><code>${escapeHtml(shard.path)}</code></td><td>${shard.fileCount}</td><td>${shard.readCount}</td><td><div class="bar"><span style="width:${shard.coverage}%"></span></div>${shard.coverage}%</td><td>${escapeHtml(shard.statusLabel)}</td><td>${escapeHtml(clipText(shard.summary, 160) || shard.error || '—')}</td></tr>`,
  ).join('')
  const shardReadTotal = shards.reduce((sum, shard) => sum + shard.readCount, 0)
  const shardFileTotal = shards.reduce((sum, shard) => sum + shard.fileCount, 0)
  const shardUnread = shards.filter(shard => shard.readCount < shard.fileCount).length
  const fileCoverageRows = (fileCoverage?.byFile ?? [])
    .map(item => `<tr><td><code>${escapeHtml(item.file)}</code></td><td>${item.findings}</td></tr>`)
    .join('')
  const fileCoverageNote = fileCoverage && fileCoverage.totalFiles > 0
    ? (() => {
        const auditLine = fileCoverage.readDataAvailable && fileCoverage.auditCoveragePct !== null
          ? `真实审计覆盖率：范围内共 ${fileCoverage.totalFiles} 个文件，已读取审计 ${fileCoverage.readFileCount} 个（${fileCoverage.auditCoveragePct}%），未读 ${fileCoverage.unreadCount} 个。`
          : `审计范围内共 ${fileCoverage.totalFiles} 个文件（本轮未记录文件读取台账，无法计算真实审计覆盖率）。`
        const unreadBlock = fileCoverage.readDataAvailable && fileCoverage.unreadCount > 0
          ? `<h4>未读文件清单（${fileCoverage.unreadCount} 个）</h4>
    <p class="muted">以下文件在最新一轮审计中未被读取，可能未被审计，下一轮可针对性补审。</p>
    <ul class="unread-files">${fileCoverage.unreadFiles.map(file => `<li><code>${escapeHtml(file)}</code></li>`).join('')}${fileCoverage.unreadTruncated ? `<li class="muted">…（仅列出前 ${fileCoverage.unreadFiles.length} 个，共 ${fileCoverage.unreadCount} 个）</li>` : ''}</ul>`
          : ''
        return `<p class="muted">${auditLine}</p>
    <p class="muted">另有 ${fileCoverage.filesWithFindings} 个文件上报了漏洞（占有发现的文件比对口径 ${fileCoverage.findingsFilePct}%）。有发现不等于已充分审计。</p>
    <table><thead><tr><th>文件</th><th>上报漏洞数</th></tr></thead><tbody>${fileCoverageRows}</tbody></table>
    ${unreadBlock}`
      })()
    : ''
  const runComparisonBlock = runComparison
    ? `<div class="sub-block">
    <h3>与上一轮运行对比</h3>
    <p class="muted">上一轮运行 ${escapeHtml(runComparison.previousRunId)} 发现 ${runComparison.previousCount} 个漏洞，本轮 ${escapeHtml(runComparison.currentRunId)} 发现 ${runComparison.currentCount} 个。对比依据漏洞指纹（同任务内跨运行唯一），不受标题措辞变化影响。</p>
    <div class="compare-tiles">
      <div class="tile"><span>本轮新增</span><b>${runComparison.newCount}</b></div>
      <div class="tile"><span>仍然存在</span><b>${runComparison.persistingCount}</b></div>
      <div class="tile"><span>较上轮消失</span><b>${runComparison.fixedCount}</b></div>
    </div>
    ${runComparison.fixed.length > 0 ? `<p class="muted">较上轮消失的漏洞（人工确认是否确实修复，也可能是上轮误报）：${runComparison.fixed.slice(0, 10).map(finding => `${escapeHtml(finding.title)}（<code>${escapeHtml(findingLocation(finding))}</code>）`).join('、')}</p>` : ''}
  </div>`
    : ''
  const shardSection = shards.length > 0
    ? `<div id="shards" class="sub-block">
    <h3>切片覆盖明细</h3>
    <p class="muted">本次运行把仓库切成 ${shards.length} 个切片，每个切片由独立会话审计。已上报已读文件 ${shardReadTotal} / ${shardFileTotal} 个（${shardFileTotal > 0 ? Math.min(100, Math.round((shardReadTotal / shardFileTotal) * 100)) : 0}%）。${shardUnread > 0 ? `有 ${shardUnread} 个切片未上报全部已读文件，可能存在未审计的文件。` : ''}</p>
    <table>
      <thead><tr><th>#</th><th>切片</th><th>路径</th><th>文件数</th><th>已读</th><th>覆盖率</th><th>状态</th><th>摘要</th></tr></thead>
      <tbody>${shardRows}</tbody>
    </table>
  </div>`
    : ''

  const chainSection = chains.length > 0
    ? `<div id="chains" class="sub-block">
    <h3>组合利用链</h3>
    <p class="muted">单条漏洞可能只是「中危、需要前置条件」，两条缺陷串起来却可能是另一回事。下表把本次发现两两配对，列出可能的组合路径；只有复核确认的链作为结论，其余标注状态供人工判断。</p>
    ${chains.map((chain) => {
      const sev = SEVERITIES.includes(chain.severity) ? chain.severity : 'info'
      const label = CHAIN_STATUS_LABELS[chain.status] ?? chain.status
      const members = chain.members
        .map((id) => {
          const finding = findings.find(item => item.id === id)
          if (!finding) return ''
          const num = findingNumberById(finding)
          // A member that did not make it into the main body (rejected, or only
          // in the needs-review list) has no anchor to link to; linking to
          // "#vuln-—" would scroll nowhere and look like a broken report.
          const label = num === '—'
            ? escapeHtml(finding.title)
            : `<a href="#vuln-${num}">${num}</a>`
          return `${label} <code>${escapeHtml(findingLocation(finding))}</code>`
        })
        .filter(Boolean)
        .join(' + ')
      return `<div class="chain-card">
      <h4>${escapeHtml(chain.title)} <span class="sev ${sev}">${SEVERITY_LABELS[sev] ?? escapeHtml(sev)}</span> <span class="status">${escapeHtml(label)}</span></h4>
      <p class="muted"><strong>涉及漏洞：</strong>${members || '—'}　<strong>类型：</strong>${escapeHtml(chain.kind || '—')}</p>
      ${chain.rationale ? `<p><strong>为什么可能是链：</strong>${htmlText(chain.rationale)}</p>` : ''}
      ${chain.verify ? `<p class="muted"><strong>需要确认：</strong>${htmlText(chain.verify)}</p>` : ''}
      ${chain.note ? `<p><strong>复核意见：</strong>${htmlText(chain.note)}</p>` : ''}
    </div>`
    }).join('')}
  </div>`
    : ''

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(task.name)} 代码审计报告 · ${escapeHtml(meta.reportNo)}</title>
<style>
:root {
  --ink: #1f2328;
  --muted: #5b6573;
  --line: #e3e8ef;
  --soft: #f6f8fb;
  --brand: #1a4fba;
  --critical: #b42318;
  --high: #c2410c;
  --medium: #a16207;
  --low: #1d4ed8;
  --info: #57606a;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: #eef2f7;
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  line-height: 1.7;
  -webkit-font-smoothing: antialiased;
}
main {
  max-width: 1040px;
  margin: 32px auto;
  background: #fff;
  border-radius: 14px;
  box-shadow: 0 18px 60px rgba(15, 23, 42, .12);
  overflow: hidden;
}
.cover {
  padding: 44px 52px 36px;
  color: #fff;
  background:
    radial-gradient(1200px 400px at 90% -10%, rgba(56, 189, 248, .28), transparent 60%),
    linear-gradient(135deg, #0b1b3a 0%, #12326b 55%, #1a4fba 100%);
}
.brand { font-size: 12px; letter-spacing: .18em; text-transform: uppercase; color: rgba(255,255,255,.7); }
.cover h1 { margin: 14px 0 8px; font-size: 34px; line-height: 1.25; letter-spacing: .5px; }
.cover .sub { margin: 0; max-width: 720px; color: rgba(255,255,255,.78); font-size: 14px; }
.cover-meta {
  margin-top: 28px;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 28px;
  font-size: 13px;
}
.cover-meta div { display: flex; gap: 12px; align-items: baseline; border-bottom: 1px solid rgba(255,255,255,.14); padding-bottom: 8px; }
.cover-meta span { color: rgba(255,255,255,.62); min-width: 64px; }
.cover-meta b { font-weight: 600; overflow-wrap: anywhere; }
.tiles { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; margin-top: 28px; }
.tile { background: rgba(255,255,255,.1); border: 1px solid rgba(255,255,255,.16); border-radius: 10px; padding: 12px 14px; }
.tile span { display: block; font-size: 12px; color: rgba(255,255,255,.7); }
.tile b { font-size: 26px; line-height: 1.2; }
.tile.total { background: rgba(255,255,255,.18); }
.sev-tile.critical b { color: #ffb4ab; }
.sev-tile.high b { color: #ffc79a; }
.sev-tile.medium b { color: #ffe08a; }
.sev-tile.low b { color: #a8c8ff; }
.sev-tile.info b { color: #d0d5dd; }

.toc {
  display: flex; flex-wrap: wrap; gap: 8px;
  padding: 18px 52px;
  background: var(--soft);
  border-bottom: 1px solid var(--line);
  font-size: 13px;
}
.toc a { color: var(--brand); text-decoration: none; padding: 4px 10px; border-radius: 999px; background: #fff; border: 1px solid var(--line); }
.toc a:hover { border-color: var(--brand); }

section.body-section { padding: 8px 52px 12px; }
main > section, main > .finding-wrap { padding: 0 52px; }
h2 {
  margin: 40px 0 14px;
  font-size: 20px;
  display: flex; align-items: center; gap: 10px;
}
h2 .num {
  font-size: 12px; font-weight: 600; color: #fff; background: var(--brand);
  border-radius: 6px; padding: 1px 8px; letter-spacing: .08em;
}
h3 { font-size: 16px; margin: 22px 0 8px; }
h4 { margin: 18px 0 6px; font-size: 13px; color: var(--muted); letter-spacing: .02em; }
p { margin: 8px 0; }
.lead { font-size: 15px; background: var(--soft); border-left: 3px solid var(--brand); padding: 12px 16px; border-radius: 0 8px 8px 0; }
.muted { color: var(--muted); }
.mono { font-family: "JetBrains Mono", Consolas, "Courier New", monospace; }
table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 13.5px; }
th, td { border-bottom: 1px solid var(--line); padding: 9px 12px; text-align: left; vertical-align: top; }
th { background: var(--soft); font-weight: 600; color: #344054; white-space: nowrap; }
tbody tr:hover { background: #fafcff; }
.bar { display: inline-block; width: 110px; height: 6px; border-radius: 999px; background: var(--line); margin-right: 8px; vertical-align: middle; overflow: hidden; }
.bar span { display: block; height: 100%; background: var(--brand); border-radius: inherit; }
.sub-block { margin-top: 26px; padding-top: 4px; border-top: 1px dashed var(--line); }
.compare-tiles { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin: 14px 0; }
.compare-tiles .tile { background: var(--soft); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; color: var(--ink); }
.compare-tiles .tile span { display: block; font-size: 12px; color: var(--muted); }
.compare-tiles .tile b { font-size: 20px; }
.sub-block h3 { margin-top: 18px; }

.sev { display: inline-block; padding: 1px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.sev.critical { background: #ffebe9; color: var(--critical); }
.sev.high { background: #fff1e5; color: var(--high); }
.sev.medium { background: #fff8db; color: var(--medium); }
.sev.low { background: #e8f4ff; color: var(--low); }
.sev.info { background: #eef1f4; color: var(--info); }
.status { display: inline-block; padding: 1px 9px; border-radius: 999px; font-size: 12px; background: #f0f3f6; color: var(--muted); }

.top-list { list-style: none; padding: 0; margin: 10px 0; }
.top-list li { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 8px 0; border-bottom: 1px dashed var(--line); }
.top-list a { color: var(--ink); text-decoration: none; font-weight: 600; }
.top-list a:hover { color: var(--brand); }
.top-list code { color: var(--muted); font-size: 12px; }

.sev-group { margin: 18px 0 8px; }
.chain-card {
  border: 1px solid var(--line);
  border-left: 4px solid var(--medium);
  border-radius: 10px;
  padding: 14px 18px;
  margin: 14px 0;
  background: #fffdf7;
  break-inside: avoid;
}
.chain-card h4 { margin: 0 0 8px; font-size: 15px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.chain-card p { margin: 6px 0; font-size: 13.5px; }
.chain-card .status { font-size: 12px; color: var(--muted); border: 1px solid var(--line); border-radius: 999px; padding: 0 8px; }
.group-title { display: flex; align-items: center; gap: 8px; font-size: 14px; color: var(--muted); border-bottom: 1px solid var(--line); padding-bottom: 6px; }
.finding {
  border: 1px solid var(--line);
  border-left: 4px solid var(--brand);
  border-radius: 10px;
  padding: 18px 20px;
  margin: 16px 0;
  background: #fff;
  break-inside: avoid;
}
.finding-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.finding-head h3 { margin: 0; flex: 1 1 320px; font-size: 16px; }
.vuln-id { font-family: "JetBrains Mono", Consolas, monospace; font-size: 12px; color: #fff; background: #344054; border-radius: 5px; padding: 1px 7px; }
.finding-meta {
  display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px 18px;
  margin: 12px 0 4px; font-size: 12.5px; color: var(--muted);
}
.finding-meta div { display: flex; gap: 8px; min-width: 0; }
.finding-meta span { color: #98a2b3; min-width: 56px; }
.finding-meta code { overflow-wrap: anywhere; }
code { font-family: "JetBrains Mono", Consolas, "Courier New", monospace; font-size: 12.5px; background: var(--soft); padding: 1px 5px; border-radius: 4px; }
pre {
  margin: 8px 0; padding: 14px 16px; border-radius: 9px; overflow: auto;
  background: #f7f9fc; border: 1px solid var(--line);
  font-size: 12.5px; line-height: 1.6;
}
pre code { background: none; padding: 0; font-size: inherit; }
pre.poc { background: #0f172a; border-color: #0f172a; color: #e2e8f0; }
pre.poc code { color: #e2e8f0; }
pre.poc::before { content: "PoC"; display: block; color: #7dd3fc; font-size: 11px; letter-spacing: .16em; margin-bottom: 6px; }
footer {
  margin-top: 44px; padding: 18px 52px 28px; border-top: 1px solid var(--line);
  color: #98a2b3; font-size: 12px; display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap;
}
@media print {
  body { background: #fff; }
  main { margin: 0; max-width: none; border-radius: 0; box-shadow: none; }
  .cover { padding: 32px 24px; }
  .toc { display: none; }
  main > section, main > .finding-wrap, footer { padding-left: 8px; padding-right: 8px; }
  .finding, tr, .tile { break-inside: avoid; }
  a { color: inherit; }
}
@media (max-width: 720px) {
  .cover, .toc, main > section, main > .finding-wrap, footer { padding-left: 20px; padding-right: 20px; }
  .tiles { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .cover-meta, .finding-meta { grid-template-columns: 1fr; }
}
</style>
</head>
<body>
<main>
  <header class="cover">
    <div class="brand">DeepSeek Harness · Code Audit</div>
    <h1>${escapeHtml(task.name)} 代码审计报告</h1>
    <p class="sub">${escapeHtml(task.description || `针对 ${task.repo_path} 的安全审计结果`)}</p>
    <div class="cover-meta">
      <div><span>报告编号</span><b>${escapeHtml(meta.reportNo)}</b></div>
      <div><span>生成时间</span><b>${escapeHtml(meta.generatedAt)}</b></div>
      <div><span>审计目录</span><b class="mono">${escapeHtml(task.repo_path)}</b></div>
      <div><span>任务状态</span><b>${escapeHtml(meta.statusLabel)}</b></div>
    </div>
    <div class="tiles">
      <div class="tile total"><span>漏洞总数</span><b>${meta.total}</b></div>
      ${severityTiles}
    </div>
  </header>

  <nav class="toc">
    <a href="#summary">执行摘要</a>
    <a href="#scope">审计范围与方法</a>
    <a href="#coverage">审计覆盖</a>
    <a href="#findings">漏洞详情</a>
    <a href="#runs">运行历史</a>
    <a href="#notice">说明与免责声明</a>
  </nav>

  <section id="summary">
    <h2><span class="num">01</span>执行摘要</h2>
    <p class="lead">${escapeHtml(executiveSummary(meta))}</p>
    <table>
      <thead><tr><th>严重级别</th><th>数量</th><th>占比</th></tr></thead>
      <tbody>${severityRows}<tr><td><strong>合计</strong></td><td><strong>${meta.total}</strong></td><td>100%</td></tr></tbody>
    </table>
    ${topFindings ? `<h3>重点漏洞</h3><ul class="top-list">${topFindings}</ul>` : '<p class="muted">本次审计未发现符合条件的安全问题。</p>'}
    ${runComparisonBlock}
  </section>

  <section id="scope">
    <h2><span class="num">02</span>审计范围与方法</h2>
    <table>
      <tbody>
        <tr><th>审计目录</th><td><code>${escapeHtml(task.repo_path)}</code></td></tr>
        <tr><th>任务说明</th><td>${escapeHtml(task.description || '—')}</td></tr>
        <tr><th>审计类型</th><td>${meta.auditMode === 'skill' ? `审计 Skill：${escapeHtml(meta.skillName || '已删除')}` : `${meta.promptCount} 个漏洞审计提示词`}</td></tr>
        <tr><th>审计方式</th><td>${meta.auditMode === 'skill' ? `按审计 Skill「${escapeHtml(meta.skillName || '已删除')}」的规定执行，Agent 以只读方式访问代码目录并收集证据` : '按启用的提示词逐类执行，Agent 以只读方式访问代码目录并收集证据'}</td></tr>
        <tr><th>最近运行</th><td>${meta.latestRun ? `${escapeHtml(meta.latestRun.id)} · ${escapeHtml(meta.latestRun.triggerLabel)} · ${escapeHtml(meta.latestRun.startedAt)} 至 ${escapeHtml(meta.latestRun.finishedAt)} · 耗时 ${escapeHtml(meta.latestRun.duration)}` : '暂无运行记录'}</td></tr>
        ${task.next_run_at ? `<tr><th>下次执行</th><td>${escapeHtml(fmtDate(task.next_run_at))}</td></tr>` : ''}
      </tbody>
    </table>
  </section>

  <section id="coverage">
    <h2><span class="num">03</span>审计覆盖</h2>
    <p class="muted">审计进行中或中断时，报告只包含已完成的发现；未审计的提示词以空章节保留。</p>
    <table>
      <thead><tr><th>审计类型</th><th>默认级别</th><th>状态</th><th>发现数</th><th>说明</th></tr></thead>
      <tbody>${coverageRows}</tbody>
    </table>
    ${shardSection}
    ${fileCoverageNote ? `<div class="sub-block" id="file-coverage"><h3>按文件覆盖</h3>${fileCoverageNote}</div>` : ''}
  </section>

  <section id="findings">
    <h2><span class="num">04</span>漏洞详情</h2>
    ${reviewActive ? `<p class="muted">独立复核已完成：确认 ${meta.reviewCounts.confirmed ?? 0} 个进入主报告，需人工复核 ${meta.reviewCounts['needs-review'] ?? 0} 个，否决 ${meta.reviewCounts.rejected ?? 0} 个（见下方复核小节）。</p>` : ''}
    ${groupedFindings || '<p class="muted">本次审计未发现符合条件的安全问题。</p>'}
    ${reviewActive && mainFindings.length === 0 && sorted.length > 0 ? '<p class="muted">本次审计发现的问题均未通过独立复核确认，主报告暂不收录，请查看下方复核小节。</p>' : ''}
    ${chainSection}
  </section>

  ${needsReviewFindings.length > 0 || rejectedFindings.length > 0 ? `<section id="review-detail">
    <h2>独立复核明细</h2>
    <p class="muted">以下问题由二次复核 Agent 逐条反向验证后给出结论，未进入主报告漏洞详情，处理前请先人工判断。</p>
    ${needsReviewFindings.length > 0 ? `<div class="sub-block"><h3>需人工复核（needs-review）</h3><table>
      <thead><tr><th>#</th><th>标题</th><th>级别</th><th>位置</th><th>复核意见</th></tr></thead>
      <tbody>${needsReviewFindings.map((finding, index) => {
        const sev = SEVERITIES.includes(finding.severity) ? finding.severity : 'info'
        return `<tr><td>${index + 1}</td><td>${escapeHtml(finding.title)}</td><td><span class="sev ${sev}">${SEVERITY_LABELS[sev] ?? escapeHtml(sev)}</span></td><td><code>${escapeHtml(findingLocation(finding))}</code></td><td>${escapeHtml(clipText(finding.review_note, 160) || '—')}</td></tr>`
      }).join('')}</tbody>
    </table></div>` : ''}
    ${rejectedFindings.length > 0 ? `<div class="sub-block"><h3>已否决（rejected）</h3><table>
      <thead><tr><th>#</th><th>标题</th><th>级别</th><th>位置</th><th>否决理由</th></tr></thead>
      <tbody>${rejectedFindings.map((finding, index) => {
        const sev = SEVERITIES.includes(finding.severity) ? finding.severity : 'info'
        return `<tr><td>${index + 1}</td><td>${escapeHtml(finding.title)}</td><td><span class="sev ${sev}">${SEVERITY_LABELS[sev] ?? escapeHtml(sev)}</span></td><td><code>${escapeHtml(findingLocation(finding))}</code></td><td>${escapeHtml(clipText(finding.review_note, 160) || '—')}</td></tr>`
      }).join('')}</tbody>
    </table></div>` : ''}
  </section>` : ''}

  ${emptyCoverage.length > 0 ? `<section>
    <h2><span class="num">05</span>未发现问题或未完成的类型</h2>
    <table><thead><tr><th>审计类型</th><th>状态</th><th>说明</th></tr></thead><tbody>${emptyRows}</tbody></table>
  </section>` : ''}

  <section id="runs">
    <h2><span class="num">06</span>运行历史</h2>
    <table>
      <thead><tr><th>运行 ID</th><th>状态</th><th>触发方式</th><th>开始时间</th><th>结束时间</th><th>耗时</th><th>漏洞数</th>${hasTokens ? '<th>Token 用量</th>' : ''}</tr></thead>
      <tbody>${runRows}</tbody>
    </table>
  </section>

  ${meta.latestRun?.summary ? `<section>
    <h2><span class="num">07</span>最近一次运行总结</h2>
    <p>${htmlText(meta.latestRun.summary)}</p>
  </section>` : ''}

  <section id="notice">
    <h2><span class="num">08</span>说明与免责声明</h2>
    <ul>
      <li>本报告由 dsh-codesentry 基于静态代码分析与 Agent 审计会话自动生成，结果可能包含误报或遗漏。</li>
      <li>报告中的 PoC 请求包仅用于授权范围内的安全验证，请勿用于未授权系统。</li>
      <li>建议在修复后重新执行审计，并人工复核风险等级与修复效果。</li>
    </ul>
  </section>

  <footer>
    <span>${escapeHtml(task.name)} · ${escapeHtml(meta.reportNo)}</span>
    <span>由 dsh-codesentry 生成 · ${escapeHtml(meta.generatedAt)}</span>
  </footer>
</main>
</body>
</html>`
}

function reportError(message) {
  const error = new Error(message)
  error.status = 400
  return error
}

/** Export the report the agent formatted according to the task's Skill. */
function buildSkillReport(store, task, format, stamp) {
  if (task.audit_mode !== 'skill') throw reportError('该任务不是 Skill 模式，无法导出 Skill 报告')
  const skill = task.skill_id ? store.getSkill(task.skill_id) : undefined
  const run = store.listRuns(task.id, 200).find(item => String(item.skill_report ?? '').trim())
  if (!run) throw reportError('该任务还没有提交 Skill 报告，请先完成一次 Skill 模式审计')
  const markdown = String(run.skill_report ?? '').trim()
  const generated = new Date()
  const baseName = `codesentry-skill-report-${task.id.slice(-6)}-${stamp}`

  if (format === 'json') {
    return {
      filename: `${baseName}.json`,
      mime: 'application/json; charset=utf-8',
      content: JSON.stringify({
        report: {
          type: 'skill',
          taskName: task.name,
          skillName: skill?.name ?? '',
          runId: run.id,
          generatedAt: generated.toISOString(),
        },
        markdown,
      }, null, 2),
    }
  }
  if (format === 'html') {
    return {
      filename: `${baseName}.html`,
      mime: 'text/html; charset=utf-8',
      content: renderSkillHtmlReport(task, skill, run, markdown, generated),
    }
  }
  return {
    filename: `${baseName}.md`,
    mime: 'text/markdown; charset=utf-8',
    content: `${markdown}\n`,
  }
}

function renderSkillHtmlReport(task, skill, run, markdown, generated) {
  const skillName = skill?.name ?? task.name
  const body = renderMarkdownToHtml(markdown)
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(task.name)} · ${escapeHtml(skillName)} 审计报告</title>
<style>
:root {
  --ink: #1f2328;
  --muted: #5b6573;
  --line: #e3e8ef;
  --soft: #f6f8fb;
  --brand: #1a4fba;
}
* { box-sizing: border-box; }
body { margin: 0; background: #eef2f7; color: var(--ink); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; line-height: 1.75; -webkit-font-smoothing: antialiased; }
main { max-width: 980px; margin: 32px auto; background: #fff; border-radius: 14px; box-shadow: 0 18px 60px rgba(15, 23, 42, .12); overflow: hidden; }
.cover { padding: 40px 48px 32px; color: #fff; background: radial-gradient(1200px 400px at 90% -10%, rgba(56, 189, 248, .28), transparent 60%), linear-gradient(135deg, #0b1b3a 0%, #12326b 55%, #1a4fba 100%); }
.brand { font-size: 12px; letter-spacing: .18em; text-transform: uppercase; color: rgba(255,255,255,.7); }
.cover h1 { margin: 14px 0 8px; font-size: 30px; line-height: 1.3; }
.cover .sub { margin: 0; color: rgba(255,255,255,.78); font-size: 14px; }
.cover-meta { margin-top: 22px; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 28px; font-size: 13px; }
.cover-meta div { display: flex; gap: 12px; border-bottom: 1px solid rgba(255,255,255,.14); padding-bottom: 7px; }
.cover-meta span { color: rgba(255,255,255,.62); min-width: 64px; }
.cover-meta b { font-weight: 600; overflow-wrap: anywhere; }
.md { padding: 10px 48px 40px; }
.md h1 { font-size: 24px; margin: 30px 0 12px; }
.md h2 { font-size: 19px; margin: 30px 0 10px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
.md h3 { font-size: 16px; margin: 22px 0 8px; }
.md h4 { font-size: 14px; margin: 18px 0 6px; color: var(--muted); }
.md p { margin: 9px 0; }
.md ul, .md ol { margin: 8px 0; padding-left: 24px; }
.md li { margin: 4px 0; }
.md blockquote { margin: 12px 0; padding: 10px 16px; background: var(--soft); border-left: 3px solid var(--brand); border-radius: 0 8px 8px 0; color: #344054; }
.md table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 13.5px; }
.md th, .md td { border: 1px solid var(--line); padding: 8px 11px; text-align: left; vertical-align: top; }
.md th { background: var(--soft); }
.md pre { margin: 12px 0; padding: 14px 16px; border-radius: 9px; overflow: auto; background: #0f172a; color: #e2e8f0; font-size: 12.5px; line-height: 1.6; }
.md code { font-family: "JetBrains Mono", Consolas, "Courier New", monospace; font-size: 12.5px; }
.md p code, .md li code, .md td code, .md th code { background: var(--soft); color: var(--ink); padding: 1px 5px; border-radius: 4px; }
.md hr { border: 0; border-top: 1px solid var(--line); margin: 24px 0; }
footer { margin-top: 40px; padding: 18px 48px 26px; border-top: 1px solid var(--line); color: #98a2b3; font-size: 12px; display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
@media print {
  body { background: #fff; }
  main { margin: 0; max-width: none; border-radius: 0; box-shadow: none; }
  .md, footer { padding-left: 8px; padding-right: 8px; }
}
@media (max-width: 720px) {
  .cover, .md, footer { padding-left: 20px; padding-right: 20px; }
  .cover-meta { grid-template-columns: 1fr; }
}
</style>
</head>
<body>
<main>
  <header class="cover">
    <div class="brand">DeepSeek Harness · Code Audit · Skill Report</div>
    <h1>${escapeHtml(skillName)}</h1>
    <p class="sub">${escapeHtml(task.name)} · ${escapeHtml(task.repo_path)}</p>
    <div class="cover-meta">
      <div><span>审计任务</span><b>${escapeHtml(task.name)}</b></div>
      <div><span>所属 Skill</span><b>${escapeHtml(skillName)}</b></div>
      <div><span>运行 ID</span><b class="mono">${escapeHtml(run.id)}</b></div>
      <div><span>生成时间</span><b>${escapeHtml(fmtDate(generated.toISOString()))}</b></div>
    </div>
  </header>
  <div class="md">${body}</div>
  <footer>
    <span>${escapeHtml(task.name)} · ${escapeHtml(skillName)}</span>
    <span>由 dsh-codesentry 生成 · ${escapeHtml(fmtDate(generated.toISOString()))}</span>
  </footer>
</main>
</body>
</html>`
}

/** Minimal Markdown renderer for Skill-authored reports (no external deps). */
function renderMarkdownToHtml(markdown) {
  const lines = String(markdown ?? '').replace(/\r\n/g, '\n').split('\n')
  const inline = text => escapeHtml(text)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>')
  const splitRow = row => row.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(cell => cell.trim())
  const html = []
  let index = 0
  while (index < lines.length) {
    const line = lines[index]
    if (/^\s*```/.test(line)) {
      const lang = line.replace(/^\s*```/, '').trim()
      const code = []
      index += 1
      while (index < lines.length && !/^\s*```/.test(lines[index])) {
        code.push(lines[index])
        index += 1
      }
      index += 1
      html.push(`<pre><code${lang ? ` class="lang-${escapeHtml(lang)}"` : ''}>${escapeHtml(code.join('\n'))}</code></pre>`)
      continue
    }
    if (!line.trim()) {
      index += 1
      continue
    }
    if (/^\s*([-*_])\1{2,}\s*$/.test(line)) {
      html.push('<hr>')
      index += 1
      continue
    }
    const heading = line.match(/^\s*(#{1,6})\s+(.*)$/)
    if (heading) {
      const level = heading[1].length
      html.push(`<h${level}>${inline(heading[2])}</h${level}>`)
      index += 1
      continue
    }
    if (line.trim().startsWith('|') && index + 1 < lines.length && /^\s*\|?[\s:|-]+\|?\s*$/.test(lines[index + 1])) {
      const header = splitRow(line)
      index += 2
      const rows = []
      while (index < lines.length && lines[index].trim().startsWith('|')) {
        rows.push(splitRow(lines[index]))
        index += 1
      }
      html.push(`<table><thead><tr>${header.map(cell => `<th>${inline(cell)}</th>`).join('')}</tr></thead>`
        + `<tbody>${rows.map(row => `<tr>${row.map(cell => `<td>${inline(cell)}</td>`).join('')}</tr>`).join('')}</tbody></table>`)
      continue
    }
    if (/^\s*>\s?/.test(line)) {
      const quote = []
      while (index < lines.length && /^\s*>\s?/.test(lines[index])) {
        quote.push(lines[index].replace(/^\s*>\s?/, ''))
        index += 1
      }
      html.push(`<blockquote>${quote.map(text => inline(text)).join('<br>')}</blockquote>`)
      continue
    }
    if (/^\s*[-*+]\s+/.test(line)) {
      const items = []
      while (index < lines.length && /^\s*[-*+]\s+/.test(lines[index])) {
        items.push(lines[index].replace(/^\s*[-*+]\s+/, ''))
        index += 1
      }
      html.push(`<ul>${items.map(item => `<li>${inline(item)}</li>`).join('')}</ul>`)
      continue
    }
    if (/^\s*\d+[.)]\s+/.test(line)) {
      const items = []
      while (index < lines.length && /^\s*\d+[.)]\s+/.test(lines[index])) {
        items.push(lines[index].replace(/^\s*\d+[.)]\s+/, ''))
        index += 1
      }
      html.push(`<ol>${items.map(item => `<li>${inline(item)}</li>`).join('')}</ol>`)
      continue
    }
    const paragraph = []
    while (index < lines.length) {
      const current = lines[index]
      if (!current.trim() || /^\s*```/.test(current) || /^\s*(#{1,6})\s+/.test(current)
        || /^\s*[-*+]\s+/.test(current) || /^\s*\d+[.)]\s+/.test(current)
        || /^\s*>\s?/.test(current) || /^\s*([-*_])\1{2,}\s*$/.test(current)
        || current.trim().startsWith('|')) break
      paragraph.push(current)
      index += 1
    }
    if (paragraph.length === 0) {
      index += 1
      continue
    }
    html.push(`<p>${paragraph.map(text => inline(text)).join('<br>')}</p>`)
  }
  return html.join('\n')
}
