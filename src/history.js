import { SEVERITIES, clip } from './util.js'

/**
 * Carry earlier audit conclusions into the next prompt.
 *
 * Without this every re-run rediscovers the same issues and re-reports the ones
 * a human already dismissed as false positives, which is the single largest
 * source of noise in the findings table. Two sections are produced:
 *
 * - 已确认问题: keep them out of the report unless the code actually changed.
 * - 已判定误报: do not report again without new evidence.
 *
 * Both are hard-capped: a long-running task accumulates hundreds of findings and
 * the prompt must not grow without bound.
 */
const MAX_CONFIRMED = 40
const MAX_DISMISSED = 30
const MAX_TITLE = 90

/** Statuses meaning "a human or the review pass accepted this finding". */
const CONFIRMED_STATUSES = new Set(['verified'])
const DISMISSED_STATUSES = new Set(['false_positive', 'ignored'])

function isConfirmed(finding) {
  return CONFIRMED_STATUSES.has(finding.status) || finding.review_status === 'confirmed'
}

function isDismissed(finding) {
  if (CONFIRMED_STATUSES.has(finding.status)) return false
  return DISMISSED_STATUSES.has(finding.status) || finding.review_status === 'rejected'
}

function location(finding) {
  const file = String(finding.file_path ?? '').replaceAll('\\', '/')
  if (!file) return ''
  const line = Number(finding.line_start)
  return Number.isFinite(line) && line > 0 ? `${file}:${line}` : file
}

/**
 * Collect the two history lists for a task. `runs` is accepted so a caller can
 * exclude findings produced by the run being started (there are none yet, but
 * the ordering keeps the helper usable from the review pass too).
 */
export function collectHistory(store, taskId, { excludeRunId = null } = {}) {
  if (!store || !taskId) return { confirmed: [], dismissed: [] }
  let findings = []
  try {
    findings = store.listFindings({ taskId })
  } catch {
    return { confirmed: [], dismissed: [] }
  }
  const confirmed = []
  const dismissed = []
  for (const finding of findings) {
    if (excludeRunId && finding.run_id === excludeRunId) continue
    if (isConfirmed(finding)) confirmed.push(finding)
    else if (isDismissed(finding)) dismissed.push(finding)
  }
  const bySeverity = (left, right) =>
    SEVERITIES.indexOf(left.severity) - SEVERITIES.indexOf(right.severity)
    || String(left.file_path ?? '').localeCompare(String(right.file_path ?? ''))
  confirmed.sort(bySeverity)
  dismissed.sort(bySeverity)
  return { confirmed, dismissed }
}

function renderLine(finding, note) {
  const title = clip(String(finding.title ?? '').replace(/\s+/g, ' ').trim(), MAX_TITLE)
  const where = location(finding)
  const severity = SEVERITIES.includes(finding.severity) ? finding.severity : 'medium'
  const head = where ? `${severity} | ${title} | ${where}` : `${severity} | ${title}`
  return note ? `- ${head} —— ${note}` : `- ${head}`
}

/** Render the history block; empty when the task has no prior conclusions. */
export function formatHistorySection(history) {
  const confirmed = history?.confirmed ?? []
  const dismissed = history?.dismissed ?? []
  if (confirmed.length === 0 && dismissed.length === 0) return ''
  const lines = ['# 历史审计结论（必须遵守）', '']
  if (confirmed.length) {
    lines.push(
      `本任务此前已确认过下列 ${confirmed.length} 个问题，除非对应代码在本轮发生实质变化，否则不要重复上报；`,
      '如确认代码已修改或问题仍然存在但证据不同，可以重新上报并在 description 中说明与历史记录的区别。',
      '',
    )
    for (const finding of confirmed.slice(0, MAX_CONFIRMED)) {
      lines.push(renderLine(finding, clip(String(finding.status_note ?? '').trim(), 60)))
    }
    if (confirmed.length > MAX_CONFIRMED) {
      lines.push(`- …另有 ${confirmed.length - MAX_CONFIRMED} 条已确认问题未列出`)
    }
    lines.push('')
  }
  if (dismissed.length) {
    lines.push(
      `下列 ${dismissed.length} 个问题已被人工或复核判定为误报/忽略，不要再次上报，除非你有新的、明确的代码证据（此时在 evidence 中写清新证据）：`,
      '',
    )
    for (const finding of dismissed.slice(0, MAX_DISMISSED)) {
      const note = clip(String(finding.status_note || finding.review_note || '').trim(), 60)
      lines.push(renderLine(finding, note))
    }
    if (dismissed.length > MAX_DISMISSED) {
      lines.push(`- …另有 ${dismissed.length - MAX_DISMISSED} 条已排除问题未列出`)
    }
    lines.push('')
  }
  lines.push('以上记录仅用于避免重复劳动，不作为漏洞证据；发现新问题照常上报。')
  return lines.join('\n')
}

/**
 * Render the incremental-scope block: which files changed, why they were
 * selected, and how far the agent may widen the search when a changed file
 * clearly leads elsewhere.
 */
export function formatScopeSection(scope) {
  if (!scope || scope.mode !== 'incremental') return ''
  const files = Array.isArray(scope.files) ? scope.files : []
  if (files.length === 0) return ''
  const shown = files.slice(0, 120)
  const lines = [
    '# 本轮审计范围（增量模式）',
    '',
    `本次只审计相对上次审计发生变化的 ${files.length} 个文件${scope.sourceLabel ? `（来源：${scope.sourceLabel}）` : ''}。`,
    '优先把预算花在这些文件上：变更点通常就是新引入风险的入口。',
    '',
  ]
  if (scope.baseCommit) lines.push(`- 基线提交：${scope.baseCommit.slice(0, 12)}`)
  if (scope.headCommit) lines.push(`- 当前提交：${scope.headCommit.slice(0, 12)}`)
  lines.push('', '变更文件清单：')
  for (const file of shown) lines.push(`- ${file}`)
  if (files.length > shown.length) {
    lines.push(`- …另有 ${files.length - shown.length} 个变更文件未列出，可自行用 git 查看`)
  }
  lines.push(
    '',
    '范围放宽条件：如果某个变更文件明确引入了新的调用链、新的外部入口或新的依赖，可以沿着这条链继续读取相关文件；',
    '不要因此重新通读整个仓库，也不要把未变更的老代码重新审一遍。',
  )
  return lines.join('\n')
}
