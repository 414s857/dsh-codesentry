import { createHash, randomUUID } from 'node:crypto'
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { rescheduleAfterRun } from './schedule.js'
import { findDshSkillMirror, invalidateDshSkills, syncSkillToDsh } from './dshskills.js'
import { skillPromptContent } from './skillpack.js'
import { buildShardWorkspaceInfo, isEntryFile, planShards, planShardsAsync } from './sharding.js'
import { formatSignalsSection, scanRepositorySignals, scanRepositorySignalsAsync } from './scan.js'
import { formatScaSection, scanDependencies, scanDependenciesAsync } from './sca.js'
import { collectHistory, formatHistorySection, formatScopeSection } from './history.js'
import { listChangedByMtime, listChangedFiles, readHeadCommit, restrictPlanToFiles } from './gitdiff.js'
import { analyseReachability, formatAttackSurfaceSection } from './reach.js'
import { formatEvidenceProblems, normaliseRelativePath, verifyFindingEvidence } from './verify.js'
import { REVIEW_STATUSES, clip, nowIso } from './util.js'

/**
 * Host cancellation is best-effort: `agent.cancel()` may not always produce an
 * idle notification. These fallbacks keep a paused/cancelled run from staying
 * "running" forever.
 */
const SETTLE_TIMEOUT_MS = 8000
/** An idle that arrives before the first event of a turn means the turn never
 *  started (host still spinning up / followup not consumed). Keep re-arming
 *  the watcher for up to this long before declaring the session dead. Cold
 *  starts can legitimately take tens of seconds before the first event. */
const FIRST_EVENT_MAX_MS = 90_000
/** A running run with no session event for this long is flagged as stalled. */
const STALL_WARN_MS = 120_000
/** After this long without any event the run is considered dead and failed.
 *  Generous on purpose: a single long tool call (build/test) emits no events
 *  while it runs, and we must not kill a legitimately slow audit. */
const STALL_FAIL_MS = 1_800_000
/** Progress heartbeat so the UI can tell "thinking" apart from "stuck". */
const HEARTBEAT_MS = 3000
/** Hard cap for the wall-clock budget so a mistyped setting cannot disable it. */
const MAX_RUN_DURATION_CEILING_MS = 7 * 24 * 60 * 60 * 1000
/** Hard cap for the token budget so a mistyped setting cannot disable it. */
const MAX_TOKENS_CEILING = 1_000_000_000
/**
 * 默认单次运行的 token 预算（约 300 万）。0 表示不限，但历史上有用户在这个
 * 默认值上“一会就花了 10M”，因此默认给一个可收敛的上限；用户仍可在设置里
 * 改为 0（不限）或其它值。超出后优雅停止并保留进度与发现。
 */
const DEFAULT_MAX_TOKENS_PER_RUN = 3_000_000

/**
 * `finish()` only closes the run record; the DSH session behind it keeps its
 * turn alive and goes on reading files and calling tools with no run to report
 * into (and no usage being recorded, because the session→run mapping is gone).
 * A stop path therefore cancels the agent itself: re-cancel once if the host
 * ignores the first request, then drop the handle outright.
 */
const AGENT_STOP_RETRY_MS = 10_000
const AGENT_STOP_FORCE_MS = 30_000
/**
 * Events that arrive within this long after a cancel are the tail of the turn
 * being cancelled (the final `turn/end`, a tool result already in flight), not
 * proof that the host ignored it. Only activity past this settle window means
 * the session is still working and must be disposed.
 */
const AGENT_STOP_SETTLE_MS = 5_000
/**
 * How long a budget/timeout stop lets the agent wrap up (submit what it has
 * already confirmed, then summarise) before the run is closed for good.
 */
const STOP_GRACE_MS = 60_000
/**
 * Read-coverage below this share marks a completed run as partial. The audit
 * agent decides how deep to go, so a low number is not a failure — but a run
 * that never opened most of the files it was handed must not read as a clean
 * "审计完成", or the gaps stay invisible until someone reads the report.
 */
const COVERAGE_WARN_PCT = 60
/** Files listed in the partial-coverage note (the report has the full list). */
const COVERAGE_NOTE_FILES = 6

/** Human labels for the statuses a finished run can carry. */
const RUN_STATUS_TEXT = {
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
  paused: '已暂停',
  running: '运行中',
}

/**
 * Tool names that can mutate the audited repository or run arbitrary code.
 * The audit is strictly read-only: these are denied at the tool layer (not just
 * in the system prompt) via `tools.restrict` / `tools.guard` on the agent's
 * scoped context. `read`/`read_image`/`glob`/`grep` stay available; the only
 * write path is the `code_audit_*` result tools.
 */
const READ_ONLY_DENIED_TOOLS = [
  'write',
  'edit',
  'str_replace_editor',
  'bash',
  'pwsh',
  'terminal_open',
  'terminal_send',
  'terminal_signal',
  'apply_patch',
  'notebook_edit',
]
/** Name pattern used as a defence-in-depth guard beside the explicit deny set. */
const READ_ONLY_DENY_PATTERN = /^(write|edit|str_replace|apply_patch|notebook_|bash|pwsh|shell|terminal|exec|run_command)/i
/** Reason returned to the model when it attempts a denied (side-effecting) tool. */
const READ_ONLY_DENY_REASON =
  '当前处于只读审计会话：禁止修改/创建/删除文件、禁止安装依赖、禁止构建/测试/运行代码、禁止 git 写操作。' +
  '只能用 read/read_image/glob/grep 查看代码，并通过 code_audit_* 工具上报结果。'

/** Parse the max-run-duration setting (minutes); 0/invalid means "no limit". */
export function MaxRunDurationMs(value) {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return 0
  return Math.min(Math.floor(n), MAX_RUN_DURATION_CEILING_MS / 60_000) * 60_000
}

/** Parse the per-run token budget setting; 0/invalid means "unlimited". */
export function MaxTokensPerRun(value) {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return 0
  return Math.min(Math.floor(n), MAX_TOKENS_CEILING)
}

const USAGE_KEYS = {
  input: ['input_tokens', 'prompt_tokens', 'inputTokens', 'promptTokens'],
  output: ['output_tokens', 'completion_tokens', 'outputTokens', 'completionTokens'],
  cost: ['costUSD', 'cost_usd', 'costUsd', 'totalCostUSD'],
}

/** First non-negative finite number among the given keys of an object. */
function firstUsageNumber(source, keys) {
  for (const key of keys) {
    const value = Number(source?.[key])
    if (Number.isFinite(value) && value >= 0) return value
  }
  return 0
}

/**
 * Best-effort token accounting. DSH session events may attach usage data in
 * several shapes depending on the provider; sum whatever we can find into
 * progress so the UI/report can show consumption and enforce a per-run
 * budget. Per-message usage objects are preferred (additive by design);
 * unknown shapes contribute nothing instead of breaking the run. The exact
 * event shape should be tightened once a real trajectory confirms it.
 */
function accumulateUsage(entry, event) {
  const data = event?.data
  if (!data || typeof data !== 'object') return
  const usage = [data.message?.usage, data.usage, data.tokens, data].find(
    candidate => candidate && typeof candidate === 'object',
  )
  if (!usage) return
  const tokensIn = firstUsageNumber(usage, USAGE_KEYS.input)
  const tokensOut = firstUsageNumber(usage, USAGE_KEYS.output)
  const cost = firstUsageNumber(usage, USAGE_KEYS.cost)
  if (!tokensIn && !tokensOut && !cost) return
  const progress = entry.progress
  progress.tokensIn = (progress.tokensIn ?? 0) + tokensIn
  progress.tokensOut = (progress.tokensOut ?? 0) + tokensOut
  if (cost) progress.estCostUsd = (progress.estCostUsd ?? 0) + cost
}

/**
 * Infer audit progress from session events instead of trusting the model's
 * own reports (issue #10). Two signals feed progress automatically:
 * - read files: every file a read-type tool opens is matched against the
 *   audited file list (slice list in shard mode, whole-repo plan in single
 *   mode) and merged into the durable files_read ledger;
 * - findings count: re-derived from the store on submit_finding calls.
 * The model's report_progress stays a hint (stage/note text), never the
 * source of truth for coverage numbers.
 */
const READ_TOOL_PATTERN = /\bread\b|read_file|readfile|open_file|view_file|cat\b|get_file/i
const FINDING_TOOL_PATTERN = /submit_finding/i

/** Pull a plausible file path out of a tool/call event payload. */
function eventFilePath(data) {
  const candidates = [
    data?.path,
    data?.file_path,
    data?.filePath,
    data?.filename,
    data?.args?.path,
    data?.args?.file_path,
    data?.args?.filePath,
    data?.input?.path,
    data?.input?.file_path,
  ]
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim()) return candidate.trim()
  }
  return null
}

/** Extract a local file path from a path that may carry a file:// prefix. */
function stripFileUrl(value) {
  if (/^file:\/\//i.test(value)) {
    try {
      const pathname = decodeURIComponent(new URL(value).pathname)
      // On Windows a file:///C:/x URL yields pathname "/C:/x"; the leading slash
      // before the drive letter must be dropped or path resolution breaks.
      return /^\/[a-zA-Z]:[\\/]/.test(pathname) ? pathname.slice(1) : pathname
    } catch {
      return value.replace(/^file:\/\//i, '')
    }
  }
  return value
}

/**
 * Auto-derive coverage from read-type tool calls. Returns the relative path
 * when the file belongs to the audited list, otherwise null. Resolution is
 * defensive: agent tools may pass absolute paths (file:// included) or
 * Windows separators; only real members of the audit list count, so junk
 * paths can never inflate coverage.
 */
export function matchReadFile(entry, rawPath, store) {
  if (!rawPath || typeof rawPath !== 'string') return null
  const value = stripFileUrl(rawPath.trim())
  if (!value) return null
  // The audited list is resolved lazily and cached on the entry: shard entries
  // know their slice list, single entries fall back to the whole-repo plan.
  let audited = entry.auditedList
  if (!Array.isArray(audited)) {
    if (entry.kind === 'shard') {
      audited = entry.plan?.shards?.[entry.shardIndex]?.files
    } else if (entry.kind === 'single') {
      // Prefer the plan captured at start; only fall back to a fresh walk when
      // it is absent. The async-safe walk is used because matchReadFile runs
      // synchronously inside tool hooks and the sync walker would block here.
      audited = entry.plan?.shards?.[0]?.files
        ?? entry.task?.auditedListCache
        ?? planShardsSafe(entry.task?.repo_path)?.shards?.[0]?.files
        ?? null
    } else {
      return null // aggregate sessions reconcile, they do not read for coverage
    }
    if (Array.isArray(audited)) entry.auditedList = audited // cache for later calls
  }
  if (!Array.isArray(audited) || audited.length === 0) return null
  // Build the lookup Set + lowercase Map ONCE and cache on the entry, keyed by
  // the `auditedList` array reference. `entry.auditedList` is replaced wholesale
  // (never mutated in place), so a reference change means a rebuild is due. This
  // keeps matchReadFile O(1) per read event instead of O(files) — critical on
  // whole-repo single-session audits with thousands of files.
  let lookup = entry.auditedLookup
  if (!lookup || lookup.source !== audited) {
    const set = new Set()
    const lower = new Map()
    // Windows paths are case-insensitive and the agent may echo the drive letter
    // in any casing, so also index lowercased copies and fall back to that when
    // the exact-case lookup misses. On case-sensitive platforms this is a no-op
    // (paths already match exactly), so it only recovers real Windows matches.
    for (const file of audited) {
      const normalized = normaliseRelativePath(file)
      set.add(normalized)
      lower.set(normalized.toLowerCase(), normalized)
    }
    lookup = { source: audited, set, lower }
    entry.auditedLookup = lookup
  }
  const auditedSet = lookup.set
  const auditedLower = lookup.lower
  let relative = null
  try {
    const resolved = resolve(entry.task?.repo_path ?? '', value)
    const repoRoot = resolve(entry.task?.repo_path ?? '')
    if (resolved.toLowerCase().startsWith(repoRoot.toLowerCase() + (repoRoot.endsWith('\\') || repoRoot.endsWith('/') ? '' : '\\'))) {
      relative = resolved.slice(repoRoot.length).replace(/^[\\/]+/, '').replaceAll('\\', '/')
    } else if (!/^([a-zA-Z]:[\\/]|\/)/.test(value)) {
      relative = normaliseRelativePath(value)
    } else {
      return null
    }
  } catch {
    relative = normaliseRelativePath(value)
  }
  if (!relative) return null
  if (auditedSet.has(relative)) return relative
  // Case-insensitive fallback for Windows drive-letter / path casing drift.
  return auditedLower.get(relative.toLowerCase()) ?? null
}

/**
 * Read coverage of the audit scope, computed from the inferred read ledger.
 *
 * The agent is never forced to open every file, so this is reported, not
 * enforced: it goes into the run's progress and — when the run is about to be
 * recorded as "完成" — into the summary line, so an audit that skipped half the
 * repository cannot pass for a clean sweep. Returns null when there is nothing
 * to divide (no audit list, or no read ledger to trust).
 */
export function coverageSummary(entry) {
  const audited = Array.isArray(entry?.auditedList) ? entry.auditedList : []
  const total = audited.length
  if (total === 0) return null
  const readFiles = entry?.readFiles instanceof Set ? entry.readFiles : null
  if (!readFiles) return null
  const scope = new Set()
  for (const file of audited) {
    const normalized = normaliseRelativePath(file)
    if (normalized) scope.add(normalized)
  }
  if (scope.size === 0) return null
  // Normalise the ledger too: the agent may echo a Windows path with
  // backslashes, and comparing raw strings would count a read file as unread.
  const readSet = new Set()
  for (const file of readFiles) {
    const normalized = normaliseRelativePath(file)
    if (normalized) readSet.add(normalized)
  }
  const read = [...scope].filter(file => readSet.has(file))
  const pct = Math.min(100, Math.round((read.length / scope.size) * 100))
  const unread = [...scope].filter(file => !readSet.has(file)).sort()
  return {
    total: scope.size,
    read: read.length,
    pct,
    low: pct < COVERAGE_WARN_PCT,
    unreadCount: unread.length,
    unreadSample: unread.slice(0, COVERAGE_NOTE_FILES),
  }
}

/** One-line coverage note appended to a completed run's summary. */
function coverageNote(coverage) {
  if (!coverage || !coverage.low) return ''
  const sample = coverage.unreadSample.length
    ? `，例如 ${coverage.unreadSample.join('、')}${coverage.unreadCount > coverage.unreadSample.length ? ' 等' : ''}`
    : ''
  return `（覆盖率提示：本次只读过 ${coverage.read}/${coverage.total} 个审计范围内文件，约 ${coverage.pct}%；未读 ${coverage.unreadCount} 个${sample}。结论仅覆盖已读部分，如需完整覆盖可再跑一轮全量或增量审计。）`
}

/** Drives audit runs by creating isolated DSH agent sessions. */
export class AuditRunner {
  constructor({ ctx, store, dataDir, config = {}, resolveDefaultModel, log = () => {} }) {
    this.ctx = ctx
    this.store = store
    this.dataDir = dataDir
    this.config = config
    this.log = typeof log === 'function' ? log : () => {}
    this.resolveDefaultModel = typeof resolveDefaultModel === 'function' ? resolveDefaultModel : () => null
    this.trajectoryDir = join(dataDir, 'trajectories')
    this.reportsDir = join(dataDir, 'reports')
    mkdirSync(this.trajectoryDir, { recursive: true })
    mkdirSync(this.reportsDir, { recursive: true })
    /** runId -> { handle, sessionId, assistantText, summary, cancelRequested, pauseRequested, progress, error } */
    this.active = new Map()
    /** Paused runs keep their live session so they can continue from the interruption point. */
    this.paused = new Map()
    /** Runs whose async resume is in flight (guards against a double-click). */
    this.resuming = new Set()
    /**
     * runId -> entry of a run that has already been closed but whose DSH
     * session is still winding down. Kept so a late session event can be
     * attributed (and so a stop notice can be queued to the model) without
     * resurrecting the run.
     */
    this.stopping = new Map()
    /** sessionId -> entry of a run whose session is still winding down. */
    this.stoppingBySession = new Map()
    /** Finished sessions kept alive so their conversation remains in the client sidebar. */
    this.retained = []
    this.maxRetained = Number(config.maxRetainedSessions) || 50
    /** Global read-only guard (covers subagents); installed lazily at run start. */
    this.readOnlyGuardInstalled = false
    this.readOnlyGuardDisposer = undefined
    /** sessionId -> runId */
    this.sessionRuns = new Map()
    /**
     * Bounded cache of file line-arrays for fingerprint anchors, keyed by
     * absolute path. `submitFinding` used to `readFileSync` + split the whole
     * file on every submission; during a read-only audit the same file is often
     * the source of several findings, so we read it once and reuse. Capped so a
     * pathological many-file run cannot grow it without bound (content is stable
     * while auditing, so no mtime invalidation is needed).
     */
    this.lineAnchorCache = new Map()
    this.lineAnchorCacheMax = 256
    // Paused runs left by a previous process stay resumable: the DSH host
    // persists the conversation, so the runner can re-attach to it later via
    // `resumeOrphan()` (agents.resume on the durable session_id) when the user
    // clicks「继续」. We therefore leave 'paused' records untouched here.
    //
    // A run that was 'running' when the process died has no live handle either.
    // Downgrade it to 'paused' (instead of leaving it stuck on "运行中" forever)
    // so the same「继续」button can pick it up.
    for (const run of store.activeRuns()) {
      store.updateRun(run.id, { status: 'paused', error: null, finished_at: null })
      this.closeShardRecords(run.id, {
        runningStatus: 'cancelled',
        pendingStatus: 'cancelled',
        note: 'DSH 重启导致运行中断，可点击「继续」尝试恢复',
      })
      const task = store.getTask(run.task_id)
      if (task && task.status === 'running') store.updateTask(task.id, { status: 'paused' })
    }
  }

  /**
   * Enforce the read-only audit contract at the *tool layer* on one agent's
   * scoped context. The system prompt already forbids writes, but a prompt is
   * advisory — this masks write-capable tools in the registry so the model
   * cannot call them even if it tries.
   *
   * Must run from `setup(agentCtx)` after the agent preset is mounted, so
   * `agentCtx.get('tools')` resolves the per-agent tools service (whose scope
   * is this agent). `tools.restrict()` throws when the context is unscoped,
   * which is exactly the safety gate we rely on: if it throws we never fall
   * through to registering a guard, because a guard on an unscoped service
   * would leak globally and deny tools for every other agent.
   *
   * Best-effort and non-fatal: an enforcement failure must not abort the
   * audit, so every error is caught and logged; the prompt-layer prohibition
   * stays as the guaranteed baseline.
   */
  applyReadOnlyEnforcement(agentCtx) {
    if (this.store.getSetting('enforceReadOnlyTools', this.config.enforceReadOnlyTools ?? true) === false) return
    let tools
    try {
      tools = agentCtx?.get?.('tools') ?? agentCtx?.tools
    } catch {
      tools = undefined
    }
    if (!tools || typeof tools.restrict !== 'function') return
    // Only name tools this registry actually knows; restrict() rejects unknown
    // names, so intersect with the restrictable set when it is exposed.
    let restrictable
    try {
      restrictable = tools.view?.(agentCtx)?.restrictableNames
    } catch {
      restrictable = undefined
    }
    const deny = restrictable
      ? READ_ONLY_DENIED_TOOLS.filter(name => restrictable.has(name))
      : READ_ONLY_DENIED_TOOLS.slice()
    let restricted = false
    if (deny.length > 0) {
      try {
        tools.restrict({ deny })
        restricted = true
      } catch (error) {
        // Unscoped context or unknown names: skip enforcement silently rather
        // than risk a global mask. The prompt still forbids writes.
        return
      }
    }
    // Defence in depth: a name-pattern guard catches tools we did not enumerate
    // (and blocks even if a preset re-registers a write tool locally). Safe to
    // add only now that restrict proved this is the agent's own scope.
    if (restricted && typeof tools.guard === 'function') {
      try {
        tools.guard(exec => (exec && typeof exec.name === 'string' && READ_ONLY_DENY_PATTERN.test(exec.name)
          ? READ_ONLY_DENY_REASON
          : undefined))
      } catch {
        /* guard is a backstop; restrict already did the enforcing */
      }
    }
  }

  /**
   * Install ONE global (unscoped) read-only guard on the plugin's own tools
   * service. Unlike {@link applyReadOnlyEnforcement} — which masks write tools
   * only on a single agent's scoped registry — a guard registered on the
   * unscoped plugin context applies to EVERY agent, including subagents an
   * audit agent spawns in-session.
   *
   * This matters because subagents are independent root scopes: their scoped
   * registry does NOT inherit the parent agent's `tools.restrict({deny})`
   * (see dsh-agent-loop `createScope(loopCtx, this)` with no `options.parent`).
   * Without this guard a spawned subagent could call write/edit/bash and escape
   * the read-only contract.
   *
   * The guard is selective: it only denies tools for agents that belong to a
   * live audit run (resolved by walking `parentSession` back to a run session),
   * so normal user sessions are unaffected. Idempotent.
   */
  installReadOnlyGuard() {
    if (this.readOnlyGuardInstalled) return
    if (this.store.getSetting('enforceReadOnlyTools', this.config.enforceReadOnlyTools ?? true) === false) return
    let tools
    try {
      tools = this.ctx?.get?.('tools') ?? this.ctx?.tools
    } catch {
      tools = undefined
    }
    if (!tools || typeof tools.guard !== 'function') {
      // Stringent fallback: per-agent restrict still runs, but we cannot prove
      // subagents are contained. Warn once so the operator knows.
      if (this.ctx?.logger?.warn) this.ctx.logger.warn('[dsh-codesentry] 无法安装全局只读守卫（tools 服务不可用），子智能体的只读约束无法在工具层保证')
      return
    }
    try {
      const dispose = tools.guard(exec => {
        if (!exec || typeof exec.name !== 'string') return undefined
        const isWriteTool = READ_ONLY_DENIED_TOOLS.includes(exec.name) || READ_ONLY_DENY_PATTERN.test(exec.name)
        if (!isWriteTool) return undefined
        // Only constrain agents that trace back to a live audit-run session.
        if (!this.agentBelongsToAudit(exec.agent)) return undefined
        return READ_ONLY_DENY_REASON
      })
      if (typeof dispose === 'function') this.readOnlyGuardDisposer = dispose
      this.readOnlyGuardInstalled = true
    } catch (error) {
      if (this.ctx?.logger?.warn) this.ctx.logger.warn(`[dsh-codesentry] 安装全局只读守卫失败：${error?.message ?? error}`)
    }
  }

  /**
   * Whether `agent` belongs to a live audit run. Walks the durable
   * `parentSession` lineage so a spawned subagent resolves up to the audit
   * root session. Returns false for `undefined` agents (global/system calls).
   */
  agentBelongsToAudit(agent) {
    let session = agent?.session
    let guardDepth = 0
    while (session && guardDepth < 32) {
      const id = session.id
      if (id && this.sessionRuns.has(id)) {
        const runId = this.sessionRuns.get(id)
        const run = this.store.getRun(runId)
        // Paused runs stay contained too: the old conversation can be continued
        // by hand in DSH while paused, and it must remain read-only.
        if (run && (run.status === 'running' || run.status === 'paused')) return true
      }
      let parentId
      try {
        parentId = session.header?.parentSession
      } catch {
        parentId = undefined
      }
      if (!parentId) return false
      // Resolve the parent session object via the sessions service when present.
      let parentSession
      try {
        const sessions = this.ctx?.get?.('sessions') ?? this.ctx?.sessions
        parentSession = sessions?.get?.(parentId)
      } catch {
        parentSession = undefined
      }
      if (!parentSession) {
        // Cannot resolve further; fall back to whether the parent id is an audit root.
        if (this.sessionRuns.has(parentId)) {
          const run = this.store.getRun(this.sessionRuns.get(parentId))
          return !!run && (run.status === 'running' || run.status === 'paused')
        }
        return false
      }
      session = parentSession
      guardDepth += 1
    }
    return false
  }

  /** Live agent sessions visible to the developer; one at a time per run. */
  isRunning(taskId) {
    for (const entry of this.active.values()) {
      if (entry.taskId === taskId) return true
    }
    return false
  }

  /** The run of a task that is currently paused and can be continued. */
  pausedRun(taskId) {
    for (const [runId, entry] of this.paused) {
      if (entry.taskId === taskId) return { runId, entry }
    }
    return null
  }

  /**
   * The latest paused run of a task recorded in the store that no longer has a
   * live in-memory entry (e.g. after a DSH/plugin restart). It can still be
   * continued by re-attaching to its durable session — see {@link resumeOrphan}.
   *
   * Runs that ended as `failed` *before* interruptions became recoverable still
   * carry a durable session and their progress, so they are offered as well: the
   * alternative is 「运行」, which starts over and throws that work away.
   */
  pausedRunRecord(taskId) {
    const candidates = this.store.pausedRuns().filter(run => run.task_id === taskId)
    if (candidates.length === 0) {
      const failed = this.store.listRuns(taskId, 5)
        .filter(run => run.status === 'failed' && run.session_id)
      if (failed.length === 0) return null
      return failed[0]
    }
    candidates.sort((a, b) => String(b.started_at ?? '').localeCompare(String(a.started_at ?? '')))
    return candidates[0]
  }

  limit() {
    const configured = Number(this.store.getSetting('maxConcurrentRuns', this.config.maxConcurrentRuns ?? 1))
    return Number.isFinite(configured) && configured > 0 ? Math.floor(configured) : 1
  }

  /**
   * Return the live DSH mirror for a skill, re-creating it when missing. A user
   * may uninstall the mirrored skill from the DSH skill center, which would
   * otherwise force every audit to fall back to inlining the whole skill text.
   */
  ensureSkillMirror(skill) {
    const existing = findDshSkillMirror(skill)
    if (existing) return existing
    const result = syncSkillToDsh(skill)
    if (!result.synced) return null
    invalidateDshSkills(this.ctx)
    return findDshSkillMirror(skill) ?? { name: result.name, dir: result.dir }
  }

  /**
   * Wait for the agent to become idle, then either continue or finish.
   * The watcher is bound to the entry's epoch so a late notification from a
   * previous turn (pause/resume) can never end a freshly resumed run.
   */
  watchIdle(runId) {
    const entry = this.active.get(runId)
    if (!entry) return
    const epoch = entry.epoch
    const settle = error => {
      const current = this.active.get(runId)
      if (!current || current !== entry || current.epoch !== epoch) return
      if (error) current.error = String(error?.message ?? error)
      this.handleIdle(runId, epoch)
    }
    try {
      const idle = entry.handle.agent.whenIdle()
      if (idle && typeof idle.then === 'function') idle.then(() => settle(), error => settle(error))
      else settle()
    } catch (error) {
      settle(error)
    }
  }

  handleIdle(runId, epoch) {
    const entry = this.active.get(runId)
    if (!entry) return
    if (epoch !== undefined && entry.epoch !== epoch) return
    // A budget/timeout stop is already under way: the agent was told to wrap up
    // and just finished doing so, so close the run instead of starting a review
    // or another slice.
    if (entry.stopRequested) {
      if (entry.kind === 'shard') {
        void this.onShardIdle(runId)
        return
      }
      this.pauseForRecovery(runId, {
        error: entry.stopRequested.error,
        note: `${entry.stopRequested.error ?? '已达运行上限'}；进度与发现已保留，可点击「继续」接着跑`,
      })
      return
    }
    if (entry.pauseRequested) {
      this.finish(runId, { paused: true })
      return
    }
    if (entry.cancelRequested) {
      this.finish(runId, { cancelled: true })
      return
    }
    if (entry.error) {
      this.scheduleRetry(runId, entry.error)
      return
    }
    // `whenIdle()` can resolve while the agent is still idle from the previous
    // turn, i.e. before the followup we just sent starts anything. Finishing
    // here is what made "继续" look like it did nothing, so wait for real
    // activity and re-arm instead of completing the run.
    const followupAt = entry.followupAt ?? 0
    const sawEvent = (entry.eventAt ?? 0) >= followupAt
    if (!sawEvent) {
      if (Date.now() - followupAt < FIRST_EVENT_MAX_MS) {
        const timer = setTimeout(() => this.watchIdle(runId), 1000)
        timer.unref?.()
        return
      }
      this.pauseForRecovery(runId, {
        error: 'Agent 没有响应指令',
        note: 'Agent 长时间没有响应（会话可能已失效或网络中断），进度与发现已保留，可点击「继续」重试',
      })
      return
    }
    // Sharded audits fan out into worker sessions (one per slice) plus a final
    // aggregation session; each kind advances the run differently.
    if (entry.kind === 'shard') {
      void this.onShardIdle(runId)
      return
    }
    // Issue #4: the review pass closes the whole run; aggregate/single hands
    // over to it (maybeStartReview decides review vs. finish).
    if (entry.kind === 'review') {
      this.finish(runId)
      return
    }
    if (entry.kind === 'aggregate') {
      this.maybeStartReview(runId)
      return
    }
    this.maybeStartReview(runId)
  }

  /** Periodic liveness ping so the console can distinguish thinking from stuck. */
  startHeartbeat(runId) {
    const entry = this.active.get(runId)
    if (!entry || entry.heartbeatTimer) return
    // The duration budget starts when the run does and survives automatic
    // retries; only an explicit 「继续」 re-arms it (see continueRun).
    if (!entry.budgetStartedAt) entry.budgetStartedAt = entry.startedAt || Date.now()
    entry.heartbeatTimer = setInterval(() => this.heartbeat(runId), HEARTBEAT_MS)
    entry.heartbeatTimer.unref?.()
  }

  heartbeat(runId) {
    const entry = this.active.get(runId)
    if (!entry) return
    const since = Date.now() - (entry.eventAt || entry.followupAt || Date.now())
    const progress = entry.progress
    progress.heartbeatAt = nowIso()
    progress.lastEventAt = entry.eventAt ? new Date(entry.eventAt).toISOString() : progress.lastEventAt ?? null
    progress.idleSeconds = Math.max(0, Math.round(since / 1000))
    progress.stalled = since >= STALL_WARN_MS
    // Honour a pending pause/cancel before any failure path below.
    if (entry.pauseRequested) {
      this.finish(runId, { paused: true })
      return
    }
    if (entry.cancelRequested) {
      this.finish(runId, { cancelled: true })
      return
    }
    // Hard wall-clock budget: a run that exceeds its configured duration is
    // stopped even if it is still emitting events (stall detection only
    // covers the "no activity" case).
    //
    // Measured from `budgetStartedAt`, which only an explicit 「继续」 resets: an
    // automatic retry re-arms `startedAt` to give the follow-up its own idle
    // window, and using that here would silently renew the duration budget on
    // every retry, so a run could outlive its limit forever.
    const budgetFrom = entry.budgetStartedAt ?? entry.startedAt
    const maxDurationMs = MaxRunDurationMs(this.store.getSetting('maxRunDurationMinutes', this.config.maxRunDurationMinutes ?? 0))
    if (maxDurationMs > 0 && budgetFrom > 0 && Date.now() - budgetFrom >= maxDurationMs) {
      this.requestStop(runId, {
        error: `审计超过最大允许时长 ${Math.round(maxDurationMs / 60_000)} 分钟`,
      })
      return
    }
    if (since >= STALL_FAIL_MS) {
      // A long silence is far more often a dead network or an exhausted API key
      // than a broken audit. Close it as continuable instead of terminal.
      this.pauseForRecovery(runId, {
        error: `审计已 ${Math.round(since / 60000)} 分钟没有任何新活动`,
        note: `已 ${Math.round(since / 60000)} 分钟没有任何新活动（常见原因：网络中断或 API 额度用尽），`
          + '进度与发现已保留，可点击「继续」恢复',
      })
      return
    }
    this.persistProgress(runId)
  }

  clearRunTimers(entry) {
    if (!entry) return
    if (entry.retryTimer) clearTimeout(entry.retryTimer)
    if (entry.progressTimer) clearTimeout(entry.progressTimer)
    if (entry.settleTimer) clearTimeout(entry.settleTimer)
    if (entry.heartbeatTimer) clearInterval(entry.heartbeatTimer)
    if (Array.isArray(entry.stopTimers)) for (const timer of entry.stopTimers) clearTimeout(timer)
    entry.retryTimer = null
    entry.progressTimer = null
    entry.settleTimer = null
    entry.heartbeatTimer = null
    entry.stopTimers = null
  }

  /** Best-effort `agent.cancel()` that never throws or leaves a floating rejection. */
  cancelAgent(entry, kind = 'user') {
    try {
      const result = entry?.handle?.agent?.cancel?.({ kind })
      if (result && typeof result.catch === 'function') result.catch(() => {})
      return true
    } catch {
      return false
    }
  }

  /**
   * Actually stop the DSH session behind a run that just ended.
   *
   * `finish()` only closes our own run record; the host keeps the turn alive
   * unless it is told to cancel. A session left running goes on reading files
   * and calling tools with no live run behind them — which is exactly the
   * "预算到了但 DSH 没停" symptom: the budget stop flipped the run to 失败 while
   * the agent kept working, and every later submit_* call failed with
   * 「当前不在代码审计运行中」.
   *
   * Cancellation is best-effort (the host may ignore it or the watcher may be
   * gone), so re-cancel once and, if the session is still emitting events after
   * that grace period, dispose the handle outright. A session that went quiet on
   * its own is only cancelled, never disposed, so it stays in the client
   * sidebar.
   */
  stopAgent(runId, entry) {
    if (!entry?.handle) return
    entry.stopAt = Date.now()
    entry.afterStopAt = 0
    if (runId) {
      entry.runId = runId
      this.stopping.set(runId, entry)
    }
    if (entry.sessionId) this.stoppingBySession.set(entry.sessionId, entry)
    const forget = () => {
      if (runId) this.stopping.delete(runId)
      if (entry.sessionId) this.stoppingBySession.delete(entry.sessionId)
    }
    this.cancelAgent(entry, 'user')
    if (Array.isArray(entry.stopTimers)) for (const timer of entry.stopTimers) clearTimeout(timer)
    const timers = []
    const retry = setTimeout(() => {
      this.cancelAgent(entry, 'user')
    }, AGENT_STOP_RETRY_MS)
    retry.unref?.()
    timers.push(retry)
    const hardStop = setTimeout(() => {
      // The session kept emitting events after two cancels, so the host did not
      // honour them: dispose the handle to actually stop it. An idle session has
      // already stopped on its own and stays in the sidebar.
      const stillAlive = entry.afterStopAt > 0
      if (stillAlive) {
        this.cancelAgent(entry, 'disposed')
        try {
          entry.handle?.dispose?.()
        } catch {
          // ignore — the session is already gone
        }
        // A disposed handle must not stay in the retained list: it is no longer
        // in the sidebar, and eviction would dispose it a second time.
        this.retained = this.retained.filter(item => item.sessionId !== entry.sessionId)
      }
      entry.stopTimers = null
      forget()
    }, AGENT_STOP_FORCE_MS)
    hardStop.unref?.()
    timers.push(hardStop)
    entry.stopTimers = timers
  }

  /**
   * One-line notice for a closed run context: the agent must stop working
   * instead of retrying tools that can no longer do anything.
   */
  closedNotice(context) {
    const status = RUN_STATUS_TEXT[context?.runStatus] ?? context?.runStatus ?? '已结束'
    const reason = clip(context?.stopReason ?? '', 200)
    return `本次审计运行已结束（${status}${reason ? `：${reason}` : ''}）。不要再调用工具或继续读代码，立即用一段简短总结结束本轮工作。`
  }

  /**
   * A model reply failed (timeout, network error, 5xx...). Keep the run alive
   * and send a "continue" message after the configured delay, up to the
   * configured number of recoveries; only then mark the run as failed.
   */
  scheduleRetry(runId, error) {
    const entry = this.active.get(runId)
    if (!entry) return
    // A run that is being stopped must not auto-continue: the grace window is
    // for reporting, not for another attempt at the work.
    if (entry.stopRequested) {
      this.pauseForRecovery(runId, {
        error: entry.stopRequested.error ?? error,
        note: `${entry.stopRequested.error ?? '已达运行上限'}；进度与发现已保留，可点击「继续」接着跑`,
      })
      return
    }
    // Both the idle watcher and a rejected followup can land here for the same
    // failure; a second timer would double-continue the session.
    if (entry.retryTimer) return
    const limit = RetryCount(this.store.getSetting('llmRetryCount', this.config.llmRetryCount ?? 3))
    if (entry.retries >= limit) {
      // Auto-retry is exhausted, but the interruption itself (network drop,
      // expired API key, provider outage) is not the user's fault and is usually
      // temporary. Keep the run continuable instead of burning its progress.
      this.pauseForRecovery(runId, {
        error,
        note: `自动续跑 ${limit} 次仍未成功（${clip(error, 120)}），进度与发现已保留，可点击「继续」重试`,
      })
      return
    }
    const delay = RetryMinutes(
      this.store.getSetting('llmRetryDelayMinutes', this.config.llmRetryDelayMinutes ?? 5),
    )
    const next = entry.retries + 1
    entry.error = null
    entry.progress.stage = '等待续跑'
    entry.progress.note = `${delay > 0 ? `${delay} 分钟后` : '立即'}自动续跑（第 ${next}/${limit} 次）：${clip(error, 160)}`
    entry.progress.percent = Math.max(entry.progress.percent ?? 0, 10)
    this.persistProgress(runId)
    entry.retryTimer = setTimeout(() => {
      const current = this.active.get(runId)
      if (!current) return
      current.retryTimer = null
      if (current.pauseRequested || current.cancelRequested) {
        this.finish(runId, current.pauseRequested ? { paused: true } : { cancelled: true })
        return
      }
      current.retries = next
      current.error = null
      current.epoch = (current.epoch ?? 0) + 1
      current.idleArms = 0
      current.eventAt = 0
      current.startedAt = Date.now()
      current.followupAt = Date.now()
      current.progress.stage = '继续审计'
      current.progress.note = `自动续跑第 ${next}/${limit} 次（上次失败：${clip(error, 120)}）`
      this.persistProgress(runId)
      this.startHeartbeat(runId)
      try {
        const queued = current.handle.agent.followup(current.createUserMessage({
          content: [{
            type: 'text',
            text: '继续。上一次模型回复失败或中断，请从中断处继续完成审计任务，不要重复已经完成的工作。',
          }],
          source: { kind: 'user' },
        }))
        if (queued && typeof queued.then === 'function') {
          queued.catch(retryError => {
            const pending = this.active.get(runId)
            if (!pending) return
            pending.error = String(retryError?.message ?? retryError)
            this.scheduleRetry(runId, pending.error)
          })
        }
      } catch (retryError) {
        current.error = String(retryError?.message ?? retryError)
        this.scheduleRetry(runId, current.error)
        return
      }
      this.watchIdle(runId)
    }, delay * 60_000)
    entry.retryTimer.unref?.()
  }

  /**
   * Resolve provider/model for a run: the task selection wins, then the plugin
   * default, then the DSH default model used by normal client sessions.
   */
  resolveSelection(task) {
    let preset = {}
    try {
      preset = this.resolveDefaultModel() ?? {}
    } catch {
      preset = {}
    }
    const configuredProvider = String(
      task.provider || this.store.getSetting('defaultProvider', this.config.defaultProvider ?? '') || '',
    ).trim()
    const configuredModel = String(
      task.model || this.store.getSetting('defaultModel', this.config.defaultModel ?? '') || '',
    ).trim()
    const provider = configuredProvider || String(preset.provider ?? '').trim()
    let model = configuredModel
    // Only borrow the host default model when it belongs to the same provider.
    if (!model && (!configuredProvider || String(preset.provider ?? '') === configuredProvider)) {
      model = String(preset.model ?? '').trim()
    }
    return { provider, model, reasoningEffort: preset.reasoningEffort }
  }

  /**
   * Work out the file scope for an incremental run.
   *
   * Returns `{ mode: 'incremental', files, sourceLabel, baseCommit, headCommit }`
   * when the repository is a git work tree and at least one file changed, and
   * `null` for a full audit. The baseline is the commit recorded by the previous
   * incremental run; on the first incremental run there is none, so only
   * uncommitted work counts (and the task keeps a full-audit baseline).
   */
  async resolveAuditScope(task, plan) {
    try {
      // Baseline: the task's recorded commit, else the newest run that recorded
      // one. The run fallback matters for a task switched to incremental after
      // having only ever run full audits — its first incremental run then diffs
      // against the commit that full audit actually covered, instead of
      // re-auditing nothing but uncommitted work.
      let base = String(task.base_commit ?? '').trim()
      if (!base) {
        for (const run of this.store.listRuns(task.id, 20)) {
          const candidate = String(run.base_commit ?? '').trim()
          if (candidate) {
            base = candidate
            break
          }
        }
      }
      // Intersect with the auditable file list so images, lockfiles and other
      // non-code changes cannot inflate the scope. When the plan is unavailable
      // (unreadable tree) keep git's own list — auditing a few extra files is
      // better than auditing nothing.
      const auditable = plan
        ? new Set((plan.shards ?? []).flatMap(shard => shard.files ?? []))
        : null
      const narrow = list => (auditable ? list.filter(file => auditable.has(file)) : list)

      const changed = await listChangedFiles(task.repo_path, base)
      let files = narrow(changed.files)
      let sourceLabel = {
        'working-tree': '未提交改动',
        commits: '上次审计后的提交',
        'working-tree+commits': '未提交改动 + 上次审计后的提交',
      }[changed.source] ?? ''
      let headCommit = changed.headCommit

      // Not a git work tree (or git is unusable here): fall back to modification
      // time against the previous run, so incremental mode still narrows the
      // scope in a plain folder instead of silently auditing everything again.
      if (files.length === 0 && !headCommit) {
        const previous = this.store.listRuns(task.id, 5).find(entry => entry.started_at)
        const since = previous ? Date.parse(previous.started_at) : 0
        const candidates = auditable ? [...auditable] : []
        const byMtime = listChangedByMtime(task.repo_path, candidates, since)
        if (byMtime.length > 0) {
          files = byMtime
          sourceLabel = '上次审计后被修改的文件'
          headCommit = ''
        }
      }

      if (files.length === 0) return null
      return {
        mode: 'incremental',
        files,
        sourceLabel,
        baseCommit: changed.baseCommit,
        headCommit,
      }
    } catch {
      return null
    }
  }

  /** Start a run for a task. Returns the run record. */
  async start(taskId, trigger = 'manual') {
    const task = this.store.getTask(taskId)
    if (!task) throw new Error('审计任务不存在')
    if (!task.repo_path) throw new Error('审计任务缺少代码目录')
    if (this.isRunning(taskId)) throw new Error('该任务已有正在运行的审计')
    if (this.active.size >= this.limit()) throw new Error('已达到最大并发审计数，请稍后再试')
    // Starting again after a pause begins a brand new conversation.
    this.discardPaused(taskId)

    const auditMode = task.audit_mode === 'skill' ? 'skill' : 'prompts'
    const skill = auditMode === 'skill'
      ? (task.skill_id ? this.store.getSkill(task.skill_id) : undefined)
      : undefined
    const selectedPrompts = auditMode === 'skill'
      ? []
      : task.prompt_ids.map(id => this.store.getPrompt(id)).filter(prompt => prompt && prompt.enabled)
    if (auditMode === 'skill') {
      if (!skill) throw new Error('任务选择的审计 Skill 不存在，请编辑任务重新选择')
      if (!skill.enabled) throw new Error(`审计 Skill 已禁用：${skill.name}`)
    } else if (selectedPrompts.length === 0) {
      throw new Error('请先为任务选择至少一条启用的漏洞审计提示词')
    }
    // 单会话审计：整个仓库交给一个主审计会话，只给它「项目根目录 + 提示词」，
    // 由它在会话内自行用 subagent/workflow 拆分、并行、汇总。这样片间共享上下文、
    // 不再为每个切片重复注入全套提示词，token 与耗时都更省。
    //
    // 仍然调用 planShardsSafeAsync，但只用于拿整仓文件清单给静态信号扫描
    // （见后面 single 分支取 plan.shards[0].files），不再据此派发切片会话。
    // 该扫描离开事件循环，避免阻塞 DSH 主机的 web 服务。
    const plan = auditMode === 'prompts' ? await planShardsSafeAsync(task.repo_path) : null
    // FORCE_SINGLE_SESSION: prompts 模式不再切片，一律走单会话路径。
    const sharded = false
    const auditUnits = auditMode === 'skill' ? 1 : selectedPrompts.length
    const unitNames = auditMode === 'skill' ? [skill.name] : selectedPrompts.map(prompt => prompt.name)

    // Incremental scope: narrow the audited file list to what changed since the
    // last incremental run, so a 300k-token budget goes into the diff instead of
    // a full re-read. Any failure (no git, unreachable base) falls back to full.
    const scope = auditMode === 'prompts' && task.audit_scope === 'incremental'
      ? await this.resolveAuditScope(task, plan)
      : null
    // A null plan (unreadable tree) would otherwise lose the narrowing entirely:
    // restrictPlanToFiles returns null, the caller re-plans the whole repository
    // and the run silently audits everything. Synthesise a single shard from the
    // changed files so an incremental run stays incremental in that case too.
    const scopedPlan = scope?.mode === 'incremental'
      ? (restrictPlanToFiles(plan, scope.files)
        ?? { strategy: 'single', shards: [{ index: 0, name: '变更文件', path: '', files: scope.files, fileCount: scope.files.length }] })
      : plan
    // A full audit has no scope block, but it still records the commit it looked
    // at: that is the baseline the first incremental run will diff against.
    const fullAuditCommit = auditMode === 'prompts' && !scope
      ? await readHeadCommit(task.repo_path)
      : ''
    // Prior conclusions: keep the agent from re-reporting what a human already
    // confirmed or dismissed. Cheap (one indexed query) and bounded by history.js.
    const history = auditMode === 'prompts' ? collectHistory(this.store, taskId) : null

    const selection = this.resolveSelection(task)
    if (!selection.provider || !selection.model) {
      throw new Error('未选择模型：请在 DSH 设置中配置默认模型，或编辑任务选择模型后重试')
    }

    const run = this.store.createRun(taskId, trigger)
    const sessionId = randomUUID()
    const trajectoryPath = join(this.trajectoryDir, `${run.id}.jsonl`)
    writeFileSync(
      trajectoryPath,
      `${JSON.stringify({
        type: 'audit/run-start',
        time: nowIso(),
        data: { runId: run.id, taskId, taskName: task.name, repoPath: task.repo_path, trigger, shardPlan: plan?.strategy ?? null, auditScope: scope?.mode ?? 'full', scopeFiles: scope?.files?.length ?? null },
      })}\n`,
    )
    this.store.updateRun(run.id, { session_id: sessionId, trajectory_path: trajectoryPath, base_commit: scope?.headCommit ?? fullAuditCommit ?? '' })
    this.store.updateTask(taskId, { status: 'running', last_run_at: nowIso() })

    // 让本次审计产生的会话出现在侧栏对应的工作区里，而不是“未分组”。
    // DSH 的会话按 cwd 归入工作区：只有存在一个 path 等于会话 cwd 的工作区，
    // 会话才会被收纳。这里在启动前确保该代码目录已注册为工作区（幂等，
    // 已存在则复用）。失败不影响审计本身。
    const workspaceId = await this.ensureWorkspace(task.repo_path)

    // Ensure the global read-only guard is in place before any session starts,
    // so subagents spawned in-session are contained too.
    this.installReadOnlyGuard()

    // Sharded mode persists every slice up front so coverage survives restarts.
    let shardRecords = []
    if (sharded) {
      for (const shard of plan.shards) {
        shardRecords.push(this.store.createShard(run.id, taskId, shard))
      }
    }

    // SCA pre-pass (problem #2 gap): parse dependency manifests and record any
    // known-vulnerable components as pre-confirmed findings. Runs once at start
    // (manifests are typically root-level, so recording once avoids per-shard
    // duplication). Degrades to no-op on any parse error — never blocks a run.
    // The built-in advisory DB is offline and only ~20 entries, so by default
    // the parsed dependency list is also checked against OSV (the setting
    // `scaOnlineLookup` turns the network lookup off for air-gapped hosts).
    const scaOnline = this.store.getSetting('scaOnlineLookup', this.config?.scaOnlineLookup ?? true) !== false
    const scaScan = auditMode === 'prompts'
      ? await scanDependenciesAsync(task.repo_path, {
        online: scaOnline,
        dataDir: this.dataDir,
        log: message => this.log?.(message),
      })
      : { vulns: [], manifests: [], depCount: 0 }
    if (scaScan.vulns.length) {
      try {
        this.recordDependencyFindings(run.id, taskId, scaScan.vulns)
      } catch {
        // ignore — dependency findings are an enhancement, not a hard requirement
      }
    }

    let handle
    try {
      const llm = await import('@deepseek-ai/dsh-llm')
      const createUserMessage = llm.createUserMessage
      if (typeof createUserMessage !== 'function') throw new Error('当前 DSH 版本缺少 createUserMessage')
      const agents = this.ctx.get('agents') ?? this.ctx.agents
      if (!agents) throw new Error('当前 DSH 运行环境未启用 Agent 服务')

      const presets = this.ctx.get?.('agentPresets')
      const agentOptions = {
        provider: selection.provider,
        model: selection.model,
      }
      if (selection.reasoningEffort) agentOptions.reasoningEffort = selection.reasoningEffort

      const sessionEnv = { createUserMessage, agents, presets, agentOptions, scaScan, workspaceId }
      if (sharded) {
        // Each slice runs in its own fresh session with its own read-file
        // ledger; the runner advances to the next slice when the session goes
        // idle, and a final aggregation session stitches cross-slice flows.
        await this.launchShard(run.id, task, plan, 0, sessionEnv)
      } else {
        handle = await agents.create({
          sessionId,
          meta: { cwd: task.repo_path, ...(presets ? { agentPreset: presets.defaultId } : {}) },
          agentOptions: Object.keys(agentOptions).length ? agentOptions : undefined,
          setup: async agentCtx => {
            if (presets) await presets.mount(agentCtx)
            this.applyReadOnlyEnforcement(agentCtx)
          },
        })
        // 会话已创建，挂到对应工作区，避免落到“未分组”。
        await this.attachSessionToWorkspace(workspaceId, sessionId)
        this.active.set(run.id, {
          handle,
          taskId,
          sessionId,
          kind: 'single',
          assistantText: '',
          summary: '',
          cancelRequested: false,
          pauseRequested: false,
          retryTimer: null,
          progressTimer: null,
          settleTimer: null,
          heartbeatTimer: null,
          epoch: 0,
          idleArms: 0,
          eventAt: 0,
          followupAt: 0,
          startedAt: Date.now(),
          retries: 0,
          createUserMessage,
          error: null,
          promptNames: unitNames,
          donePrompts: [],
          readFiles: new Set(),
          auditMode,
          progress: {
            percent: 5,
            stage: '初始化',
            note: '已创建审计会话，等待 Agent 开始',
            prompt: '',
            done: 0,
            total: auditUnits,
            steps: 0,
            toolCalls: 0,
            findings: 0,
            updatedAt: nowIso(),
            heartbeatAt: nowIso(),
            lastEventAt: null,
            idleSeconds: 0,
            stalled: false,
          },
        })
        this.sessionRuns.set(sessionId, run.id)
        this.persistProgress(run.id)

        // Skill mode prefers a native `/skill-name` invocation. Re-mirror first
        // when the mirror is missing (e.g. uninstalled via the DSH skill center),
        // otherwise the prompt has to carry the whole skill text inline.
        const skillMirror = auditMode === 'skill' ? this.ensureSkillMirror(skill) : null
        // Static-analysis leads for the single-session path: scan the whole
        // audited file list. Degradation mirrors the shard path — scan errors
        // cost the prompt its lead section, never the audit itself.
        let repoSignals = null
        let repoSummary = null
        let attackSurface = null
        if (auditMode !== 'skill') {
          try {
            // Single-session audit covers the whole repository, so the static
            // signal scan must see every file. planShards may still return a
            // 'sharded' plan for large repos; flatten every shard's file list
            // (dedup) so no module is dropped from the scan. In incremental mode
            // `scopedPlan` already holds only the changed files.
            const planned = scopedPlan ?? plan ?? (await planShardsSafeAsync(task.repo_path))
            const fileList = planned
              ? [...new Set((planned.shards ?? []).flatMap(shard => shard.files ?? []))]
              : []
            // Reachability (problem #5): build the entry-point map and a
            // name-based call graph over the same file list, so every signal
            // can be bucketed by whether an HTTP route can actually reach it.
            // A parse failure here only costs the labels, never the audit.
            try {
              attackSurface = analyseReachability(task.repo_path, fileList)
            } catch {
              attackSurface = null
            }
            repoSignals = (await scanRepositorySignalsAsync(task.repo_path, fileList, { analysis: attackSurface })).signals
            // Structure summary (problem #A): file count, module sizes, entry
            // files, tech stack — so the agent starts with an attack-surface
            // map instead of blind glob exploration. Incremental runs still get
            // the whole-repo map for orientation; the scope section above already
            // says which files are in play.
            repoSummary = buildRepoSummary(plan ?? planned, task.repo_path, scaScan?.manifests ?? [])
            // Coverage台账: persist the planned file list on the run so reports
            // can compute real audit coverage, and cache it on the entry so
            // matchReadFile (sync, inside tool hooks) never re-walks the repo.
            const entryNow = this.active.get(run.id)
            if (entryNow) entryNow.auditedList = fileList
            try { this.store.updateRun(run.id, { files: fileList }) } catch { /* ignore */ }
          } catch {
            repoSignals = null
          }
        }
        const message = createUserMessage({
          content: [{
            type: 'text',
            text: auditMode === 'skill'
              ? buildSkillAuditPrompt(task, skill, skillMirror)
              : buildAuditPrompt(task, selectedPrompts, repoSignals, scaScan, repoSummary, { history, scope, attackSurface }),
          }],
          source: { kind: 'user' },
        })
        const entryRef = this.active.get(run.id)
        if (entryRef) {
          entryRef.followupAt = Date.now()
          this.startHeartbeat(run.id)
        }
        const queued = handle.agent.followup(message)
        if (queued && typeof queued.then === 'function') {
          queued.catch(followupError => {
            const pending = this.active.get(run.id)
            if (!pending) return
            pending.error = String(followupError?.message ?? followupError)
            this.scheduleRetry(run.id, pending.error)
          })
        }
        if (entryRef) this.watchIdle(run.id)
      }
    } catch (error) {
      // Drop any half-initialized entry so later runs are not blocked.
      const partial = this.active.get(run.id)
      if (partial) {
        this.clearRunTimers(partial)
        this.active.delete(run.id)
        this.sessionRuns.delete(partial.sessionId ?? sessionId)
      }
      for (const candidate of [partial?.handle, handle]) {
        if (!candidate) continue
        try {
          await candidate.dispose()
        } catch {
          // ignore
        }
      }
      // A slice run that dies while starting must not leave slices "running".
      if (shardRecords.length > 0) {
        this.closeShardRecords(run.id, {
          runningStatus: 'failed',
          pendingStatus: 'cancelled',
          note: String(error?.message ?? error),
        })
      }
      this.store.updateRun(run.id, {
        status: 'failed',
        finished_at: nowIso(),
        error: String(error?.message ?? error),
        progress: {
          percent: 0,
          stage: '失败',
          note: clip(error?.message ?? error, 300),
          done: 0,
          total: auditUnits,
          steps: 0,
          toolCalls: 0,
          findings: 0,
          updatedAt: nowIso(),
        },
      })
      this.store.updateTask(taskId, { status: 'failed' })
      throw error
    }

    return this.store.getRun(run.id)
  }

  // ------------------------------------------------------------ shard mode

  /**
   * Mark the shards of a run that never finished. Used when the run dies, is
   * cancelled or the plugin unloads, so the coverage ledger never keeps a slice
   * stuck on "running" forever.
   */
  closeShardRecords(runId, { runningStatus = 'failed', pendingStatus = 'cancelled', note = '' } = {}) {
    for (const shard of this.store.listShards(runId)) {
      if (shard.status === 'completed' || shard.status === 'failed' || shard.status === 'cancelled') continue
      const status = shard.status === 'running' ? runningStatus : pendingStatus
      this.store.updateShard(shard.id, {
        status,
        error: note ? clip(note, 500) : null,
        finished_at: nowIso(),
      })
    }
  }

  /** Snapshot every shard as a compact array for progress reporting. */
  shardProgress(runId) {
    return this.store.listShards(runId).map(shard => ({
      id: shard.id,
      name: shard.name,
      path: shard.path,
      status: shard.status,
      fileCount: shard.file_count,
      readCount: shard.files_read.length,
      index: shard.index,
    }))
  }

  /**
   * Launch one slice of a sharded audit: its own agent session, its own working
   * memory (the slice file list) and its own read-file ledger.
   */
  async launchShard(runId, task, plan, shardIndex, sessionEnv, { doneOverride, knownShards } = {}) {
    // Callers that already listed the run's shards (e.g. the completion handler
    // computing the completed count) pass them in to avoid a second identical
    // query for the same run back-to-back.
    const shards = knownShards ?? this.store.listShards(runId)
    const record = shards.find(shard => shard.index === shardIndex) ?? shards[shardIndex]
    if (!record) throw new Error(`切片 ${shardIndex + 1} 不存在，无法启动审计`)

    const prompts = (task.prompt_ids ?? [])
      .map(id => this.store.getPrompt(id))
      .filter(prompt => prompt && prompt.enabled !== false)

    const { createUserMessage, agents, presets, agentOptions, workspaceId } = sessionEnv
    const sessionId = randomUUID()
    const handle = await agents.create({
      sessionId,
      meta: {
        cwd: task.repo_path,
        ...(presets ? { agentPreset: presets.defaultId } : {}),
      },
      agentOptions: Object.keys(agentOptions).length ? agentOptions : undefined,
      setup: async agentCtx => {
        if (presets) await presets.mount(agentCtx)
        this.applyReadOnlyEnforcement(agentCtx)
      },
    })
    // 每个切片会话创建后同样挂到工作区，保证切片审计的会话也归组正确。
    await this.attachSessionToWorkspace(workspaceId, sessionId)

    const doneCount = doneOverride ?? shards.filter(shard => shard.status === 'completed').length
    const entry = {
      handle,
      taskId: task.id,
      sessionId,
      kind: 'shard',
      shardId: record.id,
      shardIndex,
      plan,
      sessionEnv,
      task,
      assistantText: '',
      summary: '',
      cancelRequested: false,
      pauseRequested: false,
      retryTimer: null,
      progressTimer: null,
      settleTimer: null,
      heartbeatTimer: null,
      epoch: 0,
      idleArms: 0,
      eventAt: 0,
      followupAt: 0,
      startedAt: Date.now(),
      retries: 0,
      createUserMessage,
      error: null,
      promptNames: prompts.map(prompt => prompt.name),
      donePrompts: [],
      readFiles: new Set(),
      auditMode: 'prompts',
      progress: {
        percent: Math.max(5, Math.round(5 + (doneCount / Math.max(shards.length, 1)) * 85)),
        stage: '切片审计',
        note: `开始审计切片 ${shardIndex + 1}/${shards.length}：${record.name}`,
        prompt: record.name,
        done: doneCount,
        total: shards.length,
        steps: 0,
        toolCalls: 0,
        findings: this.store.countFindingsForRun(runId),
        updatedAt: nowIso(),
        heartbeatAt: nowIso(),
        lastEventAt: null,
        idleSeconds: 0,
        stalled: false,
        shards: this.shardProgress(runId),
      },
    }

    this.active.set(runId, entry)
    this.sessionRuns.set(sessionId, runId)
    this.store.updateShard(record.id, { status: 'running', session_id: sessionId, started_at: nowIso() })
    entry.progress.shards = this.shardProgress(runId)
    this.persistProgress(runId)

    const workspace = buildShardWorkspaceInfo(plan, plan.shards[shardIndex] ?? {
      index: shardIndex,
      name: record.name,
      path: record.path,
      fileCount: record.file_count,
      files: record.files,
    })
    // Static-analysis leads (problem #2): scan just this shard's files so the
    // prompt opens with concrete suspicious locations. A scan failure must
    // never block the audit — degrade to no signals.
    let shardSignals = null
    let shardSurface = null
    try {
      // Reachability is built over the whole repository, not just the shard: an
      // entry point in another module is exactly what makes a sink in this
      // shard reachable, and the call graph crosses module boundaries.
      const graphFiles = sessionEnv?.auditedFiles?.length
        ? sessionEnv.auditedFiles
        : [...new Set((plan?.shards ?? []).flatMap(item => item.files ?? []))]
      shardSurface = analyseReachability(task.repo_path, graphFiles.length ? graphFiles : (record.files ?? []))
      shardSignals = (await scanRepositorySignalsAsync(task.repo_path, record.files ?? [], { analysis: shardSurface })).signals
    } catch {
      shardSignals = null
      shardSurface = null
    }
    // SCA leads belong only to the shard that actually holds a dependency
    // manifest (usually the root shard); injecting them elsewhere just repeats
    // the same table across sessions.
    const SCA_MANIFESTS = ['package-lock.json', 'package.json', 'pom.xml', 'go.mod', 'requirements.txt']
    const shardHasManifest = (record.files ?? []).some(f => SCA_MANIFESTS.includes(String(f).replaceAll('\\', '/').split('/').pop()))
    const shardSca = shardHasManifest ? (sessionEnv?.scaScan ?? null) : null
    const message = createUserMessage({
      content: [{
        type: 'text',
        text: buildShardAuditPrompt(task, record, workspace, prompts, shardSignals, shardSca, { attackSurface: shardSurface }),
      }],
      source: { kind: 'user' },
    })

    entry.followupAt = Date.now()
    this.startHeartbeat(runId)
    const queued = handle.agent.followup(message)
    if (queued && typeof queued.then === 'function') {
      queued.catch(followupError => {
        const pending = this.active.get(runId)
        if (!pending) return
        pending.error = String(followupError?.message ?? followupError)
        this.scheduleRetry(runId, pending.error)
      })
    }
    this.watchIdle(runId)
    return entry
  }

  /**
   * The current slice went idle: persist its result, then move on to the next
   * slice or, once every slice is done, to the cross-slice aggregation session.
   */
  async onShardIdle(runId) {
    const entry = this.active.get(runId)
    if (!entry || entry.kind !== 'shard') return
    const shard = this.store.getShard(entry.shardId)
    if (!shard) {
      this.finish(runId, { error: '切片记录已丢失，无法继续审计' })
      return
    }

    if (entry.error) {
      this.scheduleRetry(runId, entry.error)
      return
    }

    // The run is being stopped (budget/timeout): record what this slice found
    // and close the run instead of starting the next slice or the aggregation.
    const stoppingForBudget = Boolean(entry.stopRequested)

    const summary = clip(entry.summary || entry.assistantText, 4000)
    this.store.updateShard(shard.id, {
      status: 'completed',
      summary,
      finished_at: nowIso(),
      error: null,
    })
    // Issue #10: persist whatever the slice session auto-inferred before the
    // entry is torn down, so the durable ledger never loses late reads.
    if (entry.readFiles instanceof Set && entry.readFiles.size > 0) {
      try {
        const merged = [...new Set([...shard.files_read, ...entry.readFiles])]
        this.store.updateShard(shard.id, { files_read: merged })
      } catch {
        // ignore
      }
    }
    const run = this.store.getRun(runId)
    if (run?.trajectory_path) {
      try {
        appendFileSync(
          run.trajectory_path,
          `${JSON.stringify({
            sessionId: entry.sessionId,
            time: nowIso(),
            type: 'audit/shard-end',
            data: { shard: shard.name, index: shard.index, summary: clip(summary, 1500) },
          })}\n`,
        )
      } catch {
        // ignore
      }
    }

    // Budget/timeout stop: this slice is recorded, but the run must end here
    // rather than launch the next slice or the aggregation session. Finish
    // before the entry is torn down so finish() still finds it in `active`.
    if (stoppingForBudget) {
      this.pauseForRecovery(runId, {
        error: entry.stopRequested?.error,
        note: `${entry.stopRequested?.error ?? '已达运行上限'}；已完成的切片结果已保留，可点击「继续」接着跑`,
      })
      return
    }

    this.clearRunTimers(entry)
    this.active.delete(runId)
    this.sessionRuns.delete(entry.sessionId)
    this.retainSession(entry, entry.task, run)

    const nextIndex = entry.shardIndex + 1
    const remaining = this.store.listShards(runId)
    const completedCount = remaining.filter(shard => shard.status === 'completed').length
    if (nextIndex < remaining.length) {
      try {
        await this.launchShard(runId, entry.task, entry.plan, nextIndex, entry.sessionEnv, {
          doneOverride: completedCount,
          knownShards: remaining,
        })
      } catch (error) {
        this.finish(runId, { error: String(error?.message ?? error) })
      }
      return
    }

    try {
      await this.startAggregation(runId, entry.task, entry.plan, entry.sessionEnv)
    } catch (error) {
      this.finish(runId, { error: String(error?.message ?? error) })
    }
  }

  /**
   * All slices are audited. Run one last session that only reconciles what the
   * slice sessions could not see: cross-slice taint flows and shared guards.
   */
  async startAggregation(runId, task, plan, sessionEnv) {
    const run = this.store.getRun(runId)
    if (!run) return
    const shards = this.store.listShards(runId)
    const findings = this.store.listFindings({ taskId: run.task_id, runId })

    const { createUserMessage, agents, presets, agentOptions, workspaceId } = sessionEnv
    const sessionId = randomUUID()
    const handle = await agents.create({
      sessionId,
      meta: {
        cwd: task.repo_path,
        ...(presets ? { agentPreset: presets.defaultId } : {}),
      },
      agentOptions: Object.keys(agentOptions).length ? agentOptions : undefined,
      setup: async agentCtx => {
        if (presets) await presets.mount(agentCtx)
        this.applyReadOnlyEnforcement(agentCtx)
      },
    })
    // 聚合会话同样挂到工作区。
    await this.attachSessionToWorkspace(workspaceId, sessionId)

    const entry = {
      handle,
      taskId: task.id,
      sessionId,
      kind: 'aggregate',
      plan,
      sessionEnv,
      task,
      assistantText: '',
      summary: '',
      cancelRequested: false,
      pauseRequested: false,
      retryTimer: null,
      progressTimer: null,
      settleTimer: null,
      heartbeatTimer: null,
      epoch: 0,
      idleArms: 0,
      eventAt: 0,
      followupAt: 0,
      startedAt: Date.now(),
      retries: 0,
      createUserMessage,
      error: null,
      promptNames: [],
      donePrompts: [],
      readFiles: new Set(),
      auditMode: 'prompts',
      progress: {
        percent: 95,
        stage: '跨切片汇聚',
        note: '全部切片已完成，正在核对跨切片污点流',
        prompt: '',
        done: shards.length,
        total: shards.length,
        steps: 0,
        toolCalls: 0,
        findings: this.store.countFindingsForRun(runId),
        updatedAt: nowIso(),
        heartbeatAt: nowIso(),
        lastEventAt: null,
        idleSeconds: 0,
        stalled: false,
        shards: this.shardProgress(runId),
      },
    }

    this.active.set(runId, entry)
    this.sessionRuns.set(sessionId, runId)
    this.persistProgress(runId)

    const message = createUserMessage({
      content: [{ type: 'text', text: buildAggregatePrompt(task, plan, shards, findings) }],
      source: { kind: 'user' },
    })

    entry.followupAt = Date.now()
    this.startHeartbeat(runId)
    const queued = handle.agent.followup(message)
    if (queued && typeof queued.then === 'function') {
      queued.catch(followupError => {
        const pending = this.active.get(runId)
        if (!pending) return
        pending.error = String(followupError?.message ?? followupError)
        this.scheduleRetry(runId, pending.error)
      })
    }
    this.watchIdle(runId)
    return entry
  }

  /**
   * Issue #4: after the audit proper completes (aggregate or single), hand the
   * run over to an independent review pass that verifies each finding from a
   * fresh session before anything reaches the final report.
   */
  async maybeStartReview(runId) {
    const sourceEntry = this.active.get(runId)
    if (!sourceEntry) {
      this.finish(runId)
      return
    }
    const enabled = this.store.getSetting('findingReviewEnabled', this.config?.findingReviewEnabled ?? true)
    const run = this.store.getRun(runId)
    // Deterministic findings (dependency/SCA matches, pre-marked 'confirmed') do
    // not need an LLM reverse-check; exclude them so the review session only
    // spends passes on source-derived findings that can actually be wrong.
    const findings = run
      ? this.store.listFindings({ taskId: run.task_id, runId }).filter(f => f.review_status !== 'confirmed')
      : []
    if (!enabled || findings.length === 0) {
      this.finish(runId)
      return
    }
    try {
      await this.startReview(runId, sourceEntry, findings)
    } catch (reviewError) {
      // A failed review handover must not lose the audit result: finish with
      // the audit outcome and surface the review failure as a note.
      this.finish(runId, { error: `复核阶段启动失败：${String(reviewError?.message ?? reviewError)}` })
    }
  }

  async startReview(runId, sourceEntry, findings) {
    const { createUserMessage, agents, presets, agentOptions, workspaceId } = sourceEntry.sessionEnv
    const sessionId = randomUUID()
    const handle = await agents.create({
      sessionId,
      meta: {
        cwd: sourceEntry.task.repo_path,
        ...(presets ? { agentPreset: presets.defaultId } : {}),
      },
      agentOptions: Object.keys(agentOptions).length ? agentOptions : undefined,
      setup: async agentCtx => {
        if (presets) await presets.mount(agentCtx)
        this.applyReadOnlyEnforcement(agentCtx)
      },
    })
    // 复核会话同样挂到工作区。
    await this.attachSessionToWorkspace(workspaceId, sessionId)

    const entry = {
      handle,
      taskId: sourceEntry.task.id,
      sessionId,
      kind: 'review',
      plan: sourceEntry.plan ?? null,
      sessionEnv: sourceEntry.sessionEnv,
      task: sourceEntry.task,
      assistantText: '',
      summary: '',
      cancelRequested: false,
      pauseRequested: false,
      retryTimer: null,
      progressTimer: null,
      settleTimer: null,
      heartbeatTimer: null,
      epoch: 0,
      idleArms: 0,
      eventAt: 0,
      followupAt: 0,
      startedAt: Date.now(),
      retries: 0,
      createUserMessage,
      error: null,
      promptNames: [],
      donePrompts: [],
      readFiles: sourceEntry.readFiles instanceof Set ? sourceEntry.readFiles : new Set(),
      auditMode: sourceEntry.auditMode ?? 'prompts',
      progress: {
        percent: Math.max(sourceEntry.progress?.percent ?? 90, 90),
        stage: '二次复核',
        note: `正在对 ${findings.length} 条发现做独立复核`,
        prompt: '',
        done: 0,
        total: findings.length,
        steps: 0,
        toolCalls: 0,
        findings: this.store.countFindingsForRun(runId),
        updatedAt: nowIso(),
        heartbeatAt: nowIso(),
        lastEventAt: null,
        idleSeconds: 0,
        stalled: false,
      },
    }

    this.active.set(runId, entry)
    this.sessionRuns.set(sessionId, runId)
    this.persistProgress(runId)

    const message = createUserMessage({
      content: [{ type: 'text', text: buildReviewPrompt(sourceEntry.task, findings) }],
      source: { kind: 'user' },
    })

    entry.followupAt = Date.now()
    this.startHeartbeat(runId)
    const queued = handle.agent.followup(message)
    if (queued && typeof queued.then === 'function') {
      queued.catch(followupError => {
        const pending = this.active.get(runId)
        if (!pending) return
        pending.error = String(followupError?.message ?? followupError)
        this.scheduleRetry(runId, pending.error)
      })
    }
    this.watchIdle(runId)
    return entry
  }

  /**
   * Record the files a slice session has finished reading. This is the durable
   * coverage ledger: without it a run cannot say which files were audited.
   */
  reportFiles(context, input) {
    const entry = this.active.get(context?.runId)
    if (!entry || entry.kind !== 'shard') {
      throw new Error('只有切片审计会话需要上报已读文件清单')
    }
    const shard = this.store.getShard(entry.shardId)
    if (!shard) throw new Error('切片记录已丢失，无法记录已读文件')

    const raw = Array.isArray(input?.files)
      ? input.files
      : String(input?.files ?? '').split(/[\n,;，；]/)
    // Issue #10: reconcile the model's report with the auto-inferred ledger.
    // Paths are normalised the same way as matchReadFile; anything outside
    // this slice's audit list is rejected instead of silently inflating
    // coverage (the model can only read-list what it actually read).
    const sliceFiles = new Set(
      (entry.plan?.shards?.[entry.shardIndex]?.files ?? []).map(file => normaliseRelativePath(file)),
    )
    const rejected = []
    const reported = []
    for (const item of raw) {
      const value = normaliseRelativePath(stripFileUrl(String(item ?? '')))
      if (!value) continue
      if (sliceFiles.size && !sliceFiles.has(value)) {
        rejected.push(value)
        continue
      }
      if (!reported.includes(value)) reported.push(value)
    }
    if (reported.length === 0 && rejected.length === 0) throw new Error('请提供至少一个已读文件路径')

    const merged = [...new Set([...shard.files_read, ...reported])]
    for (const path of reported) entry.readFiles.add(path)
    entry.progress.readFiles = entry.readFiles.size
    this.store.updateShard(shard.id, { files_read: merged })
    entry.progress.shards = this.shardProgress(context.runId)
    const skippedNote = rejected.length
      ? `（忽略 ${rejected.length} 个不在本切片清单内的路径）`
      : ''
    entry.progress.note = clip(input?.note, 200)
      || `已记录 ${merged.length}/${shard.file_count} 个已读文件${skippedNote}`
    this.touchProgress(context.runId)
    return {
      ok: true,
      shard: shard.name,
      recorded: reported.length,
      rejected: rejected.length,
      readCount: merged.length,
      fileCount: shard.file_count,
    }
  }

  /**
   * Pause a live run: stop the current model reply but keep the session so the
   * audit can continue from the interruption point later.
   */
  pause(runId) {
    const entry = this.active.get(runId)
    if (!entry) throw new Error('该运行已结束')
    entry.pauseRequested = true
    entry.cancelRequested = false
    entry.progress.stage = '正在暂停'
    entry.progress.note = '正在停止当前步骤，完成后可点击「继续」从中断处恢复'
    entry.progress.updatedAt = nowIso()
    this.persistProgress(runId)
    if (entry.retryTimer) {
      clearTimeout(entry.retryTimer)
      entry.retryTimer = null
      this.finish(runId, { paused: true })
      return
    }
    try {
      entry.handle.agent.cancel({ kind: 'user' })
    } catch {
      // ignore
    }
    // Fallback: the host may never report idle after a cancel (lost watcher,
    // cancelled turn). Settle anyway so the「继续」button always appears.
    if (entry.settleTimer) clearTimeout(entry.settleTimer)
    entry.settleTimer = setTimeout(() => {
      const current = this.active.get(runId)
      if (!current || !current.pauseRequested) return
      this.finish(runId, { paused: true })
    }, SETTLE_TIMEOUT_MS)
    entry.settleTimer.unref?.()
  }

  /** Continue a paused run from where it stopped, reusing the same session. */
  async resume(runId) {
    if (this.resuming.has(runId)) throw new Error('该运行正在恢复，请稍候')
    const entry = this.paused.get(runId)
    if (!entry) {
      // No live entry (plugin restarted, run left paused in the store): try to
      // re-attach to the durable conversation instead of failing.
      return this.resumeOrphan(runId)
    }
    if (this.active.size >= this.limit()) throw new Error('已达到最大并发审计数，请稍后再试')
    // Resuming a budget-stopped run without raising the limit would stop it again
    // on the first event; tell the user how to unblock it instead.
    this.assertBudgetAllowsResume(entry.progress)
    this.resuming.add(runId)
    try {
      this.paused.delete(runId)
      this.continueRun(runId, entry)
    } finally {
      this.resuming.delete(runId)
    }
    return this.store.getRun(runId)
  }

  /**
   * Activate a revived entry and nudge the agent to keep auditing. Shared by
   * the in-memory resume path and the orphan (post-restart) resume path.
   */
  continueRun(runId, entry) {
    this.sessionRuns.set(entry.sessionId, runId)
    this.active.set(runId, entry)
    entry.pauseRequested = false
    entry.cancelRequested = false
    entry.error = null
    // A run paused by pauseForRecovery() may still carry the stop marker from the
    // budget/stall path; leaving it set would make the very first idle callback
    // close the run again instead of auditing.
    entry.stopRequested = null
    entry.stopReason = ''
    entry.finishing = false
    entry.retries = 0
    entry.idleArms = 0
    entry.eventAt = 0
    entry.epoch = (entry.epoch ?? 0) + 1
    entry.startedAt = Date.now()
    // An explicit 「继续」 is the one place the duration budget is renewed: the
    // user chose to give the run more time.
    entry.budgetStartedAt = Date.now()
    entry.followupAt = Date.now()
    entry.progress.stage = '继续审计'
    entry.progress.note = '已从暂停点继续，等待 Agent 恢复工作'
    entry.progress.updatedAt = nowIso()
    entry.progress.stalled = false
    entry.progress.idleSeconds = 0
    this.store.updateRun(runId, { status: 'running', finished_at: null, error: null, progress: { ...entry.progress } })
    this.store.updateTask(entry.taskId, { status: 'running' })
    this.startHeartbeat(runId)
    try {
      const queued = entry.handle.agent.followup(entry.createUserMessage({
        content: [{
          type: 'text',
          text: '继续。上一次审计被中断（暂停或外部故障），请从中断处继续完成剩余的审计工作，不要重复已经完成的部分。',
        }],
        source: { kind: 'user' },
      }))
      if (queued && typeof queued.then === 'function') {
        queued.catch(resumeError => {
          const pending = this.active.get(runId)
          if (!pending) return
          pending.error = String(resumeError?.message ?? resumeError)
          this.scheduleRetry(runId, pending.error)
        })
      }
    } catch (error) {
      this.finish(runId, { error: String(error?.message ?? error) })
      throw error
    }
    this.watchIdle(runId)
  }

  /**
   * Continue a paused run whose in-memory entry is gone — the typical case
   * after the plugin or DSH was restarted while a run was paused. The DSH host
   * persists the conversation, so we re-attach to it via `agents.resume` on the
   * stored session_id, rebuild the runner entry from the durable record, and
   * then proceed exactly like a normal resume. If the session can no longer be
   * resumed, the record is closed with an actionable message.
   */
  async resumeOrphan(runId) {
    if (this.resuming.has(runId)) throw new Error('该运行正在恢复，请稍候')
    const run = this.store.getRun(runId)
    if (!run) throw new Error('运行记录不存在')
    if (this.active.has(runId) || this.paused.has(runId)) return this.resume(runId)
    // `failed` is accepted too: a run that an interruption killed before it became
    // recoverable still has its durable session and its progress, and re-attaching
    // to it is strictly better than starting the whole audit over.
    if (run.status !== 'paused' && run.status !== 'running' && run.status !== 'failed') {
      throw new Error('该运行已结束，无法继续')
    }
    this.resuming.add(runId)
    try {
      return await this._resumeOrphanInner(runId, run)
    } finally {
      this.resuming.delete(runId)
    }
  }

  async _resumeOrphanInner(runId, run) {
    const task = this.store.getTask(run.task_id)
    if (!task) throw new Error('审计任务不存在')
    if (this.active.size >= this.limit()) throw new Error('已达到最大并发审计数，请稍后再试')
    // Same guard for the orphan path: the persisted counters survive a restart.
    this.assertBudgetAllowsResume(run.progress)
    const sessionId = run.session_id
    if (!sessionId) throw new Error('该运行缺少会话标识，无法恢复，请重新运行任务')
    // Legacy sharded runs cannot be re-attached cleanly as a single session.
    if (this.store.listShards(runId).length > 0) {
      this.closeShardRecords(runId, { runningStatus: 'cancelled', pendingStatus: 'cancelled', note: '历史切片运行无法自动恢复，请重新运行任务' })
      throw new Error('该运行包含历史切片记录，无法自动恢复，请重新运行任务')
    }
    const agents = this.ctx.get('agents') ?? this.ctx.agents
    if (!agents || typeof agents.resume !== 'function') {
      throw new Error('当前 DSH 版本不支持恢复历史会话，请重新运行任务')
    }
    const llm = await import('@deepseek-ai/dsh-llm')
    const createUserMessage = llm.createUserMessage
    if (typeof createUserMessage !== 'function') throw new Error('当前 DSH 版本缺少 createUserMessage')
    const presets = this.ctx.get?.('agentPresets')
    const selection = this.resolveSelection(task)
    if (!selection.provider || !selection.model) {
      throw new Error('未选择模型：请在 DSH 设置中配置默认模型，或编辑任务选择模型后重试')
    }
    const agentOptions = {
      provider: selection.provider,
      model: selection.model,
    }
    if (selection.reasoningEffort) agentOptions.reasoningEffort = selection.reasoningEffort
    this.installReadOnlyGuard()
    let handle
    try {
      handle = await agents.resume({
        resumeSessionId: sessionId,
        agentOptions,
        setup: async agentCtx => {
          if (presets) await presets.mount(agentCtx)
          this.applyReadOnlyEnforcement(agentCtx)
        },
      })
    } catch (error) {
      // The agent handle is gone but the durable conversation is not: keep the
      // run paused so 「继续」 can retry once the network / quota is back, rather
      // than cancelling a run that still holds all of its progress.
      const note = `暂时无法恢复会话（${String(error?.message ?? error)}），进度与发现已保留，可稍后点击「继续」重试`
      this.store.updateRun(runId, {
        status: 'paused',
        finished_at: null,
        error: note,
        progress: { ...(run.progress ?? {}), stage: '已暂停', note: clip(note, 300), updatedAt: nowIso() },
      })
      if (task.status !== 'paused') this.store.updateTask(task.id, { status: 'paused' })
      throw new Error(note)
    }
    const auditMode = task.audit_mode === 'skill' ? 'skill' : 'prompts'
    const unitNames = auditMode === 'skill'
      ? (task.skill_id ? [this.store.getSkill(task.skill_id)?.name].filter(Boolean) : [])
      : task.prompt_ids.map(id => this.store.getPrompt(id)).filter(prompt => prompt && prompt.enabled).map(prompt => prompt.name)
    const baseProgress = run.progress ?? {}
    const entry = {
      handle,
      taskId: run.task_id,
      sessionId,
      kind: 'single',
      assistantText: '',
      summary: run.summary ?? '',
      cancelRequested: false,
      pauseRequested: false,
      retryTimer: null,
      progressTimer: null,
      settleTimer: null,
      heartbeatTimer: null,
      epoch: 0,
      idleArms: 0,
      eventAt: 0,
      followupAt: Date.now(),
      startedAt: Date.now(),
      retries: 0,
      createUserMessage,
      error: null,
      promptNames: unitNames,
      donePrompts: [],
      // Seed the read ledger (and planned list) from the persisted run so a
      // resumed audit keeps its coverage rather than starting from zero.
      readFiles: new Set(Array.isArray(run.files_read) ? run.files_read : []),
      auditedList: Array.isArray(run.files) && run.files.length ? run.files : undefined,
      auditMode,
      progress: {
        percent: Number.isFinite(baseProgress.percent) ? baseProgress.percent : 5,
        stage: '继续审计',
        note: '已从暂停点继续，等待 Agent 恢复工作',
        prompt: baseProgress.prompt ?? '',
        done: baseProgress.done ?? 0,
        total: baseProgress.total ?? (auditMode === 'skill' ? 1 : Math.max(unitNames.length, 1)),
        steps: baseProgress.steps ?? 0,
        toolCalls: baseProgress.toolCalls ?? 0,
        findings: this.store.countFindingsForRun(runId),
        readFiles: baseProgress.readFiles ?? 0,
        tokensIn: baseProgress.tokensIn ?? 0,
        tokensOut: baseProgress.tokensOut ?? 0,
        estCostUsd: baseProgress.estCostUsd ?? 0,
        updatedAt: nowIso(),
        heartbeatAt: nowIso(),
        lastEventAt: null,
        idleSeconds: 0,
        stalled: false,
      },
    }
    // Re-group the revived session into its workspace (best-effort).
    const workspaceId = await this.ensureWorkspace(task.repo_path)
    if (workspaceId) await this.attachSessionToWorkspace(workspaceId, sessionId)
    this.paused.delete(runId)
    this.continueRun(runId, entry)
    return this.store.getRun(runId)
  }

  /** Drop a paused run so a fresh start can create a new conversation. */
  discardPaused(taskId) {
    for (const [runId, entry] of [...this.paused]) {
      if (entry.taskId !== taskId) continue
      this.paused.delete(runId)
      this.sessionRuns.delete(entry.sessionId)
      try {
        entry.handle.dispose()
      } catch {
        // ignore
      }
      this.store.updateRun(runId, {
        status: 'cancelled',
        finished_at: nowIso(),
        error: '暂停后重新运行，已替换为新的审计会话',
        progress: {
          ...entry.progress,
          stage: '已取消',
          note: '暂停后重新运行，已替换为新的审计会话',
          updatedAt: nowIso(),
        },
      })
      this.closeShardRecords(runId, {
        runningStatus: 'cancelled',
        pendingStatus: 'cancelled',
        note: '暂停后重新运行，已替换为新的审计会话',
      })
    }
    // Also retire paused records left in the store from a previous process (no
    // live entry), so a fresh start does not leave a stale "已暂停" run behind.
    for (const record of this.store.pausedRuns()) {
      if (record.task_id !== taskId) continue
      this.sessionRuns.delete(record.session_id)
      this.store.updateRun(record.id, {
        status: 'cancelled',
        finished_at: nowIso(),
        error: '暂停后重新运行，已替换为新的审计会话',
        progress: {
          ...(record.progress ?? {}),
          stage: '已取消',
          note: '暂停后重新运行，已替换为新的审计会话',
          updatedAt: nowIso(),
        },
      })
      this.closeShardRecords(record.id, {
        runningStatus: 'cancelled',
        pendingStatus: 'cancelled',
        note: '暂停后重新运行，已替换为新的审计会话',
      })
    }
  }

  /** Cancel an active run. */
  cancel(runId) {
    const paused = this.paused.get(runId)
    if (paused) {
      if (paused.settleTimer) {
        clearTimeout(paused.settleTimer)
        paused.settleTimer = null
      }
      this.paused.delete(runId)
      this.sessionRuns.delete(paused.sessionId)
      try {
        paused.handle.dispose()
      } catch {
        // ignore
      }
      this.finishPausedRecord(runId, paused, '运行已取消')
      return
    }
    const entry = this.active.get(runId)
    if (!entry) {
      // Orphan record (paused after a restart, no live handle): close it in the
      // store so the user can clear it from the UI.
      const record = this.store.getRun(runId)
      if (record && (record.status === 'paused' || record.status === 'running')) {
        this.sessionRuns.delete(record.session_id)
        this.closeShardRecords(runId, { runningStatus: 'cancelled', pendingStatus: 'cancelled', note: '运行已取消' })
        this.store.updateRun(runId, {
          status: 'cancelled',
          finished_at: nowIso(),
          error: '运行已取消',
          progress: { ...(record.progress ?? {}), stage: '已取消', note: '运行已取消', updatedAt: nowIso() },
        })
        const task = this.store.getTask(record.task_id)
        if (task && (task.status === 'paused' || task.status === 'running')) {
          this.store.updateTask(task.id, { status: 'cancelled', next_run_at: null })
        }
        return
      }
      throw new Error('该运行已结束')
    }
    entry.cancelRequested = true
    entry.pauseRequested = false
    entry.progress.stage = '正在取消'
    entry.progress.note = '正在停止当前审计步骤…'
    entry.progress.updatedAt = nowIso()
    this.persistProgress(runId)
    if (entry.retryTimer) {
      clearTimeout(entry.retryTimer)
      entry.retryTimer = null
      this.finish(runId, { cancelled: true })
      return
    }
    try {
      entry.handle.agent.cancel({ kind: 'user' })
    } catch {
      // ignore
    }
    if (entry.settleTimer) clearTimeout(entry.settleTimer)
    entry.settleTimer = setTimeout(() => {
      const current = this.active.get(runId)
      if (!current || !current.cancelRequested) return
      this.finish(runId, { cancelled: true })
    }, SETTLE_TIMEOUT_MS)
    entry.settleTimer.unref?.()
  }

  /**
   * Record one session event into the run's trajectory JSONL.
   */
  onSessionEvent(session, event) {
    // A session that is STILL emitting events well after its run was closed is
    // one the host did not cancel; stopAgent watches this timestamp to decide
    // whether a force dispose is needed. Keyed by session id because the run
    // mapping is dropped from sessionRuns when the run finishes.
    //
    // Events inside the settle window are the tail of the cancelled turn (its
    // final `turn/end`, an in-flight tool result) and must not count: treating
    // them as liveness would dispose every session that stops cleanly.
    const stopping = this.stoppingBySession.get(session.id)
    if (stopping && Date.now() - (stopping.stopAt ?? 0) >= AGENT_STOP_SETTLE_MS) {
      stopping.afterStopAt = Date.now()
    }
    let runId = this.sessionRuns.get(session.id)
    if (!runId) {
      // Adopt a session whose run mapping was lost across a restart, so
      // trajectory + submit tools keep working for the old conversation.
      const linked = this.store.getRunBySession(session.id)
      if (linked && (linked.status === 'running' || linked.status === 'paused')) {
        runId = linked.id
        this.sessionRuns.set(session.id, runId)
      }
    }
    if (!runId) return
    const entry = this.active.get(runId)
    // Token accounting must not depend on the trajectory early-return below:
    // runs without an entry (orphan sessions continued by hand) still record
    // the trajectory, but only live entries accumulate usage/progress.
    if (entry) accumulateUsage(entry, event)
    const run = this.store.getRun(runId)
    if (run?.trajectory_path) {
      try {
        appendFileSync(
          run.trajectory_path,
          `${JSON.stringify({ sessionId: session.id, seq: event.seq, time: event.time, type: event.type, data: event.data })}\n`,
        )
      } catch {
        // ignore
      }
    }
    if (!entry) return
    if (event.type === 'assistant/message') {
      entry.eventAt = Date.now()
      entry.idleArms = 0
      entry.progress.lastEventAt = nowIso()
      const text = extractMessageText(event.data?.message)
      if (text) entry.assistantText = text
      this.checkTokenBudget(runId)
      this.touchProgress(runId)
    } else if (event.type === 'tool/call') {
      entry.eventAt = Date.now()
      entry.idleArms = 0
      entry.progress.lastEventAt = nowIso()
      entry.progress.toolCalls += 1
      const toolName = String(
        event.data?.name ?? event.data?.toolName ?? event.data?.title ?? '',
      ).trim()
      if (toolName) entry.progress.lastTool = clip(toolName, 60)
      // Issue #10: auto-infer coverage from read-type tool calls, and keep
      // the findings counter honest even when the model skips the report tool.
      if (READ_TOOL_PATTERN.test(toolName)) {
        const rawPath = eventFilePath(event.data)
        const matched = rawPath ? matchReadFile(entry, rawPath, this.store) : null
        if (matched) this.recordReadFiles(runId, entry, [matched])
      }
      if (FINDING_TOOL_PATTERN.test(toolName)) {
        entry.progress.findings = this.store.countFindingsForRun(runId)
      }
      this.touchProgress(runId)
    } else if (event.type === 'step/end') {
      entry.eventAt = Date.now()
      entry.idleArms = 0
      entry.progress.lastEventAt = nowIso()
      entry.progress.steps += 1
      if (entry.progress.stage === '初始化') {
        entry.progress.stage = '代码探索'
        entry.progress.note = 'Agent 正在读取代码'
        entry.progress.percent = Math.max(entry.progress.percent ?? 0, 8)
      }
      this.touchProgress(runId)
    } else if (event.type === 'turn/end') {
      entry.eventAt = Date.now()
      entry.idleArms = 0
      entry.progress.lastEventAt = nowIso()
      this.checkTokenBudget(runId)
      const reason = event.data?.reason
      if (reason?.kind === 'error') {
        const message = String(reason.error?.message ?? 'Agent 运行失败').trim()
        entry.error = message
        entry.progress.stage = '失败'
        entry.progress.note = clip(message, 200)
        this.persistProgress(runId)
        // `whenIdle` resolves for failed turns too; idle handling decides
        // whether to auto-continue or fail the run.
      }
    }
  }

  /** Mark progress as changed and flush it to SQLite at most once per second. */
  touchProgress(runId) {
    const entry = this.active.get(runId) ?? this.paused.get(runId)
    if (!entry) return
    entry.progress.updatedAt = nowIso()
    if (entry.progressTimer) return
    entry.progressTimer = setTimeout(() => {
      entry.progressTimer = null
      this.persistProgress(runId)
    }, 900)
    entry.progressTimer.unref?.()
  }

  /**
   * Enforce the per-run token budget ("maxTokensPerRun" setting, 0 =
   * unlimited). Called after usage accumulated on message/turn boundaries;
   * exceeding the budget fails the run like the duration budget does.
   */
  checkTokenBudget(runId) {
    const entry = this.active.get(runId)
    if (!entry) return
    if (entry.stopRequested) return
    const maxTokens = MaxTokensPerRun(
      this.store.getSetting('maxTokensPerRun', this.config.maxTokensPerRun ?? DEFAULT_MAX_TOKENS_PER_RUN),
    )
    if (maxTokens <= 0) return
    const used = (entry.progress.tokensIn ?? 0) + (entry.progress.tokensOut ?? 0)
    if (used >= maxTokens) {
      // Graceful stop, not an instant finish: the agent gets a short window to
      // report what it already confirmed, then the run closes and the session
      // is cancelled for real (see requestStop / stopAgent).
      this.requestStop(runId, {
        error: `达到 token 预算上限 ${maxTokens}（已用约 ${used}）`,
      })
    }
  }

  persistProgress(runId) {
    const entry = this.active.get(runId) ?? this.paused.get(runId)
    if (!entry) return
    try {
      this.store.updateRun(runId, { progress: { ...entry.progress } })
    } catch {
      // ignore
    }
  }

  /**
   * Merge auto-detected read files into the coverage ledger (issue #10).
   * Mirrors reportFiles' dedup/persist path but is driven by session events,
   * so coverage no longer depends on the model voluntarily calling
   * code_audit_report_files. No-ops silently for paths outside the audit
   * list (call chains legitimately reach outside the slice).
   */
  recordReadFiles(runId, entry, relativePaths) {
    const fresh = relativePaths.filter(path => !entry.readFiles.has(path))
    if (fresh.length === 0) return
    for (const path of fresh) entry.readFiles.add(path)
    try {
      if (entry.kind === 'shard' && entry.shardId) {
        const shard = this.store.getShard(entry.shardId)
        if (shard) {
          const merged = [...new Set([...shard.files_read, ...fresh])]
          this.store.updateShard(shard.id, { files_read: merged })
          entry.progress.shards = this.shardProgress(runId)
        }
      }
      entry.progress.readFiles = entry.readFiles.size
      // Persist the read ledger so reports can compute real audit coverage and
      // the unread-file list even after the process restarts.
      try { this.store.updateRun(runId, { files_read: [...entry.readFiles] }) } catch { /* ignore */ }
      // Issue #10: let the inferred coverage push the single-mode percent
      // forward even when the model never reports progress. Shard mode keeps
      // its slice-completion formula (done advances in onShardIdle).
      if (entry.kind === 'single') {
        const total = entry.auditedList?.length
        if (Number.isInteger(total) && total > 0) {
          const base = 10 + Math.round((entry.readFiles.size / total) * 75)
          entry.progress.percent = Math.max(entry.progress.percent ?? 0, Math.min(85, base))
        }
      }
      // Never clobber a stage note the model just wrote; only refresh our own.
      if (!entry.progress.note || entry.progress.note.startsWith('已自动记录读取')) {
        entry.progress.note = clip(`已自动记录读取 ${entry.readFiles.size} 个审计范围内文件`, 200)
      }
      this.touchProgress(runId)
    } catch {
      // Coverage bookkeeping must never break the audit run itself.
    }
  }

  /** Store progress reported by the audit agent during a run. */
  reportProgress(context, input) {
    const entry = this.active.get(context.runId) ?? this.paused.get(context.runId)
    if (!entry) throw new Error('当前没有正在运行的审计')
    const progress = entry.progress
    const rawName = String(input.prompt_name ?? '').trim()
    // Issue #10: only an exact name earns type-credit; fuzzy matches are too
    // easy to game or misfire ("XSS" matching "存储型 XSS"). Fuzzy matches are
    // kept solely as a display label for stage/note text.
    const exactMatched = rawName ? entry.promptNames.find(name => name === rawName) : undefined
    const fuzzyMatched = rawName
      ? entry.promptNames.find(name => name !== rawName && (name.includes(rawName) || rawName.includes(name)))
      : undefined
    const matched = exactMatched
    const label = exactMatched || fuzzyMatched || rawName

    // In shard mode the unit is the slice, not the vulnerability type: the same
    // type list runs inside every slice, so done/total must not be rewritten by
    // per-type reports.
    if (entry.kind === 'shard' || entry.kind === 'aggregate') {
      const done = input.status === 'done'
      if (done && label && !entry.donePrompts.includes(label)) entry.donePrompts.push(label)
      progress.prompt = entry.kind === 'shard' ? progress.prompt || '' : ''
      progress.stage = entry.kind === 'shard' ? '切片审计' : '跨切片汇聚'
      progress.note = clip(input.note, 200) ||
        (entry.kind === 'shard'
          ? (done ? `已完成：${label}` : `正在审计：${label}`)
          : '正在核对跨切片污点流')
      const base = entry.kind === 'shard'
        ? 5 + Math.round(((progress.done ?? 0) / Math.max(progress.total, 1)) * 88)
        : 95
      progress.percent = Math.max(progress.percent ?? 0, Math.min(entry.kind === 'shard' ? 93 : 99, base))
      progress.updatedAt = nowIso()
      this.persistProgress(context.runId)
      return {
        percent: progress.percent,
        done: progress.done,
        total: progress.total,
        stage: progress.stage,
        note: progress.note,
      }
    }

    if (input.status === 'done') {
      if (matched && !entry.donePrompts.includes(matched)) entry.donePrompts.push(matched)
      progress.done = entry.donePrompts.length
      progress.percent = Math.min(95, 10 + Math.round((progress.done / Math.max(progress.total, 1)) * 80))
      progress.stage = progress.done >= progress.total ? '汇总' : '类型审计'
      progress.prompt = progress.done >= progress.total ? '' : label
      progress.note = clip(input.note, 200) ||
        (progress.done >= progress.total ? '全部类型审计完成，正在生成总结' : `已完成：${label}`)
    } else {
      progress.stage = '类型审计'
      progress.prompt = label
      progress.note = clip(input.note, 200) || `正在审计：${label}`
      const base = 10 + Math.round((progress.done / Math.max(progress.total, 1)) * 80)
      progress.percent = Math.max(progress.percent ?? 0, Math.min(90, base))
    }

    this.persistProgress(context.runId)
    return {
      percent: progress.percent,
      done: progress.done,
      total: progress.total,
      stage: progress.stage,
      note: progress.note,
    }
  }

  /** The active run for an agent (used by the submit tools). */
  contextForAgent(agent) {
    const sessionId = agent?.session?.id
    if (!sessionId) return undefined
    // A session that is still winding down after its run closed: answer from the
    // stop record directly, so even a subagent of that session gets the notice
    // instead of a bare "not in a run" error.
    const stoppingEntry = this.stoppingBySession.get(sessionId)
    const lookup = id => this.sessionRuns.get(id) ?? this.store.getRunBySession(id)?.id
    // Direct hit first (the audit root session / shard session).
    let runId = lookup(sessionId)
    let session = agent?.session
    // Subagents run in independent sessions: walk the durable parentSession
    // lineage to find the audit-run root so a subagent's submit_* tools land on
    // the correct run.
    let depth = 0
    while (!runId && session && depth < 32) {
      let parentId
      try {
        parentId = session.header?.parentSession
      } catch {
        parentId = undefined
      }
      if (!parentId) break
      runId = lookup(parentId)
      if (runId) break
      let parentSession
      try {
        const sessions = this.ctx?.get?.('sessions') ?? this.ctx?.sessions
        parentSession = sessions?.get?.(parentId)
      } catch {
        parentSession = undefined
      }
      if (!parentSession) break
      session = parentSession
      depth += 1
    }
    if (!runId) {
      if (!stoppingEntry) return undefined
      return {
        runId: stoppingEntry.runId,
        taskId: stoppingEntry.taskId,
        agentSessionId: sessionId,
        isSubagent: !this.sessionRuns.has(sessionId),
        closed: true,
        runStatus: this.store.getRun(stoppingEntry.runId)?.status ?? 'failed',
        stopReason: stoppingEntry.stopReason ?? '',
      }
    }
    const run = this.store.getRun(runId)
    if (!run) return undefined
    // Accept paused runs too: a paused audit conversation can still be
    // continued by hand in DSH and must be able to report findings.
    const live = run.status === 'running' || run.status === 'paused'
    if (!live) {
      // The run is closed but the session may still be winding down. Hand back
      // a `closed` context instead of `undefined` so the tools can answer with
      // a stop notice — a bare error made the model retry the same call and
      // burn the rest of the budget (see stopAgent).
      const entry = this.stopping.get(runId)
      return {
        runId,
        taskId: run.task_id,
        agentSessionId: sessionId,
        isSubagent: !this.sessionRuns.has(sessionId),
        closed: true,
        runStatus: run.status,
        stopReason: run.error || entry?.stopReason || '',
      }
    }
    const entry = this.active.get(runId) ?? this.paused.get(runId)
    return {
      runId,
      taskId: run.task_id,
      agentSessionId: sessionId,
      isSubagent: !this.sessionRuns.has(sessionId),
      closed: false,
      runStatus: run.status,
      shardId: entry?.kind === 'shard' ? entry.shardId : undefined,
      shardName: entry?.kind === 'shard' ? entry.progress?.prompt || '' : undefined,
    }
  }

  /**
   * Content anchor for finding fingerprints: a short hash of the vulnerable
   * line's normalised text. Position-only fingerprints broke in two ways —
   * a fix that shifts lines spawned a "new" finding while the old alert
   * stayed, and the taskId inside the hash made SARIF cross-task dedup
   * impossible. Anchoring on content keeps the fingerprint stable across
   * line drift; falls back to the line number when the file cannot be read.
   */
  findingLineAnchor(repoPath, filePath, lineStart) {
    const line = Number(lineStart)
    if (!Number.isFinite(line) || line < 1) return ''
    const absPath = join(repoPath, filePath)
    let lines = this.lineAnchorCache.get(absPath)
    if (!lines) {
      try {
        lines = readFileSync(absPath, 'utf8').split(/\r?\n/)
      } catch {
        return ''
      }
      // Simple bounded cache: evict the oldest insertion when full.
      if (this.lineAnchorCache.size >= this.lineAnchorCacheMax) {
        const oldestKey = this.lineAnchorCache.keys().next().value
        if (oldestKey !== undefined) this.lineAnchorCache.delete(oldestKey)
      }
      this.lineAnchorCache.set(absPath, lines)
    }
    const target = lines[line - 1] ?? ''
    const normalised = target.replace(/\s+/g, ' ').trim().toLowerCase()
    return normalised ? createHash('sha256').update(normalised).digest('hex').slice(0, 12) : ''
  }

  /** Store a finding submitted by the audit agent. */
  submitFinding(context, input) {
    const task = this.store.getTask(context.taskId)
    if (!task) throw new Error('任务不存在')
    const title = clip(input.title, 200)
    if (!title) throw new Error('漏洞标题不能为空')
    const filePath = String(input.file_path ?? '').replaceAll('\\', '/')
    let lineStart = Number.isFinite(Number(input.line_start)) ? Number(input.line_start) : null
    let lineEnd = Number.isFinite(Number(input.line_end)) ? Number(input.line_end) : lineStart
    // Evidence verification (issue #3): reject hallucinated paths, line
    // numbers and snippets before they reach the database. The thrown error
    // is delivered back to the agent as a tool failure so it can re-report
    // with real evidence. Shard entries additionally pin findings to their
    // own file list; single/aggregate runs may reference any repo file.
    const entry = this.active.get(context.runId) ?? this.paused.get(context.runId)
    const allowedFiles = entry?.kind === 'shard'
      ? new Set((entry.plan?.shards?.[entry.shardIndex]?.files ?? [])
        .map(file => String(file).replaceAll('\\', '/')))
      : undefined
    const verification = verifyFindingEvidence({
      repoPath: task.repo_path,
      filePath,
      lineStart,
      lineEnd,
      snippet: input.code_snippet,
      allowedFiles,
    })
    if (!verification.ok) throw new Error(formatEvidenceProblems(verification.problems))
    if (verification.corrected) {
      // The snippet is real but the model's line anchors drifted; store the
      // located range so reports stay accurate.
      lineStart = verification.actualLineStart
      lineEnd = verification.actualLineEnd ?? verification.actualLineStart
    }
    const skill = task.audit_mode === 'skill' && task.skill_id ? this.store.getSkill(task.skill_id) : undefined
    const prompt = skill
      ? undefined
      : input.prompt_name
        ? this.store.getPromptByName(input.prompt_name)
        : undefined
    const promptId = skill ? null : prompt?.id ?? task.prompt_ids[0] ?? null
    const skillId = skill?.id ?? null
    // Fingerprint v2 — content-anchored and task-independent:
    //   v2|file|line-content-hash|category|title-slug
    // - line content (not the line number) survives line drift: a fix that
    //   shifts code no longer spawns a duplicate finding.
    // - no taskId: dedup stays per task via the UNIQUE(task_id, fingerprint)
    //   index, while SARIF partialFingerprints become stable across tasks.
    // - the title slug distinguishes two genuinely different findings that
    //   share one line and one category (the old fingerprint silently
    //   overwrote the first with the second — losing a real vulnerability).
    //   Wording drift may occasionally create a visible duplicate instead;
    //   a duplicate can be triaged, a silently overwritten finding cannot.
    // v1 fingerprints in existing databases no longer match, so the next run
    // on an old task re-inserts its findings once — a one-time migration cost.
    const category = input.category || prompt?.category || skill?.category || ''
    const titleSlug = String(title)
      .toLowerCase()
      .replace(/[^a-z0-9\u4e00-\u9fa5]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48)
    const lineAnchor = this.findingLineAnchor(task.repo_path, filePath, lineStart)
    const fingerprint = createHash('sha256')
      .update(`v2|${filePath}|${lineAnchor || lineStart || ''}|${category}|${titleSlug}`)
      .digest('hex')
      .slice(0, 24)
    const result = this.store.addFinding(context.taskId, {
      run_id: context.runId,
      shard_id: context.shardId ?? '',
      prompt_id: promptId,
      skill_id: skillId,
      title,
      severity: input.severity,
      category,
      cwe_id: String(input.cwe_id ?? '').trim(),
      confidence: ['high', 'medium', 'low'].includes(input.confidence) ? input.confidence : 'medium',
      file_path: filePath,
      line_start: lineStart,
      line_end: lineEnd,
      code_snippet: clip(input.code_snippet, 2000),
      description: String(input.description ?? ''),
      evidence: String(input.evidence ?? ''),
      recommendation: String(input.recommendation ?? ''),
      poc: clip(input.poc_request, 4000),
      fingerprint,
    })
    this.store.updateRun(context.runId, { findings_count: this.store.countFindingsForRun(context.runId) })
    if (entry) {
      entry.progress.findings = this.store.countFindingsForRun(context.runId)
      this.touchProgress(context.runId)
    }
    return result
  }

  /**
   * Problem #2 (SCA): persist dependency vulnerabilities parsed from the
   * repository manifests as findings. These are deterministic version matches,
   * not model judgment, so they are stored pre-confirmed (review_status
   * 'confirmed') — they skip the LLM review pass and always land in the main
   * report. The fingerprint is manifest+package+CVE based, so re-runs update
   * rather than duplicate. Idempotent; safe to call at run start.
   * Returns the number of dependency findings recorded.
   */
  recordDependencyFindings(runId, taskId, vulns) {
    if (!Array.isArray(vulns) || vulns.length === 0) return 0
    let recorded = 0
    for (const vuln of vulns) {
      // Fingerprint on the advisory's stable identifier. OSV entries carry the
      // immutable `osv_id` (GHSA-…/PYSEC-…) because an advisory can gain a CVE
      // alias later; hashing the display label would then create a duplicate
      // finding for an advisory we already reported. The built-in DB entries
      // have no osv_id and keep using their bare CVE.
      const advisoryKey = String(vuln.osv_id || vuln.cve || '').split('/')[0].trim().toUpperCase()
      const fingerprint = createHash('sha256')
        .update(`dep|${vuln.file_path}|${advisoryKey}|${vuln.package}`)
        .digest('hex')
        .slice(0, 24)
      try {
        this.store.addFinding(taskId, {
          run_id: runId,
          shard_id: '',
          prompt_id: null,
          skill_id: null,
          title: clip(vuln.title, 200),
          severity: vuln.severity,
          category: '依赖漏洞',
          cwe_id: String(vuln.cwe ?? ''),
          confidence: 'high',
          file_path: String(vuln.file_path ?? '').replaceAll('\\', '/'),
          line_start: null,
          line_end: null,
          code_snippet: '',
          description: String(vuln.description ?? ''),
          evidence: String(vuln.evidence ?? ''),
          recommendation: String(vuln.recommendation ?? ''),
          poc: '',
          fingerprint,
          review_status: 'confirmed',
          review_note: `依赖版本自动匹配（${vuln.cve}），无需人工复核`,
        })
        recorded += 1
      } catch {
        // A single bad record must not abort the batch or the run.
      }
    }
    if (recorded > 0) {
      this.store.updateRun(runId, { findings_count: this.store.countFindingsForRun(runId) })
      const entry = this.active.get(runId)
      if (entry) entry.progress.findings = this.store.countFindingsForRun(runId)
    }
    return recorded
  }

  /** Store a report the agent formatted according to the task's Skill. */
  submitSkillReport(context, content) {
    const task = this.store.getTask(context.taskId)
    if (!task || task.audit_mode !== 'skill') throw new Error('只有 Skill 模式的审计任务可以提交 Skill 报告')
    const text = String(content ?? '').trim()
    if (!text) throw new Error('Skill 报告内容不能为空')
    this.store.updateRun(context.runId, { skill_report: clip(text, 200000) })
    const entry = this.active.get(context.runId) ?? this.paused.get(context.runId)
    if (entry) {
      entry.progress.stage = '报告'
      entry.progress.percent = Math.max(entry.progress.percent ?? 0, 98)
      entry.progress.note = '已提交 Skill 报告，等待会话结束'
      this.persistProgress(context.runId)
    }
  }

  /** Store the agent's run summary. */
  submitSummary(context, summary) {
    const entry = this.active.get(context.runId) ?? this.paused.get(context.runId)
    if (entry) {
      // A subagent (non-root session) must not hijack the run's canonical
      // summary or push progress to the finish gate; only the audit root /
      // shard / aggregate / review session may. Subagents still get their text
      // recorded on the run when it has no summary yet, but never overwrite it.
      const isRoot = !context.agentSessionId || context.agentSessionId === entry.sessionId
      if (isRoot) {
        entry.summary = String(summary ?? '')
        entry.progress.stage = '汇总'
        entry.progress.percent = Math.max(entry.progress.percent ?? 0, 95)
        entry.progress.note = '已提交审计总结，等待会话结束'
        this.persistProgress(context.runId)
      } else if (!entry.summary) {
        entry.summary = String(summary ?? '')
      }
    }
    this.store.updateRun(context.runId, { summary: clip(entry?.summary ?? summary, 4000) })
  }

  /**
   * Issue #4: the review session reports verdicts for every finding of the
   * run. Only fully valid batches are written — one bad row rejects the whole
   * submission so the model can re-send a corrected batch.
   */
  submitReviewVerdict(context, input) {
    const entry = this.active.get(context?.runId) ?? this.paused.get(context?.runId)
    if (!entry || entry.kind !== 'review') {
      throw new Error('只有复核会话可以提交复核结论')
    }
    const verdicts = Array.isArray(input?.verdicts) ? input.verdicts : []
    if (verdicts.length === 0) throw new Error('复核结论不能为空')
    const allowed = ['confirmed', 'needs-review', 'rejected']
    const problems = []
    const rows = []
    for (const item of verdicts) {
      const findingId = String(item?.finding_id ?? '').trim()
      const verdict = String(item?.verdict ?? '').trim()
      if (!allowed.includes(verdict)) {
        problems.push(`未知的复核结论 ${verdict || '（空）'}（可选：${allowed.join(', ')}）`)
        continue
      }
      const finding = findingId ? this.store.getFinding(findingId) : null
      if (!finding || finding.task_id !== entry.taskId) {
        problems.push(`发现 ${findingId || '（空）'} 不存在或不属于本次审计`)
        continue
      }
      rows.push({
        findingId,
        verdict,
        note: clip(String(item?.note ?? ''), 1000),
      })
    }
    if (problems.length) throw new Error(problems.join('；'))
    for (const row of rows) {
      this.store.updateFinding(row.findingId, {
        review_status: row.verdict,
        review_note: row.note,
        reviewed_at: nowIso(),
        review_run_id: context.runId,
      })
    }
    const done = rows.length
    entry.progress.done = (entry.progress.done ?? 0) + done
    entry.progress.percent = Math.min(99, 90 + (entry.progress.done / Math.max(1, entry.progress.total)) * 9)
    entry.progress.note = `已复核 ${entry.progress.done}/${entry.progress.total} 条`
    this.persistProgress(context.runId)
    return { ok: true, reviewed: done, total: entry.progress.total }
  }

  finish(runId, { error, cancelled = false, paused = false, note } = {}) {
    const entry = this.active.get(runId)
    if (!entry) return
    // Idempotency guard: a cancel and a natural completion can race across an
    // await, both reaching finish for the same run. The first caller claims the
    // entry; any later caller must not re-run the store writes / retain/log.
    if (entry.finishing) return
    entry.finishing = true
    this.active.delete(runId)
    this.clearRunTimers(entry)

    const run = this.store.getRun(runId)
    if (!run) return
    const findingsCount = this.store.countFindingsForRun(runId)
    const failure = error ?? entry.error
    // Read coverage is reported, never enforced: the agent decides how deep to
    // go. It is recorded on the run and folded into the completion line so a
    // run that opened a fraction of its scope cannot pass for a clean sweep.
    const coverage = coverageSummary(entry)
    const status = paused
      ? 'paused'
      : cancelled || entry.cancelRequested
        ? 'cancelled'
        : failure
          ? 'failed'
          : 'completed'
    const progress = {
      ...entry.progress,
      // A sharded run counts finished slices, a review run counts reviewed
      // findings; otherwise finished vulnerability types. Fall back to the
      // persisted count when donePrompts is empty after an orphan resume (the
      // pre-pause names are no longer in memory), so completion never regresses.
      done: entry.kind === 'shard' || entry.kind === 'aggregate' || entry.kind === 'review'
        ? entry.progress.done ?? 0
        : Math.max(entry.donePrompts.length, entry.progress.done ?? 0),
      findings: findingsCount,
      percent: status === 'completed' ? 100 : entry.progress.percent ?? 0,
      stage: status === 'paused'
        ? '已暂停'
        : status === 'failed'
          ? '失败'
          : status === 'cancelled'
            ? '已取消'
            : '完成',
      note: clip(
        note
          ?? (status === 'paused'
            ? '已暂停，点击「继续」可从中断点继续审计'
            : failure || (status === 'cancelled' ? '运行已取消' : `审计完成${coverageNote(coverage)}`)),
        600,
      ),
      // Issue #10: the durable coverage number comes from the inferred ledger
      // (single) or the reconciled slice ledgers (shard), never from notes.
      readFiles: entry.readFiles instanceof Set ? entry.readFiles.size : entry.progress.readFiles ?? 0,
      // Read coverage of the audit scope. Structured (not only prose) so the
      // report and the UI can show "read 12/40" instead of a vague "完成".
      coveragePct: coverage?.pct ?? null,
      coverageRead: coverage?.read ?? null,
      coverageTotal: coverage?.total ?? null,
      coverageLow: coverage ? coverage.low : null,
      unreadFiles: coverage?.unreadSample ?? [],
      updatedAt: nowIso(),
    }

    // A slice run that ends without finishing must not leave slices pending.
    if (!paused && (entry.kind === 'shard' || entry.kind === 'aggregate')) {
      if (status === 'cancelled') {
        this.closeShardRecords(runId, {
          runningStatus: 'cancelled',
          pendingStatus: 'cancelled',
          note: '运行已取消',
        })
      } else if (status === 'failed') {
        this.closeShardRecords(runId, {
          runningStatus: 'failed',
          pendingStatus: 'cancelled',
          note: failure,
        })
      }
    }

    if (paused) {
      entry.pauseRequested = false
      entry.error = null
      this.paused.set(runId, entry)
    } else {
      this.sessionRuns.delete(entry.sessionId)
    }

    this.store.updateRun(runId, {
      status,
      finished_at: paused ? null : nowIso(),
      findings_count: findingsCount,
      // The coverage caveat rides along with the summary as well as the note:
      // the report renders the summary, and a "全部完成" summary with no
      // caveat is exactly the reading this is meant to prevent.
      summary: clip(`${entry.summary || entry.assistantText || ''}${status === 'completed' ? coverageNote(coverage) : ''}`, 4000),
      error: failure ? clip(failure, 1000) : null,
      progress,
    })

    const task = this.store.getTask(run.task_id)
    if (task) {
      if (paused) {
        this.store.updateTask(task.id, { status: 'paused' })
      } else if (task.schedule_type !== 'manual' && task.enabled) {
        const next = rescheduleAfterRun(task)
        this.store.updateTask(task.id, { ...next, status: next.next_run_at ? 'scheduled' : status })
      } else {
        this.store.updateTask(task.id, { status, next_run_at: null })
      }
      // Advance the incremental baseline only when the run completed. A cancelled,
      // failed or budget-stopped run may not have covered its whole scope, and
      // moving the baseline past unaudited changes would hide them from the next
      // incremental run — re-auditing a diff is cheap, silently skipping it is not.
      const baseline = String(run.base_commit ?? '').trim()
      if (baseline && !paused && status === 'completed') {
        this.store.updateTask(task.id, { base_commit: baseline })
      }
    }

    try {
      appendFileSync(
        run.trajectory_path ?? '',
        `${JSON.stringify({
          type: 'audit/run-end',
          time: nowIso(),
          data: { runId, status, findingsCount, summary: clip(entry.summary || entry.assistantText, 2000) },
        })}\n`,
      )
    } catch {
      // ignore
    }

    // Keep the conversation in the sidebar instead of disposing the session.
    if (!paused) this.retainSession(entry, task, run)

    // A stop (budget/timeout/cancel) leaves the host turn alive unless the
    // agent is told to cancel: it goes on reading files and calling tools with
    // no run behind them. A run that completed naturally already ended its
    // turn, so cancelling it would only mark a finished conversation as
    // interrupted. Paused runs keep their session on purpose.
    if (!paused) {
      entry.stopReason = failure || (status === 'cancelled' ? '运行已取消' : '审计已完成')
      if (status !== 'completed') this.stopAgent(runId, entry)
    }
  }

  /**
   * Ask the still-running session to wrap up before the run is closed.
   *
   * A hard `finish()` on the budget stop used to leave the agent working with
   * no run behind it: every later `code_audit_submit_finding` answered
   * 「当前不在代码审计运行中」 and the findings it had already confirmed were
   * lost. So a budget/timeout stop first sends a stop notice — the run record
   * stays 'running' during the grace window, which keeps the submit tools
   * working — and only then closes and cancels the session.
   */
  requestStop(runId, { error, graceMs = STOP_GRACE_MS } = {}) {
    const entry = this.active.get(runId)
    if (!entry) return
    if (entry.stopRequested) return
    entry.stopRequested = { error, at: Date.now() }
    entry.progress.stage = '正在停止'
    entry.progress.note = clip(`预算/时长已到，正在让 Agent 收尾：${error ?? ''}`, 200)
    entry.progress.updatedAt = nowIso()
    this.persistProgress(runId)
    const agent = entry.handle?.agent
    if (graceMs > 0 && agent && typeof agent.followup === 'function' && typeof entry.createUserMessage === 'function') {
      try {
        const queued = agent.followup(entry.createUserMessage({
          content: [{
            type: 'text',
            text: `停止：${error ?? '本次运行已达上限'}。不要再读新文件、不要再做新的分析；`
              + '立即把已经确认但还没上报的漏洞用 code_audit_submit_finding 全部提交，然后提交总结并用一句话结束本轮。',
          }],
          source: { kind: 'user' },
        }))
        if (queued && typeof queued.catch === 'function') queued.catch(() => {})
      } catch {
        // The turn may already be gone; the deadline below still closes it.
      }
      const timer = setTimeout(() => {
        if (!this.active.has(runId)) return
        // The grace window is over: close the run as continuable so raising the
        // budget (or waiting out the quota) is enough to pick it back up.
        this.pauseForRecovery(runId, {
          error,
          note: `${error ?? '已达运行上限'}；进度与发现已保留，可点击「继续」在提高上限后接着跑`,
        })
      }, graceMs)
      timer.unref?.()
      entry.stopTimers = [...(entry.stopTimers ?? []), timer]
      return
    }
    // No wrap-up window (no live agent, or the caller asked for an instant
    // stop): close as continuable rather than failed, so raising the budget is
    // enough to pick the run back up.
    this.pauseForRecovery(runId, {
      error,
      note: `${error ?? '已达运行上限'}；进度与发现已保留，可点击「继续」在提高上限后接着跑`,
    })
  }

  /**
   * Close a run that something outside the user's control interrupted — a model
   * or network error, exhausted auto-retries, a stalled session, the token or
   * duration budget — as *paused* instead of *failed*.
   *
   * A failed run is a dead end: the UI only offers 「运行」, which starts a brand
   * new session and throws away everything the interrupted run had already read
   * and confirmed. A paused run keeps its progress, its findings and its durable
   * conversation, so 「继续」 can pick it up once the network is back or the API
   * quota has been topped up.
   *
   * The host turn is cancelled first. A paused run deliberately keeps its
   * session (that is what makes 「继续」 cheap), but the agent must not keep
   * working while no live run is driving it.
   */
  pauseForRecovery(runId, { error, note } = {}) {
    const entry = this.active.get(runId)
    if (!entry) return
    if (entry.finishing) return
    this.cancelAgent(entry, 'user')
    const reason = clip(String(error ?? entry.error ?? '').trim(), 160)
    // Recorded before finish(): the paused branch of finish() keeps the session
    // and skips the stop bookkeeping, so the reason is attached here instead.
    entry.stopReason = reason
    this.finish(runId, {
      paused: true,
      // Keep the cause on the record: the note explains how to recover, the error
      // field says what actually happened (network drop, quota, budget, stall).
      error: reason || undefined,
      note: note
        ?? (reason
          ? `运行被中断（${reason}），进度与发现已保留，可点击「继续」恢复`
          : '运行被中断，进度与发现已保留，可点击「继续」恢复'),
    })
  }

  /**
   * Tokens already spent against the configured per-run budget.
   *
   * A run paused by the budget keeps its cumulative token counters, so resuming
   * it without raising the limit would stop it again on the very next event.
   * Callers use this to explain that instead of silently re-stopping.
   */
  budgetUsage(progress) {
    const maxTokens = MaxTokensPerRun(
      this.store.getSetting('maxTokensPerRun', this.config.maxTokensPerRun ?? DEFAULT_MAX_TOKENS_PER_RUN),
    )
    if (maxTokens <= 0) return null
    const used = (progress?.tokensIn ?? 0) + (progress?.tokensOut ?? 0)
    return used >= maxTokens ? { used, maxTokens } : null
  }

  /** Refuse a resume that would immediately re-hit the token budget. */
  assertBudgetAllowsResume(progress) {
    const exhausted = this.budgetUsage(progress)
    if (!exhausted) return
    const error = new Error(
      `该运行已用约 ${exhausted.used} token，达到单次预算 ${exhausted.maxTokens}。`
      + '请先在「设置」中提高「单次运行 token 预算」（或设为 0 不限），再点击「继续」；'
      + '直接继续会在下一次事件时再次停止。',
    )
    // Surfaced to the UI as a 400 rather than an opaque 500.
    error.status = 400
    throw error
  }

  /** Close the record of a paused run that was cancelled instead of resumed. */
  finishPausedRecord(runId, entry, note) {
    if (entry.kind === 'shard' || entry.kind === 'aggregate') {
      this.closeShardRecords(runId, {
        runningStatus: 'cancelled',
        pendingStatus: 'cancelled',
        note,
      })
    }
    this.store.updateRun(runId, {
      status: 'cancelled',
      finished_at: nowIso(),
      error: note,
      progress: {
        ...entry.progress,
        stage: '已取消',
        note,
        updatedAt: nowIso(),
      },
    })
    const run = this.store.getRun(runId)
    const task = run ? this.store.getTask(run.task_id) : null
    if (task) this.store.updateTask(task.id, { status: 'cancelled', next_run_at: null })
  }

  /**
   * Keep the finished session alive: the client sidebar lists live sessions,
   * so disposing it removes the conversation from the menu panel. Rename it to
   * "<task name> · <time>" before retaining it.
   */
  /**
   * 确保代码目录已注册为一个 DSH 工作区（幂等）。DSH 的侧栏按会话 cwd 归组：
   * 只有存在一个 path 等于会话 cwd 的工作区，会话才会被收纳进去，否则落到
   * “未分组”。审计会话的 cwd 恒为 task.repo_path，因此在启动前把该目录注册
   * 成工作区，审计产生的所有会话就会自动归到对应工作区。best-effort：任何
   * 失败（旧版 DSH 无该控制器、目录不存在等）都静默忽略，不影响审计。
   */
  async ensureWorkspace(repoPath) {
    if (!repoPath) return null
    try {
      const controller = this.ctx.get?.('workspaceController')
        ?? this.ctx.workspaceController
        ?? this.ctx.remote?.workspace
      if (!controller?.create) return null
      const result = await controller.create({ path: repoPath })
      // WorkspaceController returns a WorkspaceView whose identity field is
      // `workspaceId` (not `id`) — reading the wrong field silently dropped the
      // workspace id and made attach impossible. Normalise both spellings.
      const workspace = result?.workspace
      const workspaceId = workspace?.workspaceId ?? workspace?.id ?? null
      // 新创建的工作区用目录名作为标题，便于在侧栏辨认。
      if (result?.created && workspace && !workspace.title) {
        const base = repoPath.split(/[\\/]/).filter(Boolean).pop() || repoPath
        const rename = controller.rename?.({ workspaceId, title: base })
        if (rename?.catch) rename.catch(() => {})
        else if (rename && typeof rename.then === 'function') rename.then(() => {}, () => {})
      }
      return workspaceId
    } catch {
      // 工作区归组是锦上添花，绝不让它阻断审计。
      return null
    }
  }

  /**
   * Attach one freshly created audit session to its workspace so it lands in the
   * correct sidebar partition instead of “未分组”. The runner creates sessions
   * via the `agents` service directly (bypassing SessionController.create), so
   * nothing attaches the session id to the workspace — we must do it here. The
   * workspace entity validates that the session's stored cwd resolves to the
   * workspace path; the session was created with cwd = task.repo_path, which is
   * the same path the workspace was registered for, so the check passes.
   * Best-effort: attachment never blocks or fails an audit.
   */
  async attachSessionToWorkspace(workspaceId, sessionId) {
    if (!workspaceId || !sessionId) return
    try {
      const registry = this.ctx.get?.('workspaceRegistry')
        ?? this.ctx.workspaceRegistry
        ?? this.ctx.remote?.workspaceRegistry
      const entity = registry?.get?.(workspaceId)
      if (!entity?.attachSession) return
      await entity.attachSession(sessionId)
    } catch {
      // 归组失败不影响审计：会话仍可运行，只是会落到“未分组”。
    }
  }

  retainSession(entry, task, run) {
    const session = entry.handle?.agent?.session ?? entry.handle?.session
    if (session) {
      const title = sessionTitle(task?.name, run?.started_at)
      try {
        const titles = this.ctx.get?.('sessionTitle') ?? this.ctx.sessionTitle
        const result = titles?.rename?.(session, title)
        if (result?.catch) result.catch(() => {})
      } catch {
        // Title is best-effort; keep the conversation even if renaming fails.
      }
    }
    // Dedupe by sessionId: the completion handler and the pause path can both
    // call retainSession for the same session, which previously pushed the same
    // handle twice and disposed it on eviction while the other copy was still
    // referenced.
    if (!this.retained.some(item => item.sessionId === entry.sessionId)) {
      this.retained.push({ sessionId: entry.sessionId, handle: entry.handle })
    }
    while (this.retained.length > this.maxRetained) {
      const oldest = this.retained.shift()
      try {
        oldest.handle.dispose()
      } catch {
        // ignore
      }
    }
  }

  /** Dispose every live agent; called on plugin unload. */
  dispose() {
    // Runs that were in flight are paused (not cancelled) so they can be
    // continued after a reload/restart via resumeOrphan() — the DSH host keeps
    // the conversation persisted even though our handle is gone.
    for (const [runId, entry] of this.active) {
      this.clearRunTimers(entry)
      try {
        entry.handle.agent.cancel({ kind: 'disposed' })
      } catch {
        // ignore
      }
      try {
        entry.handle.dispose()
      } catch {
        // ignore
      }
      this.store.updateRun(runId, {
        status: 'paused',
        finished_at: null,
        error: null,
        progress: {
          ...entry.progress,
          stage: '已暂停',
          note: '插件已卸载或 DSH 重启，可点击「继续」恢复审计',
          updatedAt: nowIso(),
        },
      })
      this.closeShardRecords(runId, {
        runningStatus: 'cancelled',
        pendingStatus: 'cancelled',
        note: '插件已卸载或 DSH 重启，运行已中断',
      })
      const task = this.store.getTask(entry.taskId)
      if (task && task.status === 'running') this.store.updateTask(task.id, { status: 'paused' })
    }
    this.active.clear()
    for (const [runId, entry] of this.paused) {
      this.clearRunTimers(entry)
      try {
        entry.handle.dispose()
      } catch {
        // ignore
      }
      // Keep the record 'paused' — it stays resumable after the restart.
      this.store.updateRun(runId, {
        status: 'paused',
        finished_at: null,
        error: null,
        progress: {
          ...entry.progress,
          stage: '已暂停',
          note: '插件已卸载或 DSH 重启，可点击「继续」恢复审计',
          updatedAt: nowIso(),
        },
      })
    }
    this.paused.clear()
    for (const item of this.retained) {
      try {
        item.handle.dispose()
      } catch {
        // ignore
      }
    }
    this.retained = []
    this.sessionRuns.clear()
    // Runs that already closed but whose session was still winding down: drop
    // their pending stop timers so nothing fires after unload.
    for (const entry of this.stopping.values()) this.clearRunTimers(entry)
    this.stopping.clear()
    this.stoppingBySession.clear()
    if (this.lineAnchorCache) this.lineAnchorCache.clear()
    if (typeof this.readOnlyGuardDisposer === 'function') {
      try {
        this.readOnlyGuardDisposer()
      } catch {
        // ignore
      }
      this.readOnlyGuardDisposer = undefined
      this.readOnlyGuardInstalled = false
    }
  }
}

/** Auto-continue delay in minutes, clamped to the 24h ceiling. */
function RetryMinutes(value) {
  const minutes = Number(value)
  if (!Number.isFinite(minutes) || minutes <= 0) return 0
  return Math.min(1440, Math.floor(minutes))
}

/** How many times a failed model reply may be auto-continued. */
function RetryCount(value) {
  const count = Number(value)
  if (!Number.isFinite(count) || count <= 0) return 0
  return Math.min(100, Math.floor(count))
}

/** Session titles are limited to 120 bytes in the client. */
function clipBytes(text, maxBytes) {
  let result = ''
  for (const char of String(text)) {
    if (Buffer.byteLength(result + char, 'utf8') > maxBytes) break
    result += char
  }
  return result
}

function sessionTitle(name, startedAt) {
  const date = new Date(startedAt || Date.now())
  const pad = value => String(value).padStart(2, '0')
  const suffix = Number.isNaN(date.getTime())
    ? ''
    : ` · ${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
  const base = String(name ?? '').trim() || '代码审计'
  return `${clipBytes(base, Math.max(12, 120 - Buffer.byteLength(suffix))) || '代码审计'}${suffix}`
}

function extractMessageText(message) {
  if (!message) return ''
  const content = message.content
  if (Array.isArray(content)) {
    return content
      .filter(block => block?.type === 'text')
      .map(block => String(block.text ?? ''))
      .join('\n')
      .trim()
  }
  return typeof content === 'string' ? content.trim() : ''
}

/** Bounded sizes for the repo-structure section injected into the audit prompt. */
const REPO_SUMMARY_MAX_MODULES = 25
const REPO_SUMMARY_MAX_ROOT_FILES = 12
const REPO_SUMMARY_MAX_ENTRY_FILES = 40

/** Manifest filenames → ecosystem label, for a one-line tech-stack hint. */
const MANIFEST_STACK_HINTS = [
  ['package.json', 'Node.js (npm)'],
  ['package-lock.json', 'Node.js (npm)'],
  ['yarn.lock', 'Node.js (yarn)'],
  ['pnpm-lock.yaml', 'Node.js (pnpm)'],
  ['requirements.txt', 'Python (pip)'],
  ['pyproject.toml', 'Python'],
  ['Pipfile', 'Python (pipenv)'],
  ['go.mod', 'Go'],
  ['pom.xml', 'Java (Maven)'],
  ['build.gradle', 'Java (Gradle)'],
  ['composer.json', 'PHP (Composer)'],
  ['Gemfile', 'Ruby'],
  ['Cargo.toml', 'Rust'],
]

/**
 * Distill the shard plan into the structure facts the single-session prompt
 * opens with: total file count, truncation flag, top-level module sizes,
 * entry/route files and the manifest tech stack. Without this the agent starts
 * blind and burns its budget on glob-exploring the repository layout.
 */
export function buildRepoSummary(plan, repoPath = null, scaManifests = []) {
  const files = [...new Set((plan?.shards ?? []).flatMap(shard => shard.files ?? []))]
    .filter(file => typeof file === 'string' && file)
  if (!files.length) return null
  const modules = new Map()
  const rootFiles = []
  for (const file of files) {
    const parts = file.split('/')
    if (parts.length > 1) modules.set(parts[0], (modules.get(parts[0]) ?? 0) + 1)
    else rootFiles.push(file)
  }
  const stacks = []
  for (const [name, label] of MANIFEST_STACK_HINTS) {
    if (scaManifests.includes(name) || (repoPath && existsSync(join(repoPath, name)))) {
      const bare = label.replace(/\s*\([^)]*\)/, '')
      if (!stacks.some(entry => entry === bare || entry.startsWith(`${bare} `))) stacks.push(label)
    }
  }
  return {
    totalFiles: plan?.totalFiles ?? files.length,
    truncated: Boolean(plan?.truncated),
    modules: [...modules.entries()].sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0])),
    rootFiles: [...rootFiles].sort(),
    entryFiles: files.filter(isEntryFile).sort((left, right) => left.localeCompare(right)).slice(0, REPO_SUMMARY_MAX_ENTRY_FILES),
    stacks,
  }
}

/** Render the repo summary as a prompt section. Empty summary renders nothing. */
function formatRepoStructureSection(summary) {
  if (!summary) return ''
  const lines = [
    '# 仓库结构概览',
    '',
    `- 可审计文件总数：${summary.totalFiles}${summary.truncated ? '（仓库过大，文件扫描被截断，实际数量更多）' : ''}`,
  ]
  if (summary.stacks.length) lines.push(`- 技术栈线索：${summary.stacks.join('、')}`)
  if (summary.modules.length) {
    const shown = summary.modules.slice(0, REPO_SUMMARY_MAX_MODULES)
    lines.push('', '顶层模块（按文件数降序；审计时按模块推进，不要随机乱逛）：')
    for (const [name, count] of shown) lines.push(`- ${name}/ —— ${count} 个文件`)
    if (summary.modules.length > shown.length) {
      lines.push(`- …另有 ${summary.modules.length - shown.length} 个顶层目录未列出`)
    }
  }
  if (summary.rootFiles.length) {
    const shown = summary.rootFiles.slice(0, REPO_SUMMARY_MAX_ROOT_FILES)
    lines.push('', '根目录文件：')
    for (const file of shown) lines.push(`- ${file}`)
    if (summary.rootFiles.length > shown.length) {
      lines.push(`- …另有 ${summary.rootFiles.length - shown.length} 个根目录文件未列出`)
    }
  }
  if (summary.entryFiles.length) {
    lines.push('', '入口/路由类文件（建议优先从这里建立攻击面地图，再沿调用链深入各模块）：')
    for (const file of summary.entryFiles) lines.push(`- ${file}`)
  }
  lines.push('', '以上结构基于文件名与目录布局推导，可能不全；发现关键文件不在清单中时自行用工具查找，不要因清单缺失而跳过。')
  return lines.join('\n')
}

/**
 * Concrete split scaffolding for the agent's "拆分（可选）" section.
 *
 * The prompt used to say "you may split by module" and leave it at that, which
 * in practice means a single session grinding through everything until it hits
 * the token ceiling. This renders the actual module list it already received as
 * ready-to-paste subagent tasks — one per top-level module, each carrying the
 * read-only constraint, the repo path and the vulnerability types — so the agent
 * can fan out in one step instead of inventing its own division of labour.
 *
 * It stays a suggestion: nothing enforces the split, and a module small enough
 * to read in one go is explicitly marked as "自己读即可".
 */
function formatSplitScaffold(summary, task, prompts) {
  if (!summary || !Array.isArray(summary.modules) || summary.modules.length === 0) return ''
  const names = (prompts ?? []).map(prompt => prompt.name).filter(Boolean)
  const typeList = names.length ? names.join('、') : '（本次启用的漏洞类型）'
  const shown = summary.modules.slice(0, REPO_SUMMARY_MAX_MODULES)
  const lines = [
    '# 任务拆分脚手架（可选，但推荐照此执行）',
    '',
    `本仓库共 ${summary.totalFiles} 个可审计文件、${summary.modules.length} 个顶层模块。建议按模块拆分，每个子智能体只负责一个模块，最后由你汇总。可直接把下面每段作为 \`subagent\` 的 prompt 发出：`,
    '',
    '```text',
    `你在做只读代码安全审计，审计目录：${task.repo_path}，本次只负责模块：<模块名>。`,
    `只读约束：禁止修改/创建/删除任何文件，禁止安装依赖、构建、测试、运行仓库代码，禁止 git 写操作；你的唯一写入通道是 code_audit_* 工具。`,
    `审计类型：${typeList}。`,
    '先列出该模块的入口文件与外部输入点，再沿数据流确认每个可疑点是否可达；只上报有明确代码证据的问题，路径用相对审计目录的相对路径。',
    '完成后用一段话回报：审计了哪些文件、确认了哪些漏洞（标题+文件+行号）、哪些点看了但判定不是漏洞。',
    '```',
    '',
    '按模块派发（文件数越多的模块越值得单独派一个子智能体）：',
  ]
  for (const [name, count] of shown) {
    lines.push(`- ${name}/ —— ${count} 个文件${count <= 20 ? '（规模不大，你也可以自己读完，不必拆分）' : ''}`)
  }
  if (summary.modules.length > shown.length) {
    lines.push(`- …另有 ${summary.modules.length - shown.length} 个顶层目录未列出，可按同样的模板补上`)
  }
  lines.push(
    '',
    '注意事项：',
    '- 同一文件可能被多个类型命中，子智能体之间不要重复上报同一条漏洞；上报前先查「历史审计结论」里是否已有相同文件+相同问题的记录。',
    '- 子智能体必须自己调用 `code_audit_submit_finding`（或把结论回传给你由你上报），两种方式选一种并保持一致。',
    '- 全部模块收齐后由你（主会话）调用一次 `code_audit_submit_summary`，并在总结里说明哪些模块已覆盖、哪些没覆盖。',
  )
  return lines.join('\n')
}

/** Compose the single audit instruction sent to the new agent session. */
export function buildAuditPrompt(task, prompts, signals = null, scaScan = null, repoSummary = null, extras = {}) {
  const sections = prompts.map((prompt, index) => {
    const label = `${index + 1}. ${prompt.name}（分类：${prompt.category || '未分类'}，默认级别：${prompt.default_severity}）`
    return `### ${label}\n${prompt.content.trim()}`
  })
  const repoSection = formatRepoStructureSection(repoSummary)
  const signalSection = signals?.length ? formatSignalsSection(signals) : ''
  const scaSection = formatScaSection(scaScan)
  // Prior conclusions and incremental scope both change how much work the agent
  // should do, so they sit right after the task facts and before the rules.
  const historySection = formatHistorySection(extras.history)
  const scopeSection = formatScopeSection(extras.scope)
  // The attack-surface map (problem #5) sits next to the structure overview: it
  // answers "where does external input enter" before the agent starts reading,
  // and it explains how the reach column on the signal table was derived.
  const surfaceSection = formatAttackSurfaceSection(extras.attackSurface)
  // A concrete split scaffold beats the generic "you may split" paragraph: it
  // is rendered from the module list the agent already has, so fanning out is
  // one copy-paste instead of an improvised plan.
  const splitSection = formatSplitScaffold(repoSummary, task, prompts)

  return `你是一名资深代码安全审计工程师，正在执行一个自动化的代码审计任务。

# 任务信息
- 任务名称：${task.name}
- 审计目录：${task.repo_path}
- 任务说明：${task.description || '（无）'}
${repoSection ? `\n${repoSection}\n` : ''}${scopeSection ? `\n${scopeSection}\n` : ''}${surfaceSection ? `\n${surfaceSection}\n` : ''}${historySection ? `\n${historySection}\n` : ''}${scaSection ? `\n${scaSection}\n` : ''}
${signalSection ? `\n${signalSection}\n` : ''}
# 审计范围约束
- 只审计下面列出的漏洞类型。未列出的漏洞类型一律不审计、不报告。
- 必须使用只读方式查看代码：禁止修改、创建、删除仓库中的任何文件；禁止运行 npm install / pip install 等安装命令；禁止构建、测试、运行仓库代码；禁止 git commit / git checkout 等写操作；禁止执行任何会产生副作用的命令。你唯一的"写入"通道是调用 code_audit_* 工具上报结果。
- 所有文件路径使用相对审计目录的路径，禁止使用绝对路径。
- 只报告有明确代码证据的问题；不确定、无法定位到具体代码的猜测不要上报。

# 任务拆分（可选，自行决定）
本仓库整体交给你一个会话审计。你可以（但不强制）使用 \`subagent\` 或 \`workflow\` 工具把审计工作拆成若干子任务并行推进，例如按上方结构概览中的模块拆分，或按漏洞类型拆分。拆分与汇总完全由你决定，不需要预先切片。
- 若派发子智能体：每个子智能体同样必须遵守上面的只读约束（它们同样处于只读审计会话，写操作会被拒绝）。在子任务描述里把这条约束、审计目录、以及要审计的漏洞类型一并交代清楚。
- 子智能体可以直接调用 \`code_audit_submit_finding\` 上报漏洞；也可以在完成后把结论回传给你，由你统一上报。任一方式都可以，不要重复上报同一条漏洞。
- 全部审计完成后，由你（主会话）调用一次 \`code_audit_submit_summary\` 汇总。
${splitSection ? `\n${splitSection}\n` : ''}

# 本次启用的漏洞审计提示词
${sections.join('\n\n')}

# 进度上报（必须遵守）
- 按上面的顺序逐个类型审计，不要跳过。
- 开始审计某个类型前，调用工具 \`code_audit_report_progress\`，参数 prompt_name 为该类型名称，status 为 started。prompt_name 必须与类型名称完全一致（插件按名称精确匹配计入完成度，模糊或简称不计）。
- 完成该类型（无论是否发现问题）后再次调用，status 为 done，note 用一句话说明结果，例如"已检查 12 个文件，未发现符合条件的问题"。
- 即使忘记上报进度也不会影响统计：插件会从你的文件读取行为自动统计覆盖率，但请按要求上报，让用户看到准确的阶段说明。
- 覆盖率会被如实记录：插件统计你实际读过的文件占审计范围的比例，运行结束时会写进进度与总结。只翻了小半个仓库就收尾，报告里会点名未读文件——所以请把范围内的文件真正打开看过，而不是只按文件名猜。
- 全部类型完成后调用 \`code_audit_submit_summary\`。

# 上报方式（必须遵守）
每确认一个漏洞，调用工具 \`code_audit_submit_finding\`，参数含义：
- title：简短明确的漏洞标题
- severity：critical / high / medium / low / info 之一
- category：漏洞分类
- cwe_id：对应的 CWE 编号（如 CWE-89 注入、CWE-79 XSS、CWE-78 命令注入、CWE-502 反序列化），不确定时留空，不要编造
- confidence：置信度 high / medium / low 之一。high = 证据完整且触发路径可复现；medium = 触发路径明确但未实际复现；low = 疑似但存在不确定性
- file_path：相对路径
- line_start / line_end：证据代码所在行号（整数）
- code_snippet：关键代码片段（不超过 20 行）
- description：漏洞成因与影响
- evidence：可复现的触发路径或数据流（source → sink）
- recommendation：具体修复建议
- poc_request：可利用漏洞必须提供 PoC 请求包示例。包含（1）原始 HTTP 请求：请求行、Host、必要的 Cookie/Token/Content-Type 等 Header、Body；（2）一条把同一请求写成可直接执行的 curl 命令。仅当漏洞无法通过 HTTP 触发（如本地条件、需依赖内部状态）时留空，并在 evidence 中说明复现步骤。
- prompt_name：命中的审计提示词名称（例如 "${prompts[0]?.name ?? ''}"）

全部审计完成后，调用工具 \`code_audit_submit_summary\` 输出本次审计总结：已覆盖的漏洞类型、发现数量、未发现问题的类型及原因。
如果本次没有任何发现，也必须调用 \`code_audit_submit_summary\` 说明"未发现符合条件的问题"，不要直接结束。`
}

/**
 * Plan slices for a repository, degrading to the single-session path when the
 * repository cannot be walked (permissions, deleted path, unexpected error).
 */
function planShardsSafe(repoPath) {
  try {
    return planShards(repoPath)
  } catch {
    return null
  }
}

/** Async twin of planShardsSafe — walks off the event loop. */
async function planShardsSafeAsync(repoPath) {
  try {
    return await planShardsAsync(repoPath)
  } catch {
    return null
  }
}

/** Compose the audit instruction for one slice of a sharded audit. */
export function buildShardAuditPrompt(task, shard, workspace, prompts, signals = null, scaScan = null, extras = {}) {
  const sections = prompts.map((prompt, index) => {
    const label = `${index + 1}. ${prompt.name}（分类：${prompt.category || '未分类'}，默认级别：${prompt.default_severity}）`
    return `### ${label}\n${prompt.content.trim()}`
  })
  const files = shard.files ?? []
  const fileList = files.length
    ? files.map(file => `- ${file}`).join('\n')
    : '- （本切片没有可审计文件）'
  const siblings = (workspace?.siblingShards ?? []).length
    ? workspace.siblingShards.map(item => `- ${item}`).join('\n')
    : '- （无其他切片）'
  const entries = (workspace?.entryFiles ?? []).length
    ? workspace.entryFiles.map(file => `- ${file}`).join('\n')
    : '- （未识别到入口文件）'
  const signalSection = signals?.length ? formatSignalsSection(signals) : ''
  const scaSection = formatScaSection(scaScan)
  // Same reachability map as the single-session prompt, but scoped to this
  // slice: the agent only needs the entry points its own files sit behind.
  const surfaceSection = formatAttackSurfaceSection(extras.attackSurface)

  // 提示：为了让多个切片会话之间能命中 DSH 的 prompt 前缀缓存，把“所有切片
  // 完全相同”的部分（角色、通用规矩、上报方式、漏洞清单）放在最前面，把
  // “每个切片各不相同”的部分（切片信息、文件清单、兄弟切片、入口文件、
  // 静态信号）放在最后。这样共享前缀在多个切片之间逐字节一致，可被上游缓存，
  // 显著降低整次分片审计的 token 消耗。
  return `你是一名资深代码安全审计工程师，正在执行一个自动化的代码审计任务。本次任务把仓库切成了多个切片，每个切片由一个独立会话审计，你负责其中的一个切片。

# 任务信息
- 任务名称：${task.name}
- 审计目录：${task.repo_path}
- 任务说明：${task.description || '（无）'}

# 审计范围约束
- 只审计下面列出的漏洞类型。未列出的漏洞类型一律不审计、不报告。
- 你的审计对象是本切片文件清单中的文件（清单在最后）。为了追踪调用链，可以只读查看切片外的文件，但漏洞必须落在本切片清单内的文件上；发现的问题属于其他切片时不要上报，交给对应切片或最后的跨切片汇聚处理。
- 必须使用只读方式查看代码：禁止修改、创建、删除仓库中的任何文件；禁止运行 npm install / pip install 等安装命令；禁止构建、测试、运行仓库代码；禁止 git commit / git checkout 等写操作；禁止执行任何会产生副作用的命令。你唯一的"写入"通道是调用 code_audit_* 工具上报结果。
- 所有文件路径使用相对审计目录的路径，禁止使用绝对路径。
- 只报告有明确代码证据的问题；不确定、无法定位到具体代码的猜测不要上报。

# 本次启用的漏洞审计提示词
${sections.join('\n\n')}

# 已读文件清单上报（必须遵守）
- 每读完一批文件（建议 5～15 个），调用工具 \`code_audit_report_files\` 上报这批已读文件的相对路径，参数 files 为路径数组。
- 增量上报即可，重复上报同一个文件不会出错，插件会自动去重。
- 这份清单是本切片的覆盖率台账：没有上报的文件会被视为未审计。审计结束时，清单里的每一个文件都应该已上报。
- 插件同时会从你的文件读取行为自动登记覆盖率，上报清单用于对账；两者不一致时以自动登记为准。

# 进度上报（必须遵守）
- 按上面的顺序逐个类型审计，不要跳过。
- 开始审计某个类型前，调用工具 \`code_audit_report_progress\`，参数 prompt_name 为该类型名称，status 为 started。prompt_name 必须与类型名称完全一致（插件按名称精确匹配计入完成度，模糊或简称不计）。
- 完成该类型（无论是否发现问题）后再次调用，status 为 done，note 用一句话说明结果，例如"已检查 12 个文件，未发现符合条件的问题"。
- 即使忘记上报进度也不会影响统计：插件会从你的文件读取行为自动统计覆盖率，但请按要求上报，让用户看到准确的阶段说明。
- 覆盖率会被如实记录：插件统计你实际读过的文件占审计范围的比例，运行结束时会写进进度与总结。只翻了小半个仓库就收尾，报告里会点名未读文件——所以请把范围内的文件真正打开看过，而不是只按文件名猜。
- 全部类型完成后调用 \`code_audit_submit_summary\`。

# 上报方式（必须遵守）
每确认一个漏洞，调用工具 \`code_audit_submit_finding\`，参数含义：
- title：简短明确的漏洞标题
- severity：critical / high / medium / low / info 之一
- category：漏洞分类
- cwe_id：对应的 CWE 编号（如 CWE-89 注入、CWE-79 XSS、CWE-78 命令注入、CWE-502 反序列化），不确定时留空，不要编造
- confidence：置信度 high / medium / low 之一。high = 证据完整且触发路径可复现；medium = 触发路径明确但未实际复现；low = 疑似但存在不确定性
- file_path：相对路径
- line_start / line_end：证据代码所在行号（整数）
- code_snippet：关键代码片段（不超过 20 行）
- description：漏洞成因与影响
- evidence：可复现的触发路径或数据流（source → sink）
- recommendation：具体修复建议
- poc_request：可利用漏洞必须提供 PoC 请求包示例。包含（1）原始 HTTP 请求：请求行、Host、必要的 Cookie/Token/Content-Type 等 Header、Body；（2）一条把同一请求写成可直接执行的 curl 命令。仅当漏洞无法通过 HTTP 触发（如本地条件、需依赖内部状态）时留空，并在 evidence 中说明复现步骤。
- prompt_name：命中的审计提示词名称（例如 "${prompts[0]?.name ?? ''}"）
${scaSection ? `\n${scaSection}\n` : ''}
# 切片信息
- 本切片：第 ${(shard.index ?? 0) + 1} 片 / 共 ${workspace?.shardCount ?? '?'} 片
- 切片名称：${shard.name}
- 切片路径：${shard.path}
- 本切片文件数：${shard.file_count ?? files.length}
- 全仓库可审计文件数：${workspace?.totalFiles ?? '?'}

# 其他切片（不要重复审计）
${siblings}

# 本切片入口文件（建议优先从这里开始）
${entries}
${surfaceSection ? `\n${surfaceSection}\n` : ''}${signalSection ? `\n${signalSection}\n` : ''}
# 本切片文件清单（必须逐个审计）
以下是本切片需要审计的全部文件，使用相对审计目录的路径。请逐个打开阅读，不要只抽样。
${fileList}

# 结束要求
- 确认清单中的文件都已审计并上报过已读文件清单后，调用工具 \`code_audit_submit_summary\` 输出本切片的总结：已审计文件数与覆盖比例、发现数量与概要、需要跨切片关注的问题（例如调用链延伸到其他切片但无法在本切片确认的疑点）。
- 如果本次没有任何发现，也必须调用 \`code_audit_submit_summary\` 说明"未发现符合条件的问题"，不要直接结束。`
}

/** Compose the cross-slice reconciliation instruction for a sharded audit. */
export function buildAggregatePrompt(task, plan, shards, findings) {
  const shardLines = shards.map(shard => {
    const readCount = shard.files_read?.length ?? 0
    const summary = clip(shard.summary, 1500) || '（该切片未提交总结）'
    return `## ${shard.name}（${shard.path}，${shard.file_count} 文件，已上报已读 ${readCount}，状态：${shard.status}）\n${summary}`
  }).join('\n\n')

  const findingLines = findings.length
    ? clipBytes(
      findings.map(finding => {
        const line = finding.line_start ? `:${finding.line_start}` : ''
        return `- [${finding.severity}] ${finding.title} — ${finding.file_path}${line}（${finding.category || '未分类'}）`
      }).join('\n'),
      12000,
    )
    : '（本次没有任何切片上报漏洞）'

  return `你是一名资深代码安全审计工程师。本仓库的审计已被切成 ${shards.length} 个切片，每个切片由一个独立会话完成。你的任务是做最后的跨切片核对与全局总结。

# 任务信息
- 任务名称：${task.name}
- 审计目录：${task.repo_path}
- 任务说明：${task.description || '（无）'}
- 切片策略：${plan?.strategy ?? '（未知）'}

# 各切片结果
${shardLines}

# 已提交漏洞清单
${findingLines}

# 跨切片核对任务（必须遵守）
- 使用只读方式查看代码：禁止修改、创建、删除仓库中的任何文件；禁止运行安装/构建/测试类命令；禁止 git 写操作；禁止执行任何会产生副作用的命令。所有路径使用相对审计目录的路径。
- 重点核对被切片边界截断的污点流：controller → service → dao 这类跨目录的调用链，source 在一个切片、sink 在另一个切片时，单个切片会话最容易漏报。请挑选上面切片总结里提到的疑点以及高危入口，实际打开代码确认数据流是否贯通。
- 重点核对切片之间的共享安全边界：统一认证/授权中间件、全局输入校验、反序列化入口、SQL 拼接工具类、模板渲染、文件上传处理、加解密工具。这类代码被多个切片调用，单切片视角无法判断是否所有调用点都做了校验。
- 只把确认成立的问题用 \`code_audit_submit_finding\` 上报，prompt_name 填 "跨切片汇总"；不要重复上报上面清单里已有的问题。
- 如果核对后确认没有跨切片问题，不要为了凑数上报。

# 结束要求
- 调用工具 \`code_audit_submit_summary\` 输出全局审计总结：整体风险判断、最重要的发现、切片覆盖情况（哪些切片已完成、已读文件覆盖率）、跨切片核对结论（哪些污点流已确认贯通或被排除）。`
}

/** Compose the audit instruction for a task driven by a code audit Skill. */
export function buildSkillAuditPrompt(task, skill, mirror = null) {
  const native = Boolean(mirror?.name)
  const skillSection = native
    ? `# Skill 调用（必须遵守）
本次任务使用 DSH 原生 Skill：/${mirror.name}
该 Skill 的 SKILL.md 正文由 DSH 加载；其中提到的 references/ 文件请按需读取 ${mirror.dir} 下的对应路径，不要跳过。
如果 DSH 未自动加载该 Skill，请直接读取 ${join(mirror.dir, 'SKILL.md')} 作为审计规定。`
    : `# Skill 规定（必须遵守）
${skillPromptContent(skill) || '（该 Skill 未提供具体审计规定）'}`
  const callLine = native ? `/${mirror.name}\n\n` : ''

  return `${callLine}你是一名资深代码安全审计工程师，正在按照指定的审计 Skill 执行一个自动化的代码审计任务。

# 任务信息
- 任务名称：${task.name}
- 审计目录：${task.repo_path}
- 任务说明：${task.description || '（无）'}

# 审计 Skill
- 名称：${skill.name}
- 分类：${skill.category || '未分类'}
- 说明：${skill.description || '（无）'}

${skillSection}

# 审计要求的优先级（必须遵守）
- 该 Skill 是本任务的唯一权威：审计范围、检查项、判定标准、执行步骤、工具用法、报告格式与产出位置全部严格按 Skill 执行；Skill 未要求的内容不要审计、不要报告。
- 本插件只提供附加能力（进度上报、漏洞记录、报告归档 / 导出），不得改变、简化、跳过或削弱 Skill 的任何审计要求、步骤与技巧；两者冲突时以 Skill 为准。
- Skill 要求写入文件时（例如把报告写入被审计项目的 \`reports/\`、生成清单或 PoC 文件），按 Skill 要求创建这些文件，这是只读约束的唯一例外，不得因为插件而省略该产出。
- Skill 未要求写入的场景，仍以只读方式查看代码，不要修改仓库中的其他文件，不要执行会产生副作用的命令。
- 所有文件路径使用相对审计目录的路径，禁止使用绝对路径。
- 只报告有明确代码证据的问题；不确定、无法定位到具体代码的猜测不要上报。

# 进度上报（附加能力，不影响 Skill 流程）
- 按 Skill 规定的流程审计；在不打断 Skill 步骤的前提下，开始前调用工具 \`code_audit_report_progress\`，参数 prompt_name 为 "${skill.name}"，status 为 started。
- 审计完成后再次调用，status 为 done，note 用一句话说明结果，例如"已检查 18 个文件，发现 2 个问题"。

# 漏洞记录（附加能力，不改变 Skill 判定）
每确认一个漏洞，调用工具 \`code_audit_submit_finding\`，参数含义：
- title：简短明确的漏洞标题
- severity：critical / high / medium / low / info 之一
- category：漏洞分类
- cwe_id：对应的 CWE 编号（如 CWE-89 注入、CWE-79 XSS、CWE-78 命令注入、CWE-502 反序列化），不确定时留空，不要编造
- confidence：置信度 high / medium / low 之一。high = 证据完整且触发路径可复现；medium = 触发路径明确但未实际复现；low = 疑似但存在不确定性
- file_path：相对路径
- line_start / line_end：证据代码所在行号（整数）
- code_snippet：关键代码片段（不超过 20 行）
- description：漏洞成因与影响
- evidence：可复现的触发路径或数据流（source → sink）
- recommendation：具体修复建议
- poc_request：可利用漏洞必须提供 PoC 请求包示例。包含（1）原始 HTTP 请求：请求行、Host、必要的 Cookie/Token/Content-Type 等 Header、Body；（2）一条把同一请求写成可直接执行的 curl 命令。仅当漏洞无法通过 HTTP 触发（如本地条件、需依赖内部状态）时留空，并在 evidence 中说明复现步骤。
- prompt_name：Skill 模式下无需填写。

# 结束要求
- 先完成 Skill 规定的全部步骤与产出（含 Skill 要求的文件写入 / 报告），再做插件侧归档。
- 调用 \`code_audit_submit_summary\` 输出本次审计总结：Skill 覆盖范围、发现数量、未覆盖或未发现问题的原因。
如果本次没有任何发现，也必须调用 \`code_audit_submit_summary\` 说明"未发现符合条件的问题"，不要直接结束。`
}

/**
 * Issue #4: prompt for the independent review pass. The reviewer re-derives
 * every finding from scratch instead of trusting the audit session's claims.
 */
function buildReviewPrompt(task, findings) {
  const findingLines = findings.length
    ? clipBytes(
      findings.map((finding) => {
        const line = finding.line_start ? `:${finding.line_start}` : ''
        const category = finding.category || '未分类'
        const description = clip(String(finding.description ?? ''), 300)
        const evidence = clip(String(finding.evidence ?? ''), 400)
        return [
          `- id=${finding.id}`,
          `  标题：${finding.title}（${finding.severity}，${category}，${finding.file_path}${line}）`,
          description ? `  描述：${description}` : null,
          evidence ? `  证据：${evidence}` : null,
        ].filter(Boolean).join('\n')
      }).join('\n'),
      12000,
    )
    : '（本次运行没有待复核的发现）'

  return `你是独立的安全发现复核员。下面是自动化审计会话提交的问题清单，你的职责是反向验证每一条，而不是相信原结论。

# 任务
- 任务名：${task.name}
- 代码仓库：${task.repo_path}
${task.description ? `- 任务描述：${task.description}` : ''}

# 待复核发现（共 ${findings.length} 条）
${findingLines}

# 复核方法（逐条执行）
- 反向验证触发路径：从 sink 往回找 source，确认数据流每一跳真实存在；原报告只给结论不算证据。
- 检查缓解措施：上游是否存在鉴权、参数化查询、输出编码、白名单校验、类型强制等防护使漏洞不可达。
- 检查可达性：exec/system/eval 等危险调用的入参是否其实是常量或受控拼接（不可达即否决）。
- 核对证据：报告所指文件与行号的代码是否真实存在且与描述一致；行号漂移超过 3 行且无法重新定位时按 rejected 处理。
- 只读约束：禁止修改任何文件、禁止安装依赖、禁止构建/测试/git 写操作；用只读方式查看代码。

# 上报方式
逐条调用工具 \`code_audit_submit_review\`，参数 verdicts 为数组，每项：
- finding_id：待复核发现的 id（必须逐条对应上面的 id）
- verdict：三选一
  - confirmed：触发路径完整、可复现，且缓解措施不存在
  - needs-review：无法确证也无法否决，值得人工跟进
  - rejected：无触发路径、被缓解措施阻断、或原报告与代码不符
- note：结论理由（确认时给出完整触发路径；否决时说明是哪一层防护或哪处不符）

# 结束要求
- 所有条目复核完毕后，调用 \`code_audit_submit_summary\` 总结：确认数 / 待人工数 / 否决数，以及一段整体结论。
- 一条都不要遗漏；没有把握时选 needs-review，不要猜。`
}
