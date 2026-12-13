import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { AuditRunner } from '../src/runner.js'

/**
 * A budget/timeout stop used to close only our own run record: the DSH session
 * behind it kept its turn alive and went on reading files and calling tools that
 * answered 「当前不在代码审计运行中」 — the model retried those forever and burned
 * the remaining budget. These tests pin the two halves of the fix: the session is
 * actually cancelled, and a closed run still answers the submit tools with a stop
 * notice instead of an error.
 */

/** Minimal in-memory store covering what AuditRunner touches. */
function stubStore(settings = {}) {
  const runs = new Map()
  const tasks = new Map()
  const findings = []
  const chains = []
  return {
    runs,
    tasks,
    findings,
    chains,
    // Empty on purpose: the constructor demotes any run the store still reports
    // as active, which would pre-pause the fixture run.
    activeRuns: () => [],
    pausedRuns: () => [...runs.values()].filter(run => run.status === 'paused'),
    getSetting: (key, fallback) => (key in settings ? settings[key] : fallback),
    getRun: id => runs.get(id),
    getRunBySession: sessionId => [...runs.values()].find(run => run.session_id === sessionId),
    updateRun: (id, patch) => {
      const run = runs.get(id)
      if (run) Object.assign(run, patch)
      return run
    },
    getTask: id => tasks.get(id),
    updateTask: (id, patch) => {
      const task = tasks.get(id)
      if (task) Object.assign(task, patch)
    },
    countFindingsForRun: () => 0,
    listFindings: ({ taskId, runId } = {}) => findings.filter(finding =>
      (!taskId || finding.task_id === taskId) && (!runId || finding.run_id === runId)),
    addChain: (taskId, input) => {
      const chain = { id: `chain-${chains.length + 1}`, task_id: taskId, status: 'candidate', ...input }
      chains.push(chain)
      return { chain, created: true }
    },
    getShard: () => undefined,
    listShards: () => [],
    listRuns: (taskId, limit = 50) => [...runs.values()]
      .filter(run => !taskId || run.task_id === taskId)
      .slice(0, limit),
  }
}

/** One run + task pair, plus a runner wired to them. */
function harness(settings = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'audit-stop-'))
  const store = stubStore(settings)
  store.tasks.set('task-1', { id: 'task-1', status: 'running', schedule_type: 'manual', enabled: true })
  store.runs.set('run-1', {
    id: 'run-1',
    task_id: 'task-1',
    session_id: 'sess-1',
    status: 'running',
    started_at: '2026-01-01T00:00:00Z',
    error: null,
    trajectory_path: join(dir, 'traj.jsonl'),
  })
  const runner = new AuditRunner({
    ctx: { get: () => undefined },
    store,
    dataDir: dir,
    config: {},
  })
  const cancelled = []
  const disposed = []
  const entry = {
    handle: {
      agent: {
        cancel: args => { cancelled.push(args) },
      },
      dispose: () => { disposed.push(true) },
    },
    sessionId: 'sess-1',
    taskId: 'task-1',
    task: store.getTask('task-1'),
    kind: 'single',
    assistantText: '',
    summary: '',
    cancelRequested: false,
    pauseRequested: false,
    readFiles: new Set(),
    donePrompts: [],
    startedAt: Date.now(),
    createUserMessage: message => message,
    progress: { percent: 40, stage: '审计中', note: '', done: 1, total: 3, steps: 5, toolCalls: 9, findings: 1 },
  }
  runner.active.set('run-1', entry)
  runner.sessionRuns.set('sess-1', 'run-1')
  return { runner, store, entry, cancelled, disposed, cleanup: () => rmSync(dir, { recursive: true, force: true }) }
}

test('a closed run still answers contextForAgent so the tools can say "stopped"', () => {
  const { runner, store, cleanup } = harness()
  try {
    // The run is closed in the store but the session mapping is gone, exactly as
    // it is right after finish(): the old code returned undefined here.
    runner.active.delete('run-1')
    runner.sessionRuns.delete('sess-1')
    store.updateRun('run-1', { status: 'failed', error: '达到 token 预算上限 3000000' })

    const context = runner.contextForAgent({ session: { id: 'sess-1' } })
    assert.ok(context, 'a closed run must not yield undefined')
    assert.equal(context.closed, true)
    assert.equal(context.runStatus, 'failed')
    assert.equal(context.runId, 'run-1')
    assert.match(runner.closedNotice(context), /本次审计运行已结束（失败：达到 token 预算上限 3000000）/)
  } finally {
    cleanup()
  }
})

test('an unknown session is still "no run" rather than a closed run', () => {
  const { runner, cleanup } = harness()
  try {
    assert.equal(runner.contextForAgent({ session: { id: 'sess-unknown' } }), undefined)
  } finally {
    cleanup()
  }
})

test('requestStop closes the run and cancels the session behind it', () => {
  const { runner, store, entry, cancelled, cleanup } = harness()
  try {
    // graceMs 0: no wrap-up window, close immediately (the stall path).
    runner.requestStop('run-1', { error: '达到 token 预算上限 3000000（已用约 3045573）', graceMs: 0 })

    // Paused, not failed: the point of a budget stop is that raising the budget
    // and clicking 「继续」 picks the same run back up.
    assert.equal(store.getRun('run-1').status, 'paused')
    assert.match(store.getRun('run-1').error, /token 预算上限/)
    assert.equal(runner.active.has('run-1'), false, 'the run must not stay active')
    assert.deepEqual(cancelled, [{ kind: 'user' }], 'the DSH session must be cancelled')
    assert.equal(runner.stoppingBySession.has('sess-1'), false, 'a paused run keeps its session')
    assert.equal(entry.stopReason, '达到 token 预算上限 3000000（已用约 3045573）')
  } finally {
    cleanup()
  }
})

test('a graceful stop asks the agent to report first, then closes it', async () => {
  const { runner, store, entry, cancelled, cleanup } = harness()
  const queued = []
  entry.handle.agent.followup = message => { queued.push(message); return Promise.resolve() }
  try {
    runner.requestStop('run-1', { error: '达到 token 预算上限 3000000', graceMs: 20 })
    assert.equal(store.getRun('run-1').status, 'running', 'the run stays open during the grace window')
    assert.equal(queued.length, 1, 'the agent is told to wrap up')
    assert.match(queued[0].content[0].text, /code_audit_submit_finding/)
    assert.match(queued[0].content[0].text, /不要再读新文件/)

    await new Promise(resolve => setTimeout(resolve, 60))
    assert.equal(store.getRun('run-1').status, 'paused', 'the deadline closes the run as continuable')
    assert.deepEqual(cancelled, [{ kind: 'user' }])
  } finally {
    cleanup()
  }
})

test('a second requestStop is ignored while the first is pending', () => {
  const { runner, store, entry, cleanup } = harness()
  const queued = []
  entry.handle.agent.followup = message => { queued.push(message); return Promise.resolve() }
  try {
    runner.requestStop('run-1', { error: 'first', graceMs: 5000 })
    runner.requestStop('run-1', { error: 'second', graceMs: 5000 })
    assert.equal(queued.length, 1)
    assert.equal(entry.stopRequested.error, 'first')
    assert.equal(store.getRun('run-1').status, 'running')
  } finally {
    runner.clearRunTimers(entry)
    cleanup()
  }
})

test('stopAgent disposes a session that keeps emitting events after the stop', () => {
  const { runner, entry, cancelled, disposed, cleanup } = harness()
  try {
    runner.stopAgent('run-1', entry)
    assert.deepEqual(cancelled, [{ kind: 'user' }], 'the first cancel is immediate')
    assert.equal(entry.afterStopAt, 0)

    // Events inside the settle window are the tail of the cancelled turn: they
    // must not be read as "the host ignored the cancel".
    runner.onSessionEvent({ id: 'sess-1' }, { type: 'turn/end' })
    assert.equal(entry.afterStopAt, 0, 'a settling turn is not a live one')

    // Past the settle window the session is still working: the host ignored us.
    entry.stopAt = Date.now() - 60_000
    runner.onSessionEvent({ id: 'sess-1' }, { type: 'tool/call' })
    assert.ok(entry.afterStopAt > 0, 'post-stop activity is observed')

    // Run the force timer's callback instead of waiting out AGENT_STOP_FORCE_MS.
    const hardStop = entry.stopTimers[1]
    assert.equal(typeof hardStop._onTimeout, 'function')
    hardStop._onTimeout()

    assert.deepEqual(cancelled, [{ kind: 'user' }, { kind: 'disposed' }])
    assert.equal(disposed.length, 1, 'the still-running handle is disposed')
    assert.equal(runner.stoppingBySession.has('sess-1'), false, 'the stop record is released')
    assert.equal(runner.stopping.has('run-1'), false)
  } finally {
    cleanup()
  }
})

test('the force timer leaves a session that went quiet in the sidebar', () => {
  const { runner, entry, disposed, cleanup } = harness()
  try {
    runner.retained.push({ sessionId: 'sess-1', handle: entry.handle })
    runner.stopAgent('run-1', entry)
    // No events arrived after the stop: the turn already ended on its own.
    entry.stopTimers[1]._onTimeout()
    assert.equal(disposed.length, 0, 'a quiet session is kept, not disposed')
    assert.equal(runner.retained.length, 1)
    assert.equal(runner.stoppingBySession.has('sess-1'), false)
  } finally {
    cleanup()
  }
})

test('a quiet session is cancelled but never disposed', () => {
  const { runner, entry, cancelled, disposed, cleanup } = harness()
  try {
    runner.stopAgent('run-1', entry)
    assert.equal(entry.afterStopAt, 0, 'no post-stop events were seen')
    assert.deepEqual(cancelled, [{ kind: 'user' }])
    assert.equal(disposed.length, 0)
    runner.clearRunTimers(entry)
  } finally {
    cleanup()
  }
})

test('a run that completed naturally is not cancelled', () => {
  const { runner, entry, cancelled, cleanup } = harness()
  try {
    entry.summary = 'done'
    runner.finish('run-1', {})
    assert.equal(cancelled.length, 0, 'a finished turn must not be marked interrupted')
  } finally {
    cleanup()
  }
})

test('a budget stop pauses the run instead of handing over to review', () => {
  const { runner, store, entry, cleanup } = harness()
  let reviews = 0
  runner.maybeStartReview = () => { reviews += 1 }
  try {
    entry.stopRequested = { error: '达到 token 预算上限 3000000' }

    runner.handleIdle('run-1')

    assert.equal(reviews, 0, 'a budget stop must not start the review pass')
    assert.equal(store.getRun('run-1').status, 'paused')
    assert.match(store.getRun('run-1').error, /达到 token 预算上限/)
  } finally {
    cleanup()
  }
})

test('an interruption outside the user\'s control leaves the run resumable', () => {
  const { runner, store, entry, cancelled, cleanup } = harness()
  try {
    // A network drop / exhausted API key: the run must stay recoverable instead
    // of becoming a dead end that only 「运行」 (start over) can escape.
    runner.pauseForRecovery('run-1', { error: 'fetch failed: network unreachable' })

    const run = store.getRun('run-1')
    assert.equal(run.status, 'paused')
    assert.equal(run.finished_at, null)
    assert.match(run.error, /network unreachable/)
    assert.match(run.progress.note, /可点击「继续」恢复/)
    assert.equal(store.getTask('task-1').status, 'paused')
    assert.equal(runner.active.has('run-1'), false)
    assert.deepEqual(cancelled, [{ kind: 'user' }], 'the dead turn is cancelled first')
    assert.equal(entry.stopReason, 'fetch failed: network unreachable')
    assert.equal(runner.paused.get('run-1'), entry, 'the entry is kept for 「继续」')
  } finally {
    cleanup()
  }
})

test('an auto-retry does not renew the duration budget', () => {
  const { runner, store, entry, cleanup } = harness({ maxRunDurationMinutes: 30 })
  try {
    // A retry re-arms startedAt (it gives the follow-up its own idle window) but
    // must not push the wall-clock budget out: otherwise a flaky model could
    // keep a run alive past its limit indefinitely.
    entry.budgetStartedAt = Date.now() - 31 * 60_000
    entry.startedAt = Date.now()
    entry.eventAt = Date.now()

    runner.heartbeat('run-1')

    assert.ok(entry.stopRequested, 'the duration budget must still fire')
    assert.match(entry.stopRequested.error, /超过最大允许时长 30 分钟/)
  } finally {
    cleanup()
  }
})

test('an explicit resume renews the duration budget', () => {
  const { runner, store, entry, cleanup } = harness({ maxRunDurationMinutes: 30 })
  entry.handle.agent.followup = () => Promise.resolve()
  entry.handle.agent.whenIdle = () => new Promise(() => {})
  try {
    entry.budgetStartedAt = Date.now() - 60 * 60_000
    runner.continueRun('run-1', entry)
    assert.ok(Date.now() - entry.budgetStartedAt < 5_000, '「继续」 is a deliberate restart of the clock')
  } finally {
    cleanup()
  }
})

test('a resume that would immediately re-hit the budget is refused with a fix', () => {
  const { runner, store, cleanup } = harness({ maxTokensPerRun: 3_000_000 })
  try {
    const progress = { tokensIn: 2_000_000, tokensOut: 1_100_000 }
    assert.throws(
      () => runner.assertBudgetAllowsResume(progress),
      /达到单次预算 3000000.*提高「单次运行 token 预算」/s,
    )
    // Under the limit, or an unlimited budget, resumes normally.
    assert.doesNotThrow(() => runner.assertBudgetAllowsResume({ tokensIn: 10, tokensOut: 10 }))
    store.getSetting = () => 0
    assert.doesNotThrow(() => runner.assertBudgetAllowsResume(progress))
  } finally {
    cleanup()
  }
})

test('a completed run records how much of its scope it actually read', () => {
  // Gate off: this case is about the *recording*, not about the pause. The gate
  // itself is pinned by the tests below.
  const { runner, store, entry, cleanup } = harness({ coverageGateEnabled: false })
  try {
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js']
    entry.readFiles = new Set(['a.js', 'b.js'])
    entry.summary = '审完了'

    runner.finish('run-1', {})

    const run = store.getRun('run-1')
    assert.equal(run.status, 'completed')
    assert.equal(run.progress.coverageRead, 2)
    assert.equal(run.progress.coverageTotal, 4)
    assert.equal(run.progress.coveragePct, 50)
    assert.equal(run.progress.coverageLow, true)
    assert.deepEqual(run.progress.unreadFiles, ['c.js', 'd.js'])
    // The caveat must reach the summary too: the report renders the summary, and
    // an unqualified "完成" is exactly the reading this guards against.
    assert.match(run.summary, /覆盖率提示/)
    assert.match(run.progress.note, /覆盖率提示/)
  } finally {
    cleanup()
  }
})

test('the coverage gate holds a thin run as paused instead of completed', () => {
  const { runner, store, entry, cleanup } = harness()
  try {
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js']
    entry.readFiles = new Set(['a.js'])
    entry.summary = '审完了'

    runner.finish('run-1', {})

    const run = store.getRun('run-1')
    assert.equal(run.status, 'paused')
    assert.equal(run.finished_at, null, 'a paused run has no finish time')
    assert.equal(run.progress.stage, '覆盖不足')
    assert.match(run.progress.note, /覆盖不足/)
    assert.match(run.progress.note, /点击「继续」/)
    // The progress is kept so 「继续」 can pick up from here.
    assert.equal(store.getTask('task-1').status, 'paused')
    assert.ok(runner.paused.has('run-1'), 'the entry is kept for a resume')
    assert.equal(entry.coverageGateApplied, true)
    // A gate pause keeps the caveat in the summary too: the report renders the
    // summary, and "审完了" alone would read as a clean sweep.
    assert.match(run.summary, /覆盖率提示/)
  } finally {
    cleanup()
  }
})

test('the coverage gate fires at most once per run', () => {
  const { runner, store, entry, cleanup } = harness()
  try {
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js']
    entry.readFiles = new Set(['a.js'])
    runner.finish('run-1', {})
    assert.equal(store.getRun('run-1').status, 'paused')

    // The agent was asked once and still did not read them: its call stands, the
    // run must not be trapped in a pause loop.
    store.runs.set('run-1', { ...store.getRun('run-1'), status: 'running', finished_at: null })
    entry.finishing = false
    runner.active.set('run-1', entry)
    runner.finish('run-1', {})
    assert.equal(store.getRun('run-1').status, 'completed')
  } finally {
    cleanup()
  }
})

test('the coverage gate never pauses a scheduled task', () => {
  const { runner, store, entry, cleanup } = harness()
  try {
    store.tasks.set('task-1', {
      id: 'task-1',
      status: 'running',
      schedule_type: 'cron',
      schedule_cron: '0 2 * * *',
      enabled: true,
    })
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js']
    entry.readFiles = new Set(['a.js'])

    runner.finish('run-1', {})

    // Pausing a scheduled task would silently stop the whole schedule; the thin
    // report is flagged in the summary instead.
    assert.notEqual(store.getRun('run-1').status, 'paused')
    assert.match(store.getRun('run-1').summary, /覆盖率提示/)
  } finally {
    cleanup()
  }
})

test('a failed or cancelled run is never turned into a coverage pause', () => {
  const { runner, store, entry, cleanup } = harness()
  try {
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js']
    entry.readFiles = new Set()

    runner.finish('run-1', { cancelled: true })
    assert.equal(store.getRun('run-1').status, 'cancelled')

    store.runs.set('run-1', { ...store.getRun('run-1'), status: 'running' })
    entry.finishing = false
    entry.coverageGateApplied = false
    runner.active.set('run-1', entry)
    runner.finish('run-1', { error: '模型挂了' })
    assert.equal(store.getRun('run-1').status, 'failed')
  } finally {
    cleanup()
  }
})

test('a run that read most of its scope gets no coverage caveat', () => {
  const { runner, store, entry, cleanup } = harness()
  try {
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js', 'e.js']
    entry.readFiles = new Set(['a.js', 'b.js', 'c.js', 'd.js'])
    entry.summary = '审完了'

    runner.finish('run-1', {})

    const run = store.getRun('run-1')
    assert.equal(run.progress.coverageLow, false)
    assert.doesNotMatch(run.summary, /覆盖率提示/)
  } finally {
    cleanup()
  }
})

test('a cancelled run does not get a coverage caveat', () => {
  const { runner, store, entry, cleanup } = harness()
  try {
    entry.auditedList = ['a.js', 'b.js']
    entry.readFiles = new Set()
    entry.summary = ''

    runner.finish('run-1', { cancelled: true })

    const run = store.getRun('run-1')
    assert.equal(run.status, 'cancelled')
    assert.doesNotMatch(String(run.summary ?? ''), /覆盖率提示/)
  } finally {
    cleanup()
  }
})

test('the coverage gate fires before the review handover, not only at finish', () => {
  // The audit phase hands over to review without ever calling finish(), so a gate
  // that lived only in finish() would let a thin run sail into review and be
  // reported as complete. It has to be decided at the handover.
  const { runner, store, entry, cleanup } = harness()
  let reviews = 0
  runner.startReview = async () => { reviews += 1 }
  try {
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js']
    entry.readFiles = new Set(['a.js'])
    entry.summary = '审完了'

    return runner.maybeStartReview('run-1').then(() => {
      assert.equal(reviews, 0, 'a thin run must not reach the review pass')
      const run = store.getRun('run-1')
      assert.equal(run.status, 'paused')
      assert.equal(run.progress.stage, '覆盖不足')
      assert.match(run.progress.note, /覆盖不足，已保留进度并暂停/)
      // The audit session must stay alive so 「继续」 can ask it to read the rest.
      assert.equal(runner.paused.has('run-1'), true)
    })
  } finally {
    cleanup()
  }
})

test('a review phase keeps the coverage numbers the audit phase measured', () => {
  // The review session has no audited list of its own, so its finish() would
  // blank coverageRead/Total/Pct to null and the run record would lose the only
  // durable "how much was actually read" number.
  const { runner, store, entry, cleanup } = harness()
  try {
    entry.kind = 'review'
    entry.progress = {
      ...entry.progress,
      percent: 95,
      coveragePct: 50,
      coverageRead: 2,
      coverageTotal: 4,
      coverageLow: true,
      unreadFiles: ['c.js', 'd.js'],
    }

    runner.finish('run-1', {})

    const run = store.getRun('run-1')
    assert.equal(run.status, 'completed')
    assert.equal(run.progress.coverageRead, 2)
    assert.equal(run.progress.coverageTotal, 4)
    assert.equal(run.progress.coveragePct, 50)
    assert.deepEqual(run.progress.unreadFiles, ['c.js', 'd.js'])
  } finally {
    cleanup()
  }
})

test('the coverage gate can be switched off in the settings', () => {
  const { runner, store, entry, cleanup } = harness({ coverageGateEnabled: false })
  try {
    entry.auditedList = ['a.js', 'b.js', 'c.js', 'd.js']
    entry.readFiles = new Set(['a.js'])
    entry.summary = '审完了'

    runner.finish('run-1', {})

    // Off means "report it, do not hold the run": the run completes and the
    // caveat stays in the summary so a thin sweep is still visible.
    const run = store.getRun('run-1')
    assert.equal(run.status, 'completed')
    assert.match(run.summary, /覆盖率提示/)
    assert.equal(entry.coverageGateApplied, undefined)
  } finally {
    cleanup()
  }
})

test('chains are nominated even when the review pass is disabled', () => {
  // The report can still show the pairs as unverified candidates, and losing
  // them because nobody was going to re-check them would be strictly worse.
  const { runner, store, cleanup } = harness({ findingReviewEnabled: false })
  let reviews = 0
  runner.startReview = async () => { reviews += 1 }
  try {
    store.findings.push(
      {
        id: 'f1',
        task_id: 'task-1',
        run_id: 'run-1',
        title: '任意文件上传',
        severity: 'high',
        category: '文件上传与 XXE',
        file_path: 'src/a.js',
        line_start: 1,
      },
      {
        id: 'f2',
        task_id: 'task-1',
        run_id: 'run-1',
        title: '命令执行',
        severity: 'critical',
        category: '命令注入与代码执行',
        file_path: 'src/b.js',
        line_start: 2,
      },
    )

    return runner.maybeStartReview('run-1').then(() => {
      assert.equal(reviews, 0, 'the review session must not start when it is disabled')
      assert.equal(store.chains.length, 1, 'the chain is still nominated for the report')
      assert.equal(store.chains[0].kind, 'upload-to-rce')
      assert.deepEqual(store.chains[0].members, ['f1', 'f2'])
      assert.equal(store.getRun('run-1').status, 'completed')
    })
  } finally {
    cleanup()
  }
})

test('a broken chain nomination does not fail the review handover', () => {
  const { runner, store, cleanup } = harness()
  const logs = []
  runner.log = message => logs.push(message)
  let reviewArgs = null
  runner.startReview = async (runId, sourceEntry, findings, chains) => { reviewArgs = { findings, chains } }
  try {
    store.findings.push(
      {
        id: 'f1',
        task_id: 'task-1',
        run_id: 'run-1',
        title: '任意文件上传',
        severity: 'high',
        category: '文件上传与 XXE',
        file_path: 'src/a.js',
        line_start: 1,
      },
      {
        id: 'f2',
        task_id: 'task-1',
        run_id: 'run-1',
        title: '命令执行',
        severity: 'critical',
        category: '命令注入与代码执行',
        file_path: 'src/b.js',
        line_start: 2,
      },
    )
    store.addChain = () => { throw new Error('chains table is gone') }

    return runner.maybeStartReview('run-1').then(() => {
      assert.ok(reviewArgs, 'the review still starts')
      assert.deepEqual(reviewArgs.chains, [], 'the failed nomination degrades to no chains')
      assert.equal(logs.length, 1)
      assert.match(logs[0], /组合利用链生成失败/)
    })
  } finally {
    cleanup()
  }
})
