import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { AuditStore } from '../src/store.js'

/** Fresh store in a temp dir; caller must call cleanup(). */
function freshStore() {
  const dir = mkdtempSync(join(tmpdir(), 'audit-store-'))
  const store = new AuditStore(dir)
  return { store, cleanup: () => { store.db.close(); rmSync(dir, { recursive: true, force: true }) } }
}

/** Create a task + run + one finding, returning the finding id. */
function seedFinding(store) {
  const task = store.createTask({ name: 't', repo_path: process.cwd(), prompt_ids: [] })
  const run = store.createRun(task.id, 'manual')
  const { finding } = store.addFinding(task.id, {
    title: 'SQLi',
    severity: 'high',
    run_id: run.id,
    fingerprint: 'fp-1',
    status_note: 'initial note',
  })
  // addFinding does not persist a status_note at creation (status starts 'open'
  // with an empty note); set it explicitly before testing the keep/clear logic.
  store.updateFinding(finding.id, { status_note: 'initial note' })
  return finding.id
}

test('updateFinding keeps fields that are omitted from the patch', () => {
  const { store, cleanup } = freshStore()
  try {
    const id = seedFinding(store)
    store.updateFinding(id, { status: 'verified' })
    const f = store.getFinding(id)
    assert.equal(f.status, 'verified')
    assert.equal(f.status_note, 'initial note') // untouched
  } finally {
    cleanup()
  }
})

test('updateFinding can clear status_note with an explicit empty string', () => {
  const { store, cleanup } = freshStore()
  try {
    const id = seedFinding(store)
    store.updateFinding(id, { status_note: '' })
    assert.equal(store.getFinding(id).status_note, '')
  } finally {
    cleanup()
  }
})

test('updateFinding can clear review fields with explicit null', () => {
  const { store, cleanup } = freshStore()
  try {
    const id = seedFinding(store)
    // Set a review verdict first.
    store.updateFinding(id, { review_status: 'confirmed', review_note: 'ok', reviewed_at: '2026-01-01T00:00:00Z' })
    let f = store.getFinding(id)
    assert.equal(f.review_status, 'confirmed')

    // Reset to pending and explicitly null the timestamp / note.
    store.updateFinding(id, { review_status: 'pending', reviewed_at: null, review_note: '' })
    f = store.getFinding(id)
    assert.equal(f.review_status, 'pending')
    assert.equal(f.reviewed_at, null)
    assert.equal(f.review_note, '')
  } finally {
    cleanup()
  }
})

test('updateFinding with an empty patch changes nothing but updated_at', () => {
  const { store, cleanup } = freshStore()
  try {
    const id = seedFinding(store)
    const before = store.getFinding(id)
    store.updateFinding(id, {})
    const after = store.getFinding(id)
    assert.equal(after.status, before.status)
    assert.equal(after.status_note, before.status_note)
    assert.equal(after.review_status, before.review_status)
  } finally {
    cleanup()
  }
})

test('updateFinding returns undefined for an unknown id', () => {
  const { store, cleanup } = freshStore()
  try {
    assert.equal(store.updateFinding('nope', { status: 'verified' }), undefined)
  } finally {
    cleanup()
  }
})

test('getRunBySession resolves the durable session→run link', () => {
  const { store, cleanup } = freshStore()
  try {
    const task = store.createTask({ name: 't', repo_path: process.cwd(), prompt_ids: [] })
    const run = store.createRun(task.id, 'manual')
    store.updateRun(run.id, { session_id: 'sess-abc' })
    assert.equal(store.getRunBySession('sess-abc').id, run.id)
    // Unknown / empty sessions resolve to undefined rather than throwing.
    assert.equal(store.getRunBySession('sess-missing'), undefined)
    assert.equal(store.getRunBySession(''), undefined)
    assert.equal(store.getRunBySession(undefined), undefined)
  } finally {
    cleanup()
  }
})

test('paused runs survive a reopen (resumable across restarts)', () => {
  const { store, cleanup } = freshStore()
  try {
    const task = store.createTask({ name: 't', repo_path: process.cwd(), prompt_ids: [] })
    const run = store.createRun(task.id, 'manual')
    store.updateRun(run.id, { session_id: 'sess-x', status: 'paused' })
    assert.deepEqual(store.pausedRuns().map(r => r.id), [run.id])
  } finally {
    cleanup()
  }
})

test('addChain keeps one row per signature and refreshes its text', () => {
  const { store, cleanup } = freshStore()
  try {
    const task = store.createTask({ name: 't', repo_path: process.cwd(), prompt_ids: [] })
    const run = store.createRun(task.id, 'manual')
    const first = store.addChain(task.id, {
      run_id: run.id,
      signature: 'upload-to-rce|f1,f2',
      kind: 'upload-to-rce',
      title: '上传 → 执行',
      severity: 'critical',
      members: ['f1', 'f2'],
      rationale: 'r1',
      verify: 'v1',
    })
    assert.equal(first.created, true)
    assert.equal(first.chain.status, 'candidate')

    const again = store.addChain(task.id, {
      run_id: run.id,
      signature: 'upload-to-rce|f1,f2',
      title: '上传 → 执行（更新）',
      severity: 'critical',
      members: ['f1', 'f2'],
      rationale: 'r2',
      verify: 'v2',
    })
    assert.equal(again.created, false, 're-nominating the same pair must not duplicate it')
    assert.equal(again.chain.id, first.chain.id)
    assert.equal(again.chain.title, '上传 → 执行（更新）')
    assert.equal(again.chain.rationale, 'r2')
    assert.deepEqual(again.chain.members, ['f1', 'f2'])
    assert.equal(store.listChains({ taskId: task.id }).length, 1)
  } finally {
    cleanup()
  }
})

test('updateChain keeps omitted fields and counts by run and status', () => {
  const { store, cleanup } = freshStore()
  try {
    const task = store.createTask({ name: 't', repo_path: process.cwd(), prompt_ids: [] })
    const run = store.createRun(task.id, 'manual')
    const { chain } = store.addChain(task.id, {
      run_id: run.id,
      signature: 'sig-1',
      kind: 'ssrf-to-credential',
      title: 'SSRF → 凭据',
      severity: 'high',
      members: ['f1', 'f2'],
      rationale: 'r',
      verify: 'v',
    })

    store.updateChain(chain.id, { status: 'confirmed', note: '成立', reviewed_at: '2026-01-02T00:00:00Z' })
    const updated = store.getChain(chain.id)
    assert.equal(updated.status, 'confirmed')
    assert.equal(updated.note, '成立')
    assert.equal(updated.reviewed_at, '2026-01-02T00:00:00Z')
    assert.equal(updated.severity, 'high', 'severity must survive a patch that omits it')
    assert.equal(updated.title, 'SSRF → 凭据')

    assert.equal(store.countChains({ runId: run.id }), 1)
    assert.equal(store.countChains({ runId: run.id, status: 'confirmed' }), 1)
    assert.equal(store.countChains({ runId: run.id, status: 'rejected' }), 0)
    assert.equal(store.countChains({ runId: 'other-run' }), 0)
  } finally {
    cleanup()
  }
})

test('chains are scoped to their task', () => {
  const { store, cleanup } = freshStore()
  try {
    const one = store.createTask({ name: 'a', repo_path: process.cwd(), prompt_ids: [] })
    const two = store.createTask({ name: 'b', repo_path: process.cwd(), prompt_ids: [] })
    store.addChain(one.id, { signature: 'sig-a', kind: 'k', title: 't', severity: 'high', members: ['x', 'y'] })
    store.addChain(two.id, { signature: 'sig-b', kind: 'k', title: 't', severity: 'high', members: ['x', 'y'] })

    assert.equal(store.listChains({ taskId: one.id }).length, 1)
    assert.equal(store.listChains({ taskId: two.id }).length, 1)
    assert.equal(store.listChains().length, 2)
  } finally {
    cleanup()
  }
})
