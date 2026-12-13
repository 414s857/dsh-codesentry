import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { AuditStore } from '../src/store.js'
import { createApiHandler } from '../src/api.js'

/**
 * The finding detail endpoint also answers "which combination chains is this
 * finding part of". The console renders that section, so a chain of bare ids
 * would show up as meaningless text — the members must arrive resolved.
 */

function freshHandler() {
  const dir = mkdtempSync(join(tmpdir(), 'audit-api-'))
  const store = new AuditStore(dir)
  const handler = createApiHandler({
    store,
    runner: { limit: () => 1 },
    scheduler: null,
    dataDir: dir,
    listModels: async () => [],
  })
  return { store, handler, cleanup: () => { store.db.close(); rmSync(dir, { recursive: true, force: true }) } }
}

/** Minimal response double: records what the handler sent. */
function fakeRes() {
  const res = {
    statusCode: null,
    body: '',
    writeHead(code) { res.statusCode = code },
    end(chunk) { if (chunk) res.body += chunk },
  }
  return res
}

async function get(handler, path) {
  const res = fakeRes()
  await handler({ method: 'GET', url: `http://127.0.0.1/dsh-codesentry${path}`, headers: {} }, res)
  return { status: res.statusCode, json: res.body ? JSON.parse(res.body) : null }
}

function seed(store) {
  const task = store.createTask({ name: '任务', repo_path: process.cwd(), prompt_ids: [] })
  const run = store.createRun(task.id, 'manual')
  const first = store.addFinding(task.id, {
    run_id: run.id,
    title: '任意文件上传',
    severity: 'high',
    category: '文件上传',
    file_path: 'src/upload.js',
    line_start: 10,
    fingerprint: 'fp-a',
  }).finding
  const second = store.addFinding(task.id, {
    run_id: run.id,
    title: '命令执行',
    severity: 'critical',
    category: '命令注入',
    file_path: 'src/run.js',
    line_start: 20,
    fingerprint: 'fp-b',
  }).finding
  const { chain } = store.addChain(task.id, {
    run_id: run.id,
    signature: 'upload-to-rce|a,b',
    kind: 'upload-to-rce',
    title: '上传 → 执行',
    severity: 'critical',
    members: [first.id, second.id],
    rationale: '落地目录可执行',
    verify: '确认目录可访问',
  })
  return { task, run, first, second, chain }
}

test('the finding detail lists its chains with members resolved to titles', async () => {
  const { store, handler, cleanup } = freshHandler()
  try {
    const { first, second, chain } = seed(store)
    store.updateChain(chain.id, { status: 'confirmed', note: '成立' })

    const { status, json } = await get(handler, `/api/findings/${first.id}`)
    assert.equal(status, 200)
    assert.equal(json.finding.id, first.id)
    assert.equal(json.chains.length, 1)

    const [entry] = json.chains
    assert.equal(entry.title, '上传 → 执行')
    assert.equal(entry.status, 'confirmed')
    assert.equal(entry.note, '成立')
    // Both members carry a readable title; the one being viewed is marked so the
    // UI can render "with <other>" without string matching.
    const titles = entry.members.map(member => member.title).sort()
    assert.deepEqual(titles, ['任意文件上传', '命令执行'].sort())
    assert.equal(entry.members.find(member => member.id === first.id).self, true)
    assert.equal(entry.members.find(member => member.id === second.id).self, false)
    assert.equal(entry.members.find(member => member.id === second.id).line_start, 20)
  } finally {
    cleanup()
  }
})

test('rejected chains are not shown on a finding', async () => {
  const { store, handler, cleanup } = freshHandler()
  try {
    const { first, chain } = seed(store)
    store.updateChain(chain.id, { status: 'rejected' })

    const { json } = await get(handler, `/api/findings/${first.id}`)
    assert.deepEqual(json.chains, [])
  } finally {
    cleanup()
  }
})

test('a deleted chain member is still listed but marked as gone', async () => {
  const { store, handler, cleanup } = freshHandler()
  try {
    const { first, second, chain } = seed(store)
    store.updateChain(chain.id, { status: 'confirmed' })
    store.db.prepare('DELETE FROM findings WHERE id = ?').run(second.id)

    const { json } = await get(handler, `/api/findings/${first.id}`)
    const gone = json.chains[0].members.find(member => member.id === second.id)
    assert.equal(gone.title, '（已删除）')
    assert.equal(gone.self, false)
  } finally {
    cleanup()
  }
})

test('a finding in no chain gets an empty list, not an error', async () => {
  const { store, handler, cleanup } = freshHandler()
  try {
    const task = store.createTask({ name: '任务', repo_path: process.cwd(), prompt_ids: [] })
    const run = store.createRun(task.id, 'manual')
    const lone = store.addFinding(task.id, {
      run_id: run.id,
      title: '孤立发现',
      severity: 'low',
      category: '其他',
      file_path: 'src/x.js',
      line_start: 1,
      fingerprint: 'fp-lone',
    }).finding

    const { status, json } = await get(handler, `/api/findings/${lone.id}`)
    assert.equal(status, 200)
    assert.deepEqual(json.chains, [])
  } finally {
    cleanup()
  }
})

test('a chain only appears for findings in the same task', async () => {
  const { store, handler, cleanup } = freshHandler()
  try {
    const { first } = seed(store)
    const otherTask = store.createTask({ name: '另一个', repo_path: process.cwd(), prompt_ids: [] })
    const otherRun = store.createRun(otherTask.id, 'manual')
    const foreign = store.addFinding(otherTask.id, {
      run_id: otherRun.id,
      title: '外部发现',
      severity: 'high',
      category: '其他',
      file_path: 'src/y.js',
      line_start: 3,
      fingerprint: 'fp-foreign',
    }).finding

    const { json } = await get(handler, `/api/findings/${foreign.id}`)
    assert.deepEqual(json.chains, [], 'a chain from another task must not leak across tasks')
    // Sanity: the first finding does have one, so the empty result above is not
    // an artifact of the endpoint never returning chains.
    const own = await get(handler, `/api/findings/${first.id}`)
    assert.equal(own.json.chains.length, 1)
  } finally {
    cleanup()
  }
})
