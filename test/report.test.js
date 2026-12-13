import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { AuditStore } from '../src/store.js'
import { buildTaskReport } from '../src/report.js'

/**
 * Combination chains in the report: a chain is only meaningful when its member
 * findings still exist, and a rejected chain is noise once someone has judged
 * it. These tests pin the filtering and the rendering of both formats.
 */

function freshStore() {
  const dir = mkdtempSync(join(tmpdir(), 'audit-report-'))
  const store = new AuditStore(dir)
  return { store, cleanup: () => { store.db.close(); rmSync(dir, { recursive: true, force: true }) } }
}

/** Task + run + two findings + one chain between them. */
function seed(store) {
  const task = store.createTask({ name: '报告任务', repo_path: process.cwd(), prompt_ids: [] })
  const run = store.createRun(task.id, 'manual')
  store.updateRun(run.id, { status: 'completed', summary: '完成' })
  const first = store.addFinding(task.id, {
    run_id: run.id,
    title: '任意文件上传',
    severity: 'high',
    category: '文件上传与 XXE',
    file_path: 'src/upload.js',
    line_start: 10,
    fingerprint: 'fp-upload',
  }).finding
  const second = store.addFinding(task.id, {
    run_id: run.id,
    title: '命令执行',
    severity: 'critical',
    category: '命令注入与代码执行',
    file_path: 'src/run.js',
    line_start: 20,
    fingerprint: 'fp-exec',
  }).finding
  const { chain } = store.addChain(task.id, {
    run_id: run.id,
    signature: `upload-to-rce|${first.id},${second.id}`,
    kind: 'upload-to-rce',
    title: '任意文件上传 → 命令执行',
    severity: 'critical',
    members: [first.id, second.id],
    rationale: '上传目录可执行',
    verify: '确认落地目录可访问',
  })
  return { task, run, first, second, chain }
}

test('a confirmed chain is rendered in the markdown report', () => {
  const { store, cleanup } = freshStore()
  try {
    const { task, chain, first } = seed(store)
    store.updateChain(chain.id, { status: 'confirmed', note: '确认成立' })

    const report = buildTaskReport(store, task.id, 'markdown')
    assert.match(report.content, /组合利用链/)
    assert.match(report.content, /任意文件上传 → 命令执行/)
    assert.match(report.content, /确认成立/)
    assert.match(report.content, /确认落地目录可访问/)
    assert.match(report.content, /上传目录可执行/)
    // The member is referenced by its report number, not by a raw id.
    assert.match(report.content, /VULN-00\d/)
    assert.ok(!report.content.includes(first.id), 'raw finding ids must not leak into the report')
  } finally {
    cleanup()
  }
})

test('a rejected chain is dropped from the report', () => {
  const { store, cleanup } = freshStore()
  try {
    const { task, chain } = seed(store)
    store.updateChain(chain.id, { status: 'rejected', note: '不成立' })

    const report = buildTaskReport(store, task.id, 'markdown')
    assert.doesNotMatch(report.content, /组合利用链/)
    assert.doesNotMatch(report.content, /任意文件上传 → 命令执行/)
  } finally {
    cleanup()
  }
})

test('a chain whose member finding is gone is dropped', () => {
  const { store, cleanup } = freshStore()
  try {
    const { task, chain, first } = seed(store)
    store.updateChain(chain.id, { status: 'confirmed' })
    store.db.prepare('DELETE FROM findings WHERE id = ?').run(first.id)

    const report = buildTaskReport(store, task.id, 'markdown')
    assert.doesNotMatch(report.content, /组合利用链/, 'a chain with one surviving member describes code that is no longer reported')
  } finally {
    cleanup()
  }
})

test('a needs-review chain stays in the report with its status label', () => {
  const { store, cleanup } = freshStore()
  try {
    const { task, chain } = seed(store)
    store.updateChain(chain.id, { status: 'needs-review' })

    const report = buildTaskReport(store, task.id, 'markdown')
    assert.match(report.content, /需人工确认/)
  } finally {
    cleanup()
  }
})

test('the html report renders a chain card', () => {
  const { store, cleanup } = freshStore()
  try {
    const { task, chain } = seed(store)
    store.updateChain(chain.id, { status: 'confirmed', note: '确认成立' })

    const report = buildTaskReport(store, task.id, 'html')
    assert.match(report.content, /id="chains"/)
    assert.match(report.content, /chain-card/)
    assert.match(report.content, /任意文件上传 → 命令执行/)
  } finally {
    cleanup()
  }
})

test('the json report exposes chains as structured data', () => {
  const { store, cleanup } = freshStore()
  try {
    const { task, chain } = seed(store)
    store.updateChain(chain.id, { status: 'confirmed' })

    const report = buildTaskReport(store, task.id, 'json')
    const parsed = JSON.parse(report.content)
    assert.equal(parsed.chains.length, 1)
    assert.equal(parsed.chains[0].kind, 'upload-to-rce')
    assert.equal(parsed.chains[0].status, 'confirmed')
    assert.equal(parsed.chains[0].members.length, 2)
    assert.equal(parsed.report.chains.length, 1, 'the summary block carries chains too')
  } finally {
    cleanup()
  }
})

test('a chain member outside the main body is named instead of numbered', () => {
  // A rejected member keeps its place in the chain (it is what the reviewer
  // judged), but it has no VULN number. Printing a bare "—" or linking to
  // "#vuln-—" would read as a broken report.
  const { store, cleanup } = freshStore()
  try {
    const { task, chain, first, second } = seed(store)
    store.updateChain(chain.id, { status: 'confirmed' })
    store.updateFinding(first.id, { review_status: 'confirmed' })
    store.updateFinding(second.id, { review_status: 'rejected' })

    const markdown = buildTaskReport(store, task.id, 'markdown').content
    const row = (markdown.match(/\| 涉及漏洞 \|.*/) ?? [''])[0]
    assert.match(row, /VULN-001/, 'the surviving member keeps its number')
    assert.match(row, /「命令执行」/, 'the rejected member is named, not dashed out')
    assert.doesNotMatch(row, /—（/, 'no bare dash stands in for a member')

    const html = buildTaskReport(store, task.id, 'html').content
    assert.doesNotMatch(html, /href="#vuln-—"/, 'a member without a number must not link to a dead anchor')
    assert.match(html, /命令执行 <code>src\/run\.js:20<\/code>/)
  } finally {
    cleanup()
  }
})

test('a report with no chains is unchanged', () => {
  const { store, cleanup } = freshStore()
  try {
    const task = store.createTask({ name: '空任务', repo_path: process.cwd(), prompt_ids: [] })
    const run = store.createRun(task.id, 'manual')
    store.updateRun(run.id, { status: 'completed' })

    const report = buildTaskReport(store, task.id, 'markdown')
    assert.doesNotMatch(report.content, /组合利用链/)
    const parsed = JSON.parse(buildTaskReport(store, task.id, 'json').content)
    assert.deepEqual(parsed.chains, [])
  } finally {
    cleanup()
  }
})
