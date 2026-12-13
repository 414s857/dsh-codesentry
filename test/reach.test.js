import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import {
  analyseReachability,
  annotateSignals,
  classifySignal,
  detectEntryPoints,
  extractFunctions,
  formatAttackSurfaceSection,
  reachabilityStats,
} from '../src/reach.js'
import { scanRepositorySignals, formatSignalsSection } from '../src/scan.js'

/** Build a throwaway tree from a { relativePath: contents } map. */
function makeRepo(files) {
  const root = mkdtempSync(join(tmpdir(), 'audit-reach-'))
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

/** Analyse an in-memory tree without touching disk. */
function analyseFiles(files) {
  return analyseReachability('/virtual', Object.keys(files), { read: rel => files[rel] ?? null })
}

test('function bodies are delimited for brace and indent languages', () => {
  const js = extractFunctions('a.js', [
    'export function handler(req, res) {',
    '  const id = req.query.id',
    '  return run(id)',
    '}',
    '',
    'const helper = value => {',
    '  return value * 2',
    '}',
  ].join('\n'))
  const names = js.map(fn => fn.name).sort()
  assert.deepEqual(names, ['handler', 'helper'])
  const handler = js.find(fn => fn.name === 'handler')
  assert.equal(handler.startLine, 1)
  assert.equal(handler.endLine, 4)
  assert.equal(handler.readsInput, true)
  assert.ok(handler.calls.has('run'))

  const py = extractFunctions('b.py', [
    'def handler(request):',
    '    user = request.args.get("u")',
    '    return run(user)',
    '',
    'def helper():',
    '    return 1',
  ].join('\n'))
  assert.deepEqual(py.map(fn => fn.name).sort(), ['handler', 'helper'])
  const pyHandler = py.find(fn => fn.name === 'handler')
  assert.equal(pyHandler.readsInput, true)
  assert.equal(pyHandler.endLine, 3)
})

test('brace counting ignores braces inside strings and comments', () => {
  const functions = extractFunctions('c.js', [
    'function render(req) {',
    '  const tpl = `{"a": 1}`',
    '  // a stray } in a comment must not close the block',
    '  return tpl',
    '}',
  ].join('\n'))
  assert.equal(functions.length, 1)
  assert.equal(functions[0].endLine, 5)
})

test('entry points are recognised across frameworks', () => {
  const express = detectEntryPoints('app.js', [
    "app.get('/users/:id', auth, getUser)",
    "router.post('/login', (req, res) => {})",
  ].join('\n'))
  assert.equal(express.length, 2)
  assert.equal(express[0].route, '/users/:id')
  assert.equal(express[0].handler, 'getUser')
  assert.equal(express[1].handler, '')

  const flask = detectEntryPoints('views.py', [
    "@app.route('/item')",
    'def item():',
    '    return request.args',
  ].join('\n'))
  assert.equal(flask.length, 1)
  assert.equal(flask[0].route, '/item')
  assert.equal(flask[0].handler, '')

  const go = detectEntryPoints('main.go', 'r.GET("/ping", pingHandler)')
  assert.equal(go[0].handler, 'pingHandler')

  const django = detectEntryPoints('urls.py', "path('items/', views.list_items)")
  assert.equal(django[0].handler, 'list_items')

  const laravel = detectEntryPoints('routes.php', "Route::get('/x', [ItemController::class, 'show'])")
  assert.equal(laravel[0].route, '/x')
  assert.equal(laravel[0].handler, 'show')
})

test('a sink on a tainted path is classified tainted', () => {
  const files = {
    'app.js': [
      "const { getItem } = require('./service')",
      "app.get('/item', (req, res) => {",
      '  res.send(getItem(req.query.id))',
      '})',
    ].join('\n'),
    'service.js': [
      "const { db } = require('./db')",
      'export function getItem(id) {',
      '  return db.query(`SELECT * FROM t WHERE id = ${id}`)',
      '}',
    ].join('\n'),
  }
  const analysis = analyseFiles(files)
  const signal = { filePath: 'service.js', line: 3 }
  assert.equal(classifySignal(signal, analysis), 'tainted')
  const stats = reachabilityStats(analysis)
  assert.equal(stats.entries, 1)
  assert.ok(stats.tainted >= 1)
})

test('a sink reachable from an entry without request input is only reachable', () => {
  const files = {
    'app.js': [
      "const { health } = require('./health')",
      "app.get('/health', (req, res) => res.send(health()))",
    ].join('\n'),
    'health.js': [
      'export function health() {',
      '  return db.query("SELECT 1")',
      '}',
    ].join('\n'),
  }
  const analysis = analyseFiles(files)
  assert.equal(classifySignal({ filePath: 'health.js', line: 2 }, analysis), 'reachable')
})

test('a sink with no path from any entry point is isolated', () => {
  const files = {
    'app.js': "app.get('/x', handler)\nfunction handler() { return 1 }\n",
    'orphan.js': [
      'export function unusedBuilder(value) {',
      '  return db.query(`SELECT * FROM t WHERE a = ${value}`)',
      '}',
    ].join('\n'),
  }
  const analysis = analyseFiles(files)
  assert.equal(classifySignal({ filePath: 'orphan.js', line: 2 }, analysis), 'isolated')
  assert.ok(reachabilityStats(analysis).isolated >= 1)
})

test('taint propagates through several call hops', () => {
  const files = {
    'app.js': "app.get('/x', first)\nfunction first(req) { return second(req.query.a) }\n",
    'chain.js': [
      'export function second(value) {',
      '  return third(value)',
      '}',
      'export function third(value) {',
      '  return db.query(`SELECT * FROM t WHERE a = ${value}`)',
      '}',
    ].join('\n'),
  }
  const analysis = analyseFiles(files)
  assert.equal(classifySignal({ filePath: 'chain.js', line: 5 }, analysis), 'tainted')
})

test('a tainted path stops at the depth cap instead of walking forever', () => {
  // 12 hops: deeper than MAX_REACH_DEPTH (8), so the tail stays unreached.
  const files = { 'app.js': "app.get('/x', hop0)\n" }
  for (let index = 0; index < 12; index += 1) {
    files['app.js'] += `function hop${index}(v) { return hop${index + 1}(v) }\n`
  }
  files['app.js'] += 'function hop12(v) { return db.query(`SELECT ${v}`) }\n'
  const analysis = analyseFiles(files)
  assert.equal(classifySignal({ filePath: 'app.js', line: 14 }, analysis), 'isolated')
})

test('top-level code in an entry file counts as reachable', () => {
  const files = {
    'index.php': [
      '<?php',
      "$id = $_GET['id'];",
      "mysqli_query($conn, 'SELECT * FROM t WHERE id = ' . $id);",
    ].join('\n'),
  }
  const analysis = analyseFiles(files)
  assert.equal(classifySignal({ filePath: 'index.php', line: 3 }, analysis), 'reachable')
})

test('a missing analysis yields unknown rather than a false bucket', () => {
  assert.equal(classifySignal({ filePath: 'a.js', line: 1 }, null), 'unknown')
  const analysis = analyseFiles({ 'a.js': 'export const x = 1\n' })
  assert.equal(classifySignal({ filePath: 'a.js', line: 1 }, analysis), 'unknown')
  assert.equal(classifySignal({ filePath: 'missing.js', line: 9 }, analysis), 'unknown')
})

test('unreadable files are skipped instead of failing the analysis', () => {
  const analysis = analyseReachability('/virtual', ['ghost.js'], { read: () => { throw new Error('ENOENT') } })
  assert.equal(analysis.files, 0)
  assert.deepEqual(analysis.entries, [])
  assert.equal(reachabilityStats(analysis).functions, 0)
})

test('annotateSignals adds reach without mutating the input', () => {
  const files = {
    'app.js': "app.get('/x', handler)\nfunction handler(req) { return run(req.query.q) }\n",
  }
  const analysis = analyseFiles(files)
  const input = [{ ruleId: 'r', filePath: 'app.js', line: 2, severity: 'high' }]
  const output = annotateSignals(input, analysis)
  assert.equal(output[0].reach, 'tainted')
  assert.equal(input[0].reach, undefined)
  assert.deepEqual(annotateSignals(null, analysis), [])
  assert.deepEqual(annotateSignals(input, null), input)
})

test('the attack-surface section renders entries and refuses to overclaim', () => {
  const analysis = analyseFiles({
    'app.js': "app.get('/users/:id', getUser)\nfunction getUser(req) { return req.query.id }\n",
  })
  const section = formatAttackSurfaceSection(analysis)
  assert.match(section, /# 攻击面地图（静态推导）/)
  assert.match(section, /`\/users\/:id`/)
  assert.match(section, /app\.js:1/)
  assert.match(section, /不是类型\/作用域解析的结果/)
  assert.equal(formatAttackSurfaceSection(null), '')
  assert.equal(formatAttackSurfaceSection(analyseFiles({ 'x.js': 'export const a = 1\n' })), '')
})

test('scanRepositorySignals ranks tainted sinks above isolated ones', () => {
  const files = {
    'app.js': [
      "const { live } = require('./live')",
      "app.get('/live', (req, res) => res.send(live(req.query.id)))",
    ].join('\n'),
    'live.js': 'export function live(id) {\n  return db.query(`SELECT * FROM t WHERE id = ${id}`)\n}\n',
    'dead.js': 'export function dead(id) {\n  return db.query(`SELECT * FROM t WHERE id = ${id}`)\n}\n',
  }
  const root = makeRepo(files)
  try {
    const analysis = analyseReachability(root, Object.keys(files))
    const { signals } = scanRepositorySignals(root, Object.keys(files), { analysis })
    const live = signals.find(signal => signal.filePath === 'live.js')
    const dead = signals.find(signal => signal.filePath === 'dead.js')
    assert.equal(live.reach, 'tainted')
    assert.equal(dead.reach, 'isolated')
    assert.ok(signals.indexOf(live) < signals.indexOf(dead))
    const section = formatSignalsSection(signals)
    assert.match(section, /入口可达·路径取参/)
    assert.match(section, /无入口可达/)
    assert.match(section, /\| 可达性 \|/)
  } finally {
    cleanup(root)
  }
})

test('the signal table keeps its old shape when no analysis was run', () => {
  const section = formatSignalsSection([
    { ruleId: 'x', name: 'n', severity: 'high', filePath: 'a.js', line: 3, excerpt: 'e', hint: 'h', lowConfidence: false, nearInput: false },
  ])
  assert.doesNotMatch(section, /可达性/)
  assert.match(section, /\| 1 \| high \| a\.js:3 \|/)
})
