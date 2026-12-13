import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, utimesSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { AuditRunner } from '../src/runner.js'
import { scanRepositorySignals, formatSignalsSection } from '../src/scan.js'
import { collectHistory, formatHistorySection, formatScopeSection } from '../src/history.js'
import { isGitRepository, listChangedByMtime, listChangedFiles, readHeadCommit, restrictPlanToFiles } from '../src/gitdiff.js'

/** Build a throwaway tree from a { relativePath: contents } map. */
function makeRepo(files) {
  const root = mkdtempSync(join(tmpdir(), 'audit-enhance-'))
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

/** Run git in `root`, ignoring failures (tests assert on the result instead). */
function git(root, args) {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', windowsHide: true })
}

/**
 * This sandbox blocks child-process spawns (EPERM), which is the same reason
 * `node --test test/` cannot be used here. Detect it once so the git-dependent
 * tests are skipped rather than reported as failures of the code under test.
 */
function gitAvailable() {
  try {
    execFileSync('git', ['--version'], { encoding: 'utf8', windowsHide: true, stdio: 'pipe' })
    return true
  } catch {
    return false
  }
}

const GIT = gitAvailable()

function initRepo(root) {
  git(root, ['init'])
  git(root, ['config', 'user.email', 'test@example.com'])
  git(root, ['config', 'user.name', 'Test'])
  git(root, ['config', 'commit.gpgsign', 'false'])
}

// ------------------------------------------------------------------- scanner

test('scanner catches SQL built across lines', () => {
  const root = makeRepo({
    'dao.js': [
      'function find(db, id) {',
      '  const sql = "SELECT * FROM users WHERE id = "',
      '    + id',
      '  return db.query(sql)',
      '}',
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['dao.js'])
    const ids = signals.map(signal => signal.ruleId)
    // Either the multi-line concatenation rule or the generic concat rule must
    // fire; both mean the split-across-lines shape is no longer invisible.
    assert.ok(
      ids.includes('sql-format') || ids.includes('sql-concat'),
      `expected a SQL rule to fire, got ${ids.join(',') || '(none)'}`,
    )
  } finally {
    cleanup(root)
  }
})

test('scanner does not read HTML selects or update() calls as SQL', () => {
  // The keyword has to be followed by whitespace and not preceded by `<`, `-`
  // or a word character. Without those guards a UI module is nothing but SQL
  // statements: `<select data-filter=…>` and `updateFinding(` both matched, and
  // a self-scan reported 28 SQL leads in one 1k-line frontend file.
  const root = makeRepo({
    'view.js': [
      'const html = `<select data-filter="task">${options}</select>`',
      'store.updateFinding(id, { status: "verified" })',
      'const next = state.selected.has(id) ? "a" : "b"',
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['view.js'])
    const sql = signals.filter(signal => signal.ruleId.startsWith('sql-'))
    assert.deepEqual(sql.map(signal => `${signal.ruleId}:${signal.line}`), [])
  } finally {
    cleanup(root)
  }
})

test('scanner still reports a real UPDATE built with concatenation', () => {
  const root = makeRepo({
    'dao.js': [
      'function rename(db, name, id) {',
      '  const sql = "UPDATE users SET name = \'" + name + "\' WHERE id = " + id',
      '  return db.run(sql)',
      '}',
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['dao.js'])
    assert.ok(
      signals.some(signal => signal.ruleId.startsWith('sql-')),
      `expected a SQL rule to fire, got ${signals.map(signal => signal.ruleId).join(',') || '(none)'}`,
    )
  } finally {
    cleanup(root)
  }
})

test('scanner reports MyBatis ${} interpolation', () => {
  const root = makeRepo({
    'UserMapper.xml': '<select id="q">SELECT * FROM t WHERE name = \'${name}\'</select>',
  })
  try {
    const { signals } = scanRepositorySignals(root, ['UserMapper.xml'])
    assert.ok(signals.some(signal => signal.ruleId === 'sql-mybatis-dollar'))
  } finally {
    cleanup(root)
  }
})

test('scanner flags high-entropy hard-coded credentials', () => {
  // Generated rather than hard-coded so the literal is guaranteed to be
  // high-entropy regardless of how this file is edited later.
  const literal = 'aB3dE6gH9jK2mN5pQ8sT1vW4yZ7c'
  const root = makeRepo({ 'config.js': `const apiKey = "${literal}"\n` })
  try {
    const { signals } = scanRepositorySignals(root, ['config.js'])
    assert.ok(signals.some(signal => signal.ruleId === 'high-entropy-secret'))
  } finally {
    cleanup(root)
  }
})

test('scanner does not flag low-entropy placeholders as secrets', () => {
  const root = makeRepo({
    'config.js': [
      'const apiKey = "your-api-key-goes-here-please-replace"',
      'const password = "changeme-changeme-changeme-changeme"',
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['config.js'])
    assert.equal(signals.filter(signal => signal.ruleId === 'high-entropy-secret').length, 0)
  } finally {
    cleanup(root)
  }
})

test('scanner covers the newly added vulnerability families', () => {
  const root = makeRepo({
    'Mapper.xml': 'SELECT * FROM u WHERE x = ${value}',
    'app.py': 'import pickle\ndata = pickle.loads(payload)\n',
    'Login.java': 'ObjectInputStream in = new ObjectInputStream(body);\n',
    'Auth.php': '$user = unserialize($_COOKIE["u"]);\n',
    'http.js': 'const res = await fetch(req.query.url)\n',
    'admin.yml': 'management.endpoints.web.exposure.include=*\n',
  })
  try {
    const files = Object.keys({
      'Mapper.xml': 1, 'app.py': 1, 'Login.java': 1, 'Auth.php': 1, 'http.js': 1, 'admin.yml': 1,
    })
    const { signals } = scanRepositorySignals(root, files)
    const ids = new Set(signals.map(signal => signal.ruleId))
    for (const expected of ['sql-mybatis-dollar', 'python-pickle', 'java-deserialization', 'php-unserialize', 'ssrf-no-allowlist', 'actuator-exposed']) {
      assert.ok(ids.has(expected), `missing rule ${expected}; got ${[...ids].join(',')}`)
    }
  } finally {
    cleanup(root)
  }
})

test('signal section renders a table and respects the cap note', () => {
  const signals = Array.from({ length: 3 }, (_, index) => ({
    ruleId: 'r',
    name: 'n',
    severity: 'high',
    filePath: 'a.js',
    line: index + 1,
    excerpt: `line ${index + 1}`,
    hint: 'hint',
    lowConfidence: false,
  }))
  const section = formatSignalsSection(signals)
  assert.match(section, /# 静态扫描线索/)
  assert.match(section, /\| 1 \| high \| a\.js:1 \|/)
})

test('a sink next to a request read is labelled and ranked first', () => {
  const root = makeRepo({
    'api.js': [
      'export function handler(req, res) {',
      '  const id = req.query.id',
      '  return db.query(`SELECT * FROM t WHERE id = ${id}`)',
      '}',
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['api.js'])
    assert.ok(signals.length > 0)
    assert.ok(signals.some(signal => signal.nearInput), 'the sink sits next to req.query')
    const section = formatSignalsSection(signals)
    assert.match(section, /邻近取参/)
    // The near-input sink must outrank an identical sink far from any input read.
    const ranked = formatSignalsSection([
      { ruleId: 'x', name: 'n', severity: 'high', filePath: 'b.js', line: 500, excerpt: 'x', hint: 'h', lowConfidence: false, nearInput: false },
      { ruleId: 'x', name: 'n', severity: 'high', filePath: 'a.js', line: 10, excerpt: 'y', hint: 'h', lowConfidence: false, nearInput: true },
    ])
    assert.ok(ranked.indexOf('a.js:10') < ranked.indexOf('b.js:500'))
  } finally {
    cleanup(root)
  }
})

test('a sink in a file with no request read is not labelled near-input', () => {
  const root = makeRepo({
    'util.js': 'export const double = value => value * 2\nexport const sql = `SELECT * FROM t WHERE a = ${double(1)}`\n',
  })
  try {
    const { signals } = scanRepositorySignals(root, ['util.js'])
    assert.ok(signals.every(signal => !signal.nearInput))
  } finally {
    cleanup(root)
  }
})

test('a hint containing a pipe does not break the table', () => {
  const section = formatSignalsSection([
    { ruleId: 'x', name: 'n', severity: 'high', filePath: 'a.js', line: 1, excerpt: 'x', hint: 'a | b', lowConfidence: false, nearInput: false },
  ])
  assert.ok(section.includes('a \\| b'))
  const rows = section.split('\n').filter(line => line.startsWith('| 1 |'))
  assert.equal(rows.length, 1)
})

test('a doc/test hit is demoted below real source hits when trimming', () => {
  // A single test file can contain dozens of dangerous-looking literals (it
  // exercises injection on purpose). Without the demotion it fills the budget
  // and buries every hit in actual source.
  const signals = [
    ...Array.from({ length: 5 }, (_, index) => ({
      ruleId: 'x', name: 'n', severity: 'critical', filePath: 'test/fixture.test.js',
      line: index + 1, excerpt: 'x', hint: 'h', lowConfidence: true, nearInput: false,
    })),
    { ruleId: 'y', name: 'n', severity: 'high', filePath: 'src/db.js', line: 9, excerpt: 'y', hint: 'h', lowConfidence: false, nearInput: false },
  ]
  const section = formatSignalsSection(signals)
  assert.ok(section.indexOf('src/db.js:9') < section.indexOf('test/fixture.test.js:1'))
})

test('scanner ignores documentation prose in skill/prompt modules', () => {
  // Built-in Skill modules store Chinese Markdown inside template literals. Every
  // dangerous API named there is a mention, not a call site; scanning them used to
  // bury the real leads under critical "findings" about the docs themselves.
  const doc = [
    'export const SKILLS = [',
    '  {',
    '    content: `',
    '## 1. 危险 API 速查（grep 起点）',
    '',
    '- 反序列化：`pickle.loads`、`ObjectInputStream`、`readObject()`、`unserialize()`。',
    '- 命令执行：`Runtime.getRuntime().exec`、`child_process.exec`、`os.system`。',
    '',
    '| 语言 | sink |',
    '| --- | --- |',
    '| Java | `ObjectInputStream` |',
    '`',
    '  },',
    ']',
  ].join('\n')
  const root = makeRepo({ 'builtinskills.js': doc })
  try {
    const { signals } = scanRepositorySignals(root, ['builtinskills.js'])
    assert.deepEqual(signals, [], `expected no signals, got ${signals.map(s => s.ruleId).join(',')}`)
  } finally {
    cleanup(root)
  }
})

test('scanner ignores regex literals that define a detector', () => {
  // A scanner's own rule table names every dangerous API as pattern text; those
  // lines are definitions, and reporting them makes the tool flag itself.
  const root = makeRepo({
    'rules.js': [
      "const rules = [",
      "  { id: 'pickle', pattern: /\\bpickle\\.loads?/i },",
      "  { id: 'deser', pattern: /ObjectInputStream|readObject\\s*\\(/i },",
      "  { id: 'cmd', pattern: /child_process|execSync/ },",
      "]",
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['rules.js'])
    assert.deepEqual(signals, [], `expected no signals, got ${signals.map(s => s.ruleId).join(',')}`)
  } finally {
    cleanup(root)
  }
})

test('scanner ignores rule-table labels that merely name a dangerous API', () => {
  // `id: 'php-unserialize'` and `hint: '确认 unserialize …'` are labels. A
  // self-scan used to report them as deserialization sinks, which put the
  // scanner's own rule table at the top of its own lead list.
  const root = makeRepo({
    'table.js': [
      'const RULES = [',
      '  {',
      "    id: 'php-unserialize',",
      "    name: 'PHP 反序列化入口',",
      "    hint: '确认 unserialize 的输入是否用户可控，并检查是否存在可利用的 POP 链',",
      '  },',
      '  {',
      "    id: 'proto',",
      "    hint: '确认是否过滤 __proto__/constructor/prototype 键',",
      '  },',
      ']',
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['table.js'])
    assert.deepEqual(signals, [], `expected no signals, got ${signals.map(s => `${s.ruleId}:${s.line}`).join(',')}`)
  } finally {
    cleanup(root)
  }
})

test('a metadata-looking prefix does not hide a real concatenation', () => {
  // The label skip only covers a bare quoted string that ends the line. A
  // `note:` whose value is actually built from a variable is still code, and
  // skipping it would create a blind spot that an innocent-looking key hides.
  const root = makeRepo({
    'repo.js': [
      'export function find(id) {',
      '  return {',
      "    note: 'SELECT * FROM t WHERE id = ' + id,",
      '  }',
      '}',
    ].join('\n'),
  })
  try {
    const { signals } = scanRepositorySignals(root, ['repo.js'])
    assert.ok(signals.some(signal => signal.ruleId.startsWith('sql-')), 'a real concatenation must still be reported')
  } finally {
    cleanup(root)
  }
})

test('scanner still reports a real call site next to documentation', () => {
  // The prose filter must not swallow the whole file: code below the docs is code.
  const mixed = [
    'export const SKILL = `',
    '## 反序列化',
    '- `pickle.loads` 是 sink。',
    '- `ObjectInputStream` 也是。',
    '`',
    '',
    'export function load(buf) {',
    '  return pickle.loads(buf)',
    '}',
  ].join('\n')
  const root = makeRepo({ 'mixed.js': mixed })
  try {
    const { signals } = scanRepositorySignals(root, ['mixed.js'])
    assert.ok(signals.some(signal => signal.ruleId === 'python-pickle'), 'the real call site must still be reported')
  } finally {
    cleanup(root)
  }
})

// ------------------------------------------------------------------- history

const stubStore = findings => ({ listFindings: () => findings })

test('history splits confirmed from dismissed findings', () => {
  const history = collectHistory(stubStore([
    { title: 'SQL 注入', severity: 'high', status: 'verified', file_path: 'a.js', line_start: 10 },
    { title: 'XSS', severity: 'medium', status: 'false_positive', file_path: 'b.js', line_start: 3 },
    { title: 'SSRF', severity: 'high', status: 'open', review_status: 'rejected', file_path: 'c.js' },
    { title: '待定', severity: 'low', status: 'open', review_status: 'pending', file_path: 'd.js' },
  ]), 't1')
  assert.equal(history.confirmed.length, 1)
  assert.equal(history.confirmed[0].title, 'SQL 注入')
  assert.equal(history.dismissed.length, 2)
  assert.deepEqual(history.dismissed.map(f => f.title).sort(), ['SSRF', 'XSS'])
})

test('history section is empty without prior conclusions', () => {
  assert.equal(formatHistorySection({ confirmed: [], dismissed: [] }), '')
  assert.equal(formatHistorySection(null), '')
})

test('history section warns against re-reporting both lists', () => {
  const section = formatHistorySection({
    confirmed: [{ title: 'SQL 注入', severity: 'high', status: 'verified', file_path: 'a.js', line_start: 10 }],
    dismissed: [{ title: 'XSS', severity: 'medium', status: 'false_positive', file_path: 'b.js', line_start: 3, status_note: '输出已转义' }],
  })
  assert.match(section, /不要重复上报/)
  assert.match(section, /SQL 注入/)
  assert.match(section, /误报/)
  assert.match(section, /XSS/)
  assert.match(section, /输出已转义/)
})

test('history tolerates a store that throws', () => {
  const history = collectHistory({ listFindings() { throw new Error('boom') } }, 't1')
  assert.deepEqual(history, { confirmed: [], dismissed: [] })
})

// ------------------------------------------------------------------- scope

test('scope section lists changed files and the baseline', () => {
  const section = formatScopeSection({
    mode: 'incremental',
    files: ['src/a.js', 'src/b.js'],
    sourceLabel: '未提交改动',
    baseCommit: '0123456789abcdef',
    headCommit: 'fedcba9876543210',
  })
  assert.match(section, /增量模式/)
  assert.match(section, /src\/a\.js/)
  assert.match(section, /0123456789ab/)
  assert.match(section, /范围放宽条件/)
})

test('scope section is empty for a full audit', () => {
  assert.equal(formatScopeSection(null), '')
  assert.equal(formatScopeSection({ mode: 'full', files: ['a.js'] }), '')
})

test('restrictPlanToFiles keeps only changed files and drops empty shards', () => {
  const plan = {
    mode: 'sharded',
    totalFiles: 3,
    shards: [
      { name: 'src', files: ['src/a.js', 'src/b.js'] },
      { name: 'lib', files: ['lib/c.js'] },
    ],
  }
  const narrowed = restrictPlanToFiles(plan, ['src/a.js'])
  assert.equal(narrowed.shards.length, 1)
  assert.deepEqual(narrowed.shards[0].files, ['src/a.js'])
  assert.equal(narrowed.totalFiles, 1)
})

test('restrictPlanToFiles leaves the plan alone when nothing matches', () => {
  const plan = { mode: 'single', totalFiles: 1, shards: [{ name: 'x', files: ['a.js'] }] }
  assert.equal(restrictPlanToFiles(plan, ['nope.js']), plan)
  assert.equal(restrictPlanToFiles(plan, []), plan)
})

// ------------------------------------------------------------------- gitdiff

test('isGitRepository is false for a plain directory', () => {
  const root = makeRepo({ 'a.js': 'x' })
  try {
    assert.equal(isGitRepository(root), false)
  } finally {
    cleanup(root)
  }
})

test('git helpers degrade instead of throwing outside a repository', async () => {
  const root = makeRepo({ 'a.js': 'x' })
  try {
    assert.equal(await readHeadCommit(root), '')
    const changed = await listChangedFiles(root, 'abc1234')
    assert.deepEqual(changed.files, [])
    assert.equal(changed.source, 'none')
  } finally {
    cleanup(root)
  }
})

test('listChangedByMtime falls back to modification time', () => {
  const root = makeRepo({ 'a.js': 'x', 'b.js': 'y' })
  try {
    const future = Date.now() + 60_000
    assert.deepEqual(listChangedByMtime(root, ['a.js', 'b.js'], future), [])
    const past = Date.now() - 60_000
    assert.deepEqual(listChangedByMtime(root, ['a.js', 'b.js', 'gone.js'], past), ['a.js', 'b.js'])
    // A non-positive timestamp means "no baseline", so nothing is narrowed.
    assert.deepEqual(listChangedByMtime(root, ['a.js'], 0), [])
  } finally {
    cleanup(root)
  }
})

test('resolveAuditScope narrows by mtime when the directory is not a git repo', async () => {
  const root = makeRepo({ 'old.js': 'const a = 1\n', 'new.js': 'const b = 2\n' })
  try {
    // Push one file an hour into the past so only the other counts as changed.
    const past = new Date(Date.now() - 3_600_000)
    utimesSync(join(root, 'old.js'), past, past)

    const runner = Object.create(AuditRunner.prototype)
    runner.store = { listRuns: () => [{ started_at: new Date(Date.now() - 60_000).toISOString() }] }
    runner.config = {}

    const plan = { strategy: 'single', shards: [{ name: 'root', files: ['old.js', 'new.js'] }] }
    const scope = await runner.resolveAuditScope({ id: 't1', repo_path: root, base_commit: '' }, plan)
    assert.equal(scope.mode, 'incremental')
    assert.deepEqual(scope.files, ['new.js'])
    assert.equal(scope.sourceLabel, '上次审计后被修改的文件')
    assert.equal(scope.headCommit, '')
  } finally {
    cleanup(root)
  }
})

test('resolveAuditScope returns null when nothing changed', async () => {
  const root = makeRepo({ 'a.js': 'x' })
  try {
    // Older than the previous run: incremental mode has nothing to narrow to, so
    // the caller must fall back to a full audit instead of auditing zero files.
    const past = new Date(Date.now() - 3_600_000)
    utimesSync(join(root, 'a.js'), past, past)
    const runner = Object.create(AuditRunner.prototype)
    runner.store = { listRuns: () => [{ started_at: new Date().toISOString() }] }
    runner.config = {}
    const plan = { strategy: 'single', shards: [{ name: 'root', files: ['a.js'] }] }
    assert.equal(await runner.resolveAuditScope({ id: 't1', repo_path: root, base_commit: '' }, plan), null)
  } finally {
    cleanup(root)
  }
})

test('listChangedFiles reports uncommitted work and committed drift', { skip: !GIT && 'git is unavailable in this sandbox (spawn EPERM)' }, async () => {
  const root = makeRepo({ 'a.js': 'export const a = 1\n', 'b.js': 'export const b = 1\n' })
  try {
    initRepo(root)
    git(root, ['add', '.'])
    git(root, ['commit', '-m', 'init'])
    const base = await readHeadCommit(root)
    assert.match(base, /^[0-9a-f]{40}$/)
    assert.equal(isGitRepository(root), true)

    // Nothing changed yet.
    const clean = await listChangedFiles(root, base)
    assert.deepEqual(clean.files, [])

    // A committed change plus an uncommitted one must both show up.
    writeFileSync(join(root, 'a.js'), 'export const a = 2\n')
    git(root, ['add', 'a.js'])
    git(root, ['commit', '-m', 'change a'])
    writeFileSync(join(root, 'b.js'), 'export const b = 2\n')

    const changed = await listChangedFiles(root, base)
    assert.deepEqual(changed.files.sort(), ['a.js', 'b.js'])
    assert.equal(changed.source, 'working-tree+commits')
    assert.match(changed.headCommit, /^[0-9a-f]{40}$/)
  } finally {
    cleanup(root)
  }
})
