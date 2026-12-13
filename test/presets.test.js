import { test } from 'node:test'
import assert from 'node:assert/strict'

import { BUILTIN_PROMPTS } from '../src/prompts.js'
import {
  PROMPT_PRESETS,
  RUNTIME_ONLY_PROMPTS,
  getPreset,
  presetForSelection,
  presetSummaries,
  resolvePresetIds,
  resolvePresetNames,
} from '../src/presets.js'
import { coverageSummary } from '../src/runner.js'
import { buildAuditPrompt } from '../src/runner.js'
import { createTask, updateTask } from '../src/service.js'

/** The builtin prompts as the store would return them, with fake ids. */
function builtinRows() {
  return BUILTIN_PROMPTS.map((prompt, index) => ({
    ...prompt,
    id: `p${index}`,
    enabled: true,
  }))
}

test('every preset name exists in the builtin prompt set', () => {
  const names = new Set(BUILTIN_PROMPTS.map(prompt => prompt.name))
  for (const preset of PROMPT_PRESETS) {
    if (preset.all) continue
    const missing = preset.names.filter(name => !names.has(name))
    assert.deepEqual(missing, [], `${preset.id} references unknown prompts: ${missing.join(', ')}`)
  }
})

test('the quick tier is a strict subset of the standard tier', () => {
  const quick = new Set(resolvePresetNames(getPreset('quick'), builtinRows()))
  const standard = new Set(resolvePresetNames(getPreset('standard'), builtinRows()))
  for (const name of quick) assert.ok(standard.has(name), `standard is missing ${name}`)
  assert.ok(standard.size > quick.size)
})

test('the full tier excludes the runtime-only classes', () => {
  const rows = builtinRows()
  const full = new Set(resolvePresetNames(getPreset('full'), rows))
  for (const name of RUNTIME_ONLY_PROMPTS) assert.ok(!full.has(name), `full should skip ${name}`)
  assert.equal(full.size, rows.length - RUNTIME_ONLY_PROMPTS.length)
})

test('preset names resolve to ids that exist', () => {
  const rows = builtinRows()
  for (const preset of PROMPT_PRESETS) {
    const ids = resolvePresetIds(preset, rows)
    assert.ok(ids.length > 0, `${preset.id} resolved no ids`)
    for (const id of ids) assert.ok(rows.some(row => row.id === id), `unknown id ${id}`)
  }
})

test('a disabled prompt drops out of a preset instead of breaking it', () => {
  const rows = builtinRows()
  const target = 'SQL 注入'
  const patched = rows.map(row => (row.name === target ? { ...row, enabled: false } : row))
  const names = resolvePresetNames(getPreset('quick'), patched)
  assert.ok(!names.includes(target))
  assert.equal(names.length, resolvePresetNames(getPreset('quick'), rows).length - 1)
})

test('a renamed prompt drops out of a preset instead of throwing', () => {
  const rows = builtinRows().map(row => (row.name === 'SQL 注入' ? { ...row, name: 'SQL 注入（自定义）' } : row))
  const names = resolvePresetNames(getPreset('quick'), rows)
  assert.ok(!names.includes('SQL 注入'))
})

test('presetSummaries reports a count per tier', () => {
  const summaries = presetSummaries(builtinRows())
  assert.equal(summaries.length, PROMPT_PRESETS.length)
  for (const summary of summaries) {
    assert.ok(summary.count > 0, `${summary.id} has no count`)
    assert.equal(summary.count, summary.names.length)
  }
})

test('presetForSelection recognises an exact tier and nothing else', () => {
  const rows = builtinRows()
  const quickNames = resolvePresetNames(getPreset('quick'), rows)
  assert.equal(presetForSelection(quickNames, rows), 'quick')
  assert.equal(presetForSelection(quickNames.slice(1), rows), '')
  assert.equal(presetForSelection([], rows), '')
})

test('an unknown preset id resolves to null rather than throwing', () => {
  assert.equal(getPreset('nope'), null)
  assert.equal(getPreset(undefined), null)
})

test('coverageSummary reports the read share of the audit scope', () => {
  const entry = {
    auditedList: ['a.js', 'b.js', 'c.js', 'd.js'],
    readFiles: new Set(['a.js', 'b.js']),
  }
  const coverage = coverageSummary(entry)
  assert.equal(coverage.total, 4)
  assert.equal(coverage.read, 2)
  assert.equal(coverage.pct, 50)
  assert.equal(coverage.low, true)
  assert.equal(coverage.unreadCount, 2)
  assert.deepEqual(coverage.unreadSample, ['c.js', 'd.js'])
})

test('coverageSummary is not "low" once most of the scope was read', () => {
  const entry = {
    auditedList: ['a.js', 'b.js', 'c.js', 'd.js', 'e.js'],
    readFiles: new Set(['a.js', 'b.js', 'c.js', 'd.js']),
  }
  const coverage = coverageSummary(entry)
  assert.equal(coverage.pct, 80)
  assert.equal(coverage.low, false)
})

test('coverageSummary ignores reads outside the audit scope', () => {
  const entry = {
    auditedList: ['a.js', 'b.js'],
    readFiles: new Set(['a.js', 'elsewhere/other.js']),
  }
  const coverage = coverageSummary(entry)
  assert.equal(coverage.total, 2)
  assert.equal(coverage.read, 1)
  assert.equal(coverage.pct, 50)
})

test('coverageSummary normalises windows separators before comparing', () => {
  const entry = {
    auditedList: ['src\\a.js', 'src/b.js'],
    readFiles: new Set(['src/a.js']),
  }
  const coverage = coverageSummary(entry)
  assert.equal(coverage.total, 2)
  assert.equal(coverage.read, 1)
})

test('coverageSummary returns null when there is nothing to divide', () => {
  assert.equal(coverageSummary({ auditedList: [], readFiles: new Set() }), null)
  assert.equal(coverageSummary({ auditedList: ['a.js'] }), null)
  assert.equal(coverageSummary({}), null)
  assert.equal(coverageSummary(null), null)
})

test('the audit prompt renders a concrete split scaffold when modules exist', () => {
  const prompt = buildAuditPrompt(
    { name: 'demo', repo_path: 'C:/demo', description: '' },
    [{ name: 'SQL 注入', category: '注入', default_severity: 'critical', content: '看 SQL' }],
    null,
    null,
    {
      totalFiles: 300,
      truncated: false,
      modules: [['src', 200], ['web', 100]],
      rootFiles: [],
      entryFiles: [],
      stacks: ['Node.js (npm)'],
    },
  )
  assert.ok(prompt.includes('任务拆分脚手架'))
  assert.ok(prompt.includes('src/ —— 200 个文件'))
  assert.ok(prompt.includes('web/ —— 100 个文件'))
  assert.ok(prompt.includes('只读约束'))
  assert.ok(prompt.includes('SQL 注入'))
})

test('the audit prompt omits the scaffold when there is no repo summary', () => {
  const prompt = buildAuditPrompt(
    { name: 'demo', repo_path: 'C:/demo', description: '' },
    [{ name: 'SQL 注入', category: '注入', default_severity: 'critical', content: '看 SQL' }],
    null,
    null,
    null,
  )
  assert.ok(!prompt.includes('任务拆分脚手架'))
  assert.ok(prompt.includes('# 任务拆分（可选，自行决定）'))
})

// ------------------------------------------------------- task form integration

/** Store stub just wide enough for validateTaskFields + createTask. */
function taskStore() {
  const rows = builtinRows()
  const byId = new Map(rows.map(row => [row.id, row]))
  const tasks = new Map()
  return {
    rows,
    tasks,
    listPrompts: () => [...byId.values()],
    getPrompt: id => byId.get(id),
    getSkill: () => undefined,
    getTask: id => tasks.get(id),
    createTask: input => {
      const task = { id: `t${tasks.size + 1}`, ...input }
      tasks.set(task.id, task)
      return task
    },
    updateTask: (id, patch) => {
      const task = { ...tasks.get(id), ...patch }
      tasks.set(id, task)
      return task
    },
  }
}

test('a task created from a preset stores exactly that tier', () => {
  const store = taskStore()
  const task = createTask(store, { name: 'demo', repo_path: process.cwd(), prompt_preset: 'quick' })
  const expected = resolvePresetIds(getPreset('quick'), store.listPrompts())
  assert.deepEqual(task.prompt_ids, expected)
  assert.equal(task.prompt_ids.length, 12)
})

test('an explicit prompt_ids list wins over the default preset', () => {
  const store = taskStore()
  const task = createTask(store, { name: 'demo', repo_path: process.cwd(), prompt_ids: ['p0', 'p4'] })
  assert.deepEqual(task.prompt_ids, ['p0', 'p4'])
})

test('an unknown preset is rejected instead of silently selecting everything', () => {
  const store = taskStore()
  assert.throws(
    () => createTask(store, { name: 'demo', repo_path: process.cwd(), prompt_preset: 'bogus' }),
    /未知的提示词预设/,
  )
})

test('the full preset skips the runtime-only classes in a created task', () => {
  const store = taskStore()
  const task = createTask(store, { name: 'demo', repo_path: process.cwd(), prompt_preset: 'full' })
  const names = task.prompt_ids.map(id => store.getPrompt(id).name)
  for (const name of RUNTIME_ONLY_PROMPTS) assert.ok(!names.includes(name), `${name} must not be auto-selected`)
})

test('a preset overrides the stored prompt_ids on update', () => {
  const store = taskStore()
  const task = createTask(store, { name: 'demo', repo_path: process.cwd(), prompt_ids: ['p0'] })
  const updated = updateTask(store, task.id, { prompt_preset: 'quick' })
  assert.equal(updated.prompt_ids.length, 12)
})
