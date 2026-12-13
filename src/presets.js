/**
 * Prompt selection presets.
 *
 * 42 single-class prompts are too many to audit well in one pass. The audit
 * prompt tells the agent to work through the enabled types in order, so every
 * extra type dilutes attention and spends budget on classes the repository may
 * not be able to exhibit at all. These presets give three honest starting
 * points; the operator can still tick anything by hand afterwards.
 *
 * Presets are matched by prompt NAME (the builtin seed name), never by id:
 * ids are per-install rows and prompts are user-editable, so a name lookup is
 * the only stable reference. A name that no longer exists is skipped instead of
 * breaking the selection.
 */

/**
 * Classes that a static, read-only audit cannot decide: they need a live
 * deployment, a runtime configuration dump, or traffic capture. Keeping them out
 * of the "full" preset is deliberate — they cost budget and can only ever
 * produce speculation, while the operator can still enable them by hand.
 */
export const RUNTIME_ONLY_PROMPTS = [
  '开放端口与服务指纹暴露',
  '文件与目录权限、命令执行上下文',
  '数据完整性与不安全传输',
]

/** Highest-yield classes: every one of them is decidable from source alone. */
const QUICK = [
  'SQL 注入',
  '命令注入与代码执行',
  '路径穿越与任意文件读写',
  '不安全的反序列化',
  '访问控制与越权（IDOR / 批量赋值）',
  '认证与会话缺陷',
  '服务端请求伪造 SSRF',
  '跨站脚本 XSS',
  '硬编码凭据与敏感信息泄露',
  '文件上传与 XXE',
  '模板注入与表达式注入',
  '依赖与供应链风险',
]

/** Quick plus the classes that matter once the obvious sinks are clean. */
const STANDARD = [
  ...QUICK,
  '跨站请求伪造 CSRF',
  'JWT 与会话令牌安全',
  '加密与随机数缺陷',
  '文件包含与动态加载',
  '原型链污染 Prototype Pollution',
  'NoSQL / LDAP / 其他注入',
  '开放重定向与 URL 信任',
  '批量赋值与参数篡改',
  '多租户隔离与数据边界',
  '竞态与业务逻辑',
  '业务逻辑与流程绕过',
  '日志、异常与信息泄露',
]

export const PROMPT_PRESETS = [
  {
    id: 'quick',
    name: '快审（12 类）',
    description: '只查能直接从源码判定、且一旦命中就最严重的高危类。适合先摸一遍底。',
    names: QUICK,
  },
  {
    id: 'standard',
    name: '标准（24 类）',
    description: '快审的高危类 + 越权/令牌/加密/包含/污染等常见家族。日常审计的默认档。',
    names: STANDARD,
  },
  {
    id: 'full',
    name: '全量（除 3 类运行时项）',
    description: '启用全部可在源码层判定的类型；需要运行环境才能判断的 3 类不自动勾选，可手动加。',
    all: true,
  },
]

/** Presets as plain data for the dashboard, name lists included so the task
 *  form can apply a preset without a round trip. */
export function presetSummaries(prompts = []) {
  return PROMPT_PRESETS.map(preset => ({
    id: preset.id,
    name: preset.name,
    description: preset.description,
    names: resolvePresetNames(preset, prompts),
    count: resolvePresetNames(preset, prompts).length,
  }))
}

/** Prompt names a preset selects, filtered to the ones that actually exist. */
export function resolvePresetNames(preset, prompts = []) {
  const enabled = (prompts ?? []).filter(prompt => prompt && prompt.enabled !== false)
  if (!preset) return []
  if (preset.all) {
    const skip = new Set(RUNTIME_ONLY_PROMPTS)
    return enabled.map(prompt => prompt.name).filter(name => !skip.has(name))
  }
  const available = new Set(enabled.map(prompt => prompt.name))
  return preset.names.filter(name => available.has(name))
}

/** Prompt ids a preset selects — what the task form actually stores. */
export function resolvePresetIds(preset, prompts = []) {
  const names = new Set(resolvePresetNames(preset, prompts))
  return (prompts ?? []).filter(prompt => prompt && prompt.enabled !== false && names.has(prompt.name)).map(prompt => prompt.id)
}

export function getPreset(id) {
  return PROMPT_PRESETS.find(preset => preset.id === id) ?? null
}

/**
 * Which preset (if any) a selection matches exactly, so the form can show the
 * active tier instead of pretending nothing is selected.
 */
export function presetForSelection(selectedNames = [], prompts = []) {
  const selected = new Set(selectedNames)
  for (const preset of PROMPT_PRESETS) {
    const names = resolvePresetNames(preset, prompts)
    if (names.length === 0 || names.length !== selected.size) continue
    if (names.every(name => selected.has(name))) return preset.id
  }
  return ''
}
