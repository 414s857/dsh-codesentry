import { SEVERITIES, clip } from './util.js'

/**
 * Combination (chained) exploitation analysis.
 *
 * A single finding is judged on its own reachability. Two findings that each
 * look "medium, needs a precondition" can combine into a critical path — an
 * arbitrary file upload plus a directory that the server executes, or an SSRF
 * plus a metadata endpoint that hands out credentials. Nothing in the pipeline
 * looked at pairs, so those paths were reported as two unrelated medium issues.
 *
 * The detection here is deterministic and deliberately conservative: it only
 * *nominates* pairs that are structurally related and states what must be
 * verified. It never asserts a chain is exploitable — that judgement is left to
 * the review pass, which can confirm or reject each candidate with the code in
 * front of it.
 */

/** Lifecycle of a nominated chain. */
export const CHAIN_STATUSES = ['candidate', 'confirmed', 'needs-review', 'rejected']

/** Human labels for the report and console. */
export const CHAIN_STATUS_LABELS = {
  candidate: '候选（未经复核）',
  confirmed: '确认成立',
  'needs-review': '需人工确认',
  rejected: '不成立',
}

const MAX_CHAINS = 12
const MAX_MEMBERS = 4
const MAX_TITLE = 160
const MAX_RATIONALE = 600
const MAX_VERIFY = 400

/**
 * Patterns pair a "capability" finding with a "consequence" finding. Both sides
 * match on the finding's own title/category/CWE text — the only signals the
 * store holds — so every pattern is written to be broad enough to catch the
 * family and specific enough that a random pair does not match.
 */
const PATTERNS = [
  {
    kind: 'upload-to-rce',
    title: '任意文件上传 → 代码执行',
    severity: 'critical',
    from: /upload|文件上传|multipart|unrestricted.?file|任意文件写/i,
    to: /命令执行|代码执行|\brce\b|deserial|反序列化|模板注入|表达式注入|\beval\b|文件包含|include|require|webshell|任意文件读/i,
    rationale: '上传本身只说明「能落一个文件」；若落地目录在 Web 根下、或上传的文件能被 include/require 执行，这条链就是直接的服务器权限。',
    verify: '确认上传文件的落地目录是否可被 HTTP 直接访问、后缀与内容校验能否绕过、以及落地文件是否会被 include/require/模板引擎加载执行。',
  },
  {
    kind: 'ssrf-to-credential',
    title: 'SSRF → 内网服务 / 云凭据泄露',
    severity: 'critical',
    from: /\bssrf\b|服务端请求伪造|server.?side request/i,
    to: /凭据|凭证|credential|secret|token|元数据|metadata|169\.254|内网|信息泄露|信息泄漏|敏感信息/i,
    rationale: 'SSRF 单独看常常只是「能发请求」；一旦能打到云元数据服务或内网管理接口，就能换到长期凭据，影响面从「一个请求」变成「整个账号」。',
    verify: '确认请求目标是否可由用户控制到内网地址/元数据地址，以及返回内容是否会回显或被后续逻辑使用。',
  },
  {
    kind: 'sqli-to-auth-bypass',
    title: 'SQL 注入 → 认证 / 鉴权绕过',
    severity: 'critical',
    from: /sql\s*注入|sql.?injection|sql-?concat|sql-?format/i,
    to: /认证|鉴权|登录|会话|越权|权限|auth|session|bypass/i,
    rationale: '注入点若落在登录查询或权限判定查询上，就不是「读数据」而是「任意账号登录」，定级与修复优先级都不同。',
    verify: '确认注入点所在查询是否参与身份或权限判定（登录、token 校验、角色查询），以及注入能否改变结果集。',
  },
  {
    kind: 'xss-to-csrf',
    title: '存储型 XSS → 越权操作',
    severity: 'high',
    from: /\bxss\b|跨站脚本|cross.?site scripting/i,
    to: /csrf|跨站请求伪造|敏感操作|批量赋值|越权|权限提升/i,
    rationale: 'XSS 能替受害者发同源请求；与缺失 CSRF 防护或高危操作叠加时，等于「以受害者身份执行操作」。',
    verify: '确认 XSS 是否可存储、是否能触达其他用户，以及被劫持的会话能否调用敏感接口。',
  },
  {
    kind: 'traversal-to-secret',
    title: '路径穿越 / 任意文件读 → 凭据泄露',
    severity: 'critical',
    from: /路径穿越|目录穿越|path.?traversal|任意文件读|文件读取|local.?file/i,
    to: /凭据|凭证|credential|secret|硬编码|配置|\.env|私钥|密钥|信息泄露/i,
    rationale: '任意文件读本身可能只被当作「读源码」；配上仓库里存在的凭据/私钥文件，就直接变成凭据窃取。',
    verify: '确认可读路径是否越出预期目录、进程权限能否读到凭据文件（.env / 私钥 / 配置），以及内容是否会回显。',
  },
  {
    kind: 'idor-to-data-boundary',
    title: '越权（IDOR）→ 跨租户数据访问',
    severity: 'critical',
    from: /idor|越权|访问控制|authorization|批量赋值|mass.?assignment|参数篡改/i,
    to: /多租户|租户|tenant|数据边界|敏感数据|个人信息|隐私|数据泄露/i,
    rationale: '单条越权的影响取决于它保护的是什么数据；若该对象跨租户共享或承载个人信息，影响面直接升到最高档。',
    verify: '确认对象标识是否完全由请求方控制、服务端是否校验归属，以及越权后可访问的数据是否跨租户或含个人信息。',
  },
  {
    kind: 'redirect-to-token',
    title: '开放重定向 → 令牌 / 凭据窃取',
    severity: 'high',
    from: /开放重定向|open.?redirect|url\s*信任|跳转/i,
    to: /token|jwt|oauth|会话|session|凭据|credential|单点登录|\bsso\b/i,
    rationale: '开放重定向单独看是「跳到任意站」；若跳转目标携带 token 或位于 OAuth 回调链上，就能把令牌送到攻击者域名。',
    verify: '确认重定向目标是否可完全由用户控制，以及跳转链路中是否有 token / code / 凭据被拼进 URL。',
  },
  {
    kind: 'deserialization-to-rce',
    title: '不安全反序列化 → 远程代码执行',
    severity: 'critical',
    from: /反序列化|deserial|unserialize|pickle|readObject|yaml\.load/i,
    to: /命令执行|代码执行|\brce\b|gadget|模板注入|表达式注入|任意文件写|文件包含/i,
    rationale: '反序列化点若同时存在可用 gadget 或可写文件，就从「可能崩溃」变成「确定执行代码」。',
    verify: '确认反序列化的输入是否外部可控、classpath/依赖里是否存在可用 gadget 链、以及是否有二次执行落点。',
  },
  {
    kind: 'proto-to-rce',
    title: '原型链污染 → 代码执行 / 鉴权绕过',
    severity: 'critical',
    from: /原型链污染|prototype.?pollution|__proto__/i,
    to: /命令执行|代码执行|\brce\b|模板注入|表达式注入|鉴权|权限|bypass|spawn|child_process/i,
    rationale: '污染本身只是改了一个对象属性；当污染键被下游的 spawn 参数、模板上下文或权限判定读取时，才变成执行或绕过。',
    verify: '确认污染键是否会被下游的危险 sink 或鉴权逻辑读取，以及污染是否跨请求持续存在。',
  },
  {
    kind: 'infoleak-to-exploit',
    title: '信息泄露 / 调试端点 → 攻击面放大',
    severity: 'high',
    from: /信息泄露|信息泄漏|调试|debug|actuator|堆栈|异常|日志|目录暴露|备份/i,
    // 「硬编码凭据」本身是一种独立的高危缺陷，把它当信息泄露的源头会和所有
    // 其他发现配成对，反而把真正的「调试端点放大攻击面」淹掉。
    exclude: /凭据|凭证|credential|secret|硬编码|密码|密钥/i,
    to: /认证|鉴权|注入|反序列化|上传|ssrf|越权|凭据|内部|内网/i,
    rationale: '泄露的堆栈、内部地址或调试端点通常不直接可利用，但它把「盲打」变成「有地图的攻击」，常是其它链的入口。',
    verify: '确认泄露内容是否包含内部路径、依赖版本、密钥片段或可直接调用的管理端点。',
  },
  {
    kind: 'csrf-to-privilege',
    title: 'CSRF → 权限提升 / 数据篡改',
    severity: 'high',
    from: /csrf|跨站请求伪造/i,
    to: /权限|角色|管理员|admin|批量赋值|密码|邮箱|绑定|提现|转账|数据篡改/i,
    rationale: 'CSRF 的危害取决于被伪造的接口能做什么；命中「改密码 / 改邮箱 / 提权 / 转账」时等同于账号接管。',
    verify: '确认目标接口是否缺少 CSRF 防护、是否接受跨站表单提交，以及被伪造后能达成的实际效果。',
  },
  {
    kind: 'xxe-to-ssrf',
    title: 'XXE → 文件读取 / SSRF',
    severity: 'high',
    from: /\bxxe\b|xml\s*外部实体|xml.?external.?entity/i,
    to: /文件读取|任意文件读|ssrf|服务端请求伪造|内网|元数据|信息泄露/i,
    rationale: 'XXE 常常被当作「解析器配置问题」；开启外部实体后它同时是文件读取和 SSRF 原语。',
    verify: '确认 XML 解析器是否解析外部实体、是否允许 file:// 与 http:// 协议，以及解析结果是否回显。',
  },
]

const severityRank = severity => {
  const index = SEVERITIES.indexOf(severity)
  return index === -1 ? SEVERITIES.length : index
}

/** The worse (more severe) of two severities. */
function worseSeverity(left, right) {
  return severityRank(left) <= severityRank(right) ? left : right
}

/** Everything a pattern can match on, lowercased into one haystack. */
function haystack(finding) {
  return `${finding?.title ?? ''} ${finding?.category ?? ''} ${finding?.cwe_id ?? ''}`.toLowerCase()
}

/**
 * The "capability" side of a pair is matched against the title only.
 *
 * Categories are broad buckets — a finding filed under 「文件上传与 XXE」 must
 * not count as an XXE primitive, or every upload would pair with every SSRF.
 * The title states what the finding actually is, so that is what decides the
 * left-hand side. The consequence side may use the category, because there a
 * false positive only costs one review question.
 */
function sourceHaystack(finding) {
  return `${finding?.title ?? ''} ${finding?.cwe_id ?? ''}`.toLowerCase()
}

/** Stable identity for a chain, so re-running the same audit cannot duplicate it. */
export function chainSignature(kind, memberIds) {
  return `${kind}|${[...memberIds].map(String).sort().join(',')}`
}

/**
 * Nominate combination chains among one run's findings.
 *
 * Returns `{ kind, title, severity, members, rationale, verify, signature }`
 * entries ordered most severe first. It never claims exploitability: `verify`
 * states what the reviewer must confirm before the chain means anything.
 */
export function detectChains(findings, { maxChains = MAX_CHAINS } = {}) {
  const list = Array.isArray(findings) ? findings.filter(finding => finding && finding.id) : []
  if (list.length < 2) return []
  const byId = new Map(list.map(finding => [finding.id, finding]))
  const seen = new Set()
  const claimedPairs = new Set()
  const chains = []

  const add = (kind, title, severity, members, rationale, verify) => {
    const ids = [...new Set(members.map(finding => finding.id))].slice(0, MAX_MEMBERS)
    if (ids.length < 2) return false
    const signature = chainSignature(kind, ids)
    if (seen.has(signature)) return false
    seen.add(signature)
    const worst = ids.reduce((acc, id) => worseSeverity(acc, byId.get(id)?.severity ?? 'info'), 'info')
    chains.push({
      kind,
      title: clip(title, MAX_TITLE),
      severity: worseSeverity(severity, worst),
      members: ids,
      rationale: clip(rationale, MAX_RATIONALE),
      verify: clip(verify, MAX_VERIFY),
      signature,
    })
    return true
  }

  for (const pattern of PATTERNS) {
    const sources = list.filter(finding => {
      if (!pattern.from.test(sourceHaystack(finding))) return false
      return !(pattern.exclude && pattern.exclude.test(sourceHaystack(finding)))
    })
    if (sources.length === 0) continue
    const targets = list.filter(finding => pattern.to.test(haystack(finding)))
    if (targets.length === 0) continue
    // A pair may only feed one pattern: the first (most specific) pattern that
    // matches claims it, so a generic "info leak + anything" pattern cannot
    // re-report pairs that a sharper pattern already explained.
    for (const source of sources) {
      for (const target of targets) {
        if (source.id === target.id) continue
        const pairKey = [source.id, target.id].sort().join('|')
        if (claimedPairs.has(pairKey)) continue
        if (add(
          pattern.kind,
          `${source.title} → ${target.title}`,
          pattern.severity,
          [source, target],
          pattern.rationale,
          pattern.verify,
        )) claimedPairs.add(pairKey)
      }
    }
  }

  // Same-file pairing: two defects in one file routinely share a precondition
  // (same unvalidated input, same missing middleware). Only nominate when the
  // worse of the pair is high or critical — otherwise every file with two low
  // findings would produce a chain.
  const byFile = new Map()
  for (const finding of list) {
    const path = String(finding.file_path ?? '').trim()
    if (!path) continue
    if (!byFile.has(path)) byFile.set(path, [])
    byFile.get(path).push(finding)
  }
  for (const [path, group] of byFile) {
    if (group.length < 2) continue
    const sorted = [...group].sort((left, right) => severityRank(left.severity) - severityRank(right.severity))
    const head = sorted[0]
    if (severityRank(head.severity) > 1) continue
    for (const other of sorted.slice(1)) {
      // A pair that a pattern already explained is not re-nominated here: the
      // same two findings would otherwise show up as two chains, and the report
      // would present one relationship twice under different names.
      const pairKey = [head.id, other.id].sort().join('|')
      if (claimedPairs.has(pairKey)) continue
      if (add(
        'same-file',
        `${head.title} → ${other.title}`,
        head.severity,
        [head, other],
        `两条缺陷位于同一文件 \`${path}\`，通常共享同一个输入入口或同一处缺失的校验，叠加后可能放大影响。`,
        '确认两条缺陷是否真的共享同一触发入口，以及前一条能否为后一条创造可利用条件。',
      )) claimedPairs.add(pairKey)
    }
  }

  chains.sort((left, right) => {
    const bySeverity = severityRank(left.severity) - severityRank(right.severity)
    if (bySeverity !== 0) return bySeverity
    return left.title.localeCompare(right.title)
  })
  return chains.slice(0, maxChains)
}

/** Counts per status, for the console and the report header. */
export function chainStats(chains) {
  const stats = { total: 0, confirmed: 0, candidate: 0, 'needs-review': 0, rejected: 0 }
  for (const chain of Array.isArray(chains) ? chains : []) {
    stats.total += 1
    if (chain?.status in stats) stats[chain.status] += 1
  }
  return stats
}

/**
 * Render the chain section for the review prompt. Each entry carries the
 * member ids so the reviewer can answer with the same identifiers.
 */
export function formatChainSection(chains) {
  const list = Array.isArray(chains) ? chains.filter(chain => chain && chain.id) : []
  if (list.length === 0) return ''
  const lines = []
  lines.push('# 候选组合利用链（需要你判断成立与否）')
  lines.push('')
  lines.push('下面这些条目不是新发现，而是把本次运行里已有的发现两两配对后得到的**候选**组合。')
  lines.push('单独看每条发现可能只是「中危、需要前置条件」；如果它们能串起来，影响面会明显不同。请逐条判断，不要默认成立，也不要因为「单条不严重」就直接否决。')
  lines.push('')
  for (const chain of list) {
    lines.push(`## chain_id=${chain.id}｜${chain.title}`)
    lines.push(`- 组合类型：${chain.kind}`)
    lines.push(`- 涉及发现：${chain.members.map(id => `id=${id}`).join('、')}`)
    lines.push(`- 为什么可能是链：${chain.rationale}`)
    lines.push(`- 必须确认：${chain.verify}`)
    lines.push('')
  }
  lines.push('判断时请打开相关代码，确认前一条缺陷是否真的为后一条创造了条件；把结论放进 `code_audit_submit_review` 的 `chains` 参数。')
  lines.push('')
  return lines.join('\n')
}

/** One-line summary used in progress notes and the completion message. */
export function chainNote(chains) {
  const stats = chainStats(chains)
  if (stats.total === 0) return ''
  const parts = [`候选组合链 ${stats.total} 条`]
  if (stats.confirmed > 0) parts.push(`确认 ${stats.confirmed} 条`)
  if (stats['needs-review'] > 0) parts.push(`待人工 ${stats['needs-review']} 条`)
  if (stats.rejected > 0) parts.push(`否决 ${stats.rejected} 条`)
  return `（${parts.join('，')}）`
}
