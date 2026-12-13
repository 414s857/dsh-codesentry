import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  CHAIN_STATUS_LABELS,
  CHAIN_STATUSES,
  chainNote,
  chainSignature,
  chainStats,
  detectChains,
  formatChainSection,
} from '../src/chain.js'

/**
 * Combination chains: two findings that each look medium on their own can
 * compose into a critical path. Detection only nominates pairs and states what
 * must be verified — it never claims exploitability, because that judgement
 * belongs to the review pass with the code in front of it.
 */

/** A finding shaped like the store's rows, with only the fields chains read. */
function finding(id, title, { category = '', cwe = '', file = 'src/app.js', severity = 'medium' } = {}) {
  return { id, title, category, cwe_id: cwe, file_path: file, severity }
}

test('an upload plus a code-execution sink is nominated as a chain', () => {
  const chains = detectChains([
    finding('f1', '任意文件上传导致可写入 Web 目录', { category: '文件上传与 XXE', severity: 'high' }),
    finding('f2', '模板注入导致命令执行', { category: '模板注入与表达式注入', severity: 'critical' }),
  ])
  assert.equal(chains.length, 1)
  assert.equal(chains[0].kind, 'upload-to-rce')
  assert.deepEqual([...chains[0].members].sort(), ['f1', 'f2'])
  assert.equal(chains[0].severity, 'critical', 'the chain takes the worse severity of its members')
  assert.ok(chains[0].verify, 'a candidate must say what has to be confirmed')
})

test('the chain severity is never downgraded below the pattern severity', () => {
  // Both members are low, but the pattern itself is critical: an SSRF that
  // reaches metadata is critical regardless of how the pair was filed.
  const chains = detectChains([
    finding('f1', 'SSRF 可请求任意 URL', { severity: 'low' }),
    finding('f2', '内网元数据接口可访问', { severity: 'low' }),
  ])
  assert.equal(chains.length, 1)
  assert.equal(chains[0].severity, 'critical')
})

test('a single finding cannot form a chain', () => {
  assert.deepEqual(detectChains([finding('f1', '任意文件上传')]), [])
  assert.deepEqual(detectChains([]), [])
  assert.deepEqual(detectChains(null), [])
})

test('findings without an id are ignored', () => {
  const chains = detectChains([
    { title: '任意文件上传', severity: 'high' },
    { title: '命令执行', severity: 'critical' },
  ])
  assert.deepEqual(chains, [], 'without ids a chain cannot be persisted or reviewed')
})

test('a pair is claimed by the most specific pattern only', () => {
  // "上传 → 命令执行" matches upload-to-rce; it must not also be reported by the
  // generic info-leak pattern or by same-file pairing.
  const chains = detectChains([
    finding('f1', '任意文件上传', { category: '文件上传与 XXE', file: 'src/upload.js' }),
    finding('f2', '命令执行', { category: '命令注入与代码执行', file: 'src/upload.js' }),
  ])
  assert.equal(chains.length, 1)
  assert.equal(chains[0].kind, 'upload-to-rce')
})

test('the capability side must match the title, not just the category', () => {
  // Both findings are filed under 「文件上传与 XXE」. Only the title decides the
  // left-hand side, so a category alone must not turn one into an XXE primitive.
  const chains = detectChains([
    finding('f1', '上传目录可写', { category: '文件上传与 XXE' }),
    finding('f2', 'SSRF 可访问内网', { category: '文件上传与 XXE' }),
  ])
  assert.equal(chains.filter(chain => chain.kind === 'xxe-to-ssrf').length, 0)
})

test('hardcoded credentials do not count as an information-leak source', () => {
  // 「硬编码凭据」 is its own high-severity defect; treating it as an info leak
  // would pair it with every other finding and bury the real chains.
  const chains = detectChains([
    finding('f1', '硬编码数据库凭据', { category: '硬编码凭据与敏感信息泄露' }),
    finding('f2', '认证中间件可绕过', { category: '认证与会话缺陷' }),
  ])
  assert.equal(chains.filter(chain => chain.kind === 'infoleak-to-exploit').length, 0)
})

test('two high findings in one file are paired as a same-file chain', () => {
  // Neither finding matches a capability/consequence pattern, so the only
  // relationship left is that they share a file (and therefore a precondition).
  const chains = detectChains([
    finding('f1', 'SQL 注入', { file: 'src/user.js', severity: 'high' }),
    finding('f2', '使用不安全的随机数生成令牌', { file: 'src/user.js', severity: 'high' }),
  ])
  const sameFile = chains.filter(chain => chain.kind === 'same-file')
  assert.equal(sameFile.length, 1)
  assert.match(sameFile[0].rationale, /src\/user\.js/)
})

test('a pair already explained by a pattern is not re-nominated as same-file', () => {
  // SQL 注入 + 越权 is claimed by sqli-to-auth-bypass; reporting it again as
  // "two findings in one file" would present one relationship twice.
  const chains = detectChains([
    finding('f1', 'SQL 注入', { file: 'src/user.js', severity: 'high' }),
    finding('f2', '越权访问用户对象', { file: 'src/user.js', severity: 'high' }),
  ])
  assert.equal(chains.filter(chain => chain.kind === 'same-file').length, 0)
  assert.equal(chains.filter(chain => chain.kind === 'sqli-to-auth-bypass').length, 1)
})

test('same-file pairing is skipped when the worst finding is medium or lower', () => {
  const chains = detectChains([
    finding('f1', '日志注入', { file: 'src/log.js', severity: 'medium' }),
    finding('f2', '缺少安全响应头', { file: 'src/log.js', severity: 'low' }),
  ])
  assert.equal(chains.filter(chain => chain.kind === 'same-file').length, 0)
})

test('chains are ordered most severe first', () => {
  const chains = detectChains([
    finding('f1', '开放重定向', { category: '开放重定向与 URL 信任', severity: 'medium' }),
    finding('f2', 'JWT 令牌可被窃取', { category: 'JWT 与会话令牌安全', severity: 'medium' }),
    finding('f3', '任意文件上传', { category: '文件上传与 XXE', severity: 'high' }),
    finding('f4', '命令执行', { category: '命令注入与代码执行', severity: 'critical' }),
  ])
  assert.ok(chains.length >= 2)
  const order = chains.map(chain => chain.severity)
  const rank = severity => ['critical', 'high', 'medium', 'low', 'info'].indexOf(severity)
  for (let index = 1; index < order.length; index += 1) {
    assert.ok(rank(order[index - 1]) <= rank(order[index]), `unexpected order: ${order.join(' > ')}`)
  }
})

test('the chain count is capped', () => {
  const findings = []
  for (let index = 0; index < 20; index += 1) {
    findings.push(finding(`u${index}`, `任意文件上传 ${index}`, { file: `src/u${index}.js`, severity: 'high' }))
    findings.push(finding(`r${index}`, `命令执行 ${index}`, { file: `src/r${index}.js`, severity: 'critical' }))
  }
  const chains = detectChains(findings, { maxChains: 5 })
  assert.equal(chains.length, 5)
})

test('chainSignature is stable regardless of member order', () => {
  assert.equal(chainSignature('upload-to-rce', ['b', 'a']), chainSignature('upload-to-rce', ['a', 'b']))
  assert.notEqual(chainSignature('upload-to-rce', ['a', 'b']), chainSignature('ssrf-to-credential', ['a', 'b']))
})

test('chainStats counts every status', () => {
  const stats = chainStats([
    { status: 'confirmed' },
    { status: 'confirmed' },
    { status: 'needs-review' },
    { status: 'rejected' },
    { status: 'candidate' },
  ])
  assert.deepEqual(stats, { total: 5, confirmed: 2, candidate: 1, 'needs-review': 1, rejected: 1 })
  assert.deepEqual(chainStats([]), { total: 0, confirmed: 0, candidate: 0, 'needs-review': 0, rejected: 0 })
})

test('every status has a label', () => {
  for (const status of CHAIN_STATUSES) {
    assert.ok(CHAIN_STATUS_LABELS[status], `missing label for ${status}`)
  }
})

test('the review section renders ids so the reviewer can answer with them', () => {
  const text = formatChainSection([
    {
      id: 'c1',
      title: '任意文件上传 → 命令执行',
      kind: 'upload-to-rce',
      members: ['f1', 'f2'],
      rationale: '上传目录可执行',
      verify: '确认落地目录可访问',
    },
  ])
  assert.match(text, /chain_id=c1/)
  assert.match(text, /id=f1/)
  assert.match(text, /id=f2/)
  assert.match(text, /候选/, 'the section must say these are candidates, not findings')
  assert.match(text, /code_audit_submit_review/)
})

test('the review section is empty when nothing was nominated', () => {
  assert.equal(formatChainSection([]), '')
  assert.equal(formatChainSection(null), '')
  assert.equal(formatChainSection([{ title: 'no id' }]), '', 'a chain without an id cannot be answered')
})

test('the completion note summarises chain outcomes', () => {
  assert.equal(chainNote([]), '')
  assert.match(chainNote([{ status: 'candidate' }]), /候选组合链 1 条/)
  assert.match(chainNote([{ status: 'confirmed' }, { status: 'rejected' }]), /确认 1 条/)
  assert.match(chainNote([{ status: 'confirmed' }, { status: 'rejected' }]), /否决 1 条/)
})
