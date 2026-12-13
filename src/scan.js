import { readFileSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { annotateSignals } from './reach.js'

/**
 * Lightweight static-analysis pre-pass (problem #2): regex-based security
 * signals fed into the audit prompts as *leads*, not conclusions. The goal is
 * recall — grep catches what a model skimming a file list misses; precision
 * stays the audit agent's job, and every signal says so explicitly.
 *
 * Pure functions only: no walking (the shard plan already lists files), no
 * AST, no dependencies. Files are capped by sharding's MAX_FILE_BYTES, so
 * scanning is cheap; per-signal hit caps keep a noisy rule from flooding a
 * prompt.
 */

/** Individual signals embedded in one prompt are capped per rule and overall. */
const MAX_HITS_PER_RULE = 10
const MAX_TOTAL_SIGNALS = 120
/** Max characters of the matched line shown as excerpt. */
const EXCERPT_MAX = 160
/**
 * How many source lines a `spanning` rule sees at once. Multi-line string
 * concatenation (`"SELECT ..." +` on one line, the variable on the next) is the
 * most common injection shape in Java/C# and is invisible to a line-at-a-time
 * matcher.
 */
const SPAN_LINES = 3

/**
 * Shannon entropy of a literal, used by the high-entropy secret rule. A random
 * 32-char API key sits around 4.5–5.0 bits/char; an English identifier or a
 * repeated placeholder stays well under 3.8.
 */
function entropy(value) {
  if (!value) return 0
  const counts = new Map()
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1)
  let bits = 0
  for (const count of counts.values()) {
    const p = count / value.length
    bits -= p * Math.log2(p)
  }
  return bits
}

/**
 * Detect a hard-coded high-entropy literal assigned to a credential-looking
 * name. Regex-only secret rules miss generated keys entirely; entropy catches
 * them while the identifier requirement keeps false positives down.
 */
function matchHighEntropySecret(line) {
  const assignment = /(?:api[_-]?key|secret|token|passwd|password|credential|private[_-]?key|access[_-]?key|auth[_-]?key)\w*\s*[:=]\s*['"`]([^'"`]{20,120})['"`]/i.exec(line)
  if (!assignment) return null
  const literal = assignment[1]
  // Placeholders are long but low-entropy; skip them explicitly.
  if (/(?:example|sample|placeholder|dummy|changeme|xxxx|your[_-]|<|\$\{|\{\{|%\(|\+)/i.test(literal)) return null
  if (entropy(literal) < 4.2) return null
  if (!/[A-Za-z]/.test(literal) || !/[0-9]/.test(literal)) return null
  return literal
}

/**
 * Rule table. `pattern` matches one line (case-insensitive unless the rule
 * says otherwise); `skip` suppresses common false-positive shapes (comments,
 * test files, declarations without use). `hint` is written to the agent and
 * must state what to check, never a verdict.
 */
const RULES = [
  {
    id: 'sql-concat',
    name: 'SQL 语句拼接',
    severity: 'high',
    // The keyword must be followed by whitespace, not by `-` or `(`: without it
    // every `select-cell` CSS class and every `updateFinding(` call reads as a
    // SQL statement, which is most of what a UI module contains. The lookbehind
    // keeps HTML out: `<select data-filter=…>` is a form control, not a query.
    pattern: /(?<![<\w/-])(?:select|insert\s+into|update|delete\s+from)\s[^;\n]{0,200}?(?:\+\s*\w|\$\{|\+\s*['"`]|%\s*\(|format\(|f['"`]\s*\.\s*exec|\bexecute\()/i,
    hint: '确认 SQL 语句是否拼接了用户可控输入，是否存在参数化查询可用',
  },
  {
    id: 'sql-exec-concat',
    name: '动态 SQL 执行',
    severity: 'high',
    pattern: /\b(?:exec(?:ute)?\s*\(\s*|query\(\s*)(?:['"`][^'"`]*['"`]\s*\+|\$\{|`[^`]*\$\{)/i,
    hint: '确认执行层是否直接拼接 SQL 字符串，参数是否经过白名单/参数化',
  },
  {
    id: 'eval-use',
    name: 'eval/exec 动态执行',
    severity: 'high',
    // `re.exec(str)` is a regex call, not code execution, and `.exec(` on any
    // object is overwhelmingly a RegExp or a DB handle (`db.exec('PRAGMA …')`).
    // The lookbehind drops property calls, while `child_process` imports keep
    // their own alternative so a real shell call is still reported.
    pattern: /(?<![.\w$])(?:eval|exec)\s*\(|new\s+Function\s*\(|(?:child_process|require\s*\(\s*['"]child_process['"]\s*\))[\s\S]{0,80}?\bexec\s*\(/,
    skip: /\b(?:this\.exec|\.exec\s*\(\s*(?:re|regex|pattern|match)\b)/,
    hint: '确认 eval/exec 的输入是否用户可控，能否改为白名单或直接调用',
  },
  {
    id: 'command-injection',
    name: '命令执行拼接',
    severity: 'critical',
    pattern: /(?:child_process|execSync|spawnSync|os\.system|subprocess|shell=True|\bexecve?\b).{0,120}?(?:\+\s*\w+|\$\{|`)/i,
    hint: '确认命令参数是否含用户输入，是否使用数组形式传参并过滤元字符',
  },
  {
    id: 'deserialization',
    name: '反序列化风险',
    severity: 'high',
    pattern: /\b(?:pickle\.loads?|yaml\.load\s*\((?![^)]*Loader)|unserialize|ObjectInputStream|readObject\s*\(|marshal\.loads?|php:\/\/input.*unserialize)/i,
    hint: '确认反序列化的数据来源是否可信，yaml.load 是否使用 SafeLoader',
  },
  {
    id: 'xss-html',
    name: 'XSS 注入点',
    severity: 'medium',
    pattern: /(?:innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)/,
    hint: '确认写入 HTML 的内容是否含用户输入，是否有转义/净化处理',
  },
  {
    id: 'hardcoded-secret',
    name: '疑似硬编码密钥',
    severity: 'high',
    pattern: /(?:api[_-]?key|secret|password|passwd|token|access[_-]?key|private[_-]?key)\s*[:=]\s*['"`][A-Za-z0-9+/_\-]{16,}['"`]/i,
    // Placeholder values like `examplexxxxxxxxxxxxxxxx` (a placeholder word
    // immediately followed by the required length) are skipped; separated
    // words (`example-key-123...`) still match, so real keys stay flagged.
    skip: /['"][A-Za-z0-9+/_\-]*(?:example|sample|placeholder|dummy|changeme|xxxx+)[A-Za-z0-9+/_\-]*['"]/i,
    hint: '确认是否为真实凭据写入源码；如为真实密钥需立即轮换并改用环境变量/密钥管理',
  },
  {
    id: 'weak-hash',
    name: '弱哈希算法',
    severity: 'medium',
    pattern: /\b(?:md5|sha1)\b(?!\s*\().{0,40}?(?:createHash|digest|hashlib|MessageDigest)|hashlib\.(?:md5|sha1)\(|createHash\(\s*['"`](?:md5|sha1)['"`]/i,
    hint: '确认用途：密码存储/签名/完整性校验不应使用 MD5/SHA1，建议 SHA-256 及以上或专用 KDF',
  },
  {
    id: 'weak-random',
    name: '弱随机数用于安全场景',
    severity: 'medium',
    pattern: /(?:Math\.random\s*\(\s*\)|random\.random\s*\(\s*\)|rand\s*\(\s*\)).{0,80}?(?:token|secret|nonce|salt|password|session|key|otp|verify)/i,
    hint: '确认随机数是否用于令牌/密钥等安全场景；应改用 crypto.getRandomValues/secrets 模块',
  },
  {
    id: 'ssrf-url',
    name: '用户可控 URL 请求',
    severity: 'high',
    pattern: /(?:fetch\s*\(|axios[.(]|requests\.(?:get|post)|urlopen|http\.Get|curl_init).{0,80}?(?:req\.(?:query|body|params)|request\.(?:query|body|params)|\bargs\b|\bparams\b)/i,
    hint: '确认请求目标是否可被用户控制指向内网地址；需要域名/协议白名单',
  },
  {
    id: 'path-traversal',
    name: '路径拼接读文件',
    severity: 'medium',
    pattern: /(?:readFile|readFileSync|open\s*\(|sendFile|createReadStream|fs\.read).{0,60}?(?:\+\s*(?:req|request|params|query|user)|\$\{\s*(?:req|request|params|query|user))/i,
    hint: '确认文件路径是否含用户输入，是否有目录穿越防护（规范化+白名单前缀）',
  },
  {
    id: 'debug-endpoint',
    name: '调试/管理接口暴露',
    severity: 'medium',
    pattern: /(?:app\.(?:get|post|use)\s*\(\s*['"`][^'"`]*(?:debug|admin|internal|exec|eval)|DEBUG\s*=\s*true|FLASK_ENV\s*=\s*['"]development)/i,
    hint: '确认调试端点是否会在生产暴露，是否有鉴权保护',
  },
  {
    id: 'sql-format',
    name: 'SQL 格式化/模板拼接',
    severity: 'high',
    spanning: true,
    // Same guard as sql-concat: `update` must be followed by whitespace, or
    // `updateFinding(` / `updateTask(` read as a SQL UPDATE, and the lookbehind
    // keeps `<select …>` markup out.
    pattern: /(?<![<\w/-])(?:select|insert\s+into|update\s+\w+\s+set|delete\s+from)\s[\s\S]{0,240}?(?:\.format\s*\(|%\s*\(|f['"`]|\$\{|String\.format|\+)/i,
    hint: '确认 SQL 是否由用户输入拼接而成；应改为参数化查询（占位符 + 绑定参数）',
  },
  {
    id: 'sql-mybatis-dollar',
    name: 'MyBatis ${} 拼接',
    severity: 'high',
    spanning: true,
    // `${}` alone is far too common: it is also JS template interpolation and a
    // hundred other DSLs. Two conditions together keep the rule on mappers:
    //   1. an SQL statement earlier in the window (`SELECT … FROM t`);
    //   2. the interpolation sits in a *value* position (`= ${a}`, `LIKE '%${a}%'`,
    //      `IN (${a})`, `ORDER BY ${a}`) and is a plain path, not an expression.
    // A JS query builder (`SELECT * FROM t ${where}`, `WHERE ${clauses.join(…)}`)
    // fails both and is left to `sql-format`, which reports it correctly.
    pattern: /(?:select[\s\S]{0,200}?from|insert\s+into|update\s+\w+\s+set|delete\s+from|merge\s+into)[\s\S]{0,240}?(?:=\s*['"]?%?|like\s+['"]?%?|\bin\s*\(\s*|values\s*\(\s*|\bset\s+|\border\s+by\s+|\bgroup\s+by\s+|\bhaving\s+|\blimit\s+)\$\{\s*[A-Za-z_][\w.]*\s*\}/i,
    skip: /(?:ORDER\s+BY|order\s+by)\s*\$\{\s*(?:sort|order|column)\b/i,
    hint: 'MyBatis 中 ${} 是字符串拼接（不是 #{} 预编译），确认该参数是否用户可控',
  },
  {
    id: 'ssti-template',
    name: '模板注入（SSTI）',
    severity: 'high',
    pattern: /(?:render_template_string|Template\s*\(\s*(?:request|req|params|args|input)|Handlebars\.compile|ejs\.render\s*\(\s*(?:req|user)|Velocity\.evaluate|freemarker\.process|new\s+Template\s*\(\s*(?:req|user))/i,
    hint: '确认模板内容或模板字符串是否来自用户输入；用户可控模板等于任意代码执行',
  },
  {
    id: 'spel-injection',
    name: '表达式注入（SpEL/OGNL/EL）',
    severity: 'high',
    // `exec` and `Runtime` need a word boundary: `${escapeHtml(executiveSummary(…))}`
    // is a JS template expression, not a SpEL payload, and the unanchored form
    // matched it on the `exec` prefix.
    pattern: /(?:SpelExpressionParser|ExpressionParser|parseExpression\s*\(|Ognl\.getValue|MVEL\.eval|ScriptEngine\.eval|\$\{[^}]{0,80}(?:Runtime|exec|getClass)\b)/i,
    hint: '确认表达式字符串是否用户可控；表达式引擎可调用任意方法',
  },
  {
    id: 'jndi-lookup',
    name: 'JNDI 注入',
    severity: 'critical',
    pattern: /(?:InitialContext\s*\(|\.lookup\s*\(\s*(?:request|req|params|args|user|url|name))/i,
    hint: '确认 lookup 的 name 是否用户可控；配合 LDAP/RMI 远程类加载可 RCE（Log4Shell 同型）',
  },
  {
    id: 'php-unserialize',
    name: 'PHP 反序列化入口',
    severity: 'high',
    pattern: /(?:unserialize\s*\(\s*(?:\$_|file_get_contents|base64_decode|urldecode)|__wakeup\s*\(|__destruct\s*\(|__toString\s*\()/i,
    hint: '确认 unserialize 的输入是否用户可控，并检查本仓库是否存在可利用的 POP 链',
  },
  {
    id: 'php-file-include',
    name: 'PHP 文件包含/伪协议',
    severity: 'high',
    pattern: /(?:include|require)(?:_once)?\s*\(?\s*(?:\$_|php:\/\/|data:\/\/|expect:\/\/|\.\s*\$_)/i,
    hint: '确认包含路径是否用户可控；注意 php://filter、data:// 与日志包含 getshell',
  },
  {
    id: 'php-upload',
    name: 'PHP 上传落盘',
    severity: 'high',
    pattern: /move_uploaded_file\s*\(/i,
    hint: '确认上传文件的扩展名/类型/内容是否校验，落盘目录是否可被 Web 访问并解析',
  },
  {
    id: 'java-deserialization',
    name: 'Java 反序列化入口',
    severity: 'critical',
    pattern: /(?:ObjectInputStream|readObject\s*\(|XStream\.fromXML|Yaml\s*\(\s*\)\.load|JSON\.parseObject\s*\([^)]*Feature\.SupportAutoType|readUnshared)/i,
    hint: '确认反序列化数据是否外部可控；检查是否存在 CommonsCollections 等 gadget 依赖',
  },
  {
    id: 'java-xxe',
    name: 'XML 解析未禁用外部实体',
    severity: 'high',
    pattern: /(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|XMLReaderFactory|new\s+SAXBuilder)\s*\.?\s*newInstance|new\s+SAXReader\s*\(/i,
    hint: '确认是否设置 disallow-doctype-decl / 关闭外部实体；未设置的 XML 解析可读本地文件或 SSRF',
  },
  {
    id: 'python-pickle',
    name: 'Python 危险反序列化',
    severity: 'critical',
    pattern: /(?:pickle\.loads?|cPickle\.loads?|dill\.loads?|shelve\.open|yaml\.load\s*\((?![^)]*(?:Safe|safe)_?[Ll]oader)|joblib\.load|torch\.load\s*\((?![^)]*weights_only))/i,
    hint: '确认反序列化数据来源是否可信；不可信数据用 pickle 等于任意代码执行',
  },
  {
    id: 'python-format-sql',
    name: 'Python SQL 字符串拼接',
    severity: 'high',
    spanning: true,
    pattern: /(?:execute|executemany|raw|extra)\s*\(\s*(?:f['"`]|['"`][^'"`]*(?:%s|\{\})[^'"`]*['"`]\s*%|['"`][^'"`]*['"`]\s*\+|['"`][^'"`]*['"`]\s*\.format)/i,
    hint: '确认 SQL 是否用 f-string/%/.format 拼接用户输入；应使用占位符 + 参数元组',
  },
  {
    id: 'go-sql-sprintf',
    name: 'Go SQL 格式化拼接',
    severity: 'high',
    pattern: /(?:db\.(?:Query|Exec|QueryRow)(?:Context)?\s*\(\s*(?:[^,)]*,\s*)?fmt\.Sprintf\s*\([^)]*(?:select|insert|update|delete|SELECT|INSERT|UPDATE|DELETE))/,
    hint: '确认 Sprintf 是否拼入了用户输入；应改用 $1/? 占位符传参',
  },
  {
    id: 'ssrf-no-allowlist',
    name: '出网请求缺少目标校验',
    severity: 'medium',
    spanning: true,
    pattern: /(?:fetch|axios|requests\.(?:get|post|put)|urlopen|http\.(?:Get|Post)|RestTemplate|WebClient|okhttp)\b[\s\S]{0,120}?(?:req\.|request\.|ctx\.(?:query|params)|params\[|\$_GET|\$_POST|args\[|user_?input)/i,
    hint: '确认请求目标是否可被用户控制；需协议+域名白名单并阻断内网/元数据地址',
  },
  {
    id: 'open-redirect',
    name: '重定向目标用户可控',
    severity: 'medium',
    pattern: /(?:redirect\s*\(|res\.redirect|Response\.Redirect|header\s*\(\s*['"]Location|sendRedirect)\s*\(?\s*(?:\$_|request\.|req\.|params|args|next|url|target|return)/i,
    hint: '确认跳转目标是否用户可控；需白名单校验，禁止直接跳外链',
  },
  {
    id: 'idor-lookup',
    name: '按请求 ID 直接取对象',
    severity: 'medium',
    pattern: /(?:findById|findOne|getById|\.get\s*\(|SELECT\s+\*\s+FROM)[^\n]{0,60}?(?:req\.(?:params|query|body)\.(?:id|userId|uid|orderId|accountId)|request\.(?:GET|POST)\[['"](?:id|user_id)|params\[:(?:id|user_id)\])/i,
    hint: '确认是否校验了对象归属（当前用户是否有权访问该 ID），缺失即水平越权',
  },
  {
    id: 'mass-assignment',
    name: '请求体整体绑定模型',
    severity: 'medium',
    pattern: /(?:Object\.assign\s*\(\s*\w+\s*,\s*req\.body|\.\.\.\s*req\.body|@ModelAttribute|update\s*\(\s*req\.body|\.save\s*\(\s*req\.body|fill\s*\(\s*\$request->all|create\s*\(\s*\$request->all)/i,
    hint: '确认是否过滤了 role/is_admin/balance 等敏感字段；应使用显式白名单 DTO',
  },
  {
    id: 'jwt-none',
    name: 'JWT 校验缺陷',
    severity: 'high',
    // A bare `JsonWebToken` identifier is a package/library name as often as it
    // is a call site (dependency manifests, advisory text), so the pattern
    // requires the actual dangerous shape: `alg: 'none'`, verification turned
    // off, or `verify(token, '')`.
    pattern: /(?:jwt\.decode\s*\([^)]*(?:verify\s*[:=]\s*(?:false|False)|algorithms\s*[:=]\s*\[?\s*['"]none)|alg\s*[:=]\s*['"]none|verify_signature['"]?\s*[:=]\s*False|jwt\.verify\s*\(\s*token\s*,\s*(?:''|""|null))/i,
    hint: '确认签名算法是否被固定、是否允许 none、密钥是否硬编码或空',
  },
  {
    id: 'insecure-tls',
    name: 'TLS 校验被关闭',
    severity: 'medium',
    pattern: /(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|TrustAllCerts|trustAllCerts|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)|NODE_TLS_REJECT_UNAUTHORIZED\s*=?\s*['"]?0)/i,
    hint: '确认是否生产环境关闭了证书校验；关闭后中间人可直接读取流量',
  },
  {
    id: 'cors-wildcard',
    name: 'CORS 宽松配置',
    severity: 'medium',
    pattern: /(?:Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*|cors\s*\(\s*\{[^}]*origin\s*:\s*(?:true|['"]\*['"])|AllowOrigins\s*:\s*\[\s*['"]\*)/i,
    hint: '确认是否同时允许携带凭据；origin=* 且 credentials=true 等于任意站点可读响应',
  },
  {
    id: 'nosql-injection',
    name: 'NoSQL 查询注入',
    severity: 'high',
    pattern: /(?:\.find\s*\(\s*\{[^}]*\$where|\.find\s*\(\s*(?:req\.(?:body|query)|request\.(?:json|args))|\$ne\s*:\s*(?:req\.|request\.|\$_)|collection\.find\s*\(\s*req\.)/i,
    hint: '确认查询对象是否直接来自请求体；传入 {"$ne": null} 可绕过认证',
  },
  {
    id: 'ldap-injection',
    name: 'LDAP 查询注入',
    severity: 'high',
    pattern: /(?:search\s*\(\s*[^,]*,\s*['"][^'"]*\(|DirContext|InitialDirContext|ldap.*\+)/i,
    hint: '确认过滤器中的用户输入是否转义；未转义可用 *)(|( 注入绕过认证',
  },
  {
    id: 'log-injection',
    name: '日志写入未净化输入',
    severity: 'low',
    pattern: /(?:log(?:ger)?\.(?:info|warn|error|debug)|console\.log|print|System\.out\.println)\s*\([^)]*(?:req\.|request\.|\$_GET|\$_POST|params|args)/i,
    hint: '确认是否过滤换行符；未净化可伪造日志行（日志注入/审计绕过）',
  },
  {
    id: 'regex-dos',
    name: '用户可控正则',
    severity: 'medium',
    pattern: /(?:new\s+RegExp\s*\(\s*(?:req\.|request\.|params|args|input)|re\.compile\s*\(\s*(?:request|req|args|user)|Pattern\.compile\s*\(\s*(?:request|req|args|user))/i,
    hint: '确认正则是否用户可控；可构造灾难性回溯造成 ReDoS',
  },
  {
    id: 'proto-pollution-sink',
    name: '原型链污染汇点',
    severity: 'high',
    pattern: /(?:__proto__|constructor\s*\[\s*['"]prototype|Object\.assign\s*\(\s*\{\}\s*,\s*(?:req\.|request\.)|lodash\.(?:merge|set|zipObjectDeep)\s*\(\s*[^,]+,\s*(?:req\.|request\.)|deepMerge\s*\(\s*(?:target|obj|\{\})\s*,\s*(?:req\.|request\.))/i,
    hint: '确认是否过滤 __proto__/constructor/prototype 键；污染后可影响所有对象',
  },
  {
    id: 'cache-key-poison',
    name: '缓存键含未净化请求头',
    severity: 'medium',
    pattern: /(?:cache(?:Key|_key)\s*[:=][^\n]{0,80}(?:headers?\[|getHeader|X-Forwarded|Host)|Vary\s*:\s*(?:none|$))/i,
    hint: '确认缓存键是否包含未净化请求头；可投毒缓存影响其他用户',
  },
  {
    id: 'grpc-reflection',
    name: 'gRPC 反射/调试开启',
    severity: 'low',
    pattern: /(?:reflection\.Register|grpc_reflection|GrpcReflectionService|--debug-mode|debug_mode\s*=\s*True)/i,
    hint: '确认反射服务是否在生产开放；开放后攻击者可枚举全部方法定义',
  },
  {
    id: 'actuator-exposed',
    name: 'Spring Actuator/管理端点暴露',
    severity: 'medium',
    pattern: /(?:management\.endpoints\.web\.exposure\.include\s*=\s*\*|management\.endpoint\.\w+\.enabled\s*=\s*true|actuator\/env|actuator\/heapdump)/i,
    hint: '确认管理端点是否有鉴权；heapdump/env 可泄露凭据与环境变量',
  },
  {
    id: 'secret-in-url',
    name: '凭据出现在 URL/查询串',
    severity: 'medium',
    pattern: /(?:[?&](?:token|api_?key|access_?token|password|secret)=|https?:\/\/[^\s'"`]*:[^\s'"`@]+@)/i,
    hint: '确认凭据是否出现在 URL；会被日志、代理与浏览器历史记录留存',
  },
  {
    id: 'race-condition',
    name: '并发竞态（先查后改）',
    severity: 'medium',
    spanning: true,
    pattern: /(?:findOne|find|get|select|查询)[\s\S]{0,200}?(?:balance|stock|quota|credit|amount|余额|库存)[\s\S]{0,200}?(?:update|save|increment|decrement|=\s*[\w.]+\s*-\s*)/i,
    hint: '确认扣减是否有原子操作或行锁；先读后写在并发下可重复消费',
  },
]

/** Test/doc file shapes whose hits are almost always noise. */
const LOW_SIGNAL_PATH = /(?:^|\/)(?:test|tests|__tests__|spec|specs|mock|fixtures?|examples?|demos?|docs?)\/|\.test\.|\.spec\.|-test\.|_test\./i

/**
 * A line that opens like Markdown prose instead of code. Built-in prompt and
 * Skill modules (`builtinskills*.js`, `prompts.js`) store long Chinese
 * documentation inside template literals; every dangerous-API keyword in that
 * prose (`Runtime.getRuntime().exec`, `pickle.loads`, `ObjectInputStream`) is a
 * mention, not a call site, and used to flood the lead list with critical hits.
 */
const MARKDOWN_LINE = /^\s*(?:#{1,6}\s|[-*+]\s|\d+\.\s|\|\s*\S|>\s|```)/

/** Share of Markdown-looking lines above which a module is documentation. */
const PROSE_HEAVY_RATIO = 0.2

/** A line that opens like a comment — such a line never executes. */
const COMMENT_LINE = /^\s*(?:\/\/|#|\*|\/\*)/

/**
 * A line that *defines* a pattern instead of calling an API: rule tables in
 * scanners and linters (`pattern: /pickle\.loads/`), pairing tables
 * (`from: /unserialize/i, to: /rce/i`), `new RegExp('…')`. The dangerous
 * keyword there is the text of a detector, not a call site, and reporting it
 * makes the scanner flag itself on every self-scan.
 */
const PATTERN_DEFINITION = /\b(?:pattern|skip|regex|regexp|source|from|to|exclude)\s*:\s*\/|new\s+RegExp\s*\(|RegExp\s*\(\s*['"`]/

/**
 * A line that opens a rule-table / report-object field whose value is a plain
 * prose string: `id: 'php-unserialize'`, `hint: '确认 unserialize …'`,
 * `title: 'eval 注入'`. The dangerous keyword is a *label*, not a call site, and
 * these lines are what a scanner finds when it scans its own rule table.
 *
 * Deliberately narrow: the value must be one quoted string that ends the line,
 * with no `+` or `${` inside. `note: 'SELECT … ' + id` is a real concatenation
 * and must still be reported, and the anchor is the line start so the same keys
 * inside a call's arguments are unaffected.
 */
const METADATA_LINE = /^\s*(?:id|name|hint|title|label|summary|rationale|verify|description|note)\s*:\s*(['"`])[^'"`+$]*\1\s*,?\s*$/

/**
 * Documentation modules are still scanned, but their Markdown-shaped lines are
 * skipped and any surviving hit is flagged low-confidence: prose describing an
 * exploit is not an exploit. A short file is never treated as documentation —
 * a handful of `- ` lines in real code must not silence the whole module.
 */
function isProseHeavy(lines) {
  if (lines.length < 12) return false
  let prose = 0
  for (const line of lines) if (MARKDOWN_LINE.test(line)) prose += 1
  return prose >= 6 && prose / lines.length >= PROSE_HEAVY_RATIO
}

/**
 * Shapes that read request-controlled input. A sink in a file that also reads
 * request data is far more likely to be reachable than the same sink in a
 * utility module; the scan cannot prove the data flow (no AST, no call graph),
 * so this only ranks and labels leads — it never raises severity on its own.
 */
const INPUT_SOURCE = /(?:\breq(?:uest)?\.(?:query|body|params|cookies?|headers?|files?|url)\b|\brequest\.(?:args|form|json|values|get_json|GET|POST|COOKIES|headers|files|body)\b|\$_(?:GET|POST|REQUEST|COOKIES|FILES|SERVER)\b|\bparams\[|\bctx\.(?:query|params|request\.body)\b|\br\.URL\.Query\(\)|\bc\.(?:Query|Param|PostForm)\(|\bHttpServletRequest\b|\bgetParameter\s*\()/i

/**
 * Same pattern, exported for the reachability analyser (src/reach.js), which
 * needs the identical definition of "this code reads request input". Sharing
 * one regex keeps the signal table's "near-input" flag and the reach graph's
 * taint propagation from drifting apart.
 */
export const REQUEST_INPUT_PATTERN = INPUT_SOURCE

/** How many lines away from an input read a sink still counts as "near". */
const NEAR_INPUT_LINES = 40

/** Severity ranking used when trimming the collected signals. */
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

/**
 * Order signals for prompt embedding: worst severity first, then sinks on a
 * path from an HTTP entry point that also reads request input (see
 * src/reach.js), then sinks sitting next to a request-input read, then by
 * location. Trimming must happen AFTER this sort — collecting in path order and
 * breaking early let the first alphabetical files eat the whole budget and
 * silently dropped critical hits from later files.
 *
 * A hit in a docs/test/fixture file is demoted two severity steps: those files
 * are full of dangerous-looking literals (a scanner's own rule table, a test
 * fixture that exercises SQL injection) and without the demotion a single test
 * file can fill the whole signal budget and bury every real source hit.
 */
const REACH_ORDER = { tainted: 0, reachable: 1, unknown: 2, isolated: 3 }

function rankSignals(signals) {
  const rank = signal => (SEVERITY_ORDER[signal.severity] ?? 9) + (signal.lowConfidence ? 2 : 0)
  const reach = signal => REACH_ORDER[signal.reach] ?? REACH_ORDER.unknown
  return [...signals].sort((a, b) =>
    rank(a) - rank(b)
    || reach(a) - reach(b)
    || (a.nearInput ? 0 : 1) - (b.nearInput ? 0 : 1)
    || a.filePath.localeCompare(b.filePath)
    || a.line - b.line)
}

/**
 * Line numbers (1-based) where the file reads request-controlled input. Used
 * only to rank a sink that sits next to such a read above an identical sink in
 * a module that never touches a request.
 */
function collectInputLines(lines, proseHeavy) {
  const hits = []
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index]
    if (!line || line.length > 4000) continue
    if (proseHeavy && MARKDOWN_LINE.test(line)) continue
    if (COMMENT_LINE.test(line)) continue
    if (!INPUT_SOURCE.test(line)) continue
    hits.push(index + 1)
  }
  return hits
}

/** True when `line` sits within NEAR_INPUT_LINES of a request-input read. */
function isNearInput(inputLines, line) {
  for (const inputLine of inputLines) {
    if (Math.abs(inputLine - line) <= NEAR_INPUT_LINES) return true
  }
  return false
}

/**
 * Test one rule against the file. `spanning` rules see a rolling window of
 * `SPAN_LINES` lines so a concatenation split across lines still matches; every
 * other rule stays line-at-a-time (cheaper and precise). A hit is reported at
 * the window's first line and the excerpt spans the whole window.
 */
function scanFileForSignals(filePath, content) {
  const signals = []
  const isLowSignalPath = LOW_SIGNAL_PATH.test(filePath)
  const lines = content.split(/\r?\n/)
  const proseHeavy = isProseHeavy(lines)
  const lowConfidence = isLowSignalPath || proseHeavy
  const inputLines = collectInputLines(lines, proseHeavy)
  for (const rule of RULES) {
    let hits = 0
    for (let index = 0; index < lines.length && hits < MAX_HITS_PER_RULE; index++) {
      const windowLines = rule.spanning
        ? lines.slice(index, index + SPAN_LINES)
        : [lines[index]]
      // Documentation prose inside a template literal: skip its Markdown lines
      // entirely, so a Skill that *describes* `Runtime.exec` is not reported as
      // if the repository *called* it. For a spanning rule the whole window has
      // to be checked — the match often starts on a blank line just above the
      // Markdown bullet that carries the keyword.
      if (proseHeavy && windowLines.some(line => MARKDOWN_LINE.test(line ?? ''))) continue
      const window = rule.spanning ? windowLines.join('\n') : lines[index]
      if (!window || window.length > 4000 * SPAN_LINES) continue
      // A detector's own regex literal, a rule-table label (`id: 'php-unserialize'`)
      // or a comment mentioning an API is not a call site; all are skipped
      // everywhere, not just in test/doc files.
      if (PATTERN_DEFINITION.test(window)) continue
      if (METADATA_LINE.test(window)) continue
      if (COMMENT_LINE.test(window)) continue
      if (rule.skip && rule.skip.test(window)) continue
      if (!rule.pattern.test(window)) continue
      hits += 1
      signals.push({
        ruleId: rule.id,
        name: rule.name,
        severity: rule.severity,
        filePath,
        line: index + 1,
        excerpt: window.replace(/\s+/g, ' ').trim().slice(0, EXCERPT_MAX),
        hint: rule.hint,
        lowConfidence,
        nearInput: isNearInput(inputLines, index + 1),
      })
    }
  }

  // High-entropy credential literals: the regex rules above only catch secrets
  // whose identifier is followed by a long token; generated keys are matched by
  // entropy instead, so they are collected here rather than as a RULES entry.
  let secretHits = 0
  for (let index = 0; index < lines.length && secretHits < MAX_HITS_PER_RULE; index++) {
    const line = lines[index]
    if (!line || line.length > 4000) continue
    if (proseHeavy && MARKDOWN_LINE.test(line)) continue
    if (COMMENT_LINE.test(line) || PATTERN_DEFINITION.test(line) || METADATA_LINE.test(line)) continue
    const literal = matchHighEntropySecret(line)
    if (!literal) continue
    secretHits += 1
    signals.push({
      ruleId: 'high-entropy-secret',
      name: '高熵硬编码密钥',
      severity: 'high',
      filePath,
      line: index + 1,
      excerpt: line.trim().slice(0, EXCERPT_MAX),
      hint: `字面量熵值偏高（疑似真实密钥，长度 ${literal.length}），确认是否为可用凭据；真实密钥需立即轮换`,
      lowConfidence,
      nearInput: isNearInput(inputLines, index + 1),
    })
  }
  return signals
}

/**
 * Scan the given files (paths relative to repoPath) for security signals.
 * Returns { signals, byFile } where byFile maps file path → signal count.
 * Missing/unreadable files are skipped silently; per-file and overall caps
 * bound the output size so prompts never flood.
 *
 * `options.analysis` is the reachability graph from src/reach.js; when given,
 * every signal gets a `reach` bucket and the ranking puts entry-reachable
 * tainted sinks first.
 */
export function scanRepositorySignals(repoPath, files, { analysis = null } = {}) {
  const signals = []
  const byFile = new Map()
  const pathList = Array.isArray(files)
    ? files.map(f => (typeof f === 'string' ? f : f?.path)).filter(Boolean)
    : []
  for (const relPath of pathList) {
    const cleanPath = String(relPath).replaceAll('\\', '/')
    let content
    try {
      content = readFileSync(`${repoPath}/${cleanPath}`, 'utf8')
    } catch {
      continue
    }
    const fileSignals = scanFileForSignals(cleanPath, content)
    if (fileSignals.length) {
      byFile.set(cleanPath, fileSignals.length)
      signals.push(...fileSignals)
    }
  }
  // Cap only after collecting everything: severity-first so the trimmed set
  // keeps the worst leads regardless of which directory they sit in.
  const annotated = analysis ? annotateSignals(signals, analysis) : signals
  return { signals: rankSignals(annotated).slice(0, MAX_TOTAL_SIGNALS), byFile }
}

/**
 * Async twin of `scanRepositorySignals`. Reads candidate files with
 * `fs.promises` and yields to the event loop periodically, so scanning a large
 * file list does not block the DSH host while a run is starting. Same output
 * shape as the sync version.
 */
export async function scanRepositorySignalsAsync(repoPath, files, { analysis = null } = {}) {
  const signals = []
  const byFile = new Map()
  const pathList = Array.isArray(files)
    ? files.map(f => (typeof f === 'string' ? f : f?.path)).filter(Boolean)
    : []
  let sinceYield = 0
  for (const relPath of pathList) {
    // Yield every 32 files so a big shard's scan interleaves with HTTP/session work.
    if (++sinceYield >= 32) {
      sinceYield = 0
      await new Promise(resolve => setImmediate(resolve))
    }
    const cleanPath = String(relPath).replaceAll('\\', '/')
    let content
    try {
      content = await readFile(`${repoPath}/${cleanPath}`, 'utf8')
    } catch {
      continue
    }
    const fileSignals = scanFileForSignals(cleanPath, content)
    if (fileSignals.length) {
      byFile.set(cleanPath, fileSignals.length)
      signals.push(...fileSignals)
    }
  }
  // Cap only after collecting everything (see the sync twin's note).
  const annotated = analysis ? annotateSignals(signals, analysis) : signals
  return { signals: rankSignals(annotated).slice(0, MAX_TOTAL_SIGNALS), byFile }
}

/**
 * Render signals as a prompt section. `signalsFor` is the array relevant to
 * the current shard; the framing stresses leads-not-verdicts so the agent
 * verifies before reporting.
 *
 * When `reach.js` has annotated the signals, the reach bucket becomes the
 * primary ordering and a dedicated column: "可从入口到达且路径上有取参" is a
 * genuinely different lead from "这段代码没有任何入口能调到", and conflating
 * the two is what made the old table read as a flat list of equally likely
 * candidates.
 */
const REACH_LABELS = {
  tainted: '入口可达·路径取参',
  reachable: '入口可达',
  isolated: '无入口可达',
  unknown: '未知',
}

export function formatSignalsSection(signals) {
  if (!signals?.length) return ''
  const sorted = rankSignals(signals)
  const nearCount = sorted.filter(signal => signal.nearInput).length
  const hasReach = sorted.some(signal => signal.reach)
  const reachCounts = { tainted: 0, reachable: 0, isolated: 0 }
  if (hasReach) {
    for (const signal of sorted) {
      if (signal.reach in reachCounts) reachCounts[signal.reach] += 1
    }
  }
  const lines = [
    '# 静态扫描线索',
    '',
    '以下是正则静态扫描给出的可疑位置，**只是线索不是结论**——其中相当一部分可能是误报。',
    '审计时请逐条打开对应位置核实：确认为真实问题的按正常流程上报漏洞；排除的无需上报，也不要直接照抄线索措辞。',
  ]
  if (hasReach) {
    lines.push(
      '',
      `已按「攻击面地图」推导的可达性排序：**入口可达·路径取参 ${reachCounts.tainted} 条**（有 HTTP 入口能走到这段代码，且路径上出现过读取请求参数——优先核这些）、入口可达 ${reachCounts.reachable} 条、无入口可达 ${reachCounts.isolated} 条（没找到任何入口能调到，多半是死代码或工具函数，优先级最低）。`,
      '可达性同样是静态推导（按同名函数连边），不是数据流证明：标「无入口可达」不代表一定安全，可能只是入口没被识别出来；标「入口可达·路径取参」也不代表变量真的流到了 sink，仍须自己顺变量确认。',
    )
  }
  if (nearCount > 0) {
    lines.push(
      '',
      `标记「邻近取参」的 ${nearCount} 条：同一文件内 ${NEAR_INPUT_LINES} 行范围内出现了读取请求参数（query/body/params/头/Cookie）的代码，说明这一带的数据很可能来自用户。但这只是**位置相关，不是数据流证明**——仍须自己顺着变量确认该 sink 真的吃到了外部输入。`,
    )
  }
  lines.push(
    '',
    hasReach
      ? '| # | 严重度 | 可达性 | 位置 | 代码行 | 检查要点 |'
      : '| # | 严重度 | 位置 | 代码行 | 检查要点 |',
    hasReach
      ? '| --- | --- | --- | --- | --- | --- |'
      : '| --- | --- | --- | --- | --- |',
  )
  sorted.forEach((signal, index) => {
    const location = `${signal.filePath}:${signal.line}`.replaceAll('|', '\\|')
    const excerpt = signal.excerpt.replaceAll('|', '\\|')
    const flags = [
      signal.lowConfidence ? '文档/测试类文件，优先怀疑误报' : '',
      signal.nearInput ? '邻近取参' : '',
    ].filter(Boolean).join('；')
    const confidence = flags ? `（${flags}）` : ''
    // A hint containing a pipe would split the table cell and garble every row
    // after it, so escape it like the excerpt.
    const hint = String(signal.hint ?? '').replaceAll('|', '\\|')
    const reachCell = hasReach ? ` ${REACH_LABELS[signal.reach] ?? REACH_LABELS.unknown} |` : ''
    lines.push(`| ${index + 1} | ${signal.severity}${confidence} |${reachCell} ${location} | \`${excerpt}\` | ${hint} |`)
  })
  if (sorted.length >= MAX_TOTAL_SIGNALS) {
    lines.push('', `（线索过多，仅显示前 ${MAX_TOTAL_SIGNALS} 条；完整审计仍以文件清单为准，不要只盯线索）`)
  }
  return lines.join('\n')
}
