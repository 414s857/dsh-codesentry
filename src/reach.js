import { readFileSync } from 'node:fs'
import { REQUEST_INPUT_PATTERN } from './scan.js'

/**
 * Source→sink reachability for the regex signal scan (src/scan.js).
 *
 * The scan reports "a dangerous call exists here". That is a lead, not a
 * finding: a `db.query()` in a helper nobody calls is not exploitable, and the
 * same call wired to an HTTP route that passes `req.query.id` is a live
 * injection. Without an AST we cannot prove a data flow, but we can do a lot
 * better than "same file, 40 lines apart":
 *
 * 1. Find function bodies (brace matching for JS/Java/Go/PHP, indentation for
 *    Python) so every sink belongs to a named function.
 * 2. Find HTTP entry points (Express/Koa/Fastify, Flask/FastAPI, Spring, Go
 *    routers, Django, Laravel) and resolve their handler function.
 * 3. Build a name-based call graph over the repository's own functions and
 *    walk it from the entry points, bounded in depth.
 * 4. Mark a function "tainted" when any function on the path from an entry
 *    reads request input (req.query, $_GET, request.args, getParameter, …).
 *
 * A sink then falls into one of three buckets: tainted (entry → … → sink, with
 * request input read along the way), reachable (entry → … → sink, no input
 * read seen), isolated (no path from any entry point: dead code, utility, or a
 * function only called from a place we failed to parse).
 *
 * This is bounded static evidence, not proof. Resolution is name-only (no
 * scopes, no types, no imports), so same-named functions are all treated as
 * candidates, and dynamic dispatch is invisible. The prompt section says so.
 */

const MAX_FILES = 4_000
const MAX_FILE_BYTES = 400 * 1024
const MAX_FUNCTIONS = 20_000
const MAX_ENTRIES = 300
const MAX_CALLS_PER_FUNCTION = 80
const MAX_CANDIDATES_PER_NAME = 8
const MAX_REACH_DEPTH = 8
const MAX_BLOCK_LINES = 4_000

/** Control-flow keywords that look like calls but are not function names. */
const NOT_A_NAME = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'typeof', 'new',
  'await', 'with', 'do', 'else', 'try', 'finally', 'throw', 'delete', 'void',
  'in', 'of', 'case', 'yield', 'super', 'this', 'constructor', 'class', 'import',
  'export', 'const', 'let', 'var', 'def', 'func', 'fn', 'public', 'private',
  'protected', 'static', 'final', 'async', 'match', 'when', 'foreach', 'using',
  'lock', 'synchronized', 'sizeof', 'print', 'echo', 'require', 'include',
])

/**
 * Function declarations we can recognise. Each match must yield the function
 * name in group 1 (except `anonymous` patterns, where it is synthesised);
 * `style` decides how the body extent is found.
 *
 * The generic "indented name(args) {" pattern is what catches class methods and
 * object-literal members; control-flow keywords are filtered afterwards, which
 * is why `if (x) {` never becomes a function.
 */
const FUNCTION_PATTERNS = [
  {
    // function foo(...) {   /   export async function foo(...) {
    re: /(?:^|[^.\w$])(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/g,
    style: 'brace',
  },
  {
    // const foo = (...) => {   /   const foo = function (...) {
    re: /(?:^|[^.\w$])(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/g,
    style: 'brace',
  },
  {
    // def foo(...):   (Python)
    re: /(?:^|[^.\w$])def\s+([A-Za-z_]\w*)\s*\(/g,
    style: 'indent',
  },
  {
    // func foo(...)   /   func (r *T) foo(...)   (Go)
    re: /(?:^|[^.\w$])func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/g,
    style: 'brace',
  },
  {
    // function foo(...)   (PHP, also matches the JS form above harmlessly)
    re: /(?:^|[^.\w$])function\s+([A-Za-z_]\w*)\s*\(/g,
    style: 'brace',
  },
  {
    // Java/C# method: `public static String foo(...) {`
    re: /(?:^|\n)[ \t]*(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?[\w<>\[\],.?\s]+?\s+([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?:throws[^{]+)?\{/g,
    style: 'brace',
  },
  {
    // Indented method / object member: `  foo(args) {`
    // Destructured parameters (`{ taskId, status } = {}`) contain braces, so
    // the parameter list allows balanced single-level object literals. The list
    // must stay on one line: allowing newlines made `VALUES (?, ?, …)` inside a
    // multi-line SQL string look like a method whose body ran to the next brace.
    re: /(?:^|\n)[ \t]+(?:static\s+|async\s+|get\s+|set\s+)*([A-Za-z_$][\w$]*)[ \t]*\([^;{}\n]*(?:\{[^{}\n]*\}[^;{}\n]*)*\)[ \t]*(?::[^{\n]+)?\{/g,
    style: 'brace',
  },
  {
    // Anonymous callback: `app.get('/x', (req, res) => {` — the name is
    // synthesised from the line number, because an inline route handler has no
    // identifier yet is very often the actual entry point.
    re: /(?:^|[^.\w$])(?:async\s+)?\(([^()]*)\)\s*=>\s*\{/g,
    style: 'brace',
    anonymous: true,
  },
]

/**
 * HTTP entry points. `route` / `handler` pick the capture group holding each
 * piece; a `null` handler means "the declaration on the next lines" (decorator
 * style), which is resolved after the function list is known.
 */
const ENTRY_PATTERNS = [
  {
    // Express / Koa / Fastify / Hono: app.get('/x', auth, handler) — the handler
    // may also be an inline arrow function, which has no identifier to capture.
    re: /\b(?:app|router|server|api|route)\.\s*(get|post|put|patch|delete|all|use|head|options)\s*\(\s*['"`]([^'"`]{0,200})['"`]\s*,\s*(?:[^,()]*,\s*)*([A-Za-z_$][\w$.]*)?/,
    kind: 'http',
    route: m => m[2],
    handler: m => (m[3] ?? '').split('.').pop(),
  },
  {
    // Flask / FastAPI: @app.route('/x')  /  @router.get('/x')
    re: /@\s*(?:app|bp|blueprint|router|api)\s*\.\s*(?:route|get|post|put|patch|delete)\s*\(\s*['"]([^'"]{0,200})['"]/,
    kind: 'http',
    route: m => m[1],
    handler: null,
  },
  {
    // Spring: @GetMapping("/x")
    re: /@\s*(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?(?:['"]([^'"]{0,200})['"])?/,
    kind: 'http',
    route: m => m[1] ?? '',
    handler: null,
  },
  {
    // Go: r.GET("/x", handler) / http.HandleFunc("/x", handler)
    re: /\b(?:r|router|mux|e|g|app|s|http)\.\s*(?:GET|POST|PUT|DELETE|PATCH|Handle|HandleFunc|Any)\s*\(\s*"([^"]{0,200})"\s*,\s*([A-Za-z_]\w*)/,
    kind: 'http',
    route: m => m[1],
    handler: m => m[2],
  },
  {
    // Django: path('x/', views.handler)
    re: /\b(?:path|re_path|url)\s*\(\s*['"]([^'"]{0,200})['"]\s*,\s*([A-Za-z_][\w.]*)/,
    kind: 'http',
    route: m => m[1],
    handler: m => m[2].split('.').pop(),
  },
  {
    // Laravel: Route::get('/x', [C::class, 'm']) / Route::get('/x', 'C@m')
    re: /Route::\s*(?:get|post|put|patch|delete|any|match)\s*\(\s*['"]([^'"]{0,200})['"]\s*,\s*([^\n]{0,200})/,
    kind: 'http',
    route: m => m[1],
    handler: m => {
      const viaString = m[2].match(/['"][A-Za-z_]\w*@([A-Za-z_]\w*)['"]/)
      if (viaString) return viaString[1]
      const viaArray = m[2].match(/\[\s*\\?[A-Za-z_]\w*::class\s*,\s*['"]([A-Za-z_]\w*)['"]/)
      if (viaArray) return viaArray[1]
      return ''
    },
  },
]

/**
 * Strip string literals, regex literals and line comments from one line so
 * brace counting is not fooled. `state.quote` carries an unterminated string
 * across lines, which matters for template literals and multi-line SQL: without
 * it, a `{` inside a quoted heredoc would open a phantom block and swallow the
 * rest of the file.
 *
 * Regex literals matter just as much: `/(?:api|secret)\s*[:=]\s*['"]/` contains
 * quotes and braces that are not code. A `/` is treated as a regex start only
 * where an expression may begin (after `( , = : ! & | ? { } ;` or at line
 * start), which is the standard heuristic and is enough for the shapes that
 * appear in real source.
 */
const REGEX_PRECEDERS = new Set(['(', ',', '=', ':', '!', '&', '|', '?', '{', '}', ';', '[', '+', '-', '*', '%', '<', '>', '~', '^'])

function stripNoise(line, state) {
  let out = ''
  let previous = ''
  for (let index = 0; index < line.length; index += 1) {
    const ch = line[index]
    if (state.block) {
      // Block comments are prose: `{` inside a JSDoc example must not open a
      // block, and a `}` inside one must not close a real function.
      if (ch === '*' && line[index + 1] === '/') { state.block = false; index += 1 }
      continue
    }
    if (state.quote) {
      if (ch === '\\') { index += 1; continue }
      if (ch === state.quote) state.quote = null
      continue
    }
    if (ch === '/' && line[index + 1] === '/') break
    if (ch === '/' && line[index + 1] === '*') { state.block = true; index += 1; continue }
    if (ch === '/' && (previous === '' || REGEX_PRECEDERS.has(previous))) {
      // Regex literal: skip to the closing slash on this line. Character
      // classes are honoured so `/[/]/` does not end early.
      let cursor = index + 1
      let inClass = false
      for (; cursor < line.length; cursor += 1) {
        const inner = line[cursor]
        if (inner === '\\') { cursor += 1; continue }
        if (inner === '[') inClass = true
        else if (inner === ']') inClass = false
        else if (inner === '/' && !inClass) break
      }
      index = cursor
      previous = '/'
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') { state.quote = ch; previous = ch; continue }
    if (!/\s/.test(ch)) previous = ch
    out += ch
  }
  return out
}

/**
 * Index of the line closing the brace block that starts at `startLine`, or -1
 * when the block never closes. A phantom `{` (one produced by a regex or a
 * construct this scanner mis-reads) must not silently turn the rest of the file
 * into one giant "function": an unclosed block is dropped instead, because a
 * wrong 600-line body poisons every reachability bucket it touches.
 */
function findBraceBlockEnd(lines, startLine) {
  let depth = 0
  let opened = false
  const state = { quote: null }
  const limit = Math.min(lines.length, startLine + MAX_BLOCK_LINES)
  for (let index = startLine; index < limit; index += 1) {
    for (const ch of stripNoise(lines[index], state)) {
      if (ch === '{') { depth += 1; opened = true }
      else if (ch === '}') {
        depth -= 1
        if (opened && depth === 0) return index
      }
    }
  }
  return -1
}

/** Index of the last body line of an indentation-delimited block (Python). */
function findIndentBlockEnd(lines, startLine) {
  const baseIndent = (lines[startLine].match(/^[ \t]*/) ?? [''])[0].length
  let end = startLine
  for (let index = startLine + 1; index < lines.length; index += 1) {
    const line = lines[index]
    if (!line.trim()) continue
    const indent = (line.match(/^[ \t]*/) ?? [''])[0].length
    if (indent <= baseIndent) return end
    end = index
  }
  return end
}

/** Every function body we can delimit in one file. */
export function extractFunctions(filePath, content) {
  const lines = content.split(/\r?\n/)
  const found = []
  const seen = new Set()
  for (const rule of FUNCTION_PATTERNS) {
    rule.re.lastIndex = 0
    let match
    while ((match = rule.re.exec(content)) !== null) {
      const name = match[1]
      if (!name || NOT_A_NAME.has(name)) continue
      // The patterns may consume one prefix character (the `(?:^|[^.\w$])` /
      // `(?:^|\n)` guard), so the match can start one line above the
      // declaration. Count the newline inside the match, or the block scan
      // starts on the previous line and every body swallows its predecessor.
      const leadNewlines = match[0].startsWith('\n') ? 1 : 0
      const startLine = content.slice(0, match.index).split('\n').length - 1 + leadNewlines
      const endLine = rule.style === 'indent'
        ? findIndentBlockEnd(lines, startLine)
        : findBraceBlockEnd(lines, startLine)
      // A one-line body (`function f() { return db.query(…) }`) has
      // endLine === startLine and is still a real function; only a block that
      // never closes *before* its own opening line is invalid.
      if (endLine < startLine) continue
      const resolvedName = rule.anonymous ? `anonymous@${startLine + 1}` : name
      const key = `${filePath}:${startLine + 1}:${resolvedName}`
      if (seen.has(key)) continue
      seen.add(key)
      const body = lines.slice(startLine, endLine + 1).join('\n')
      found.push({
        key,
        file: filePath,
        name: resolvedName,
        startLine: startLine + 1,
        endLine: endLine + 1,
        body,
        anonymous: Boolean(rule.anonymous),
        readsInput: REQUEST_INPUT_PATTERN.test(body),
        calls: collectCalls(body, name),
      })
      if (found.length >= MAX_FUNCTIONS) return found
    }
  }
  return found
}

/** Identifier-shaped call sites inside a body, minus the function itself. */
function collectCalls(body, selfName) {
  const calls = new Set()
  const re = /(?:^|[^.\w$])([A-Za-z_$][\w$]*)\s*\(/g
  let match
  while ((match = re.exec(body)) !== null) {
    const name = match[1]
    if (!name || name === selfName || NOT_A_NAME.has(name)) continue
    calls.add(name)
    if (calls.size >= MAX_CALLS_PER_FUNCTION) break
  }
  return calls
}

/**
 * HTTP entry points declared in one file. `handler` is '' for decorator-style
 * declarations (resolved to the next function) and for anonymous closures.
 */
export function detectEntryPoints(filePath, content) {
  const entries = []
  const lines = content.split(/\r?\n/)
  for (const rule of ENTRY_PATTERNS) {
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index]
      if (!line || line.length > 4_000) continue
      const match = rule.re.exec(line)
      if (!match) continue
      let handler = ''
      try {
        handler = rule.handler ? String(rule.handler(match) ?? '') : ''
      } catch {
        handler = ''
      }
      entries.push({
        file: filePath,
        line: index + 1,
        kind: rule.kind,
        route: String(rule.route(match) ?? '').slice(0, 200),
        handler,
        readsInput: REQUEST_INPUT_PATTERN.test(line),
        // Keep the declaration text: an inline registration such as
        // `app.get('/x', (req, res) => res.send(svc(req.query.id)))` has no
        // handler name, so the calls on this line are the only link from the
        // entry point into the code that actually does the work.
        text: line.slice(0, 1_000),
      })
      if (entries.length >= MAX_ENTRIES) return entries
    }
  }
  return entries
}

/** Innermost function containing a 1-based line, or null. */
function innermost(functions, line) {
  let best = null
  for (const fn of functions) {
    if (line < fn.startLine || line > fn.endLine) continue
    if (!best || (fn.endLine - fn.startLine) < (best.endLine - best.startLine)) best = fn
  }
  return best
}

/**
 * Analyse reachability across `files` (paths relative to `repoPath`).
 *
 * `read` lets a caller supply file contents (tests, or a pre-read cache) as
 * `relPath => string | null`. Never throws: a parse failure on one file only
 * removes that file's functions from the graph.
 */
export function analyseReachability(repoPath, files, { read } = {}) {
  const analysis = {
    files: 0,
    truncated: false,
    functions: [],
    entries: [],
    byFile: new Map(),
    entryFiles: new Set(),
    fileReadsInput: new Set(),
    reachable: new Map(),
    isolated: 0,
  }
  const readFile = typeof read === 'function'
    ? read
    : rel => readFileSync(`${repoPath}/${rel}`, 'utf8')
  const pathList = Array.isArray(files)
    ? files.map(file => (typeof file === 'string' ? file : file?.path)).filter(Boolean)
    : []
  if (pathList.length > MAX_FILES) analysis.truncated = true

  for (const relPath of pathList.slice(0, MAX_FILES)) {
    const cleanPath = String(relPath).replaceAll('\\', '/')
    let content
    try {
      content = readFile(cleanPath)
    } catch {
      continue
    }
    if (typeof content !== 'string' || content.length === 0) continue
    if (content.length > MAX_FILE_BYTES) continue
    analysis.files += 1
    if (REQUEST_INPUT_PATTERN.test(content)) analysis.fileReadsInput.add(cleanPath)
    let functions = []
    try {
      functions = extractFunctions(cleanPath, content)
    } catch {
      functions = []
    }
    if (functions.length) {
      analysis.functions.push(...functions)
      analysis.byFile.set(cleanPath, functions)
    }
    try {
      analysis.entries.push(...detectEntryPoints(cleanPath, content))
    } catch {
      // an unparseable route table only costs us entry points
    }
  }

  // Name index for the call graph. Resolution is deliberately name-only: we do
  // not resolve imports or scopes, so every same-named definition is a
  // candidate. Over-approximating keeps us from missing real paths; the prompt
  // tells the agent the edges are candidates, not proven calls.
  const byName = new Map()
  const byKey = new Map()
  for (const fn of analysis.functions) {
    byKey.set(fn.key, fn)
    const list = byName.get(fn.name) ?? []
    if (list.length < MAX_CANDIDATES_PER_NAME) list.push(fn.key)
    byName.set(fn.name, list)
  }

  const seen = new Map() // key -> { tainted, depth }
  const queue = []
  const enqueue = (key, tainted, depth) => {
    const prev = seen.get(key)
    if (prev && prev.depth <= depth && (prev.tainted || !tainted)) return
    seen.set(key, { tainted: prev ? prev.tainted || tainted : tainted, depth })
    queue.push(key)
  }

  for (const entry of analysis.entries) {
    const candidates = entry.handler ? byName.get(entry.handler) ?? [] : []
    if (candidates.length === 0) {
      // Decorator style, anonymous closure, or a handler defined elsewhere:
      // fall back to the function that contains the declaration.
      const owner = innermost(analysis.byFile.get(entry.file) ?? [], entry.line)
      if (owner) {
        enqueue(owner.key, entry.readsInput || owner.readsInput, 0)
      } else {
        // Top-level route registration (typical for Express/PHP, and for an
        // inline `app.get('/x', (req, res) => res.send(service(req.query.id)))`):
        // the file itself is the entry, so top-level code counts as reachable
        // and every function the registration line calls is a real entry too.
        analysis.entryFiles.add(entry.file)
        for (const name of collectCalls(entry.text ?? '', '')) {
          for (const target of byName.get(name) ?? []) {
            const targetFn = byKey.get(target)
            enqueue(target, entry.readsInput || Boolean(targetFn?.readsInput), 0)
          }
        }
      }
      continue
    }
    for (const key of candidates) {
      const fn = byKey.get(key)
      enqueue(key, entry.readsInput || Boolean(fn?.readsInput), 0)
    }
  }

  while (queue.length > 0) {
    const key = queue.shift()
    const state = seen.get(key)
    const fn = byKey.get(key)
    if (!state || !fn) continue
    if (state.depth >= MAX_REACH_DEPTH) continue
    for (const name of fn.calls) {
      for (const target of byName.get(name) ?? []) {
        const targetFn = byKey.get(target)
        const tainted = state.tainted || Boolean(targetFn?.readsInput)
        enqueue(target, tainted, state.depth + 1)
      }
    }
  }

  analysis.reachable = seen
  analysis.isolated = analysis.functions.filter(fn => !seen.has(fn.key)).length
  return analysis
}

/**
 * Bucket a scan signal by reachability.
 *
 * - `tainted`   — a path from an HTTP entry point reaches this function and
 *                 request input is read somewhere along it.
 * - `reachable` — a path from an entry point reaches this function.
 * - `isolated`  — no path from any entry point was found.
 * - `unknown`   — no analysis was run, or the file could not be parsed.
 */
export function classifySignal(signal, analysis) {
  if (!analysis) return 'unknown'
  const functions = analysis.byFile?.get(signal.filePath) ?? []
  const owner = innermost(functions, signal.line)
  if (!owner) {
    // Top-level code: it runs when the file is loaded, so it is only as
    // reachable as the file is.
    if (analysis.entryFiles?.has(signal.filePath)) return 'reachable'
    if (analysis.fileReadsInput?.has(signal.filePath)) return 'reachable'
    return 'unknown'
  }
  const state = analysis.reachable?.get(owner.key)
  if (!state) return 'isolated'
  return state.tainted ? 'tainted' : 'reachable'
}

/** Attach `reach` to each signal (returns new objects; input is not mutated). */
export function annotateSignals(signals, analysis) {
  if (!Array.isArray(signals) || signals.length === 0) return signals ?? []
  if (!analysis) return signals
  return signals.map(signal => ({ ...signal, reach: classifySignal(signal, analysis) }))
}

/** One-line summary used by both the prompt section and the run log. */
export function reachabilityStats(analysis) {
  if (!analysis) return null
  let tainted = 0
  for (const state of analysis.reachable?.values?.() ?? []) if (state.tainted) tainted += 1
  return {
    files: analysis.files,
    functions: analysis.functions.length,
    entries: analysis.entries.length,
    reachable: analysis.reachable?.size ?? 0,
    tainted,
    isolated: analysis.isolated,
    truncated: analysis.truncated,
  }
}

/**
 * Render the entry-point map as a prompt section. This is what lets the agent
 * start from "where does external input come in" instead of grepping blindly,
 * and it explains how the reach labels on the signal table were derived.
 */
export function formatAttackSurfaceSection(analysis) {
  const stats = reachabilityStats(analysis)
  if (!stats || (stats.entries === 0 && stats.functions === 0)) return ''
  const lines = [
    '# 攻击面地图（静态推导）',
    '',
    `共识别 ${stats.entries} 个入口点、${stats.functions} 个函数；其中 ${stats.reachable} 个函数可从入口到达（${stats.tainted} 个路径上出现过读取请求参数的代码）。`,
    '入口点来自框架路由声明（Express/Koa/Fastify、Flask/FastAPI、Spring、Go 路由、Django、Laravel）。',
    '**这是按同名函数推导的调用图，不是类型/作用域解析的结果**：同名函数会有多个候选，动态派发、反射、跨语言调用都看不到。',
    '它的用途是给你一个入口清单和优先级，不能替代你顺着变量确认数据流。',
  ]
  const entries = analysis.entries.slice(0, 40)
  if (entries.length > 0) {
    lines.push(
      '',
      '| # | 路由 | 位置 | 处理函数 | 声明处取参 |',
      '| --- | --- | --- | --- | --- |',
    )
    entries.forEach((entry, index) => {
      const route = String(entry.route || '(未解析)').replaceAll('|', '\\|')
      const location = `${entry.file}:${entry.line}`.replaceAll('|', '\\|')
      const handler = String(entry.handler || '(匿名/未解析)').replaceAll('|', '\\|')
      lines.push(`| ${index + 1} | \`${route}\` | ${location} | ${handler} | ${entry.readsInput ? '是' : '否'} |`)
    })
    if (analysis.entries.length > entries.length) {
      lines.push('', `（入口过多，仅列出前 ${entries.length} 个；共 ${analysis.entries.length} 个。）`)
    }
  } else {
    lines.push('', '未识别到框架路由声明。这可能是一个库/CLI 项目，入口在别处——仍按下面的线索逐条核实。')
  }
  return lines.join('\n')
}

export { MAX_FILES as REACH_MAX_FILES, MAX_REACH_DEPTH }
