const API = '/dsh-codesentry/api'

const LABELS = {
  taskStatus: { draft: '草稿', scheduled: '已排期', running: '运行中', paused: '已暂停', completed: '已完成', failed: '失败', cancelled: '已取消' },
  findingStatus: { open: '待确认', verified: '已确认', ignored: '已忽略', false_positive: '误报', fixed: '已修复' },
  severity: { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示' },
  trigger: { manual: '手动', schedule: '定时', tool: 'Agent 工具' },
  schedule: { manual: '手动触发', once: '定时一次', cron: 'Cron 周期', interval: '固定间隔' },
  auditScope: { full: '全量审计', incremental: '增量审计（只看变更）' },
  runStatus: { running: '运行中', paused: '已暂停', completed: '已完成', failed: '失败', cancelled: '已取消' },
  chainStatus: { candidate: '候选', confirmed: '确认成立', 'needs-review': '需人工确认', rejected: '不成立' },
}

const FINDINGS_PAGE_SIZE = 20

const state = {
  data: null,
  tab: (new URLSearchParams(location.search).get('tab')) || 'tasks',
  filters: { task: '', status: '', severity: '', q: '' },
  findingsPage: 1,
  selected: new Set(),
  knownFindingIds: null,
  notifiedFindings: new Set(),
  modalOpen: false,
  lastRender: 0,
  models: null,
  interactingUntil: 0,
  renderPending: false,
  rafPending: false,
  pendingForce: false,
  paintedTab: null,
}

const panel = () => document.getElementById('panel')

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function fmtDate(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = number => String(number).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

/** 1234567 → "1,234,567"（大数字展示用）。 */
function fmtNumber(value) {
  return Number(value ?? 0).toLocaleString('en-US')
}

function toLocalInput(value) {
  if (!value) return ''
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return ''
  const pad = number => String(number).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function fmtDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return ''
  const seconds = Math.round(ms / 1000)
  if (seconds < 60) return `${seconds} 秒`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} 分 ${String(seconds % 60).padStart(2, '0')} 秒`
  return `${Math.floor(minutes / 60)} 小时 ${minutes % 60} 分`
}

function runElapsed(run) {
  const start = Date.parse(run?.started_at ?? '')
  if (Number.isNaN(start)) return ''
  const end = run.finished_at ? Date.parse(run.finished_at) : Date.now()
  if (Number.isNaN(end)) return ''
  return fmtDuration(end - start)
}

/** Approximate scan progress for a task's latest run or a run row. */
function progressHtml(run) {
  if (!run) return '<span class="path">—</span>'
  const progress = run.progress ?? {}
  const running = run.status === 'running'
  const shards = Array.isArray(run.shards) && run.shards.length > 0
    ? run.shards
    : Array.isArray(progress.shards) && progress.shards.length > 0
      ? progress.shards
      : null
  const percent = Number.isFinite(progress.percent)
    ? Math.max(0, Math.min(100, Number(progress.percent)))
    : null
  const parts = []
  if (progress.stage) parts.push(progress.stage)
  if (shards) {
    const finished = shards.filter(shard => shard.status === 'completed').length
    parts.push(`切片 ${finished}/${shards.length}`)
  } else if (progress.total) {
    parts.push(`类型 ${progress.done ?? 0}/${progress.total}`)
  }
  if (progress.steps) parts.push(`${progress.steps} 步`)
  if (progress.toolCalls) parts.push(`${progress.toolCalls} 次工具调用`)
  if (progress.lastTool) parts.push(`最近工具 ${progress.lastTool}`)
  // Issue #10: file-coverage is auto-inferred from read tool calls; show it
  // whenever the ledger has data (shard runs also see it via shard strips).
  const coverageTotal = Number.isFinite(progress.coverageTotal) ? progress.coverageTotal : null
  const coverageRead = Number.isFinite(progress.coverageRead) ? progress.coverageRead : null
  if (coverageTotal && coverageRead !== null) {
    parts.push(`覆盖 ${coverageRead}/${coverageTotal} 文件（${progress.coveragePct ?? Math.round((coverageRead / coverageTotal) * 100)}%）`)
  } else if (progress.readFiles) {
    parts.push(`已读 ${progress.readFiles} 文件`)
  }
  if (progress.findings) parts.push(`${progress.findings} 个漏洞`)
  if (progress.chains) parts.push(`${progress.chains} 条组合链`)
  if (running) {
    const elapsed = runElapsed(run)
    if (elapsed) parts.push(`已运行 ${elapsed}`)
    if (progress.prompt) parts.push(progress.prompt)
  }
  const shardHtml = shards ? shardStripHtml(shards) : ''
  const indeterminate = percent === null && running
  const width = percent === null ? (running ? 35 : 0) : percent
  // "最后活动 Ns 前" so the user can tell a thinking model from a stuck one.
  // The timestamp is re-rendered locally every second without rebuilding the DOM.
  let liveHtml = ''
  if (running) {
    const since = progress.idleSeconds
      ?? (progress.lastEventAt || progress.updatedAt ? Math.round((Date.now() - Date.parse(progress.lastEventAt || progress.updatedAt)) / 1000) : null)
    const stalled = progress.stalled || (Number.isFinite(since) && since >= 120)
    const sinceLabel = Number.isFinite(since)
      ? `最后活动 <span class="live-since" data-since="${since}">${fmtIdle(since)}</span>前`
      : '最后活动 <span class="live-since">刚刚</span>'
    liveHtml = `<div class="progress-live${stalled ? ' stalled' : ''}">
      <span class="live-dot${stalled ? '' : ' on'}"></span>
      <span>${sinceLabel}</span>
      ${stalled ? '<span class="live-warn">长时间无活动，疑似卡住（仍会自动续跑/兜底）</span>' : ''}
    </div>`
  }
  return `<div class="progress ${esc(run.status)}${running && (progress.stalled) ? ' stalled' : ''}">
    <div class="progress-bar${indeterminate ? ' indeterminate' : ''}"><span style="width:${width}%"></span></div>
    <div class="progress-meta">${esc(parts.join(' · ') || '—')}</div>
    ${progress.note ? `<div class="progress-note" title="${esc(progress.note)}">${esc(progress.note)}</div>` : ''}
    ${shardHtml}
    ${liveHtml}
  </div>`
}

const SHARD_STATE_LABELS = {
  pending: '待审计',
  running: '审计中',
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
}

/** One chip per slice: coverage of read files plus its state. */
function shardStripHtml(shards) {
  const chips = shards.map(shard => {
    const total = Number(shard.fileCount) || 0
    const read = Number(shard.readCount) || 0
    const ratio = total > 0 ? Math.round((read / total) * 100) : 0
    const label = SHARD_STATE_LABELS[shard.status] ?? shard.status
    const title = `${shard.name}（${shard.path || '.'}）· ${label} · 已读 ${read}/${total} 个文件（${ratio}%）`
    return `<span class="shard-chip ${esc(shard.status)}" title="${esc(title)}">
      <span class="shard-name">${esc(shard.name)}</span>
      <span class="shard-ratio">${read}/${total}</span>
    </span>`
  }).join('')
  return `<div class="shard-strip">${chips}</div>`
}

/** Human readable "N seconds/minutes ago". */
function fmtIdle(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return '刚刚'
  if (seconds < 5) return '刚刚'
  if (seconds < 60) return `${seconds} 秒`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} 分 ${String(seconds % 60).padStart(2, '0')} 秒`
  return `${Math.floor(minutes / 60)} 小时 ${minutes % 60} 分`
}

async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...options.headers }
  const response = await fetch(`${API}${path}`, {
    headers,
    ...options,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  })
  let payload = {}
  try {
    payload = await response.json()
  } catch {
    payload = {}
  }
  if (!response.ok) throw new Error(payload.error || `请求失败（${response.status}）`)
  return payload
}

let toastTimer = null
function toast(message, isError = false) {
  const node = document.getElementById('toast')
  node.textContent = message
  node.className = `toast${isError ? ' error' : ''}`
  if (toastTimer) clearTimeout(toastTimer)
  toastTimer = setTimeout(() => node.classList.add('hidden'), 3200)
}

function download(url) {
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = ''
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
}

function badge(value, label, kind = value) {
  return `<span class="badge ${esc(kind)}">${esc(label)}</span>`
}

function taskLabel(task) {
  return `<span>${esc(task.name)}</span>`
}

function openModal(title, bodyHtml, footHtml, onMount) {
  const overlay = document.getElementById('overlay')
  const modal = document.getElementById('modal')
  modal.innerHTML = `
    <div class="modal-head">
      <h3>${esc(title)}</h3>
      <button class="x" type="button" data-close="1">×</button>
    </div>
    <div class="modal-body">${bodyHtml}</div>
    <div class="modal-foot">${footHtml}</div>`
  overlay.classList.remove('hidden')
  state.modalOpen = true
  modal.querySelector('[data-close]')?.addEventListener('click', closeModal)
  if (onMount) onMount(modal)
}

function closeModal() {
  document.getElementById('overlay').classList.add('hidden')
  document.getElementById('modal').innerHTML = ''
  state.modalOpen = false
}

// Non-blocking replacement for window.confirm(): native confirm freezes the
// whole page (and every animation on it) until dismissed, which reads as a
// freeze. This resolves a promise and never blocks the main thread.
function confirmDialog(message, { okText = '确定', cancelText = '取消', danger = true } = {}) {
  return new Promise(resolve => {
    let settled = false
    const finish = value => {
      if (settled) return
      settled = true
      closeModal()
      resolve(value)
    }
    openModal('请确认', `<p class="confirm-text">${esc(message)}</p>`, `
      <span class="btn-group">
        <button class="btn ghost" type="button" data-confirm-cancel>${esc(cancelText)}</button>
        <button class="btn ${danger ? 'danger' : 'primary'}" type="button" data-confirm-ok>${esc(okText)}</button>
      </span>`, modal => {
      modal.querySelector('[data-confirm-ok]').addEventListener('click', () => finish(true))
      modal.querySelector('[data-confirm-cancel]').addEventListener('click', () => finish(false))
      modal.querySelector('[data-close]')?.addEventListener('click', () => finish(false))
      // Escape / overlay clicks route through closeModal; capture that too.
      modal.querySelector('[data-confirm-ok]').focus()
    })
    // If the dialog is closed by other means (Escape / overlay), treat as cancel.
    const overlay = document.getElementById('overlay')
    const observer = new MutationObserver(() => {
      if (overlay.classList.contains('hidden') && !settled) {
        settled = true
        observer.disconnect()
        resolve(false)
      }
    })
    observer.observe(overlay, { attributes: true, attributeFilter: ['class'] })
  })
}

// Directory browser as a nested dialog so the task form stays visible behind it.
function openDirPicker(startPath, onPick) {
  const overlay = document.createElement('div')
  overlay.className = 'overlay overlay-nested'
  overlay.innerHTML = `
    <div class="modal dir-dialog" role="dialog" aria-modal="true" aria-label="选择代码目录">
      <div class="modal-head">
        <h3>选择代码目录</h3>
        <button class="x" type="button" data-dir-close>×</button>
      </div>
      <div class="modal-body">
        <div class="dir-bar">
          <button class="btn small" type="button" data-dir-root>根目录</button>
          <button class="btn small" type="button" data-dir-up>上一级</button>
          <input class="dir-path" data-dir-path placeholder="输入目录路径后回车">
          <button class="btn small" type="button" data-dir-go>前往</button>
        </div>
        <div class="dir-crumbs" data-dir-crumbs></div>
        <div class="dir-shortcuts" data-dir-shortcuts hidden></div>
        <div class="dir-list" data-dir-list></div>
      </div>
      <div class="modal-foot">
        <span class="path" data-dir-current></span>
        <span class="btn-group">
          <button class="btn ghost" type="button" data-dir-close>取消</button>
          <button class="btn primary" type="button" data-dir-pick>选择当前目录</button>
        </span>
      </div>
    </div>`
  document.body.appendChild(overlay)

  const list = overlay.querySelector('[data-dir-list]')
  const pathInput = overlay.querySelector('[data-dir-path]')
  const currentLabel = overlay.querySelector('[data-dir-current]')
  const crumbs = overlay.querySelector('[data-dir-crumbs]')
  const shortcuts = overlay.querySelector('[data-dir-shortcuts]')
  const current = { path: '', parent: null }
  let closed = false
  const close = () => {
    if (closed) return
    closed = true
    document.removeEventListener('keydown', onKey, true)
    overlay.remove()
  }
  const onKey = event => {
    if (event.key === 'Escape') {
      event.preventDefault()
      event.stopPropagation()
      close()
    }
  }
  document.addEventListener('keydown', onKey, true)

  const renderCrumbs = path => {
    crumbs.innerHTML = ''
    if (!path) {
      crumbs.textContent = '请选择盘符或快捷位置'
      return
    }
    const parts = []
    let acc = ''
    const normalized = path.replaceAll('\\', '/')
    for (const segment of normalized.split('/').filter(Boolean)) {
      if (!acc && /^[A-Za-z]:$/.test(segment)) acc = `${segment}/`
      else acc = acc ? acc.replace(/\/?$/, '/') + segment : `/${segment}`
      parts.push({ name: segment, path: acc.replace(/\/$/, '') || '/' })
    }
    if (parts.length === 0) {
      crumbs.textContent = '/'
      return
    }
    parts.forEach((part, index) => {
      const button = document.createElement('button')
      button.type = 'button'
      button.className = 'dir-crumb'
      button.textContent = part.name
      button.addEventListener('click', () => loadDirs(part.path))
      crumbs.appendChild(button)
      if (index < parts.length - 1) {
        const separator = document.createElement('span')
        separator.className = 'dir-crumb-sep'
        separator.textContent = '/'
        crumbs.appendChild(separator)
      }
    })
  }

  // 快捷位置（主目录/桌面/…）+ 最近使用的代码目录，避免每次都从盘符根部一层层点。
  const renderShortcuts = payload => {
    const groups = []
    if (payload.quick?.length) groups.push({ label: '快捷位置', items: payload.quick })
    if (payload.recent?.length) groups.push({ label: '最近使用', items: payload.recent.map(path => ({ name: basename(path), path })) })
    if (!groups.length) {
      shortcuts.hidden = true
      shortcuts.innerHTML = ''
      return
    }
    shortcuts.hidden = false
    shortcuts.innerHTML = groups.map(group => `<div class="dir-shortcut-group"><span class="dir-shortcut-label">${esc(group.label)}</span>${group.items.map(item => `<button type="button" class="dir-shortcut" data-dir="${esc(item.path)}" title="${esc(item.path)}">${esc(item.name)}</button>`).join('')}</div>`).join('')
  }

  const basename = p => String(p ?? '').replace(/[\\/]+$/, '').split(/[\\/]/).filter(Boolean).pop() || p

  let landed = false
  const loadDirs = async path => {
    list.innerHTML = '<div class="dir-empty">加载中…</div>'
    try {
      const payload = await api(`/fs/dirs?path=${encodeURIComponent(path)}`)
      current.path = payload.path
      current.parent = payload.parent
      pathInput.value = payload.path
      currentLabel.textContent = payload.path || (payload.home ? '请选择目录' : '未选择目录')
      renderCrumbs(payload.path)
      renderShortcuts(payload)
      list.innerHTML = payload.dirs.length === 0
        ? '<div class="dir-empty">该目录下没有子目录</div>'
        : payload.dirs.map(dir => `<button class="dir-item" type="button" data-dir="${esc(dir.path)}" title="${esc(dir.path)}"><span class="dir-name">${esc(dir.name)}</span><span class="dir-full">${esc(dir.path)}</span></button>`).join('')
      // 首次打开且未指定起始目录时，若拿到主目录则直接落到主目录，而不是停在盘符列表。
      if (!landed && path === '' && payload.home) {
        landed = true
        loadDirs(payload.home)
      }
    } catch (error) {
      current.path = ''
      current.parent = null
      currentLabel.textContent = '未选择目录'
      renderCrumbs('')
      list.innerHTML = `<div class="dir-empty">${esc(error.message)}</div>`
      if (path) {
        toast('无法访问该目录，已返回根目录', true)
        loadDirs('')
      }
    }
  }

  overlay.addEventListener('click', event => {
    if (event.target === overlay) close()
  })
  overlay.querySelectorAll('[data-dir-close]').forEach(button => button.addEventListener('click', close))
  overlay.querySelector('[data-dir-root]').addEventListener('click', () => loadDirs(''))
  overlay.querySelector('[data-dir-up]').addEventListener('click', () => {
    if (current.parent) loadDirs(current.parent)
    else loadDirs('')
  })
  overlay.querySelector('[data-dir-go]').addEventListener('click', () => loadDirs(pathInput.value.trim()))
  pathInput.addEventListener('keydown', event => {
    if (event.key === 'Enter') {
      event.preventDefault()
      loadDirs(pathInput.value.trim())
    }
  })
  const handleChildClick = event => {
    const item = event.target.closest('[data-dir]')
    if (item) loadDirs(item.dataset.dir)
  }
  list.addEventListener('click', handleChildClick)
  shortcuts.addEventListener('click', handleChildClick)
  overlay.querySelector('[data-dir-pick]').addEventListener('click', () => {
    const chosen = current.path || pathInput.value.trim()
    if (!chosen) return toast('请先选择目录', true)
    onPick(chosen)
    close()
  })

  loadDirs(startPath)
}

/**
 * Capture/restore scroll positions (page + every horizontal table wrapper) so
 * silent refreshes no longer yank the user back to the left edge while they
 * are reading the right-hand action buttons.
 */
function captureScroll() {
  const wraps = [...document.querySelectorAll('#panel .table-wrap')]
  return {
    y: window.scrollY,
    wraps: wraps.map(node => ({ left: node.scrollLeft, top: node.scrollTop })),
  }
}

function restoreScroll(snapshot) {
  if (!snapshot) return
  window.scrollTo({ top: snapshot.y ?? 0, left: 0, behavior: 'auto' })
  const wraps = document.querySelectorAll('#panel .table-wrap')
  snapshot.wraps?.forEach((saved, index) => {
    const node = wraps[index]
    if (!node) return
    applyScrollInstant(node, saved.left, saved.top)
  })
}

// Programmatic scroll restoration must be INSTANT. .table-wrap has
// scroll-behavior:smooth (style.css), so assigning scrollTop/scrollLeft would
// otherwise animate the jump — during the 4s silent refresh that smooth glide
// fights the user's own scroll/drag, which reads as "the table keeps sliding
// on its own / won't scroll". Temporarily force auto for the assignment.
function applyScrollInstant(node, left, top) {
  const prev = node.style.scrollBehavior
  node.style.scrollBehavior = 'auto'
  if (typeof left === 'number') node.scrollLeft = left
  if (typeof top === 'number') node.scrollTop = top
  node.style.scrollBehavior = prev
}

async function load({ silent = false } = {}) {
  try {
    const snapshot = captureScroll()
    state.data = await api('/state')
    detectNewFindings()
    renderAll()
    if (silent) restoreScroll(snapshot)
    state.lastRender = Date.now()
  } catch (error) {    if (!silent) toast(error.message, true)
  }
}

// 实时通知：state 轮询后对比上次已知的漏洞 id 集合，新出现的高危/严重漏洞
// 用 toast 提示。首帧只建立基线（避免把页面打开前的历史全部弹出）。
const NOTIFY_SEVERITIES = new Set(['critical', 'high'])
function detectNewFindings() {
  const list = Array.isArray(state.data?.findings) ? state.data.findings : []
  const ids = new Set(list.map(finding => finding.id))
  if (state.knownFindingIds === null) {
    state.knownFindingIds = ids
    return
  }
  const fresh = []
  for (const finding of list) {
    if (!state.knownFindingIds.has(finding.id) && NOTIFY_SEVERITIES.has(finding.severity)) {
      fresh.push(finding)
    }
  }
  state.knownFindingIds = ids
  // 删除/刷新后已不存在的选中项从选择集中剔除，避免批量操作命中幽灵 id。
  if (state.selected.size > 0) {
    for (const sid of [...state.selected]) {
      if (!ids.has(sid)) state.selected.delete(sid)
    }
  }
  if (fresh.length === 0) return
  if (fresh.length === 1) {
    const f = fresh[0]
    toast(`发现新漏洞：${f.title}（${LABELS.severity[f.severity] ?? f.severity}）`, f.severity === 'critical')
  } else {
    const critical = fresh.filter(f => f.severity === 'critical').length
    toast(`发现 ${fresh.length} 个新漏洞${critical ? `（含 ${critical} 个严重）` : ''}`, critical > 0)
  }
}

function renderAll() {
  if (!state.data) return
  renderStats()
  renderCounts()
  renderPageChrome()
  renderPanel()
  document.getElementById('data-dir').textContent = state.data.dataDir
}

const STAT_ICONS = {
  tasks: '<path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2"/><rect x="9" y="3" width="6" height="4" rx="1"/><path d="m9 14 2 2 4-4"/>',
  running: '<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v4.5h4.5"/><path d="M12 8v4l3 2"/>',
  findings: '<path d="M12 2.5 20 6v5.5c0 4.7-3.3 7.9-8 9.5-4.7-1.6-8-4.8-8-9.5V6z"/><path d="M12 8v5"/><circle cx="12" cy="16.5" r=".6" fill="currentColor"/>',
}
function statIcon(name) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${STAT_ICONS[name]}</svg>`
}

function renderStats() {
  const stats = state.data.stats
  const cards = [
    { label: '审计任务', value: stats.tasks, hint: `<b>${stats.scheduled}</b> 个已排期`, cls: '', icon: 'tasks' },
    { label: '运行中', value: stats.running, hint: stats.paused ? `<b>${stats.paused}</b> 个已暂停` : '并发审计会话', cls: 'ok', icon: 'running' },
    { label: '待确认漏洞', value: stats.openFindings, hint: `另有 ${stats.verifiedFindings} 已确认 · ${stats.ignoredFindings} 已忽略`, cls: 'warn', icon: 'findings' },
  ]
  const html = cards
    .map(card => `<div class="kpi ${card.cls}">
      <div class="k-label">${statIcon(card.icon)}${card.label}</div>
      <div class="k-val">${card.value}</div>
      <div class="k-hint">${card.hint}</div>
    </div>`)
    .join('')
  // Only touch the DOM when the card markup actually changed: rewriting
  // innerHTML every 4s silent tick causes needless reflow/layout jitter.
  const host = document.getElementById('stats')
  if (host.dataset.sig !== html) {
    host.innerHTML = html
    host.dataset.sig = html
  }
  document.getElementById('sys-running').textContent = stats.running
}

const PAGE_TITLES = { tasks: '审计任务', findings: '漏洞管理', prompts: '审计提示词', skills: '审计 Skill', runs: '运行记录', settings: '设置' }
const TOP_ACTIONS = {
  tasks: '<button class="btn" data-action="export-task-report"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/></svg>导出报告</button><button class="btn primary" data-action="new-task"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>新建任务</button>',
  findings: '<button class="btn" data-action="refresh"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v4.5h-4.5"/></svg>刷新</button>',
  prompts: '<button class="btn primary" data-action="new-prompt"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>新建提示词</button><button class="btn" data-action="import-prompts">导入 YAML</button><button class="btn" data-action="export-prompts">导出 YAML</button>',
  skills: '<button class="btn primary" data-action="new-skill"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>新建 Skill</button><button class="btn" data-action="import-skills">导入 Skill</button><button class="btn" data-action="export-skills">导出全部 ZIP</button>',
  runs: '<button class="btn" data-action="refresh"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v4.5h-4.5"/></svg>刷新</button>',
  settings: '',
}

function renderPageChrome() {
  const title = PAGE_TITLES[state.tab] ?? ''
  const pageTitle = document.getElementById('page-title')
  if (pageTitle && pageTitle.textContent !== title) pageTitle.textContent = title
  const top = document.getElementById('top-actions')
  if (top) {
    const html = TOP_ACTIONS[state.tab] ?? ''
    // Avoid rebuilding the top action bar on every 4s silent tick — rewriting
    // innerHTML drops the pressed/focus state and can swallow a click landing
    // right as the poll fires.
    if (top.dataset.sig !== html) {
      top.innerHTML = html
      top.dataset.sig = html
    }
  }
}

function renderCounts() {
  document.getElementById('count-tasks').textContent = state.data.tasks.length
  document.getElementById('count-findings').textContent = state.data.findings.length
  document.getElementById('count-prompts').textContent = state.data.prompts.length
  document.getElementById('count-skills').textContent = state.data.skills.length
  document.getElementById('count-runs').textContent = state.data.runs.length
}

// Coalesce every render request within one animation frame into a single
// rebuild, so a burst of state changes (poll + click + ticker) never paints
// the panel more than once per frame — the main source of stutter.
function scheduleRender(options = {}) {
  if (options.force) state.pendingForce = true
  if (state.rafPending) return
  state.rafPending = true
  requestAnimationFrame(() => {
    state.rafPending = false
    const force = state.pendingForce
    state.pendingForce = false
    paintPanel({ force })
  })
}

function paintPanel({ force = false } = {}) {
  if (!state.data) return
  // While the user is pressing/holding inside the panel (dragging a scrollbar,
  // selecting text, mid-click) defer the rebuild: replacing innerHTML under the
  // cursor is exactly what makes the horizontal scrollbar feel "拉不动".
  // A deferred render is picked up by the next tick once interaction ends.
  if (!force && Date.now() < state.interactingUntil) {
    state.renderPending = true
    return
  }
  state.renderPending = false
  const render = {
    tasks: renderTasks,
    findings: renderFindings,
    prompts: renderPrompts,
    skills: renderSkills,
    runs: renderRuns,
    settings: renderSettings,
  }[state.tab]
  // Skip the DOM rebuild when nothing changed: rebuilding resets horizontal
  // scroll and can swallow an in-flight button click. The volatile "最后活动
  // Ns 前" counter is excluded from the comparison — the 1s ticker updates it
  // in place without a rebuild.
  const normalize = text => text.replace(/data-since="\d+"/g, 'data-since=""').replace(/panel entering/g, 'panel')
  // Row-in animation only when the tab actually changes (or the panel was
  // empty): re-animating every row on an in-place data refresh looks flickery.
  const structural = state.tab !== state.paintedTab || !panel().innerHTML
  const html = `<div class="panel${structural ? ' entering' : ''}">${render()}</div>`
  if (panel().innerHTML && normalize(panel().innerHTML) === normalize(html)) return
  // Keep the panel's scroll offset across a rebuild so the table never jumps
  // back to the top when data refreshes underneath the user.
  const scroll = capturePanelScroll()
  panel().innerHTML = html
  state.paintedTab = state.tab
  bindPanelExtras()
  restorePanelScroll(scroll)
}

// Backwards-compatible direct render (used where an immediate, non-coalesced
// paint is genuinely wanted, e.g. first load). Coalescing happens in
// scheduleRender for interactive paths.
function renderPanel({ force = false } = {}) {
  paintPanel({ force })
}

function capturePanelScroll() {
  const wrap = panel().querySelector('.table-wrap')
  return wrap ? { left: wrap.scrollLeft, top: wrap.scrollTop } : null
}

function restorePanelScroll(snapshot) {
  if (!snapshot) return
  const wrap = panel().querySelector('.table-wrap')
  if (!wrap) return
  applyScrollInstant(wrap, snapshot.left, snapshot.top)
}

function renderTasks() {
  const tasks = state.data.tasks
  const rows = tasks.map(task => {
    const running = task.status === 'running'
    const paused = task.status === 'paused'
    // A run that was interrupted (network drop, API quota, exhausted retries) is
    // left as failed by older versions but still has a durable session; offering
    // 「继续」 lets the user pick it back up instead of restarting from zero.
    const recoverable = !running && !paused
      && task.status === 'failed'
      && Boolean(task.latest_run?.session_id)
    const promptNames = task.prompt_names.length
      ? task.prompt_names.map(name => `<span class="badge info">${esc(name)}</span>`).join(' ')
      : '<span class="path">未选择提示词</span>'
    const scope = task.audit_mode === 'skill'
      ? (task.skill_name
          ? `<span class="badge skill">Skill</span> <span class="badge info">${esc(task.skill_name)}</span>`
          : '<span class="badge danger">Skill 已删除</span>')
      : `${promptNames}${task.audit_scope === 'incremental' ? ' <span class="badge">增量</span>' : ''}`
    const schedule = task.schedule_type === 'manual'
      ? `<span class="badge manual">手动</span>`
      : `<span class="badge ${task.schedule_type}">${LABELS.schedule[task.schedule_type] ?? task.schedule_type}</span>${task.next_run_at ? `<small class="path">下次：${esc(fmtDate(task.next_run_at))}</small>` : ''}`
    return `<tr>
      <td class="title-cell">${taskLabel(task)}<small>${esc(task.repo_path)}</small></td>
      <td>${scope}</td>
      <td class="nowrap">${schedule}</td>
      <td>${badge(task.status, LABELS.taskStatus[task.status] ?? task.status)}${task.enabled ? '' : ' <span class="path">调度停用</span>'}</td>
      <td>${progressHtml(task.latest_run)}</td>
      <td class="nowrap">${task.finding_stats.total} 个 / 待确认 ${task.finding_stats.open}</td>
      <td class="nowrap">${esc(fmtDate(task.last_run_at))}</td>
      <td class="nowrap"><div class="btn-group">
        ${running
          ? `<button class="btn small" data-action="pause-task" data-id="${task.id}">暂停</button><button class="btn small danger" data-action="cancel-task" data-id="${task.id}">取消</button>`
          : paused
            ? `<button class="btn small primary" data-action="resume-task" data-id="${task.id}">继续</button><button class="btn small" data-action="run-task" data-id="${task.id}">重新开始</button>`
            : recoverable
              ? `<button class="btn small primary" data-action="resume-task" data-id="${task.id}">继续</button><button class="btn small" data-action="run-task" data-id="${task.id}">重新开始</button>`
              : `<button class="btn small primary" data-action="run-task" data-id="${task.id}">运行</button>`}
        <button class="btn small" data-action="edit-task" data-id="${task.id}">编辑</button>
        <button class="btn small" data-action="report-task" data-id="${task.id}">导出报告</button>
        ${task.schedule_type === 'manual'
          ? ''
          : `<button class="btn small" data-action="toggle-task" data-id="${task.id}" data-enabled="${task.enabled ? '1' : '0'}">${task.enabled ? '停用调度' : '启用调度'}</button>`}
        <button class="btn small danger" data-action="delete-task" data-id="${task.id}">删除</button>
      </div></td>
    </tr>`
  }).join('')

  return `
    <div class="panel-head">
      <div><h3>审计任务 <span class="badge info">${tasks.length}</span></h3><div class="sub">支持按漏洞提示词或按审计 Skill 创建独立审计会话；未选择的范围不会被审计。</div></div>
    </div>
    ${tasks.length === 0
      ? `<div class="empty"><strong>还没有审计任务</strong>新建任务，选择代码目录与审计范围后即可开始审计。<br><br><button class="btn primary" data-action="new-task">新建任务</button></div>`
      : `<div class="table-wrap"><table><thead><tr><th>任务</th><th>审计范围</th><th>调度</th><th>状态</th><th>进度</th><th>漏洞</th><th>最近运行</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>`}`
}

/** 漏洞列表分页条：上一页/下一页 + 数字页码（带省略号），每页 20 条。 */
function findingsPaginationHtml(totalItems, totalPages, currentPage) {
  const pageButton = (page, label, cls = '', disabled = false) =>
    `<button class="btn small page-btn ${cls}" data-page="${page}" ${disabled || page === currentPage ? 'disabled' : ''}>${label}</button>`
  // 页码窗口：当前页前后各 1 页，首尾页常驻，间隔用省略号占位。
  const pages = new Set([1, totalPages, currentPage - 1, currentPage, currentPage + 1])
  const numbers = [...pages].filter(page => page >= 1 && page <= totalPages).sort((a, b) => a - b)
  let numberHtml = ''
  let previous = 0
  for (const page of numbers) {
    if (page - previous > 1) numberHtml += '<span class="page-ellipsis">…</span>'
    numberHtml += pageButton(page, String(page), page === currentPage ? 'current' : '')
    previous = page
  }
  return `<div class="pagination">
    <span class="path">共 ${totalItems} 条 · 第 ${currentPage}/${totalPages} 页</span>
    <div class="page-btns">
      ${pageButton(currentPage - 1, '上一页', '', currentPage <= 1)}
      ${numberHtml}
      ${pageButton(currentPage + 1, '下一页', '', currentPage >= totalPages)}
    </div>
  </div>`
}

function filteredFindings() {
  const filters = state.filters
  let findings = state.data.findings
  if (filters.task) findings = findings.filter(finding => finding.task_id === filters.task)
  if (filters.status) findings = findings.filter(finding => finding.status === filters.status)
  if (filters.severity) findings = findings.filter(finding => finding.severity === filters.severity)
  if (filters.q) {
    const query = filters.q.toLowerCase()
    findings = findings.filter(finding =>
      `${finding.title} ${finding.file_path} ${finding.category} ${finding.search_text ?? ''}`.toLowerCase().includes(query),
    )
  }
  return findings
}

function currentPageFindingIds() {
  const findings = filteredFindings()
  const totalPages = Math.max(1, Math.ceil(findings.length / FINDINGS_PAGE_SIZE))
  const page = Math.min(Math.max(1, state.findingsPage), totalPages)
  const pageStart = (page - 1) * FINDINGS_PAGE_SIZE
  return findings.slice(pageStart, pageStart + FINDINGS_PAGE_SIZE).map(finding => finding.id)
}

function renderFindings() {
  const findings = filteredFindings()
  const filters = state.filters
  // 分页：过滤结果变化（筛选、搜索、数据刷新）时把页码拉回有效范围，
  // 避免"停在旧页码看到空列表"。
  const totalPages = Math.max(1, Math.ceil(findings.length / FINDINGS_PAGE_SIZE))
  if (!Number.isInteger(state.findingsPage) || state.findingsPage < 1) state.findingsPage = 1
  if (state.findingsPage > totalPages) state.findingsPage = totalPages
  const pageStart = (state.findingsPage - 1) * FINDINGS_PAGE_SIZE
  const pageFindings = findings.slice(pageStart, pageStart + FINDINGS_PAGE_SIZE)

  const pageIds = pageFindings.map(finding => finding.id)
  const rows = pageFindings.map(finding => `<tr${state.selected.has(finding.id) ? ' class="selected"' : ''}>
    <td class="select-cell"><input type="checkbox" class="row-select" data-select="${finding.id}" ${state.selected.has(finding.id) ? 'checked' : ''}></td>
    <td>${badge(finding.severity, LABELS.severity[finding.severity] ?? finding.severity)}</td>
    <td class="title-cell">${esc(finding.title)}<small>${esc(finding.task_name)} · ${esc(finding.category || '未分类')}${finding.skill_name ? ` · Skill：${esc(finding.skill_name)}` : finding.prompt_name ? ` · ${esc(finding.prompt_name)}` : ''}</small></td>
    <td class="mono">${esc(finding.file_path || '—')}${finding.line_start ? `:${finding.line_start}${finding.line_end && finding.line_end !== finding.line_start ? `-${finding.line_end}` : ''}` : ''}</td>
    <td>${badge(finding.status, LABELS.findingStatus[finding.status] ?? finding.status)}</td>
    <td class="nowrap">${esc(fmtDate(finding.updated_at))}</td>
    <td class="nowrap"><div class="btn-group">
      <button class="btn small" data-action="finding-detail" data-id="${finding.id}">详情</button>
      ${finding.status === 'open' ? `<button class="btn small primary" data-action="verify-finding" data-id="${finding.id}">验证</button><button class="btn small" data-action="ignore-finding" data-id="${finding.id}">忽略</button>` : ''}
      <button class="btn small danger" data-action="delete-finding" data-id="${finding.id}">删除</button>
    </div></td>
  </tr>`).join('')

  const allPageSelected = pageIds.length > 0 && pageIds.every(id => state.selected.has(id))
  const selectedCount = state.selected.size
  const batchBar = selectedCount > 0
    ? `<div class="batch-bar">
        <span>已选 <strong>${selectedCount}</strong> 条</span>
        <div class="btn-group">
          <button class="btn small primary" data-action="batch-verify">批量验证</button>
          <button class="btn small" data-action="batch-ignore">批量忽略</button>
          <button class="btn small" data-action="batch-false-positive">批量标误报</button>
          <button class="btn small danger" data-action="batch-delete">批量删除</button>
          <button class="btn small ghost" data-action="batch-clear">取消选择</button>
        </div>
      </div>`
    : ''

  const taskOptions = state.data.tasks.map(task => `<option value="${task.id}" ${filters.task === task.id ? 'selected' : ''}>${esc(task.name)}</option>`).join('')
  const statusOptions = Object.entries(LABELS.findingStatus).map(([value, label]) => `<option value="${value}" ${filters.status === value ? 'selected' : ''}>${label}</option>`).join('')
  const severityOptions = Object.entries(LABELS.severity).map(([value, label]) => `<option value="${value}" ${filters.severity === value ? 'selected' : ''}>${label}</option>`).join('')

  const listHtml = findings.length === 0
    ? `<div class="empty"><strong>没有匹配的漏洞</strong>运行审计任务后，Agent 上报的漏洞会出现在这里。</div>`
    : `<div class="table-wrap"><table><thead><tr><th class="select-cell"><input type="checkbox" class="select-all" data-select-all="1" ${allPageSelected ? 'checked' : ''}></th><th>级别</th><th>漏洞</th><th>位置</th><th>状态</th><th>更新时间</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>
      ${findingsPaginationHtml(findings.length, totalPages, state.findingsPage)}`

  return `
    <div class="panel-head">
      <div><h3>漏洞管理</h3><div class="sub">验证、忽略或删除审计发现的漏洞。忽略与误报不会计入待确认风险。</div></div>
    </div>
    <div class="filters">
      <select data-filter="task"><option value="">全部任务</option>${taskOptions}</select>
      <select data-filter="status"><option value="">全部状态</option>${statusOptions}</select>
      <select data-filter="severity"><option value="">全部级别</option>${severityOptions}</select>
      <input type="search" data-filter="q" placeholder="搜索标题、文件、分类…" value="${esc(filters.q)}">
      <span class="path">共 ${findings.length} 条</span>
    </div>
    ${batchBar}
    ${listHtml}`
}

function renderPrompts() {
  const cards = state.data.prompts.map(prompt => `<div class="prompt-card">
    <header>
      <h3>${esc(prompt.name)}</h3>
      <div>${badge('info', prompt.enabled ? '启用' : '禁用', prompt.enabled ? 'verified' : 'ignored')}</div>
    </header>
    <div class="meta">
      ${prompt.builtin ? '<span>内置</span>' : '<span>自定义</span>'}
      <span>分类：${esc(prompt.category || '未分类')}</span>
      <span>默认：${esc(LABELS.severity[prompt.default_severity] ?? prompt.default_severity)}</span>
    </div>
    <div class="preview">${esc(String(prompt.preview ?? prompt.content ?? '').slice(0, 260))}</div>
    <footer>
      <button class="btn small" data-action="edit-prompt" data-id="${prompt.id}">编辑</button>
      <button class="btn small" data-action="toggle-prompt" data-id="${prompt.id}" data-enabled="${prompt.enabled ? '1' : '0'}">${prompt.enabled ? '禁用' : '启用'}</button>
      <button class="btn small danger" data-action="delete-prompt" data-id="${prompt.id}">删除</button>
    </footer>
  </div>`).join('')

  return `
    <div class="panel-head">
      <div><h3>漏洞审计提示词 <span class="badge info">${state.data.prompts.length}</span></h3><div class="sub"><b>提示词 = 单一漏洞类型的审计清单</b>，可自由勾选、组合，一个任务只审计勾选的类型。选几条就审几类，最灵活。<br>想整体套用一套成熟方法论（含流程、参考文件、多步骤）时，用右侧的「审计 Skill」。</div></div>
    </div>
    <div class="panel-body"><div class="prompt-grid card-grid">${cards || '<div class="empty"><strong>暂无提示词</strong>新建或导入提示词后即可创建审计任务。</div>'}</div></div>`
}

function renderSkills() {
  const cards = state.data.skills.map(skill => `<div class="prompt-card">
    <header>
      <h3>${esc(skill.name)}</h3>
      <div>${badge('info', skill.enabled ? '启用' : '禁用', skill.enabled ? 'verified' : 'ignored')}</div>
    </header>
    <div class="meta">
      ${skill.builtin ? '<span>内置</span>' : '<span>自定义</span>'}
      <span>分类：${esc(skill.category || '未分类')}</span>
      <span>${(skill.reference_paths ?? []).length} 个参考文件</span>
    </div>
    <div class="preview">${esc(String(skill.description || skill.preview || '').slice(0, 260))}</div>
    <footer>
      <button class="btn small" data-action="edit-skill" data-id="${skill.id}">编辑</button>
      <button class="btn small" data-action="export-skill" data-id="${skill.id}">导出</button>
      <button class="btn small" data-action="toggle-skill" data-id="${skill.id}" data-enabled="${skill.enabled ? '1' : '0'}">${skill.enabled ? '禁用' : '启用'}</button>
      <button class="btn small danger" data-action="delete-skill" data-id="${skill.id}">删除</button>
    </footer>
  </div>`).join('')

  return `
    <div class="panel-head">
      <div><h3>代码审计 Skill <span class="badge info">${state.data.skills.length}</span></h3><div class="sub"><b>Skill = 一整套完整的审计方法论</b>（标准 SKILL.md：YAML frontmatter + Markdown 正文 + references/ 参考文件），描述“怎么审”的全流程，可跨项目复用。保存/导入后自动同步到 <code>~/.dsh/skills</code>，任意会话都能用 <code>/名称</code> 调用。<br>和提示词的区别：提示词是按漏洞类型可自由组合的清单，Skill 是一份不可拆分、整体套用的打法。下方内置两个示范（「Web 应用全量审计方法论」「Java 反序列化深度审计」），可参考或直接使用。</div></div>
    </div>
    <div class="panel-body"><div class="prompt-grid card-grid">${cards || '<div class="empty"><strong>暂无审计 Skill</strong>新建或导入 SKILL.md 目录 / ZIP 后，即可在任务中选择按 Skill 审计。</div>'}</div></div>`
}

function renderRuns() {
  const rows = state.data.runs.map(run => `<tr>
    <td class="mono">${esc(run.id)}<small class="path">${esc(run.task_name)}</small></td>
    <td>${badge(run.status, LABELS.runStatus[run.status] ?? run.status)}</td>
    <td>${progressHtml(run)}</td>
    <td>${esc(LABELS.trigger[run.trigger] ?? run.trigger)}</td>
    <td class="nowrap">${esc(fmtDate(run.started_at))}</td>
    <td class="nowrap">${esc(fmtDate(run.finished_at))}</td>
    <td class="nowrap">${run.findings_count}</td>
    <td class="title-cell"><small>${esc((run.summary || run.error || '—').slice(0, 150))}</small></td>
    <td class="nowrap"><div class="btn-group">
      <button class="btn small" data-action="trajectory-run" data-id="${run.id}">运行日志</button>
      ${run.status === 'running'
        ? `<button class="btn small" data-action="pause-run" data-id="${run.id}">暂停</button><button class="btn small danger" data-action="cancel-run" data-id="${run.id}">取消</button>`
        : run.status === 'paused'
          ? `<button class="btn small primary" data-action="resume-run" data-id="${run.id}">继续</button><button class="btn small danger" data-action="cancel-run" data-id="${run.id}">取消</button>`
          : run.status === 'failed' && run.session_id
            // A failed run keeps its durable conversation and its progress, so
            // re-attaching is possible once the cause (network, API quota) is gone.
            ? `<button class="btn small primary" data-action="resume-run" data-id="${run.id}">继续</button><button class="btn small danger" data-action="delete-run" data-id="${run.id}">删除</button>`
            : `<button class="btn small danger" data-action="delete-run" data-id="${run.id}">删除</button>`}
    </div></td>
  </tr>`).join('')

  return `
    <div class="panel-head">
      <div><h3>运行记录</h3><div class="sub">每次审计都会创建独立会话，并记录完整运行日志。</div></div>
    </div>
    ${state.data.runs.length === 0
      ? '<div class="empty"><strong>暂无运行记录</strong>启动任务后这里会显示每次审计的状态、耗时与发现数量。</div>'
      : `<div class="table-wrap"><table><thead><tr><th>运行</th><th>状态</th><th>进度</th><th>触发</th><th>开始</th><th>结束</th><th>漏洞</th><th>结论</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>`}`
}

function renderSettings() {
  const settings = state.data.settings
  return `
    <div class="panel-head"><div><h3>设置</h3><div class="sub">运行并发、自动续跑与默认模型。修改会立即生效。</div></div></div>
    <div class="panel-body">
      <div class="settings-card">
        <h3>运行设置</h3>
        <div class="hint">可为每次审计设置总时长与 token 预算上限：超限后运行会停下来并把进度与发现保留为「已暂停」，调高上限后点「继续」即可接着跑；0 表示不限。网络中断、API 额度用尽等外部故障中断的运行同样会保留为「已暂停」，恢复后点「继续」继续。</div>
        <form id="settings-form" class="form-grid">
          <div class="field"><label>最大并发审计数</label><input type="number" min="1" step="1" name="maxConcurrentRuns" value="${esc(settings.maxConcurrentRuns ?? 1)}"></div>
          <div class="field"><label>单次运行最大时长（分钟）</label><input type="number" min="0" max="10080" step="1" name="maxRunDurationMinutes" value="${esc(settings.maxRunDurationMinutes ?? 0)}"><div class="hint">超过此时长后运行会暂停（进度与发现保留），调高上限后点「继续」可接着跑；0 表示不限，最大 10080（7 天）。</div></div>
          <div class="field"><label>单次运行 token 预算</label><input type="number" min="0" max="1000000000" step="10000" name="maxTokensPerRun" value="${esc(settings.maxTokensPerRun ?? 3000000)}"><div class="hint">输入+输出 token 合计超过此值后运行会暂停（进度与发现保留），调高上限后点「继续」可接着跑。默认 3000000（约 300 万），0 表示不限——不限时长仓库可能一下花掉上千万 token，建议保留上限。</div></div>
          <div class="field"><label>模型回复失败后自动续跑间隔（分钟）</label><input type="number" min="0" max="1440" step="1" name="llmRetryDelayMinutes" value="${esc(settings.llmRetryDelayMinutes ?? 5)}"><div class="hint">回复超时/失败后等待多久自动发送「继续」，0 表示立即，最大 1440（24 小时）。</div></div>
          <div class="field"><label>自动续跑次数上限</label><input type="number" min="0" max="100" step="1" name="llmRetryCount" value="${esc(settings.llmRetryCount ?? 3)}"><div class="hint">达到次数仍未成功才判定任务失败；0 表示不自动续跑。</div></div>
          <div class="field"><label>默认模型服务商（可选）</label><input name="defaultProvider" placeholder="例如 deepseek" value="${esc(settings.defaultProvider ?? '')}"><div class="hint">留空使用 DSH 默认模型。</div></div>
          <div class="field"><label>默认模型（可选）</label><input name="defaultModel" placeholder="例如 deepseek-chat" value="${esc(settings.defaultModel ?? '')}"></div>
          <div class="field full"><label class="checkbox-line" style="font-weight:normal"><input type="checkbox" name="findingReviewEnabled" ${settings.findingReviewEnabled === false ? '' : 'checked'}> 审计完成后自动进行独立二次复核（确认的问题才进主报告）</label><div class="hint">关闭后审计结果直接出报告，不做二次复核；默认开启。</div></div>
          <div class="field full"><label class="checkbox-line" style="font-weight:normal"><input type="checkbox" name="scaOnlineLookup" ${settings.scaOnlineLookup === false ? '' : 'checked'}> 依赖漏洞联网查询（OSV 在线漏洞库）</label><div class="hint">开启后每次审计会用依赖清单查询 OSV（GHSA / PyPA / Go / OSS-Fuzz 汇总），覆盖内置库之外的绝大部分已知漏洞；结果缓存 24 小时，网络不可用时自动退回内置库，不影响审计。内网/离线环境可关闭。</div></div>
          <div class="field full"><label class="checkbox-line" style="font-weight:normal"><input type="checkbox" name="coverageGateEnabled" ${settings.coverageGateEnabled === false ? '' : 'checked'}> 覆盖率不足时暂停运行并要求补读（覆盖率闸门）</label><div class="hint">开启后，手动触发的运行如果在结束时有超过 40% 的审计范围内文件从未被读过，会以「暂停」状态收尾并保留进度，点「继续」可让 Agent 接着读这些文件；每轮最多触发一次，定时任务不受影响。关闭后只在报告里提示覆盖率，不暂停。</div></div>
          <div class="field full"><label class="checkbox-line" style="font-weight:normal"><input type="checkbox" name="enforceReadOnlyTools" ${settings.enforceReadOnlyTools === false ? '' : 'checked'}> 在工具层强制只读（禁用写入 / 命令执行类工具）</label><div class="hint">开启后审计会话在工具注册层屏蔽 write/edit/bash/pwsh 等会修改仓库或执行代码的工具，而不只是靠提示词约束；默认开启。</div></div>
          <div class="full"><button class="btn primary" type="submit">保存设置</button></div>
        </form>
      </div>
      <div class="settings-card">
        <h3>存储</h3>
        <div class="hint">插件独立 SQLite 为主存储，每次审计的完整运行日志一并留存。</div>
        <div class="info-row"><span>数据目录</span><code>${esc(state.data.dataDir)}</code></div>
        <div class="info-row"><span>SQLite</span><code>${esc(state.data.dataDir)}/codesentry.db</code></div>
        <div class="info-row"><span>导出报告</span><code>${esc(state.data.dataDir)}/reports/</code></div>
      </div>
    </div>`
}

function bindPanelExtras() {
  if (state.tab === 'findings') {
    panel().querySelectorAll('[data-filter]').forEach(node => {
      node.addEventListener(node.tagName === 'SELECT' ? 'change' : 'input', event => {
        state.filters[event.target.dataset.filter] = event.target.value
        // 筛选/搜索条件变化后结果集变了，回到第一页。
        state.findingsPage = 1
        if (event.target.dataset.filter === 'q') state.keepFocus = 'q'
        renderPanel()
      })
    })
    if (state.keepFocus === 'q') {
      const input = panel().querySelector('[data-filter="q"]')
      if (input) {
        const position = input.value.length
        input.focus()
        input.setSelectionRange(position, position)
      }
      state.keepFocus = ''
    }
    // 分页按钮：改页码后面板必须强制重建（diff 渲染会跳过同 HTML 的重建）。
    panel().querySelectorAll('.page-btn[data-page]').forEach(button => {
      button.addEventListener('click', event => {
        event.preventDefault()
        const page = Number(button.dataset.page)
        if (!Number.isInteger(page) || page === state.findingsPage) return
        state.findingsPage = page
        renderPanel({ force: true })
        panel().querySelector('.table-wrap')?.scrollTo({ top: 0, behavior: 'smooth' })
      })
    })
    // 行选择 / 全选
    panel().querySelectorAll('.row-select[data-select]').forEach(box => {
      box.addEventListener('change', event => {
        const id = event.target.dataset.select
        if (event.target.checked) state.selected.add(id)
        else state.selected.delete(id)
        renderPanel({ force: true })
      })
    })
    panel().querySelector('.select-all[data-select-all]')?.addEventListener('change', event => {
      const visible = currentPageFindingIds()
      if (event.target.checked) visible.forEach(id => state.selected.add(id))
      else visible.forEach(id => state.selected.delete(id))
      renderPanel({ force: true })
    })
  }
  if (state.tab === 'settings') {
    const form = document.getElementById('settings-form')
    form?.addEventListener('submit', async event => {
      event.preventDefault()
      const data = new FormData(form)
      try {
        await api('/settings', {
          method: 'PUT',
          body: {
            maxConcurrentRuns: Number(data.get('maxConcurrentRuns')),
            maxRunDurationMinutes: Number(data.get('maxRunDurationMinutes')),
            maxTokensPerRun: Number(data.get('maxTokensPerRun')),
            llmRetryDelayMinutes: Number(data.get('llmRetryDelayMinutes')),
            llmRetryCount: Number(data.get('llmRetryCount')),
            defaultProvider: String(data.get('defaultProvider') ?? ''),
            defaultModel: String(data.get('defaultModel') ?? ''),
            findingReviewEnabled: data.get('findingReviewEnabled') === 'on',
            enforceReadOnlyTools: data.get('enforceReadOnlyTools') === 'on',
            scaOnlineLookup: data.get('scaOnlineLookup') === 'on',
            coverageGateEnabled: data.get('coverageGateEnabled') === 'on',
          },
        })
        toast('设置已保存')
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
  }
}

// ---------------------------------------------------------------- task modal

async function ensureModels() {
  try {
    const payload = await api('/models')
    state.models = Array.isArray(payload.models) ? payload.models : []
  } catch {
    state.models = []
  }
  return state.models
}

function modelFieldHtml(models, task) {
  const usable = models.filter(model => model.id)
  const provider = task?.provider ?? ''
  const selectedModel = task?.model ?? ''
  if (usable.length === 0) {
    return `<div class="field"><label>模型服务商（可选）</label><input name="provider" value="${esc(provider)}" placeholder="留空使用全局默认"><div class="hint">未获取到客户端模型列表，可手动填写。</div></div>
      <div class="field"><label>模型（可选）</label><input name="model" value="${esc(selectedModel)}" placeholder="留空使用全局默认"></div>`
  }
  const providers = new Map()
  for (const model of usable) if (!providers.has(model.provider)) providers.set(model.provider, model.providerName || model.provider)
  const providerOptions = [...providers.entries()]
    .map(([id, name]) => `<option value="${esc(id)}" ${provider === id ? 'selected' : ''}>${esc(name)}</option>`)
    .join('')
  const currentProvider = provider && !providers.has(provider)
    ? `<option value="${esc(provider)}" selected>${esc(provider)}（当前配置）</option>`
    : ''
  return `<div class="field"><label>模型服务商</label><select name="provider" id="task-provider"><option value="">使用全局默认</option>${currentProvider}${providerOptions}</select></div>
    <div class="field"><label>模型</label><select name="model" id="task-model">${modelOptionsHtml(usable, provider, selectedModel)}</select><div class="hint">列表来自客户端已配置的模型，留空使用全局默认。</div></div>`
}

function modelOptionsHtml(models, provider, selected) {
  const list = provider ? models.filter(model => model.provider === provider) : models
  const seen = new Set()
  const options = list
    .filter(model => model.id && !seen.has(`${model.provider}/${model.id}`) && seen.add(`${model.provider}/${model.id}`))
    .map(model => `<option value="${esc(model.id)}" ${model.id === selected ? 'selected' : ''}>${esc(model.name)}${provider ? '' : ` · ${esc(model.providerName)}`}</option>`)
  if (selected && !list.some(model => model.id === selected)) {
    options.unshift(`<option value="${esc(selected)}" selected>${esc(selected)}（当前配置）</option>`)
  }
  return `<option value="">使用全局默认</option>${options.join('')}`
}

async function openTaskModal(task) {
  const prompts = state.data.prompts
  const selected = new Set(task?.prompt_ids ?? [])
  const scheduleType = task?.schedule_type ?? 'manual'
  const auditMode = task?.audit_mode === 'skill' ? 'skill' : 'prompts'
  const skills = state.data.skills
  const currentSkillId = task?.skill_id ?? ''
  const enabledSkills = skills.filter(skill => skill.enabled)
  const currentSkillAvailable = enabledSkills.some(skill => skill.id === currentSkillId)
  const skillOptions = [
    currentSkillId && !currentSkillAvailable
      ? '<option value="" selected>（原 Skill 已禁用或删除，请重新选择）</option>'
      : '',
    ...enabledSkills
      .map(skill => `<option value="${skill.id}" ${skill.id === currentSkillId ? 'selected' : ''}>${esc(skill.name)}</option>`),
  ].join('')
  const enabledPrompts = prompts.filter(prompt => prompt.enabled)
  const presetNames = (state.data.promptPresets ?? []).filter(preset => (preset.names ?? []).length > 0)
  const presetButtons = presetNames.length === 0
    ? ''
    : `<div class="btn-group preset-row">${presetNames.map(preset => `<button class="btn small ghost" type="button" data-prompt-preset="${esc(preset.id)}" title="${esc(preset.description)}">${esc(preset.name)}</button>`).join('')}</div>`
  const promptList = enabledPrompts.length === 0
    ? '<div class="path">暂无启用的提示词，请先在「审计提示词」中启用或创建。</div>'
    : enabledPrompts.map(prompt => `<label class="prompt-item ${selected.has(prompt.id) ? 'selected' : ''}" data-prompt-id="${prompt.id}" data-prompt-name="${esc(prompt.name)}">
        <input type="checkbox" value="${prompt.id}" ${selected.has(prompt.id) ? 'checked' : ''}>
        <span><span class="name">${esc(prompt.name)}</span><br><span class="meta">${esc(prompt.category || '未分类')} · ${esc(LABELS.severity[prompt.default_severity] ?? prompt.default_severity)}</span></span>
      </label>`).join('')

  const models = await ensureModels()
  const repoPath = task?.repo_path ?? ''
  const auditScope = task?.audit_scope === 'incremental' ? 'incremental' : 'full'
  const scopeHint = task?.base_commit
    ? `上次增量基线：${esc(task.base_commit.slice(0, 12))}`
    : '尚无增量基线：首次增量运行会以「未提交改动」为范围，全量审计完成后自动记录基线。'

  const body = `
    <form id="task-form" class="form-grid">
      <div class="field"><label>任务名称 *</label><input name="name" required maxlength="120" value="${esc(task?.name ?? '')}" placeholder="例如：支付模块安全审计"></div>
      <div class="field"><label>代码目录 *</label>
        <div class="input-row">
          <input name="repo_path" required value="${esc(repoPath)}" placeholder="D:\\projects\\your-app">
          <button class="btn" type="button" data-dir-toggle>选择目录</button>
        </div>
        <div class="hint">本地绝对路径，Agent 将以该目录作为工作目录只读审计。</div>
      </div>
      <div class="field full"><label>任务说明</label><textarea name="description" rows="3" placeholder="关注的业务模块、已知风险点、审计边界…">${esc(task?.description ?? '')}</textarea></div>
      <div class="field full">
        <label>审计模式</label>
        <div class="mode-switch">
          <label class="mode-option ${auditMode === 'prompts' ? 'active' : ''}" data-mode="prompts">
            <input type="radio" name="audit_mode" value="prompts" ${auditMode === 'prompts' ? 'checked' : ''}>
            <span><b>按漏洞提示词</b><small>只审计勾选的漏洞类型，沿用现有提示词体系。</small></span>
          </label>
          <label class="mode-option ${auditMode === 'skill' ? 'active' : ''}" data-mode="skill">
            <input type="radio" name="audit_mode" value="skill" ${auditMode === 'skill' ? 'checked' : ''}>
            <span><b>按审计 Skill</b><small>完全按照所选 Skill 的规定执行审计。</small></span>
          </label>
        </div>
      </div>
      <div class="field full" data-mode-panel="prompts" ${auditMode === 'skill' ? 'hidden' : ''}>
        <label>审计范围</label>
        <select name="audit_scope" id="task-audit-scope">
          <option value="full" ${auditScope === 'full' ? 'selected' : ''}>全量审计（每次通读整个仓库）</option>
          <option value="incremental" ${auditScope === 'incremental' ? 'selected' : ''}>增量审计（只审相对上次变更的文件）</option>
        </select>
        <div class="hint" id="task-scope-hint">${scopeHint}</div>
        <div class="hint">git 仓库按「上次审计后的提交 + 未提交改动」取范围；非 git 目录按文件修改时间兜底；都没有变更时自动退回全量审计，不会失败。</div>
      </div>
      <div class="field full" data-mode-panel="prompts" ${auditMode === 'skill' ? 'hidden' : ''}>
        <div class="field-head">
          <label>漏洞审计提示词（只审计勾选的类型）</label>
          <div class="btn-group">
            <button class="btn small" type="button" data-prompt-all>全选</button>
            <button class="btn small ghost" type="button" data-prompt-none>取消全选</button>
          </div>
        </div>
        ${presetButtons ? `<div class="hint">按档位一键勾选（可再手动增减）：</div>${presetButtons}` : ''}
        <div class="prompt-list">${promptList}</div>
        <div class="hint" id="task-prompt-count"></div>
      </div>
      <div class="field full" data-mode-panel="skill" ${auditMode === 'prompts' ? 'hidden' : ''}>
        <label>审计 Skill *</label>
        <select name="skill_id">
          ${skillOptions || '<option value="">暂无可用 Skill，请先在「审计 Skill」中创建</option>'}
        </select>
        <div class="hint">Agent 会严格按该 Skill 的规定执行审计（含 Skill 要求的报告与文件产出），本插件只附加进度上报、漏洞记录与报告导出。</div>
      </div>
      <div class="field"><label>调度方式</label><select name="schedule_type">
        ${Object.entries(LABELS.schedule).map(([value, label]) => `<option value="${value}" ${scheduleType === value ? 'selected' : ''}>${label}</option>`).join('')}
      </select></div>
      <div class="field" id="field-once" ${scheduleType === 'once' ? '' : 'hidden'}><label>执行时间</label><input type="datetime-local" name="schedule_at" value="${esc(toLocalInput(task?.schedule_at))}"></div>
      <div class="field" id="field-cron" ${scheduleType === 'cron' ? '' : 'hidden'}><label>Cron 表达式</label><input name="schedule_cron" value="${esc(task?.schedule_cron ?? '')}" placeholder="0 2 * * *"><div class="hint">5 字段：分 时 日 月 周。</div></div>
      <div class="field" id="field-interval" ${scheduleType === 'interval' ? '' : 'hidden'}><label>间隔分钟数</label><input type="number" min="1" step="1" name="interval_minutes" value="${esc(task?.interval_minutes ?? 60)}"></div>
      ${modelFieldHtml(models, task)}
      <div class="field full"><label class="checkbox-line"><input type="checkbox" name="enabled" ${task?.enabled === false ? '' : 'checked'}> 启用调度（停用后不会按计划自动执行）</label></div>
    </form>`
  const foot = `<button class="btn ghost" data-cancel="1" type="button">取消</button><button class="btn primary" type="submit" form="task-form">${task ? '保存修改' : '创建任务'}</button>`

  openModal(task ? '编辑审计任务' : '新建审计任务', body, foot, modal => {
    const form = modal.querySelector('#task-form')
    const select = form.querySelector('[name="schedule_type"]')
    const toggle = () => {
      for (const type of ['once', 'cron', 'interval']) {
        modal.querySelector(`#field-${type}`).hidden = select.value !== type
      }
    }
    select.addEventListener('change', toggle)

    const modeRadios = [...form.querySelectorAll('[name="audit_mode"]')]
    const syncMode = () => {
      const mode = modeRadios.find(radio => radio.checked)?.value ?? 'prompts'
      modal.querySelectorAll('[data-mode-panel]').forEach(node => {
        node.hidden = node.dataset.modePanel !== mode
      })
      modal.querySelectorAll('.mode-option').forEach(node => {
        node.classList.toggle('active', node.dataset.mode === mode)
      })
      // Skill mode decides the whole audit scope, so vulnerability prompts are
      // not applicable and must not be selectable. Every prompts-only panel is
      // visited: there are several (scope selector, prompt list), and querying
      // just the first one silently left the prompt checkboxes enabled.
      modal.querySelectorAll('[data-mode-panel="prompts"]').forEach(panel => {
        panel.querySelectorAll('input, select, button').forEach(input => {
          input.disabled = mode === 'skill'
        })
      })
    }
    modeRadios.forEach(radio => radio.addEventListener('change', syncMode))
    syncMode()

    modal.querySelectorAll('.prompt-item').forEach(item => {
      item.addEventListener('click', event => {
        if (event.target.tagName !== 'INPUT') event.preventDefault()
        const input = item.querySelector('input')
        if (event.target.tagName !== 'INPUT') input.checked = !input.checked
        item.classList.toggle('selected', input.checked)
        syncPromptCount()
      })
    })
    const setAllPrompts = checked => {
      modal.querySelectorAll('.prompt-item').forEach(item => {
        item.querySelector('input').checked = checked
        item.classList.toggle('selected', checked)
      })
      syncPromptCount()
    }
    // Live count + which tier the current selection equals. 42 checkboxes with
    // no running total is how a task ends up auditing 3 classes and calling it
    // a full sweep.
    const promptCountNode = modal.querySelector('#task-prompt-count')
    const syncPromptCount = () => {
      const total = modal.querySelectorAll('.prompt-item').length
      const checked = modal.querySelectorAll('.prompt-item input:checked').length
      if (!promptCountNode) return
      const tier = presetNames.find(preset => (preset.names ?? []).length === checked
        && preset.names.every(name => {
          const item = [...modal.querySelectorAll('.prompt-item')].find(node => node.dataset.promptName === name)
          return !item || item.querySelector('input').checked
        }))
      promptCountNode.textContent = `已选 ${checked} / ${total} 类${tier ? `（${tier.name}）` : ''}`
    }
    modal.querySelectorAll('.prompt-item').forEach(item => {
      item.querySelector('input').addEventListener('change', syncPromptCount)
    })
    modal.querySelectorAll('[data-prompt-preset]').forEach(button => {
      button.addEventListener('click', () => {
        const preset = presetNames.find(entry => entry.id === button.dataset.promptPreset)
        if (!preset) return
        const names = new Set(preset.names ?? [])
        modal.querySelectorAll('.prompt-item').forEach(item => {
          const checked = names.has(item.dataset.promptName ?? '')
          item.querySelector('input').checked = checked
          item.classList.toggle('selected', checked)
        })
        syncPromptCount()
        toast(`已按「${preset.name}」勾选 ${names.size} 类`)
      })
    })
    modal.querySelector('[data-prompt-all]')?.addEventListener('click', () => setAllPrompts(true))
    modal.querySelector('[data-prompt-none]')?.addEventListener('click', () => setAllPrompts(false))
    syncPromptCount()

    const repoInput = form.querySelector('[name="repo_path"]')
    const providerSelect = form.querySelector('#task-provider')
    const modelSelect = form.querySelector('#task-model')
    providerSelect?.addEventListener('change', () => {
      const previous = modelSelect.value
      const next = modelOptionsHtml(models.filter(model => model.id), providerSelect.value, previous)
      modelSelect.innerHTML = next
      if (![...modelSelect.options].some(option => option.value === previous)) modelSelect.value = ''
    })

    form.querySelector('[data-dir-toggle]').addEventListener('click', () => {
      openDirPicker(repoInput.value.trim(), path => {
        repoInput.value = path
      })
    })

    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    form.addEventListener('submit', async event => {
      event.preventDefault()
      const data = new FormData(form)
      const scheduleType = data.get('schedule_type')
      const mode = String(data.get('audit_mode') ?? 'prompts') === 'skill' ? 'skill' : 'prompts'
      const skillId = String(data.get('skill_id') ?? '').trim()
      if (mode === 'skill' && !skillId) return toast('请选择审计 Skill', true)
      const promptIds = mode === 'skill'
        ? []
        : [...form.querySelectorAll('.prompt-item input:checked')].map(input => input.value)
      const payload = {
        name: String(data.get('name') ?? '').trim(),
        repo_path: String(data.get('repo_path') ?? '').trim(),
        description: String(data.get('description') ?? ''),
        audit_mode: mode,
        skill_id: mode === 'skill' ? skillId : '',
        audit_scope: mode === 'skill' ? 'full' : (String(data.get('audit_scope') ?? 'full') === 'incremental' ? 'incremental' : 'full'),
        prompt_ids: promptIds,
        schedule_type: scheduleType,
        enabled: data.get('enabled') === 'on',
        provider: String(data.get('provider') ?? ''),
        model: String(data.get('model') ?? ''),
      }
      if (scheduleType === 'once') {
        const value = String(data.get('schedule_at') ?? '')
        if (!value) return toast('请选择执行时间', true)
        payload.schedule_at = new Date(value).toISOString()
      }
      if (scheduleType === 'cron') payload.schedule_cron = String(data.get('schedule_cron') ?? '').trim()
      if (scheduleType === 'interval') payload.interval_minutes = Number(data.get('interval_minutes'))
      try {
        if (task) await api(`/tasks/${task.id}`, { method: 'PUT', body: payload })
        else await api('/tasks', { method: 'POST', body: payload })
        closeModal()
        toast(task ? '任务已更新' : '任务已创建')
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
  })
}

function openReportModal(task) {
  const formatButtons = ['markdown', 'html', 'json', 'sarif']
    .map(format => `<button class="btn" data-format="${format}" type="button">${format === 'markdown' ? 'Markdown' : format.toUpperCase()}</button>`)
    .join('')
  const body = `
    <p class="prose">任务审计到一半也可导出标准报告：报告包含当前已发现的漏洞，尚未审计的范围以空章节保留。</p>
    <div class="report-group">
      <div class="group-head">标准审计报告</div>
      <div class="btn-group">${formatButtons}</div>
      <div class="hint">统一格式，包含报告信息、执行摘要、覆盖范围、漏洞详情、PoC 请求包与运行历史。</div>
    </div>`
  const foot = `<button class="btn ghost" data-cancel="1" type="button">关闭</button>`
  openModal(`导出报告 · ${task.name}`, body, foot, modal => {
    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    modal.querySelectorAll('[data-format]').forEach(button => {
      button.addEventListener('click', () => {
        const format = button.dataset.format
        closeModal()
        download(`${API}/tasks/${task.id}/report?format=${format}&type=standard`)
        toast(`已开始导出报告（${format}）`)
      })
    })
  })
}

// ------------------------------------------------------------ finding modal

function renderCodeContext(ctx, finding) {
  if (!ctx || !Array.isArray(ctx.lines) || ctx.lines.length === 0) {
    return '<div class="section-title">代码上下文</div><div class="context-error">该位置附近没有可显示的代码。</div>'
  }
  const hiStart = ctx.highlightStart || 0
  const hiEnd = ctx.highlightEnd || hiStart
  const rows = ctx.lines.map(item => {
    const hit = hiStart && item.line >= hiStart && item.line <= hiEnd
    return `<div class="code-line${hit ? ' hit' : ''}"><span class="code-ln">${item.line}</span><span class="code-text">${esc(item.text) || '&nbsp;'}</span></div>`
  }).join('')
  const rangeNote = ctx.total > ctx.lines.length
    ? `<span class="path">显示 ${ctx.start}–${ctx.end} 行 / 共 ${ctx.total} 行</span>`
    : `<span class="path">共 ${ctx.total} 行</span>`
  return `<div class="section-title">代码上下文 <span class="path mono">${esc(ctx.file)}</span> ${rangeNote}</div><div class="code-context">${rows}</div>`
}

async function openFindingModal(finding) {
  // The state list only carries a trimmed finding; fetch the full body (code
  // snippet, evidence, PoC, recommendation) on demand when the detail opens.
  let chains = []
  if (finding && !finding._full) {
    try {
      const payload = await api(`/findings/${finding.id}`)
      if (payload?.finding) finding = { ...payload.finding, _full: true }
      chains = Array.isArray(payload?.chains) ? payload.chains : []
    } catch (error) {
      toast(error.message, true)
      return
    }
  }
  const location = `${finding.file_path || '—'}${finding.line_start ? `:${finding.line_start}${finding.line_end && finding.line_end !== finding.line_start ? `-${finding.line_end}` : ''}` : ''}`
  // 代码上下文按需拉取（附近 ±15 行），失败不阻塞弹窗其余部分。
  let contextHtml = ''
  if (finding.file_path) {
    try {
      const ctx = await api(`/findings/${finding.id}/context`)
      contextHtml = renderCodeContext(ctx, finding)
    } catch (error) {
      contextHtml = `<div class="section-title">代码上下文</div><div class="context-error">无法读取源码：${esc(error.message)}</div>`
    }
  }
  const chainHtml = chains.length > 0
    ? `<div class="section-title">组合利用链</div>
      <div class="chain-list">${chains.map(chain => {
        const others = (chain.members ?? []).filter(member => !member.self)
        const otherText = others.length > 0
          ? others.map(member => `${esc(member.title)}<small class="mono">（${esc(member.file_path || '—')}${member.line_start ? `:${member.line_start}` : ''}）</small>`).join('、')
          : '—'
        return `<div class="chain-item">
          <div><strong>${esc(chain.title)}</strong> <span class="badge">${esc(LABELS.chainStatus[chain.status] ?? chain.status)}</span></div>
          <div class="hint">与 ${otherText} 组合</div>
          ${chain.rationale ? `<div class="prose">${esc(chain.rationale)}</div>` : ''}
          ${chain.note ? `<div class="hint">复核意见：${esc(chain.note)}</div>` : ''}
        </div>`
      }).join('')}</div>`
    : ''
  const body = `
    <div class="detail-grid">
      <dt>严重级别</dt><dd>${badge(finding.severity, LABELS.severity[finding.severity] ?? finding.severity)}</dd>
      <dt>当前状态</dt><dd>${badge(finding.status, LABELS.findingStatus[finding.status] ?? finding.status)}</dd>
      <dt>所属任务</dt><dd>${esc(finding.task_name)}</dd>
      <dt>分类</dt><dd>${esc(finding.category || '未分类')}${finding.skill_name ? ` · Skill：${esc(finding.skill_name)}` : finding.prompt_name ? ` · ${esc(finding.prompt_name)}` : ''}</dd>
      <dt>位置</dt><dd class="mono">${esc(location)}${finding.file_path && finding.line_start ? ` <button class="btn small ghost" type="button" data-open-vscode="${esc(finding.file_path)}:${finding.line_start}${finding.line_end && finding.line_end !== finding.line_start ? `:${finding.line_end}` : ''}">在编辑器中打开</button>` : ''}</dd>
      <dt>发现时间</dt><dd>${esc(fmtDate(finding.created_at))}</dd>
      <dt>更新时间</dt><dd>${esc(fmtDate(finding.updated_at))}</dd>
    </div>
    ${contextHtml}
    ${chainHtml}
    ${finding.description ? `<div class="section-title">漏洞描述</div><div class="prose">${esc(finding.description)}</div>` : ''}
    ${finding.evidence ? `<div class="section-title">触发路径 / 数据流</div><div class="prose">${esc(finding.evidence)}</div>` : ''}
    ${finding.code_snippet ? `<div class="section-title">证据代码</div><div class="snippet">${esc(finding.code_snippet)}</div>` : ''}
    ${finding.poc ? `<div class="section-title">PoC 请求包 / 复现示例</div><pre class="poc">${esc(finding.poc)}</pre>` : ''}
    ${finding.recommendation ? `<div class="section-title">修复建议</div><div class="prose">${esc(finding.recommendation)}</div>` : ''}
    <div class="field" style="margin-top:18px"><label>处理备注</label><input id="finding-note" value="${esc(finding.status_note ?? '')}" placeholder="例如：已验证可利用 / 业务已加白名单"></div>`
  const foot = `
    <button class="btn ghost" data-cancel="1" type="button">关闭</button>
    <button class="btn" data-status="open" type="button">重新打开</button>
    <button class="btn" data-status="false_positive" type="button">标记误报</button>
    <button class="btn" data-status="ignored" type="button">忽略</button>
    <button class="btn primary" data-status="verified" type="button">验证通过</button>`
  openModal(finding.title, body, foot, modal => {
    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    const vscodeBtn = modal.querySelector('[data-open-vscode]')
    if (vscodeBtn) {
      vscodeBtn.addEventListener('click', () => {
        const target = vscodeBtn.dataset.openVscode || ''
        // 形如 path:line 或 path:start:end；vscode://file/<abs>:<line>:<col>
        const parts = target.split(':')
        const file = parts.shift()
        const line = parts[0] || '1'
        // 仓库相对路径无法直接定位，提示用户用绝对路径打开；此处用文件相对路径
        // 打开 IDE 可能失败，退化为复制到剪贴板并提示。
        const uri = `vscode://file/${file.replace(/\\/g, '/')}:${line}:1`
        try {
          window.location.href = uri
          toast('已尝试在 VS Code 中打开')
        } catch {
          toast('无法调用编辑器，请手动打开文件', true)
        }
      })
    }
    modal.querySelectorAll('[data-status]').forEach(button => {
      button.addEventListener('click', async () => {
        try {
          await api(`/findings/${finding.id}`, {
            method: 'PATCH',
            body: {
              status: button.dataset.status,
              status_note: String(modal.querySelector('#finding-note')?.value ?? ''),
            },
          })
          closeModal()
          toast(`已标记为「${LABELS.findingStatus[button.dataset.status]}」`)
          await load({ silent: true })
        } catch (error) {
          toast(error.message, true)
        }
      })
    })
  })
}

// ------------------------------------------------------------- prompt modal

async function openPromptModal(prompt) {
  // The state list trims prompt bodies to a preview; fetch full content when
  // editing so the textarea is never opened with a truncated body.
  if (prompt && prompt.content === undefined) {
    try {
      const payload = await api(`/prompts/${prompt.id}`)
      if (payload?.prompt) prompt = payload.prompt
    } catch (error) {
      toast(error.message, true)
      return
    }
  }
  const body = `
    <form id="prompt-form" class="form-grid">
      <div class="field"><label>名称 *</label><input name="name" required maxlength="120" value="${esc(prompt?.name ?? '')}" placeholder="例如：SQL 注入"></div>
      <div class="field"><label>分类</label><input name="category" value="${esc(prompt?.category ?? '')}" placeholder="例如：注入"></div>
      <div class="field"><label>默认严重级别</label><select name="default_severity">
        ${Object.entries(LABELS.severity).map(([value, label]) => `<option value="${value}" ${(prompt?.default_severity ?? 'medium') === value ? 'selected' : ''}>${label}</option>`).join('')}
      </select></div>
      <div class="field"><label class="checkbox-line"><input type="checkbox" name="enabled" ${prompt?.enabled === false ? '' : 'checked'}> 启用</label></div>
      <div class="field full"><label>审计提示词内容</label><textarea name="content" rows="14" placeholder="审计目标、检查清单、判定标准、误报排除、严重级别建议…">${esc(prompt?.content ?? '')}</textarea><div class="hint">这段内容会原样注入审计会话，请明确审计范围与判定标准。</div></div>
    </form>`
  const foot = `
    ${prompt ? '<button class="btn danger" data-delete="1" type="button">删除</button>' : ''}
    <button class="btn ghost" data-cancel="1" type="button">取消</button>
    <button class="btn primary" type="submit" form="prompt-form">${prompt ? '保存' : '创建'}</button>`
  openModal(prompt ? '编辑审计提示词' : '新建审计提示词', body, foot, modal => {
    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    modal.querySelector('[data-delete]')?.addEventListener('click', async () => {
      const message = prompt.builtin
        ? `确定删除内置提示词「${prompt.name}」？插件重启后内置模板会重新创建。`
        : `确定删除提示词「${prompt.name}」？`
      if (!confirm(message)) return
      try {
        await api(`/prompts/${prompt.id}`, { method: 'DELETE' })
        closeModal()
        toast('提示词已删除')
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
    modal.querySelector('#prompt-form').addEventListener('submit', async event => {
      event.preventDefault()
      const data = new FormData(event.target)
      const payload = {
        name: String(data.get('name') ?? '').trim(),
        category: String(data.get('category') ?? ''),
        default_severity: String(data.get('default_severity') ?? 'medium'),
        enabled: data.get('enabled') === 'on',
        content: String(data.get('content') ?? ''),
      }
      try {
        if (prompt) await api(`/prompts/${prompt.id}`, { method: 'PUT', body: payload })
        else await api('/prompts', { method: 'POST', body: payload })
        closeModal()
        toast(prompt ? '提示词已保存' : '提示词已创建')
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
  })
}

async function openSkillModal(skillId) {
  let skill = null
  if (skillId) {
    try {
      skill = (await api(`/skills/${skillId}`)).skill
    } catch (error) {
      toast(error.message, true)
      return
    }
  }
  const references = Array.isArray(skill?.references) ? skill.references : []
  const body = `
    <form id="skill-form" class="form-grid">
      <div class="field"><label>分类</label><input name="category" value="${esc(skill?.category ?? '')}" placeholder="例如：Web / Java / 通用"></div>
      <div class="field full"><label>SKILL.md *</label><textarea name="skill_md" rows="18" spellcheck="false" placeholder="---&#10;name: web-vuln-audit&#10;description: Web 应用漏洞审计&#10;---&#10;&#10;# 审计流程&#10;...">${esc(skillMarkdownForEditor(skill))}</textarea><div class="hint">标准格式：YAML frontmatter（name 必填，可加 description、tools、file_patterns 等）+ Markdown 正文。审计时正文与参考文件会一起注入会话。</div></div>
      <div class="field full">
        <label>参考文件（references/）</label>
        <div id="skill-refs" class="ref-list">${references.map(reference => refRow(reference.path, reference.content)).join('')}</div>
        <div class="ref-actions"><button type="button" class="btn small" id="skill-ref-add">添加参考文件</button></div>
        <div class="hint">会随 SKILL.md 一起保存并导出为 ZIP；审计时自动内联。</div>
      </div>
      <div class="field full"><label class="checkbox-line"><input type="checkbox" name="enabled" ${skill?.enabled === false ? '' : 'checked'}> 启用</label></div>
    </form>`
  const foot = `
    ${skill ? '<button class="btn danger" data-delete="1" type="button">删除</button>' : ''}
    <button class="btn ghost" data-cancel="1" type="button">取消</button>
    <button class="btn primary" type="submit" form="skill-form">${skill ? '保存' : '创建'}</button>`
  openModal(skill ? '编辑审计 Skill' : '新建审计 Skill', body, foot, modal => {
    const refs = modal.querySelector('#skill-refs')
    modal.querySelector('#skill-ref-add')?.addEventListener('click', () => {
      refs.insertAdjacentHTML('beforeend', refRow('', ''))
    })
    refs.addEventListener('click', event => {
      const remove = event.target.closest('.ref-remove')
      if (!remove) return
      remove.closest('.ref-item')?.remove()
    })
    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    modal.querySelector('[data-delete]')?.addEventListener('click', async () => {
      if (!confirm(`确定删除审计 Skill「${skill.name}」？已被任务引用的 Skill 删除后，相关任务需重新选择。`)) return
      try {
        await api(`/skills/${skill.id}`, { method: 'DELETE' })
        closeModal()
        toast('Skill 已删除')
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
    modal.querySelector('#skill-form').addEventListener('submit', async event => {
      event.preventDefault()
      const data = new FormData(event.target)
      const references = [...modal.querySelectorAll('.ref-item')]
        .map(item => ({
          path: String(item.querySelector('.ref-path')?.value ?? '').trim(),
          content: String(item.querySelector('.ref-body')?.value ?? ''),
        }))
        .filter(reference => reference.path && reference.content.trim())
      const skillMd = String(data.get('skill_md') ?? '')
      if (!skillMd.trim()) return toast('SKILL.md 不能为空', true)
      const payload = {
        category: String(data.get('category') ?? '').trim(),
        skill_md: skillMd,
        references,
        enabled: data.get('enabled') === 'on',
      }
      try {
        const saved = skill
          ? await api(`/skills/${skill.id}`, { method: 'PUT', body: payload })
          : await api('/skills', { method: 'POST', body: payload })
        closeModal()
        if (saved?.dsh?.synced) toast(`已保存，并同步为会话命令 /${saved.dsh.name}`)
        else toast(skill ? 'Skill 已保存' : 'Skill 已创建')
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
  })
}

function skillMarkdownForEditor(skill) {
  if (!skill) {
    return ['---', 'name: ', 'description: ', '---', '', '# 审计流程', '', '1. '].join('\n')
  }
  if (String(skill.skill_md ?? '').trim()) return skill.skill_md
  const quote = value => JSON.stringify(String(value ?? ''))
  const lines = ['---', `name: ${quote(skill.name)}`]
  if (skill.description) lines.push(`description: ${quote(skill.description)}`)
  if (skill.category) lines.push(`category: ${quote(skill.category)}`)
  lines.push('---', '', String(skill.content ?? ''))
  return lines.join('\n')
}

function refRow(path, content) {
  return `<div class="ref-item">
    <div class="ref-head">
      <input class="ref-path" value="${esc(path ?? '')}" placeholder="references/xxx.md" spellcheck="false">
      <button type="button" class="btn small danger ref-remove">移除</button>
    </div>
    <textarea class="ref-body" rows="5" placeholder="参考文件内容">${esc(content ?? '')}</textarea>
  </div>`
}

function openSkillImportModal() {
  const body = `<div class="transfer-grid">
    <div class="field"><label>选择 SKILL.md / ZIP / 旧版 YAML 备份</label><input type="file" id="skill-import-file" accept=".md,.markdown,.zip,.yml,.yaml,.json,.txt" multiple></div>
    <div class="field"><label>或选择整个 Skill 目录</label><input type="file" id="skill-import-dir" webkitdirectory multiple></div>
    <div class="field"><label>或直接粘贴 SKILL.md 内容</label><textarea id="skill-import-text" placeholder="---&#10;name: web-vuln-audit&#10;description: ...&#10;---&#10;&#10;# 审计流程"></textarea></div>
    <div class="hint">支持标准 SKILL.md + references/ 目录、ZIP 包，也兼容旧版 YAML/JSON 备份。导入按名称合并：同名 Skill 更新内容，新名称则创建。</div>
  </div>`
  const foot = `<button class="btn ghost" data-cancel="1" type="button">取消</button><button class="btn primary" id="skill-import-submit" type="button">导入</button>`
  openModal('导入审计 Skill', body, foot, modal => {
    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    modal.querySelector('#skill-import-file').addEventListener('change', async event => {
      const files = [...(event.target.files ?? [])]
      const textFile = files.find(file => /\.(md|markdown|txt)$/i.test(file.name))
      if (files.length === 1 && textFile) modal.querySelector('#skill-import-text').value = await textFile.text()
    })
    modal.querySelector('#skill-import-dir').addEventListener('change', () => {
      modal.querySelector('#skill-import-text').value = ''
    })
    modal.querySelector('#skill-import-submit').addEventListener('click', async () => {
      const picked = [...(modal.querySelector('#skill-import-file').files ?? [])]
      const directory = [...(modal.querySelector('#skill-import-dir').files ?? [])]
      const text = String(modal.querySelector('#skill-import-text').value ?? '').trim()
      try {
        let result
        const zip = picked.find(file => /\.zip$/i.test(file.name))
        const backup = picked.find(file => /\.(yml|yaml|json)$/i.test(file.name))
        if (zip) {
          result = await api('/skills/import-zip', { method: 'POST', body: { zip: await fileToBase64(zip) } })
        } else if (backup) {
          result = await api('/skills/import', { method: 'POST', body: { yaml: await backup.text() } })
        } else {
          const files = [...directory, ...picked.filter(file => !/\.zip$/i.test(file.name))]
          if (files.length === 0 && text) files.push({ name: 'SKILL.md', text: async () => text })
          const payload = []
          for (const file of files) {
            if (!SKILL_TEXT_FILE.test(file.name)) continue
            payload.push({
              path: file.webkitRelativePath || file.name,
              content: typeof file.text === 'function' ? await file.text() : '',
            })
          }
          if (payload.length === 0) throw new Error('请选择包含 SKILL.md 的文件或目录')
          result = await api('/skills/import-files', { method: 'POST', body: { files: payload } })
        }
        closeModal()
        const synced = Number(result.dsh_synced ?? 0)
        toast(`导入完成：新增 ${result.created}，更新 ${result.updated}${synced ? `，已同步 ${synced} 个到 DSH` : ''}`)
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
  })
}

const SKILL_TEXT_FILE = /\.(md|markdown|txt|json|yaml|yml)$/i

async function fileToBase64(file) {
  const buffer = await file.arrayBuffer()
  const bytes = new Uint8Array(buffer)
  let binary = ''
  for (let index = 0; index < bytes.length; index += 1) binary += String.fromCharCode(bytes[index])
  return btoa(binary)
}

function openImportModal() {
  const body = `<div class="transfer-grid">
    <div class="field"><label>选择 YAML / JSON 备份文件</label><input type="file" id="import-file" accept=".yml,.yaml,.json,.txt"></div>
    <div class="field"><label>或直接粘贴内容</label><textarea id="import-text" placeholder="version: 1&#10;prompts:&#10;  - name: ..."></textarea></div>
    <div class="hint">导入按名称合并：同名提示词更新内容，新名称则创建。内置提示词也会按名称更新。</div>
  </div>`
  const foot = `<button class="btn ghost" data-cancel="1" type="button">取消</button><button class="btn primary" id="import-submit" type="button">导入</button>`
  openModal('导入审计提示词', body, foot, modal => {
    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    modal.querySelector('#import-file').addEventListener('change', async event => {
      const file = event.target.files?.[0]
      if (!file) return
      modal.querySelector('#import-text').value = await file.text()
    })
    modal.querySelector('#import-submit').addEventListener('click', async () => {
      const yaml = String(modal.querySelector('#import-text').value ?? '')
      if (!yaml.trim()) return toast('请提供要导入的 YAML 内容', true)
      try {
        const result = await api('/prompts/import', { method: 'POST', body: { yaml } })
        closeModal()
        toast(`导入完成：新增 ${result.created}，更新 ${result.updated}`)
        await load({ silent: true })
      } catch (error) {
        toast(error.message, true)
      }
    })
  })
}

function openExportTaskPicker() {
  const tasks = state.data.tasks
  const options = tasks.map(task =>
    `<option value="${task.id}">${esc(task.name)} — 标准报告（${esc(LABELS.taskStatus[task.status] ?? task.status)} · ${esc(task.id)})</option>`,
  ).join('')
  const body = tasks.length === 0
    ? '<div class="empty">暂无任务可导出。</div>'
    : `<div class="field"><label>选择任务</label><select id="export-task">${options}</select>
        <div class="hint">标准报告在任何阶段都可导出；审计进行中导出时，尚未审计的范围以空章节保留。</div></div>
      <div class="field"><label>导出格式</label><select id="export-format">
        <option value="markdown">Markdown</option>
        <option value="html">HTML</option>
        <option value="json">JSON</option>
        <option value="sarif">SARIF</option>
      </select></div>`
  const foot = `<button class="btn ghost" data-cancel="1" type="button">取消</button><button class="btn primary" id="export-go" type="button" ${tasks.length === 0 ? 'disabled' : ''}>导出</button>`
  openModal('导出审计报告', body, foot, modal => {
    modal.querySelector('[data-cancel]')?.addEventListener('click', closeModal)
    modal.querySelector('#export-go')?.addEventListener('click', () => {
      const id = modal.querySelector('#export-task').value
      const format = modal.querySelector('#export-format').value
      closeModal()
      download(`${API}/tasks/${id}/report?format=${format}&type=standard`)
      toast(`已开始导出报告（${format}）`)
    })
  })
}

// ------------------------------------------------------------------ actions

// Run a network action with immediate visual feedback: the button goes busy
// on click (before the request resolves) so the UI never feels frozen while it
// waits on the server. Returns to normal on failure.
async function withBusy(target, fn) {
  if (target && target.tagName === 'BUTTON') {
    target.classList.add('is-busy')
    target.disabled = true
  }
  try {
    return await fn()
  } catch (error) {
    if (target && target.tagName === 'BUTTON') {
      target.classList.remove('is-busy')
      target.disabled = false
    }
    throw error
  }
}

async function handleAction(action, target) {
  const id = target.dataset.id
  const task = state.data.tasks.find(item => item.id === id)
  const finding = state.data.findings.find(item => item.id === id)
  const prompt = state.data.prompts.find(item => item.id === id)
  const skill = state.data.skills.find(item => item.id === id)

  if (action?.startsWith('batch-')) return handleBatchAction(action, target)

  if (action === 'new-task') return openTaskModal(null)
  if (action === 'refresh') {
    await load()
    toast('已刷新')
    return
  }
  if (action === 'edit-task' && task) return openTaskModal(task)
  if (action === 'report-task' && task) return openReportModal(task)
  if (action === 'new-prompt') return openPromptModal(null)
  if (action === 'edit-prompt' && prompt) return openPromptModal(prompt)
  if (action === 'import-prompts') return openImportModal()
  if (action === 'new-skill') return openSkillModal(null)
  if (action === 'edit-skill' && skill) return openSkillModal(skill.id)
  if (action === 'import-skills') return openSkillImportModal()
  if (action === 'export-task-report') return openExportTaskPicker()
  if (action === 'export-prompts') {
    download(`${API}/prompts/export`)
    return toast('已开始导出提示词 YAML')
  }
  if (action === 'export-skill' && skill) {
    download(`${API}/skills/${skill.id}/export`)
    return toast('已开始导出 Skill ZIP')
  }
  if (action === 'export-skills') {
    download(`${API}/skills/export/zip`)
    return toast('已开始导出全部 Skill ZIP')
  }
  if (action === 'finding-detail' && finding) return openFindingModal(finding)

  if (action === 'run-task' && task) {
    try {
      await withBusy(target, () => api(`/tasks/${task.id}/run`, { method: 'POST' }))
      toast('审计已启动')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'cancel-task' && task) {
    try {
      await withBusy(target, () => api(`/tasks/${task.id}/cancel`, { method: 'POST' }))
      toast('已请求取消审计')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'pause-task' && task) {
    try {
      await withBusy(target, () => api(`/tasks/${task.id}/pause`, { method: 'POST' }))
      toast('已暂停审计，点击「继续」可从中断点恢复')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'resume-task' && task) {
    try {
      await withBusy(target, () => api(`/tasks/${task.id}/resume`, { method: 'POST' }))
      toast('已从暂停点继续审计')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'toggle-task' && task) {
    try {
      const enabled = target.dataset.enabled !== '1'
      await withBusy(target, () => api(`/tasks/${task.id}/toggle`, { method: 'POST', body: { enabled } }))
      toast(enabled ? '已启用调度' : '已停用调度')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'delete-task' && task) {
    if (!(await confirmDialog(`确定删除任务「${task.name}」？关联的漏洞与运行记录会一并删除。`))) return
    try {
      await withBusy(target, () => api(`/tasks/${task.id}`, { method: 'DELETE' }))
      toast('任务已删除')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'verify-finding' && finding) return setFindingStatus(finding, 'verified')
  if (action === 'ignore-finding' && finding) return setFindingStatus(finding, 'ignored')
  if (action === 'delete-finding' && finding) {
    if (!(await confirmDialog(`确定删除漏洞「${finding.title}」？`))) return
    try {
      await withBusy(target, () => api(`/findings/${finding.id}`, { method: 'DELETE' }))
      toast('漏洞记录已删除')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'toggle-prompt' && prompt) {
    try {
      const enabled = target.dataset.enabled !== '1'
      await withBusy(target, () => api(`/prompts/${prompt.id}`, {
        method: 'PUT',
        body: { enabled },
      }))
      toast(enabled ? '提示词已启用' : '提示词已禁用')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'delete-prompt' && prompt) {
    const message = prompt.builtin
      ? `确定删除内置提示词「${prompt.name}」？插件重启后内置模板会重新创建。`
      : `确定删除提示词「${prompt.name}」？`
    if (!(await confirmDialog(message))) return
    try {
      await withBusy(target, () => api(`/prompts/${prompt.id}`, { method: 'DELETE' }))
      toast('提示词已删除')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'toggle-skill' && skill) {
    try {
      const enabled = target.dataset.enabled !== '1'
      await withBusy(target, () => api(`/skills/${skill.id}`, {
        method: 'PUT',
        body: { enabled },
      }))
      toast(enabled ? 'Skill 已启用' : 'Skill 已禁用')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'delete-skill' && skill) {
    if (!(await confirmDialog(`确定删除审计 Skill「${skill.name}」？已被任务引用的 Skill 删除后，相关任务需重新选择。`))) return
    try {
      await withBusy(target, () => api(`/skills/${skill.id}`, { method: 'DELETE' }))
      toast('Skill 已删除')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'trajectory-run') {
    download(`${API}/runs/${id}/trajectory`)
    return toast('已开始下载运行日志')
  }
  if (action === 'pause-run') {
    try {
      await withBusy(target, () => api(`/runs/${id}/pause`, { method: 'POST' }))
      toast('已暂停运行，点击「继续」可从中断点恢复')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'resume-run') {
    try {
      await withBusy(target, () => api(`/runs/${id}/resume`, { method: 'POST' }))
      toast('已从暂停点继续运行')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'cancel-run') {
    try {
      await withBusy(target, () => api(`/runs/${id}/cancel`, { method: 'POST' }))
      toast('已请求取消运行')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
  if (action === 'delete-run') {
    if (!(await confirmDialog('确定删除该运行记录？对应的运行日志文件会一并删除。'))) return
    try {
      await withBusy(target, () => api(`/runs/${id}`, { method: 'DELETE' }))
      toast('运行记录已删除')
      await load({ silent: true })
    } catch (error) {
      toast(error.message, true)
    }
    return
  }
}

async function setFindingStatus(finding, status) {
  try {
    await api(`/findings/${finding.id}`, { method: 'PATCH', body: { status } })
    toast(`已标记为「${LABELS.findingStatus[status]}」`)
    await load({ silent: true })
  } catch (error) {
    toast(error.message, true)
  }
}

// ------------------------------------------------------------- batch triage
const BATCH_STATUS = {
  'batch-verify': 'verified',
  'batch-ignore': 'ignored',
  'batch-false-positive': 'false_positive',
}
const BATCH_STATUS_LABEL = { verified: '验证通过', ignored: '忽略', false_positive: '误报' }

async function handleBatchAction(action, target) {
  if (action === 'batch-clear') {
    state.selected.clear()
    renderPanel({ force: true })
    return
  }
  const ids = [...state.selected]
  if (ids.length === 0) return toast('请先勾选漏洞', true)

  if (action === 'batch-delete') {
    if (!(await confirmDialog(`确定删除选中的 ${ids.length} 条漏洞？此操作不可恢复。`))) return
    let ok = 0
    let failed = 0
    await withBusy(target, async () => {
      for (const fid of ids) {
        try {
          await api(`/findings/${fid}`, { method: 'DELETE' })
          ok++
        } catch {
          failed++
        }
      }
    })
    ids.forEach(fid => state.selected.delete(fid))
    toast(`已删除 ${ok} 条${failed ? `，${failed} 条失败` : ''}`)
    await load({ silent: true })
    return
  }

  const status = BATCH_STATUS[action]
  if (!status) return
  let ok = 0
  let failed = 0
  await withBusy(target, async () => {
    for (const fid of ids) {
      try {
        await api(`/findings/${fid}`, { method: 'PATCH', body: { status } })
        ok++
      } catch {
        failed++
      }
    }
  })
  ids.forEach(fid => state.selected.delete(fid))
  toast(`已将 ${ok} 条标记为「${BATCH_STATUS_LABEL[status]}」${failed ? `，${failed} 条失败` : ''}`)
  await load({ silent: true })
}

// --------------------------------------------------------------------- init

function bindEvents() {
  document.getElementById('tabs').addEventListener('click', event => {
    const tab = event.target.closest('[data-tab]')
    if (!tab) return
    state.tab = tab.dataset.tab
    if (state.tab === 'findings') state.findingsPage = 1
    document.querySelectorAll('.tab').forEach(node => node.classList.toggle('active', node === tab))
    renderPageChrome()
    renderPanel({ force: true })
  })

  document.getElementById('top-actions').addEventListener('click', event => {
    const target = event.target.closest('[data-action]')
    if (!target) return
    event.preventDefault()
    handleAction(target.dataset.action, target).catch(error => toast(error.message, true))
  })

  panel().addEventListener('click', event => {
    const target = event.target.closest('[data-action]')
    if (!target) return
    event.preventDefault()
    handleAction(target.dataset.action, target).catch(error => toast(error.message, true))
  })

  document.getElementById('overlay').addEventListener('click', event => {
    if (event.target.id === 'overlay') closeModal()
  })
  document.addEventListener('keydown', event => {
    // A nested dialog (directory picker) handles Escape itself.
    if (event.key === 'Escape' && state.modalOpen && !document.querySelector('.overlay-nested')) closeModal()
  })
}

async function poll() {
  if (document.hidden || state.modalOpen) return
  if (Date.now() < state.interactingUntil) return
  const active = document.activeElement
  if (active && active.closest('#panel') && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)) return
  // A render deferred during interaction (scrollbar drag, text selection) is
  // flushed here once the freeze window has elapsed.
  if (state.renderPending) {
    renderPanel({ force: true })
    state.renderPending = false
  }
  await load({ silent: true })
}

// While the user is pressing/holding inside the panel (buttons, scrollbar,
// horizontal drag) freeze silent refreshes briefly so the click always lands
// and the scroll position is never reset mid-interaction.
document.addEventListener('pointerdown', event => {
  if (event.target.closest?.('#panel')) state.interactingUntil = Date.now() + 1500
  // Instant tactile feedback: mark the pressed control immediately, before any
  // network round-trip, so the click visibly "follows the hand".
  const clickable = event.target.closest?.('button, .tab, [data-action], .prompt-item, .mode-option, .page-btn')
  if (clickable && !clickable.disabled) clickable.classList.add('is-pressed')
})
const clearPressed = () => document.querySelectorAll('.is-pressed').forEach(node => node.classList.remove('is-pressed'))
document.addEventListener('pointerup', clearPressed)
document.addEventListener('pointercancel', clearPressed)
document.addEventListener('pointerleave', clearPressed)
document.addEventListener('wheel', event => {
  if (event.target.closest?.('#panel')) state.interactingUntil = Date.now() + 800
}, { passive: true })
// Any pointer motion inside the panel (dragging the scrollbar thumb, selecting
// text, dragging a horizontal scroll) keeps the freeze alive: a fixed 1500ms
// window is too short for a slow drag and a mid-drag poll would rebuild the DOM
// under the cursor, snapping the scrollbar back and cutting the drag off.
document.addEventListener('pointermove', event => {
  if (event.buttons && event.target.closest?.('#panel')) state.interactingUntil = Date.now() + 1200
}, { passive: true })
// Trackpad / touch scrolling does not always emit wheel; a native scroll event
// on (or bubbling through) the panel also holds off the silent refresh, so the
// table never rebuilds while it is being scrolled.
document.addEventListener('scroll', event => {
  if (event.target.closest?.('#panel, .table-wrap')) state.interactingUntil = Date.now() + 1000
}, { passive: true, capture: true })

bindEvents()
load()
setInterval(poll, 4000)

// Refresh "最后活动 Ns 前" labels locally every second: cheap textContent
// updates only, so the table (and its scroll position) is never rebuilt.
setInterval(() => {
  if (document.hidden) return
  document.querySelectorAll('#panel .live-since[data-since]').forEach(node => {
    const seconds = Number(node.dataset.since) + 1
    node.dataset.since = String(seconds)
    node.textContent = fmtIdle(seconds)
  })
}, 1000)
