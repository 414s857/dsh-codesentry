import { execFile } from 'node:child_process'
import { existsSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'

/**
 * Incremental-audit support: work out which files actually changed since the
 * last audit, so a re-run can spend its budget on the diff instead of re-reading
 * the whole repository.
 *
 * Every helper degrades to `null`/`[]` instead of throwing. A missing git binary,
 * a directory that is not a repository, a shallow clone with no `base` commit —
 * all of them simply mean "cannot narrow the scope", and the caller falls back to
 * a full audit. Failing an audit because git is unavailable would be worse than
 * auditing more files than necessary.
 */

const execFileAsync = promisify(execFile)
/** git is fast; this only guards against a hung filesystem or credential prompt. */
const GIT_TIMEOUT_MS = 15_000
const GIT_MAX_BUFFER = 8 * 1024 * 1024

async function git(repoPath, args) {
  const { stdout } = await execFileAsync('git', ['-C', repoPath, ...args], {
    timeout: GIT_TIMEOUT_MS,
    maxBuffer: GIT_MAX_BUFFER,
    windowsHide: true,
    // Never let git wait on a credential prompt or a pager.
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_PAGER: 'cat', GIT_OPTIONAL_LOCKS: '0' },
  })
  return String(stdout ?? '')
}

/** True when `repoPath` looks like a git work tree we can query. */
export function isGitRepository(repoPath) {
  if (!repoPath) return false
  try {
    if (!existsSync(join(repoPath, '.git'))) return false
  } catch {
    return false
  }
  return true
}

/** Current HEAD commit, or '' when it cannot be resolved (e.g. no commits yet). */
export async function readHeadCommit(repoPath) {
  if (!isGitRepository(repoPath)) return ''
  try {
    return (await git(repoPath, ['rev-parse', 'HEAD'])).trim()
  } catch {
    return ''
  }
}

/** Normalise git's output to repo-relative POSIX paths, deduplicated. */
function toPaths(stdout) {
  return [...new Set(
    String(stdout ?? '')
      .split(/\r?\n/)
      .map(line => line.trim().replaceAll('\\', '/'))
      // `git status --porcelain` prefixes two status columns; `-z`-less output is
      // handled by callers, so anything left with a leading status is stripped.
      .map(line => line.replace(/^[ MADRCU?!]{1,2}\s+/, ''))
      .filter(line => line && !line.startsWith('.git/')),
  )]
}

/**
 * Files changed since `baseCommit`, plus every uncommitted change.
 *
 * @param {string} repoPath
 * @param {string} [baseCommit] commit recorded by the previous run; when absent
 *   or unknown, only uncommitted work is reported.
 * @returns {Promise<{ files: string[], baseCommit: string, headCommit: string, source: string }>}
 */
export async function listChangedFiles(repoPath, baseCommit = '') {
  const empty = { files: [], baseCommit: baseCommit || '', headCommit: '', source: 'none' }
  if (!isGitRepository(repoPath)) return empty
  const headCommit = await readHeadCommit(repoPath)
  const files = new Set()
  let source = 'none'

  // Uncommitted work (staged + unstaged + untracked) always counts: a developer
  // auditing their own in-progress change is the most common incremental case.
  try {
    const status = await git(repoPath, ['status', '--porcelain', '--untracked-files=all'])
    const fromStatus = toPaths(status)
    if (fromStatus.length) {
      source = 'working-tree'
      for (const file of fromStatus) files.add(file)
    }
  } catch {
    // ignore — a repo without a work tree still has commit ranges below
  }

  if (baseCommit && /^[0-9a-f]{7,40}$/i.test(baseCommit)) {
    try {
      const diff = await git(repoPath, ['diff', '--name-only', `${baseCommit}..HEAD`])
      const fromDiff = toPaths(diff)
      if (fromDiff.length) {
        source = source === 'working-tree' ? 'working-tree+commits' : 'commits'
        for (const file of fromDiff) files.add(file)
      }
    } catch {
      // The recorded base may be unreachable (rebase, force-push, shallow clone).
    }
  }

  return { files: [...files].sort(), baseCommit: baseCommit || '', headCommit, source }
}

/**
 * Narrow a shard plan to `allowed` files. Shards that end up empty are dropped so
 * the prompt never advertises a module with nothing to audit.
 */
export function restrictPlanToFiles(plan, allowed) {
  if (!plan) return plan
  const keep = new Set((allowed ?? []).map(file => String(file).replaceAll('\\', '/')))
  if (keep.size === 0) return plan
  const shards = (plan.shards ?? [])
    .map(shard => {
      const files = (shard.files ?? []).filter(file => keep.has(file))
      return files.length ? { ...shard, files, fileCount: files.length } : null
    })
    .filter(Boolean)
  if (shards.length === 0) return plan
  return {
    ...plan,
    shards,
    totalFiles: shards.reduce((total, shard) => total + shard.files.length, 0),
    truncated: false,
  }
}

/**
 * Fallback scope for a directory that is not a git work tree (or where git
 * cannot be executed): files whose modification time is newer than the previous
 * run. Weaker than a diff — a checkout rewrites every mtime — but it keeps
 * incremental mode useful in plain folders instead of silently auditing
 * everything again.
 *
 * @param {string} repoPath
 * @param {string[]} files repo-relative paths already known to be auditable
 * @param {number} sinceMs epoch milliseconds of the previous run
 */
export function listChangedByMtime(repoPath, files, sinceMs) {
  if (!repoPath || !Number.isFinite(sinceMs) || sinceMs <= 0) return []
  const changed = []
  for (const relPath of files ?? []) {
    const cleanPath = String(relPath).replaceAll('\\', '/')
    try {
      const stat = statSync(`${repoPath}/${cleanPath}`)
      if (stat.isFile() && stat.mtimeMs > sinceMs) changed.push(cleanPath)
    } catch {
      // Deleted files cannot be audited; ignore them.
    }
  }
  return changed.sort()
}
