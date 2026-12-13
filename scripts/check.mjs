#!/usr/bin/env node
/**
 * Syntax-check every source file.
 *
 * `node --check src/*.js` only works where the shell expands the glob — cmd.exe
 * and PowerShell pass the pattern through literally, so the check silently
 * checked nothing. This walks the tree instead, so `npm run check` behaves the
 * same on every platform.
 *
 * Primary path is one `node --check` per file (the real parser). Some Windows
 * sandboxes deny child-process spawns (EPERM); there the check falls back to
 * `vm.SourceTextModule`, which parses ESM in-process. That API needs
 * `--experimental-vm-modules`, which the `check` script passes.
 */
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

const root = fileURLToPath(new URL('..', import.meta.url))

function* walk(dir) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) yield* walk(full)
    else if (entry.endsWith('.js') || entry.endsWith('.mjs')) yield full
  }
}

const files = [...walk(join(root, 'src')), ...walk(join(root, 'scripts'))]

/** Parse with the real CLI; returns null when the sandbox blocks spawning. */
function checkWithCli(file) {
  try {
    execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' })
    return ''
  } catch (error) {
    if (error?.code === 'EPERM' || error?.code === 'EACCES') return undefined
    return String(error.stderr ?? error.message).trim()
  }
}

/** In-process ESM parse, used only when spawning is denied. */
function checkInProcess(file) {
  if (typeof vm.SourceTextModule !== 'function') {
    return 'cannot verify: child processes are blocked and vm.SourceTextModule is unavailable '
      + '(run with: node --experimental-vm-modules scripts/check.mjs)'
  }
  try {
    // Constructing the module parses the source; nothing is linked or executed.
    new vm.SourceTextModule(readFileSync(file, 'utf8'), { identifier: file })
    return ''
  } catch (error) {
    return String(error?.stack ?? error)
  }
}

let cliBlocked = false
const failures = []
for (const file of files) {
  const viaCli = cliBlocked ? undefined : checkWithCli(file)
  if (viaCli === undefined) cliBlocked = true
  const message = cliBlocked ? checkInProcess(file) : viaCli
  if (message) failures.push({ file, message })
}

if (failures.length === 0) {
  console.log(`syntax ok: ${files.length} files${cliBlocked ? ' (in-process parser)' : ''}`)
} else {
  for (const failure of failures) {
    console.error(`\n${relative(root, failure.file)}\n${failure.message}\n`)
  }
  console.error(`syntax failed: ${failures.length}/${files.length} files`)
  process.exitCode = 1
}
