#!/usr/bin/env node
/**
 * Run every test file in `test/` one process at a time.
 *
 * `node --test test/` spawns a child per file, which some Windows sandboxes deny
 * (EPERM on spawn) — the whole suite then reports a single opaque failure. Running
 * the files sequentially in-process keeps the suite usable there, and the exit code
 * still reflects any failing file.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const testDir = join(root, 'test')
const files = readdirSync(testDir)
  .filter(name => name.endsWith('.test.js'))
  .sort()

if (files.length === 0) {
  console.log('no test files found')
  process.exit(0)
}

let failed = 0
for (const name of files) {
  try {
    await import(pathToFileURL(join(testDir, name)).href)
  } catch (error) {
    failed += 1
    console.error(`\n${name} crashed: ${error?.stack ?? error}`)
  }
}

if (failed > 0) {
  console.error(`\n${failed} test file(s) crashed`)
  process.exitCode = 1
}
