#!/usr/bin/env node
// scripts/post-changeset-version.mjs
//
// Runs immediately after `changeset version` (see the root `changeset:version`
// script). Changesets bumps only the npm packages (bindings/nodejs, bindings/lambda,
// the four platform packages) and writes their CHANGELOG.md files. This script
// projects that single resolved version onto the rest of the polyglot repo so a
// later `v<version>` tag passes the release workflow's parity gate
// (.github/workflows/release.yml `validate`: Cargo.toml == node == python == tag):
//
//   - Cargo.toml            [workspace.package] version   (+ Cargo.lock via cargo update)
//   - bindings/python/pyproject.toml  [project] version   (+ uv.lock via uv lock)
//   - config/signing-path-policy.json  the pinned oidc-exchange-adapters@<version> roots/paths
//   - README.md + the installation/quick-start docs  the v<version> install/verify pins
//   - examples/nodejs/*/package.json  the ^<version> ranges of the published packages
//   - generated CHANGELOG.md files formatted with the packages' own oxfmt (CI format:check)
//   - pnpm-lock.yaml (refreshed) mirrored into the two binding copies
//   - apps/website/src/versions.json  (new { version, date } prepended)
//
// Cargo.toml stays the canonical source of the number. Idempotent: a no-op when the
// versions already agree (e.g. no pending changesets). Every manifest and doc edit is
// planned and checked before any is written, so a drifted file stops the script with
// nothing changed, and running it again after the fix projects everything. Cargo.lock
// and uv.lock are regenerated whenever they do not hold the new version, so running it
// again also finishes a run whose `cargo update` or `uv lock` failed or was missing.

import { readFileSync, writeFileSync, existsSync, copyFileSync, readdirSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const R = (p) => join(repoRoot, p)

function die(msg) {
  console.error(`\x1b[31merror:\x1b[0m ${msg}`)
  process.exit(1)
}

// The npm packages are already bumped by `changeset version`; read the new number.
const newVersion = JSON.parse(readFileSync(R('bindings/nodejs/package.json'), 'utf8')).version
if (!newVersion) die('could not read the new version from bindings/nodejs/package.json')

// Current Rust workspace version (the number release.yml greps as `^version`).
const cargoText = readFileSync(R('Cargo.toml'), 'utf8')
const oldVersion = /^\s*version\s*=\s*"([^"]+)"/m.exec(cargoText)?.[1]
if (!oldVersion) die('could not read [workspace.package] version from Cargo.toml')

// The planned edits: path -> new text. Nothing is written until every edit is planned.
const planned = new Map()

function plan(relPath, edit) {
  const text = planned.get(relPath) ?? readFileSync(R(relPath), 'utf8')
  planned.set(relPath, edit(text))
}

// Surgical string replacement with an exact occurrence-count assertion, so a drifted
// file fails loudly instead of silently skipping.
function sub(relPath, find, replace, count = 1) {
  plan(relPath, (text) => {
    const parts = text.split(find)
    if (parts.length - 1 !== count) {
      die(`${relPath}: expected ${count} occurrence(s) of ${JSON.stringify(find)}, found ${parts.length - 1}`)
    }
    return parts.join(replace)
  })
}

// Docs that pin the current `v<version>` tag, with the exact number of pins each holds.
const DOC_TAG_PINS = [
  ['README.md', 2],
  ['apps/website/src/content/docs/getting-started/installation.md', 4],
  ['apps/website/src/content/docs/getting-started/quick-start.md', 2],
]

// Examples that install the published packages. They are outside the pnpm workspace, so
// changesets does not update their ranges, and `^0.x` never accepts the next minor version.
// Every example is read from the folder, so a new one cannot be left behind.
const EXAMPLES_DIR = 'examples/nodejs'
const PUBLISHED_PIN = /"@oidc-exchange\/[a-z0-9-]+"\s*:\s*"([^"]*)"/g

function bumpExamplePins() {
  const manifests = readdirSync(R(EXAMPLES_DIR), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => `${EXAMPLES_DIR}/${entry.name}/package.json`)
    .filter((manifest) => existsSync(R(manifest)))
    .sort()
  if (manifests.length === 0) die(`${EXAMPLES_DIR}: found no example with a package.json`)
  for (const manifest of manifests) {
    plan(manifest, (text) => {
      const ranges = [...text.matchAll(PUBLISHED_PIN)].map((match) => match[1])
      if (ranges.length === 0) die(`${manifest}: expected a range for an @oidc-exchange package, found none`)
      const drifted = ranges.filter((range) => range !== `^${oldVersion}`)
      if (drifted.length > 0) die(`${manifest}: expected every @oidc-exchange range to be ^${oldVersion}, found ${drifted.join(', ')}`)
      return text.replace(PUBLISHED_PIN, (pin, range) => pin.replace(`"${range}"`, `"^${newVersion}"`))
    })
  }
}

// Replace the whole tag `v<oldVersion>` only: `v0.6.0` must not match inside
// `v0.6.0-rc.1` or `v0.6.01`. Asserts the exact count like `sub`.
function subTag(relPath, count) {
  const pattern = new RegExp(`v${oldVersion.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![0-9A-Za-z.-])`, 'g')
  plan(relPath, (text) => {
    const found = text.match(pattern)?.length ?? 0
    if (found !== count) die(`${relPath}: expected ${count} v${oldVersion} pin(s), found ${found}`)
    return text.replace(pattern, `v${newVersion}`)
  })
}

function run(label, cmd, args, cwd) {
  try {
    execFileSync(cmd, args, { cwd, stdio: 'inherit' })
    console.log(`  ✓ ${label}`)
  } catch (err) {
    if (err.code === 'ENOENT') {
      console.warn(`  ! skipped ${label}: ${cmd} not found — regenerate it before tagging`)
      return
    }
    die(`${label} failed: ${err.message}`)
  }
}

// Whether a lockfile already records the package `name` at the new version.
function lockIsCurrent(relPath, name) {
  if (!existsSync(R(relPath))) return false
  return readFileSync(R(relPath), 'utf8').includes(`\nname = "${name}"\nversion = "${newVersion}"\n`)
}

if (oldVersion !== newVersion) {
  console.log(`Projecting ${oldVersion} -> ${newVersion} onto Rust + Python:\n`)
  sub('Cargo.toml', `\nversion = "${oldVersion}"\n`, `\nversion = "${newVersion}"\n`)
  sub('bindings/python/pyproject.toml', `\nversion = "${oldVersion}"\n`, `\nversion = "${newVersion}"\n`)
  // The signing-path policy pins the workspace crate version in its two mode roots
  // (plus each exception path, if any are open — raise the count when adding one).
  sub('config/signing-path-policy.json', `oidc-exchange-adapters@${oldVersion}`, `oidc-exchange-adapters@${newVersion}`, 2)
  // The install and verify examples pin the current release tag (download URL,
  // cosign certificate identity, installer --version).
  for (const [doc, count] of DOC_TAG_PINS) subTag(doc, count)
  bumpExamplePins()
  // Every edit is checked: write them all, Cargo.toml last, because its version is
  // what tells a later run that the projection is done.
  const order = [...planned.keys()].filter((path) => path !== 'Cargo.toml').concat('Cargo.toml')
  for (const relPath of order) {
    writeFileSync(R(relPath), planned.get(relPath))
    console.log(`  ✓ ${relPath}`)
  }
} else {
  console.log(`Rust/Python already at ${newVersion}; skipping manifest projection.`)
}

// The lockfiles follow the manifests just written. They are checked on every run, not
// only the one that bumped the manifests: if a lock command failed or was missing, the
// manifests are already at the new version, and the next run has to finish the job.
if (!lockIsCurrent('Cargo.lock', 'oidc-exchange-adapters')) {
  run('Cargo.lock', 'cargo', ['update', '--workspace'], repoRoot)
}
if (!lockIsCurrent('bindings/python/uv.lock', 'oidc-exchange')) {
  run('bindings/python/uv.lock', 'uv', ['lock'], R('bindings/python'))
}

// Changesets writes CHANGELOG.md unformatted; CI runs `format:check` in these packages.
for (const dir of ['bindings/nodejs', 'bindings/lambda']) {
  run(`${dir} changelog format`, 'pnpm', ['format'], R(dir))
}

// Refresh the root pnpm lockfile (npm package versions changed) and mirror it into
// the two binding copies the supply-chain invariant keeps byte-identical.
run('pnpm-lock.yaml', 'pnpm', ['install', '--no-frozen-lockfile'], repoRoot)
for (const copy of ['bindings/nodejs/pnpm-lock.yaml', 'bindings/lambda/pnpm-lock.yaml']) {
  copyFileSync(R('pnpm-lock.yaml'), R(copy))
  console.log(`  ✓ ${copy} (mirrored)`)
}

// Prepend the new version to the docs versions manifest (consumed by the Versions page).
const versionsPath = R('apps/website/src/versions.json')
const versions = existsSync(versionsPath) ? JSON.parse(readFileSync(versionsPath, 'utf8')) : []
if (!versions.some((v) => v.version === newVersion)) {
  const date = new Date().toISOString().slice(0, 10)
  versions.unshift({ version: newVersion, date })
  writeFileSync(versionsPath, `${JSON.stringify(versions, null, 2)}\n`)
  console.log(`  ✓ apps/website/src/versions.json (prepended ${newVersion})`)
}

console.log(`\nDone. Review the diff, then merge the Version Packages PR and tag it.`)
