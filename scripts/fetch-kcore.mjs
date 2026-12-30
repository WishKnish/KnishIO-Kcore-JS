#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// fetch-kcore.mjs [--pins <file>] [--from-dir <dir>] <target>... | all
//
// Downloads the kcore Release packages for the version in scripts/kcore-pins.json, checks each
// tarball against its sha256 pin (`targets`), and checks every member it extracts (include/kcore.h,
// the target's member from `members`, and the third-party licence files) against the package's own
// SHAKE256SUMS. kcore.wasm must also match `memberSha256.wasm32`: its sha256 and the archive pin it was
// taken from, so a checkout's git-ignored kcore.wasm can be checked without the archive. After a new
// wasm32 archive pin, the pinned fetch fails with the value to record there.
//
// Copies include/kcore.h and the member to vendor/<target>/; for wasm32 the module is also copied to
// ./kcore.wasm. The licence files go to the package root: LICENSE-mlkem-native and
// LICENSE-mldsa-native from every package, LICENSE-openssl.txt from a native one (the OpenSSL
// libcrypto inside the static archive) and LICENSE-bearssl from wasm32.
//
// --from-dir <dir> reads knishio-crypto-core-<version>-<target>.tar.gz from a local directory
// instead of downloading, for a kcore version that is not published yet. The SHAKE256SUMS checks
// still apply; the sha256 pin does not, so the script writes vendor/<target>/UNPINNED (with the
// tarball's sha256) and .github/scripts/check-version.sh fails while any such marker exists. A pinned
// fetch removes vendor/<target>/ first, so it also removes the marker.
//
// Prints "FETCH_KCORE ok <target> <dest>" (with " UNPINNED" for --from-dir) per target, or
// "FETCH_KCORE FAIL <reason>" and exits 1. Downloaded tarballs are cached in vendor/.cache/.
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const COMMON_LICENSES = ['LICENSE-mlkem-native', 'LICENSE-mldsa-native']

// Thrown, not process.exit(), so the extraction directory is removed on every failure.
class FetchFailure extends Error {}
function fail (reason) {
  throw new FetchFailure(reason)
}

function digest (algorithm, data, options) {
  return createHash(algorithm, options).update(data).digest('hex')
}

function option (args, flag) {
  const at = args.indexOf(flag)
  if (at === -1) return undefined
  if (!args[at + 1]) fail(`${flag} needs an argument`)
  const value = resolve(args[at + 1])
  args.splice(at, 2)
  return value
}

try {
  const args = process.argv.slice(2)
  const pinsPath = option(args, '--pins') ?? join(ROOT, 'scripts', 'kcore-pins.json')
  const fromDir = option(args, '--from-dir')
  const pins = JSON.parse(readFileSync(pinsPath, 'utf8'))
  const targets = args.length === 1 && args[0] === 'all' ? Object.keys(pins.members) : args
  if (targets.length === 0) fail('usage: fetch-kcore.mjs [--pins <file>] [--from-dir <dir>] <target>... | all')

  for (const target of targets) {
    const member = pins.members[target]
    if (!member) fail(`unknown target ${target}`)
    const name = `knishio-crypto-core-${pins.version}-${target}`
    let tarball
    if (fromDir) {
      tarball = join(fromDir, `${name}.tar.gz`)
      if (!existsSync(tarball)) fail(`${tarball} not found`)
    } else {
      const pin = pins.targets[target]
      if (!pin) fail(`no sha256 pin for ${target} in ${pinsPath} (kcore ${pins.version} unpublished? use --from-dir)`)
      tarball = join(ROOT, 'vendor', '.cache', `${name}.tar.gz`)
      if (!existsSync(tarball)) {
        const url = pins.url.replaceAll('{version}', pins.version).replaceAll('{target}', target)
        const res = await fetch(url)
        if (!res.ok) fail(`download ${url} HTTP ${res.status}`)
        mkdirSync(dirname(tarball), { recursive: true })
        writeFileSync(tarball, Buffer.from(await res.arrayBuffer()))
      }
      if (digest('sha256', readFileSync(tarball)) !== pin.sha256) fail(`sha256 ${name}.tar.gz`)
    }

    mkdirSync(join(ROOT, 'vendor'), { recursive: true })
    const tmp = mkdtempSync(join(ROOT, 'vendor', '.extract-'))
    try {
      execFileSync('tar', ['-xzf', tarball, '-C', tmp])
      const pkg = join(tmp, name)
      const listed = new Map()
      for (const line of readFileSync(join(pkg, 'SHAKE256SUMS'), 'utf8').split('\n')) {
        if (!line) continue
        const at = line.indexOf('  ')
        listed.set(line.slice(at + 2), line.slice(0, at))
      }
      const licenses = [...COMMON_LICENSES, target === 'wasm32' ? 'LICENSE-bearssl' : 'LICENSE-openssl.txt']
      for (const file of ['include/kcore.h', member, ...licenses]) {
        if (!listed.has(file)) fail(`${name}: ${file} is not listed in SHAKE256SUMS`)
        if (listed.get(file) !== digest('shake256', readFileSync(join(pkg, file)), { outputLength: 32 })) {
          fail(`shake256 ${name}/${file}`)
        }
      }
      if (target === 'wasm32' && !fromDir) {
        const pinned = pins.memberSha256?.wasm32
        const actual = { archive: pins.targets.wasm32.sha256, sha256: digest('sha256', readFileSync(join(pkg, member))) }
        if (pinned?.archive !== actual.archive || pinned?.sha256 !== actual.sha256) {
          fail(`${pinsPath}: memberSha256.wasm32 must be ${JSON.stringify(actual)} for the pinned archive`)
        }
      }
      const base = join(ROOT, 'vendor', target)
      rmSync(base, { recursive: true, force: true })
      for (const file of ['include/kcore.h', member]) {
        mkdirSync(dirname(join(base, file)), { recursive: true })
        copyFileSync(join(pkg, file), join(base, file))
      }
      if (target === 'wasm32') copyFileSync(join(pkg, member), join(ROOT, 'kcore.wasm'))
      for (const file of licenses) copyFileSync(join(pkg, file), join(ROOT, file))
      if (fromDir) {
        writeFileSync(join(base, 'UNPINNED'),
          `${name}.tar.gz sha256 ${digest('sha256', readFileSync(tarball))}\n` +
          `extracted from ${tarball} without a sha256 pin (fetch-kcore.mjs --from-dir)\n`)
      }
      console.log(`FETCH_KCORE ok ${target} ${target === 'wasm32' ? join(ROOT, 'kcore.wasm') : base}${fromDir ? ' UNPINNED' : ''}`)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  }
} catch (e) {
  if (!(e instanceof FetchFailure)) throw e
  console.log(`FETCH_KCORE FAIL ${e.message}`)
  process.exitCode = 1
}
