#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// kcore-cli.mjs: the JS lane of the cross-binding matrix (scripts/crypto-core-matrix.sh in the
// KnishIOClientSDK monorepo). Never part of the npm package. The backend follows
// KNISHIO_KCORE_BACKEND (napi | wasm), so the matrix runs this file once per backend.
//
// Every binary argument is the path of a file holding lowercase hex on one line; "-" means empty.
// Prints one line on stdout. Exit 0 on success; 3 with "REJECTED" when kcore refuses (KCORE_REJECTED);
// 2 with "BADARG" for malformed input (unknown command, bad hex, wrong length, out-of-range number,
// KCORE_BAD_ARG, KCORE_BAD_SET). Output and exit codes equal kcore's tests/kcore_cli.c.
//
//   version                               -> "<kcoreVersion> <fipsMode> <abiVersion>"
//   random <n>                            -> hex
//   shake256 <in> <outLen>                -> hex
//   mlkem-generate <1024|768>             -> "<pk-hex> <sk-hex>"
//   mlkem-seal <set> <pk> <pt> <aad>      -> hex
//   mlkem-open <set> <sk> <sealed> <aad>  -> hex
//   mldsa-generate                        -> "<pk-hex> <sk-hex>"
//   mldsa-sign <sk> <msg> <ctx>           -> hex
//   mldsa-verify <pk> <msg> <sig> <ctx>   -> "true" | "false"
//   aes-seal <key> <pt> <aad>             -> hex
//   aes-open <key> <sealed> <aad>         -> hex
//   adv-mlkem-keypair <set> <seed>        -> "<pk-hex> <sk-hex>"
//   adv-mlkem-decaps <set> <ct> <sk>      -> hex
//   adv-mldsa-keypair <seed>              -> "<pk-hex> <sk-hex>"
//   adv-mldsa-sign <sk> <msg> <rnd> <ctx> -> hex
import { readFileSync } from 'node:fs'
import kcore from '@wishknish/knishio-kcore'

class Exit extends Error {
  constructor (line, code) {
    super(line)
    this.line = line
    this.exitCode = code
  }
}
const BADARG = () => new Exit('BADARG', 2)

function bytes (file) {
  if (file === '-') return new Uint8Array(0)
  let text
  try {
    text = readFileSync(file, 'latin1')
  } catch {
    throw BADARG()
  }
  text = text.replace(/[\n\r ]+$/, '')
  if (!/^(?:[0-9a-f]{2})*$/.test(text)) throw BADARG()
  return new Uint8Array(Buffer.from(text, 'hex'))
}

function number (s) {
  if (!/^[0-9]+$/.test(s)) throw BADARG()
  return Number(s)
}

function kemSet (s) {
  if (s === '1024') return { set: 1024, ns: kcore.mlkem1024 }
  if (s === '768') return { set: 768, ns: kcore.mlkem768 }
  throw BADARG()
}

const hex = (b) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('hex')
const pair = ({ publicKey, secretKey }) => `${hex(publicKey)} ${hex(secretKey)}`

const COMMANDS = {
  version: [0, () => `${kcore.kcoreVersion} ${kcore.fipsMode()} ${kcore.abiVersion()}`],
  random: [1, (n) => hex(kcore.random(number(n)))],
  shake256: [2, (input, outLen) => hex(kcore.shake256(bytes(input), number(outLen)))],
  'mlkem-generate': [1, (set) => pair(kemSet(set).ns.generate())],
  'mlkem-seal': [4, (set, pk, pt, aad) => hex(kemSet(set).ns.seal(bytes(pk), bytes(pt), bytes(aad)))],
  'mlkem-open': [4, (set, sk, sealed, aad) => hex(kemSet(set).ns.open(bytes(sk), bytes(sealed), bytes(aad)))],
  'mldsa-generate': [0, () => pair(kcore.mldsa87.generate())],
  'mldsa-sign': [3, (sk, msg, ctx) => hex(kcore.mldsa87.sign(bytes(sk), bytes(msg), bytes(ctx)))],
  'mldsa-verify': [4, (pk, msg, sig, ctx) => String(kcore.mldsa87.verify(bytes(pk), bytes(msg), bytes(sig), bytes(ctx)))],
  'aes-seal': [3, (key, pt, aad) => hex(kcore.aes256gcm.seal(bytes(key), bytes(pt), bytes(aad)))],
  'aes-open': [3, (key, sealed, aad) => hex(kcore.aes256gcm.open(bytes(key), bytes(sealed), bytes(aad)))],
  'adv-mlkem-keypair': [2, (set, seed) => pair(kcore.advanced.mlkemKeypair(kemSet(set).set, bytes(seed)))],
  'adv-mlkem-decaps': [3, (set, ct, sk) => hex(kcore.advanced.mlkemDecaps(kemSet(set).set, bytes(ct), bytes(sk)))],
  'adv-mldsa-keypair': [1, (seed) => pair(kcore.advanced.mldsa87Keypair(bytes(seed)))],
  'adv-mldsa-sign': [4, (sk, msg, rnd, ctx) => hex(kcore.advanced.mldsa87Sign(bytes(sk), bytes(msg), bytes(rnd), bytes(ctx)))]
}

function main ([cmd, ...args]) {
  const entry = Object.hasOwn(COMMANDS, cmd ?? '') ? COMMANDS[cmd] : undefined
  if (entry === undefined || args.length !== entry[0]) throw BADARG()
  try {
    return entry[1](...args)
  } catch (e) {
    if (e && (e.code === 'KCORE_BAD_ARG' || e.code === 'KCORE_BAD_SET')) throw BADARG()
    if (e && e.code === 'KCORE_REJECTED') throw new Exit('REJECTED', 3)
    throw e
  }
}

// process.exitCode, not process.exit(): stdout to a pipe is asynchronous, and exit() would cut a
// long hex line short.
try {
  process.stdout.write(`${main(process.argv.slice(2))}\n`)
} catch (e) {
  if (!(e instanceof Exit)) throw e
  process.stdout.write(`${e.line}\n`)
  process.exitCode = e.exitCode
}
