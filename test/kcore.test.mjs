// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// Package tests (node --test). They run against whatever backend loaded; CI runs them once per
// platform with KNISHIO_KCORE_EXPECT_BACKEND=napi and once with the WASM backend forced, so both
// backends are held to the same references:
//   - the Crypto Core known answers (test/fixtures/crypto-core-vectors.json, a byte-identical copy of
//     sdks/shared-test-results/crypto-core-vectors.json, generated without kcore by
//     scripts/gen-crypto-core-vectors.mjs in the KnishIOClientSDK monorepo),
//   - the cross-SDK vectors (SHAKE256, WOTS+ address of the wallet vectors),
//   - an independent node:crypto implementation of the WOTS+ chain step and address,
//   - @noble/post-quantum for ML-KEM-1024, ML-KEM-768 and ML-DSA-87,
//   - the cross-SDK ML-DSA-87 master (test/fixtures/mldsa-vectors.json).
// T1..T7 name the test set every Crypto Core binding carries.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ml_kem1024 as nobleMlKem1024, ml_kem768 as nobleMlKem768 } from '@noble/post-quantum/ml-kem.js'
import { ml_dsa87 as nobleMlDsa87 } from '@noble/post-quantum/ml-dsa.js'
import kcore from '@wishknish/knishio-kcore'

const HERE = dirname(fileURLToPath(import.meta.url))
const fixture = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'))
const vectors = fixture('cross-platform-test-vectors.json').vectors
const master = fixture('crypto-core-vectors.json').vectors
const NOBLE = { 1024: nobleMlKem1024, 768: nobleMlKem768 }
const KEM = { 1024: { ns: kcore.mlkem1024, pk: 1568, sk: 3168, ct: 1568, overhead: 1596 }, 768: { ns: kcore.mlkem768, pk: 1184, sk: 2400, ct: 1088, overhead: 1116 } }
const AEAD_MAX = 1073741824

const hex = (b) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('hex')
const unhex = (s) => new Uint8Array(Buffer.from(s, 'hex'))
const utf8 = (s) => new TextEncoder().encode(s)
const flip = (b, i) => { const c = b.slice(); c[i] ^= 1; return c }
const shakeHex = (text, bytes) => createHash('shake256', { outputLength: bytes }).update(text, 'latin1').digest('hex')

function referenceChains (chunks, counts) {
  let out = ''
  counts.forEach((count, i) => {
    let chunk = chunks.slice(i * 128, (i + 1) * 128)
    for (let s = 0; s < count; s++) chunk = shakeHex(chunk, 64)
    out += chunk
  })
  return out
}

function referenceAddress (key) {
  const chains = key.length / 128
  return shakeHex(shakeHex(referenceChains(key, new Array(chains).fill(16)), 1024), 32)
}

// Mirrors the SDKs' Wallet.generateKey. The vectors' expectedPrivateKey is not this key; the wallet
// address is derived from it: secret/position hashed to hex when not hex, added as integers, then
// SHAKE256 over the indexed key + token and over that digest, 1024 bytes each. This is the only
// canonical WOTS+ address check that runs in standalone CI (the SDK vector suites skip there).
const isHex = (s) => /^[0-9a-fA-F]+$/.test(s)
function walletKey ({ secret, token, position }) {
  const s = isHex(secret) ? secret : shakeHex(Buffer.from(secret, 'utf8').toString('latin1'), 128)
  const p = isHex(position) ? position : shakeHex(Buffer.from(position, 'utf8').toString('latin1'), 32)
  const indexed = (BigInt(`0x${s}`) + BigInt(`0x${p}`)).toString(16)
  return shakeHex(shakeHex(indexed + Buffer.from(token, 'utf8').toString('latin1'), 1024), 1024)
}

const randomKey = () => randomBytes(1024).toString('hex')

function assertCode (fn, Ctor, code, message) {
  assert.throws(fn, (err) => err instanceof Ctor && err.code === code, message)
}
const assertBadArg = (fn, message) => assertCode(fn, TypeError, 'KCORE_BAD_ARG', message)
const assertRejected = (fn, message) => assertCode(fn, Error, 'KCORE_REJECTED', message)

// ---------------------------------------------------------------------------------------------
// T6 introspection

test('T6 the expected backend loaded: kcore 0.5.0, ABI 1, default build, no indicator', async (t) => {
  if (process.env.KNISHIO_KCORE_TEST_FIPS === '1') {
    t.skip('running under KNISHIO_KCORE_TEST_FIPS=1 (covered by test/fips.test.mjs)')
    return
  }
  const expected = process.env.KNISHIO_KCORE_EXPECT_BACKEND
  if (expected) assert.equal(kcore.backend, expected)
  assert.equal(kcore.kcoreVersion, '0.5.0')
  assert.equal(kcore.abiVersion(), 1)
  assert.equal(kcore.fipsMode(), 0)
  const info = kcore.moduleInfo()
  assert.match(info, /mlkem-native/)
  assert.match(info, /mldsa-native/)
  assert.match(info, kcore.backend === 'wasm' ? /BearSSL/ : /OpenSSL/)
  kcore.shake256(new Uint8Array(1), 32)
  assert.equal(kcore.lastIndicator(), -1)
  const { publicKey } = kcore.mlkem1024.generate()
  assert.equal(kcore.lastIndicator(), -1)
  kcore.mlkem1024.seal(publicKey, utf8('indicator'))
  assert.equal(kcore.lastIndicator(), -1)
  const esm = await import('@wishknish/knishio-kcore')
  for (const name of ['fipsMode', 'lastIndicator', 'moduleInfo', 'random', 'shake256', 'mlkem1024', 'mlkem768', 'mldsa87', 'aes256gcm', 'advanced']) {
    assert.equal(esm[name], kcore[name], `ESM export ${name}`)
  }
})

test('KNISHIO_KCORE_ADDON fails closed without falling back to WASM', () => {
  const probe = 'try { require("@wishknish/knishio-kcore"); process.exit(2) } catch (e) { console.log(e.code); process.exit(0) }'
  const res = spawnSync(process.execPath, ['-e', probe], {
    cwd: join(HERE, '..'),
    env: { ...process.env, KNISHIO_KCORE_ADDON: '/nonexistent/kcore-fips.node', KNISHIO_KCORE_BACKEND: 'auto' },
    encoding: 'utf8'
  })
  assert.equal(res.status, 0, res.stderr)
  assert.equal(res.stdout.trim(), 'KCORE_UNAVAILABLE')
})

test('the public surface is exactly the 0.5.0 contract (flat 0.4.0 names moved under advanced)', () => {
  assert.deepEqual(Object.keys(kcore).sort(), ['abiVersion', 'advanced', 'aes256gcm', 'backend', 'fipsMode',
    'kcoreVersion', 'lastIndicator', 'libraryPath', 'mldsa87', 'mlkem1024', 'mlkem768', 'moduleInfo', 'random', 'shake256'])
  assert.deepEqual(Object.keys(kcore.advanced).sort(), ['chainsHex', 'mldsa87Keypair', 'mldsa87Sign', 'mlkemDecaps',
    'mlkemEncaps', 'mlkemKeypair', 'wotsAddress', 'wotsAddressV2'])
  for (const ns of [kcore.mlkem1024, kcore.mlkem768]) assert.deepEqual(Object.keys(ns), ['generate', 'seal', 'open'])
  assert.deepEqual(Object.keys(kcore.mldsa87), ['generate', 'sign', 'verify'])
  assert.deepEqual(Object.keys(kcore.aes256gcm), ['seal', 'open'])
})

// kcore.wasm may import exactly one function, wasi_snapshot_preview1.random_get; the loader refuses
// any other import set, and this checks the shipped module itself.
test('kcore.wasm imports exactly wasi_snapshot_preview1.random_get', () => {
  const wasm = join(dirname(createRequire(import.meta.url).resolve('@wishknish/knishio-kcore')), 'kcore.wasm')
  const imports = WebAssembly.Module.imports(new WebAssembly.Module(readFileSync(wasm)))
  assert.deepEqual(imports, [{ module: 'wasi_snapshot_preview1', name: 'random_get', kind: 'function' }])
})

// ---------------------------------------------------------------------------------------------
// T1 known answers

test('T1 known answers: SHAKE-256', () => {
  assert.equal(master.shake256.length, 8)
  for (const t of master.shake256) {
    const out = kcore.shake256(unhex(t.in), t.outLen)
    assert.ok(out instanceof Uint8Array && !Buffer.isBuffer(out), `${t.name}: plain Uint8Array`)
    assert.equal(hex(out), t.out, t.name)
  }
})

test('T1 known answers: seeded ML-KEM and ML-DSA-87 key pairs', () => {
  assert.equal(master.mlkemKeypair.length, 8)
  for (const t of master.mlkemKeypair) {
    const kp = kcore.advanced.mlkemKeypair(t.set, unhex(t.seed))
    assert.equal(hex(kp.publicKey), t.publicKey, `${t.name} pk`)
    assert.equal(hex(kp.secretKey), t.secretKey, `${t.name} sk`)
  }
  assert.equal(master.mldsaKeypair.length, 4)
  for (const t of master.mldsaKeypair) {
    const kp = kcore.advanced.mldsa87Keypair(unhex(t.seed))
    assert.equal(hex(kp.publicKey), t.publicKey, `${t.name} pk`)
    assert.equal(hex(kp.secretKey), t.secretKey, `${t.name} sk`)
  }
})

test('T1 known answers: open of sealed messages and AES-256-GCM', () => {
  assert.equal(master.mlkemOpen.length, 20)
  assert.equal(master.aesOpen.length, 12)
  let invalid = 0
  for (const t of master.mlkemOpen) {
    const open = () => KEM[t.set].ns.open(unhex(t.secretKey), unhex(t.sealed), unhex(t.aad))
    if (t.valid) assert.equal(hex(open()), t.plaintext, t.name)
    else { assertRejected(open, t.name); invalid++ }
  }
  for (const t of master.aesOpen) {
    const open = () => kcore.aes256gcm.open(unhex(t.key), unhex(t.sealed), unhex(t.aad))
    if (t.valid) assert.equal(hex(open()), t.plaintext, t.name)
    else { assertRejected(open, t.name); invalid++ }
  }
  assert.equal(invalid, 12, 'invalid cases replayed')
})

test('T1 known answers: ML-DSA-87 verification, valid and invalid', () => {
  assert.equal(master.mldsaVerify.length, 14)
  for (const t of master.mldsaVerify) {
    const verdict = kcore.mldsa87.verify(unhex(t.publicKey), unhex(t.message), unhex(t.signature), unhex(t.context))
    assert.equal(verdict, t.valid, t.name)
  }
})

test('T1 known answers: shake256 and wotsAddress match the cross-SDK vectors', () => {
  for (const t of vectors.shake256.tests) {
    assert.equal(hex(kcore.shake256(utf8(t.input), t.outputLength)), t.expected, t.name)
  }
  for (const t of vectors.wallet_generation.tests) {
    assert.equal(kcore.advanced.wotsAddress(walletKey(t)), t.expectedAddress, t.name)
  }
})

// ---------------------------------------------------------------------------------------------
// T2 round trips

for (const set of [1024, 768]) {
  test(`T2 ML-KEM-${set} sealed messages round-trip`, () => {
    const { ns, pk, sk, overhead } = KEM[set]
    const keys = ns.generate()
    assert.equal(keys.publicKey.length, pk)
    assert.equal(keys.secretKey.length, sk)
    for (const plaintext of [new Uint8Array(0), utf8('a short message'), new Uint8Array(randomBytes(1 << 20))]) {
      for (const aad of [undefined, new Uint8Array(0), utf8('associated data')]) {
        const sealed = ns.seal(keys.publicKey, plaintext, aad)
        assert.equal(sealed.length, plaintext.length + overhead)
        assert.deepEqual(ns.open(keys.secretKey, sealed, aad), plaintext)
      }
    }
    // The sealed format is the seeded calls composed with AES-256-GCM: decapsulating the KEM
    // ciphertext gives the AES key that opens the rest.
    const message = utf8('composed')
    const sealed = ns.seal(keys.publicKey, message)
    const ss = kcore.advanced.mlkemDecaps(set, sealed.subarray(0, KEM[set].ct), keys.secretKey)
    assert.deepEqual(kcore.aes256gcm.open(ss, sealed.subarray(KEM[set].ct)), message)
  })
}

test('T2 ML-KEM sealed messages interoperate with @noble/post-quantum and node:crypto', async () => {
  for (const set of [1024, 768]) {
    const { ns, ct } = KEM[set]
    const keys = ns.generate()
    const aad = utf8('aad')
    const sealed = ns.seal(keys.publicKey, utf8('to noble'), aad)
    const ss = NOBLE[set].decapsulate(sealed.subarray(0, ct), keys.secretKey)
    const key = await crypto.subtle.importKey('raw', ss, 'AES-GCM', false, ['decrypt'])
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(ct, ct + 12), additionalData: aad }, key, sealed.subarray(ct + 12))
    assert.equal(Buffer.from(pt).toString(), 'to noble', `ML-KEM-${set}`)
  }
})

test('T2 AES-256-GCM and ML-DSA-87 round trips, empty inputs included', () => {
  const key = kcore.random(32)
  for (const plaintext of [new Uint8Array(0), utf8('hello'), new Uint8Array(randomBytes(1 << 20))]) {
    for (const aad of [undefined, utf8('aad')]) {
      const sealed = kcore.aes256gcm.seal(key, plaintext, aad)
      assert.equal(sealed.length, plaintext.length + 28)
      assert.deepEqual(kcore.aes256gcm.open(key, sealed, aad), plaintext)
    }
  }
  const signer = kcore.mldsa87.generate()
  assert.equal(signer.publicKey.length, 2592)
  assert.equal(signer.secretKey.length, 4896)
  for (const message of [new Uint8Array(0), utf8('message'), new Uint8Array(randomBytes(1 << 20))]) {
    for (const context of [undefined, utf8('ctx'), new Uint8Array(255).fill(7)]) {
      const sig = kcore.mldsa87.sign(signer.secretKey, message, context)
      assert.equal(sig.length, 4627)
      assert.equal(kcore.mldsa87.verify(signer.publicKey, message, sig, context), true)
    }
  }
  const sig = kcore.mldsa87.sign(signer.secretKey, utf8('noble'))
  assert.equal(nobleMlDsa87.verify(sig, utf8('noble'), signer.publicKey), true, 'noble verifies a hedged kcore signature')
})

// ---------------------------------------------------------------------------------------------
// T3 tamper

for (const set of [1024, 768]) {
  test(`T3 ML-KEM-${set}: every tampered part of a sealed message is rejected`, () => {
    const { ns, ct } = KEM[set]
    const keys = ns.generate()
    const aad = utf8('bound')
    const sealed = ns.seal(keys.publicKey, utf8('tamper target'), aad)
    const parts = { 'KEM ciphertext': 0, IV: ct, body: ct + 12, tag: sealed.length - 1 }
    for (const [part, at] of Object.entries(parts)) {
      assertRejected(() => ns.open(keys.secretKey, flip(sealed, at), aad), part)
    }
    assertRejected(() => ns.open(keys.secretKey, sealed, utf8('Bound')), 'changed aad')
    assertRejected(() => ns.open(keys.secretKey, sealed), 'missing aad')
    assertRejected(() => ns.open(keys.secretKey, sealed.subarray(0, sealed.length - 1), aad), 'truncated by one byte')
    assertRejected(() => ns.open(ns.generate().secretKey, sealed, aad), 'other secret key')
  })
}

test('T3 AES-256-GCM: tampered IV, body, tag or aad is rejected; changed message fails verify', () => {
  const key = kcore.random(32)
  const aad = utf8('bound')
  const sealed = kcore.aes256gcm.seal(key, utf8('tamper target'), aad)
  for (const [part, at] of Object.entries({ IV: 0, body: 12, tag: sealed.length - 1 })) {
    assertRejected(() => kcore.aes256gcm.open(key, flip(sealed, at), aad), part)
  }
  assertRejected(() => kcore.aes256gcm.open(key, sealed, utf8('Bound')), 'changed aad')
  assertRejected(() => kcore.aes256gcm.open(flip(key, 0), sealed, aad), 'other key')
  const signer = kcore.mldsa87.generate()
  const message = utf8('signed message')
  const sig = kcore.mldsa87.sign(signer.secretKey, message, utf8('ctx'))
  assert.equal(kcore.mldsa87.verify(signer.publicKey, flip(message, 0), sig, utf8('ctx')), false, 'changed message')
  assert.equal(kcore.mldsa87.verify(signer.publicKey, message, flip(sig, 100), utf8('ctx')), false, 'changed signature')
  assert.equal(kcore.mldsa87.verify(signer.publicKey, message, sig), false, 'missing context')
})

// ---------------------------------------------------------------------------------------------
// T4 argument errors

test('T4 wrong lengths, short inputs, long contexts and random bounds throw KCORE_BAD_ARG', () => {
  for (const set of [1024, 768]) {
    const { ns, pk, sk, overhead } = KEM[set]
    assertBadArg(() => ns.seal(new Uint8Array(pk - 1), new Uint8Array(1)), `${set} seal short public key`)
    assertBadArg(() => ns.seal(new Uint8Array(pk + 1), new Uint8Array(1)), `${set} seal long public key`)
    assertBadArg(() => ns.open(new Uint8Array(sk - 1), new Uint8Array(overhead)), `${set} open short secret key`)
    assertBadArg(() => ns.open(new Uint8Array(sk), new Uint8Array(overhead - 1)), `${set} open shorter than the overhead`)
    assertBadArg(() => ns.open(new Uint8Array(sk), new Uint8Array(0)), `${set} open of nothing`)
    assertBadArg(() => ns.seal(new Uint8Array(pk), 'text'), `${set} seal of a string`)
  }
  assertBadArg(() => kcore.aes256gcm.seal(new Uint8Array(31), new Uint8Array(1)), 'AES short key')
  assertBadArg(() => kcore.aes256gcm.open(new Uint8Array(33), new Uint8Array(28)), 'AES long key')
  assertBadArg(() => kcore.aes256gcm.open(new Uint8Array(32), new Uint8Array(27)), 'AES open shorter than the overhead')
  assertBadArg(() => kcore.mldsa87.sign(new Uint8Array(4895), new Uint8Array(0)), 'sign short secret key')
  assertBadArg(() => kcore.mldsa87.sign(new Uint8Array(4896), new Uint8Array(0), new Uint8Array(256)), 'sign context of 256 bytes')
  assertBadArg(() => kcore.mldsa87.verify(new Uint8Array(2592), new Uint8Array(0), new Uint8Array(4627), new Uint8Array(256)), 'verify context of 256 bytes')
  assertBadArg(() => kcore.mldsa87.verify(new Uint8Array(2592), 'text', new Uint8Array(4627)), 'verify of a string')
  assert.equal(kcore.mldsa87.verify(new Uint8Array(2591), new Uint8Array(0), new Uint8Array(4627)), false, 'short public key is false')
  assert.equal(kcore.mldsa87.verify(new Uint8Array(2592), new Uint8Array(0), new Uint8Array(4626)), false, 'short signature is false')
  for (const n of [0, 1048577, -1, 1.5, '32']) assertBadArg(() => kcore.random(n), `random(${n})`)
  assert.equal(kcore.random(1).length, 1)
  assert.equal(kcore.random(1048576).length, 1048576)
  // Over the 1 GiB limit: refused before any copy (the array is never touched, so it stays virtual).
  const huge = new Uint8Array(AEAD_MAX + 1)
  assertBadArg(() => kcore.aes256gcm.seal(new Uint8Array(32), huge), 'plaintext over 1 GiB')
  assertBadArg(() => kcore.aes256gcm.seal(new Uint8Array(32), new Uint8Array(0), huge), 'aad over 1 GiB')
  assertBadArg(() => kcore.mlkem768.seal(new Uint8Array(1184), new Uint8Array(0), huge), 'ML-KEM aad over 1 GiB')
})

test('T4 advanced calls keep their argument checks', () => {
  const key = 'a'.repeat(2048)
  const { advanced } = kcore
  assertBadArg(() => advanced.wotsAddress(key.slice(1)))
  assertBadArg(() => advanced.wotsAddress('é'.repeat(2048)))
  assertBadArg(() => advanced.wotsAddress('a'.repeat(8192)))
  assertBadArg(() => advanced.wotsAddressV2(key))
  assertBadArg(() => advanced.wotsAddressV2('é'.repeat(8192)))
  assertRejected(() => advanced.wotsAddressV2(`${'a'.repeat(8191)}\0`))
  assertRejected(() => advanced.chainsHex(key.slice(0, 128), [65]))
  assertRejected(() => advanced.chainsHex(key.slice(0, 128), [-1]))
  assertRejected(() => advanced.chainsHex(`${'a'.repeat(127)}\0`, [1]))
  assertBadArg(() => advanced.chainsHex(key.slice(0, 128), [1.5]))
  assertBadArg(() => advanced.chainsHex(key.slice(0, 127), [1]))
  assertCode(() => advanced.mlkemKeypair(512, new Uint8Array(64)), RangeError, 'KCORE_BAD_SET')
  assertCode(() => advanced.mlkemDecaps(512, new Uint8Array(1568), new Uint8Array(3168)), RangeError, 'KCORE_BAD_SET')
  assertBadArg(() => advanced.mlkemKeypair(1024, new Uint8Array(63)))
  assertBadArg(() => advanced.mlkemEncaps(768, new Uint8Array(1568), new Uint8Array(32)))
  assertBadArg(() => kcore.shake256(new Uint8Array(1), 0))
  // A public key whose coefficients are not reduced mod q fails FIPS 203's input check in both
  // implementations, in the seeded call and in seal.
  const badPk = new Uint8Array(1568).fill(0xff)
  assertRejected(() => advanced.mlkemEncaps(1024, badPk, new Uint8Array(32)))
  assertRejected(() => kcore.mlkem1024.seal(badPk, utf8('x')))
  assert.throws(() => nobleMlKem1024.encapsulate(badPk, new Uint8Array(32)))
  assertBadArg(() => advanced.mldsa87Keypair(new Uint8Array(31)))
  assertBadArg(() => advanced.mldsa87Sign(new Uint8Array(4895), new Uint8Array(0), new Uint8Array(32)))
  assertBadArg(() => advanced.mldsa87Sign(new Uint8Array(4896), new Uint8Array(0), new Uint8Array(31)))
  assertBadArg(() => advanced.mldsa87Sign(new Uint8Array(4896), new Uint8Array(0), new Uint8Array(32), new Uint8Array(256)))
})

// ---------------------------------------------------------------------------------------------
// T5 randomness

test('T5 kcore draws fresh randomness for seals, signatures, keys and random()', () => {
  assert.notDeepEqual(kcore.random(32), kcore.random(32), 'random(32)')
  const keys = kcore.mlkem1024.generate()
  assert.notDeepEqual(kcore.mlkem1024.generate().publicKey, keys.publicKey, 'ML-KEM generate')
  const message = utf8('same input')
  assert.notDeepEqual(kcore.mlkem1024.seal(keys.publicKey, message), kcore.mlkem1024.seal(keys.publicKey, message), 'ML-KEM-1024 seal')
  const k768 = kcore.mlkem768.generate()
  assert.notDeepEqual(kcore.mlkem768.seal(k768.publicKey, message), kcore.mlkem768.seal(k768.publicKey, message), 'ML-KEM-768 seal')
  const key = kcore.random(32)
  assert.notDeepEqual(kcore.aes256gcm.seal(key, message), kcore.aes256gcm.seal(key, message), 'AES seal')
  const signer = kcore.mldsa87.generate()
  assert.notDeepEqual(kcore.mldsa87.sign(signer.secretKey, message), kcore.mldsa87.sign(signer.secretKey, message), 'hedged signatures')
  // kcore reads its random source in pieces (256 bytes per random_get in kcore.wasm); a long random()
  // is filled throughout.
  const big = kcore.random(200000)
  assert.ok(big.subarray(150000).some((b) => b !== 0), 'tail of a 200000-byte random() is filled')
})

// ---------------------------------------------------------------------------------------------
// Seeded calls against independent references

test('advanced: chainsHex and wotsAddress match an independent node:crypto implementation', () => {
  for (let i = 0; i < 20; i++) {
    const key = randomKey()
    const counts = Array.from({ length: 16 }, (_, j) => (j === 0 ? 0 : j === 1 ? 64 : randomBytes(1)[0] % 17))
    assert.equal(kcore.advanced.chainsHex(key, counts), referenceChains(key, counts), `chains ${i}`)
    assert.equal(kcore.advanced.wotsAddress(key), referenceAddress(key), `address ${i}`)
  }
  const one = randomKey().slice(0, 128)
  assert.equal(kcore.advanced.chainsHex(one, [3]), referenceChains(one, [3]), 'a single chain')
  for (let i = 0; i < 8; i++) {
    const key = randomBytes(4096).toString('hex')
    assert.equal(kcore.advanced.wotsAddressV2(key), referenceAddress(key), `address v2 ${i}`)
  }
})

for (const set of [1024, 768]) {
  test(`advanced: ML-KEM-${set} matches @noble/post-quantum`, () => {
    const noble = NOBLE[set]
    for (let i = 0; i < 10; i++) {
      const seed = new Uint8Array(randomBytes(64))
      const coins = new Uint8Array(randomBytes(32))
      const ours = kcore.advanced.mlkemKeypair(set, seed)
      const theirs = noble.keygen(seed)
      assert.deepEqual(ours.publicKey, theirs.publicKey, `pk ${i}`)
      assert.deepEqual(ours.secretKey, theirs.secretKey, `sk ${i}`)
      const enc = kcore.advanced.mlkemEncaps(set, ours.publicKey, coins)
      const nobleEnc = noble.encapsulate(theirs.publicKey, coins)
      assert.deepEqual(enc.cipherText, nobleEnc.cipherText, `ct ${i}`)
      assert.deepEqual(enc.sharedSecret, nobleEnc.sharedSecret, `ss ${i}`)
      assert.deepEqual(kcore.advanced.mlkemDecaps(set, enc.cipherText, ours.secretKey), enc.sharedSecret, `decaps ${i}`)
    }
  })
}

test('advanced: ML-DSA-87 matches @noble/post-quantum', () => {
  for (let i = 0; i < 10; i++) {
    const seed = new Uint8Array(randomBytes(32))
    const rnd = new Uint8Array(randomBytes(32))
    const message = new Uint8Array(randomBytes(i * 37))
    const ours = kcore.advanced.mldsa87Keypair(seed)
    const theirs = nobleMlDsa87.keygen(seed)
    assert.deepEqual(ours.publicKey, theirs.publicKey, `pk ${i}`)
    assert.deepEqual(ours.secretKey, theirs.secretKey, `sk ${i}`)
    const hedged = kcore.advanced.mldsa87Sign(ours.secretKey, message, rnd)
    assert.deepEqual(hedged, nobleMlDsa87.sign(message, theirs.secretKey, { extraEntropy: rnd }), `rnd sig ${i}`)
    const det = kcore.advanced.mldsa87Sign(ours.secretKey, message, new Uint8Array(32))
    assert.deepEqual(det, nobleMlDsa87.sign(message, theirs.secretKey, { extraEntropy: false }), `deterministic sig ${i}`)
    assert.equal(nobleMlDsa87.verify(hedged, message, theirs.publicKey), true, `noble verifies kcore ${i}`)
    const nobleSig = nobleMlDsa87.sign(message, theirs.secretKey)
    assert.equal(kcore.mldsa87.verify(ours.publicKey, message, nobleSig), true, `kcore verifies noble ${i}`)
  }
  const { publicKey, secretKey } = kcore.advanced.mldsa87Keypair(new Uint8Array(32).fill(3))
  const message = utf8('context probe')
  const context = new Uint8Array(255).fill(0x5a)
  const rnd = new Uint8Array(32).fill(9)
  const sig = kcore.advanced.mldsa87Sign(secretKey, message, rnd, context)
  assert.deepEqual(sig, nobleMlDsa87.sign(message, secretKey, { context, extraEntropy: rnd }))
  assert.equal(kcore.mldsa87.verify(publicKey, message, sig, context), true)
  assert.equal(kcore.mldsa87.verify(publicKey, message, sig), false, 'empty context rejects')
  assert.equal(kcore.mldsa87.verify(publicKey, message, sig, context.subarray(1)), false, 'other context rejects')
})

test('advanced: ML-DSA-87 replays the cross-SDK master', () => {
  const dsa = fixture('mldsa-vectors.json').vectors
  const names = (section) => dsa[section].tests.map((t) => t.name)
  assert.deepEqual(names('keygen'), ['seed_counting', 'seed_zero', 'seed_ff'])
  assert.deepEqual(names('sign_deterministic'), ['empty_message', 'ascii_probe', 'kilobyte'])
  assert.deepEqual(names('sign_rnd'), ['ascii_probe_rnd07', 'kilobyte_rnd_counting'])
  assert.deepEqual(names('verify'), ['valid', 'message_changed', 'signature_first_byte', 'signature_middle_byte',
    'signature_last_byte', 'signature_truncated', 'signature_extended', 'signature_empty', 'wrong_public_key',
    'public_key_truncated'])
  assert.deepEqual(names('wallet_identity'), ['hex_secret_user_v1', 'hex_secret_user_v2', 'nonhex_secret_test_v1',
    'nonhex_secret_test_v2', 'hex_secret_empty_token_v1', 'hex_secret_empty_token_v2'])
  assert.deepEqual(names('sign_context'), ['context_ascii', 'context_255', 'context_one_byte_empty_message'])
  assert.deepEqual(names('verify_context'), ['valid', 'context_missing', 'context_changed', 'context_too_long',
    'empty_context_signature_with_context'])
  assert.deepEqual(names('acvp_keygen'), ['tc51', 'tc52', 'tc53', 'tc54', 'tc55', 'tc56', 'tc57', 'tc58', 'tc59',
    'tc60', 'tc61', 'tc62', 'tc63', 'tc64', 'tc65', 'tc66', 'tc67', 'tc68', 'tc69', 'tc70', 'tc71', 'tc72', 'tc73',
    'tc74', 'tc75'])
  assert.deepEqual(names('acvp_sigver'), ['tc61', 'tc62', 'tc63', 'tc64', 'tc65', 'tc66', 'tc67', 'tc68', 'tc69',
    'tc70', 'tc71', 'tc72', 'tc73', 'tc74', 'tc75'])
  const { advanced, mldsa87 } = kcore
  for (const t of dsa.keygen.tests) {
    const kp = advanced.mldsa87Keypair(unhex(t.seed))
    assert.equal(hex(kp.publicKey), t.expectedPublicKey, `${t.name} pk`)
    assert.equal(hex(kp.secretKey), t.expectedSecretKey, `${t.name} sk`)
  }
  for (const t of [...dsa.sign_deterministic.tests, ...dsa.sign_rnd.tests]) {
    const kp = advanced.mldsa87Keypair(unhex(t.seed))
    const sig = advanced.mldsa87Sign(kp.secretKey, unhex(t.message), t.rnd ? unhex(t.rnd) : new Uint8Array(32))
    assert.equal(hex(sig), t.expectedSignature, t.name)
    assert.equal(mldsa87.verify(kp.publicKey, unhex(t.message), sig), true, `${t.name} verifies`)
  }
  for (const t of dsa.verify.tests) {
    assert.equal(mldsa87.verify(unhex(t.publicKey), unhex(t.message), unhex(t.signature)), t.expectedValid, t.name)
  }
  for (const t of dsa.wallet_identity.tests) {
    const kp = advanced.mldsa87Keypair(unhex(t.expectedSeed))
    assert.equal(Buffer.from(kp.publicKey).toString('base64'), t.expectedPublicKey, t.name)
  }
  for (const t of dsa.sign_context.tests) {
    const kp = advanced.mldsa87Keypair(unhex(t.seed))
    const sig = advanced.mldsa87Sign(kp.secretKey, unhex(t.message), new Uint8Array(32), unhex(t.context))
    assert.equal(hex(sig), t.expectedSignature, t.name)
    assert.equal(mldsa87.verify(kp.publicKey, unhex(t.message), sig, unhex(t.context)), true, `${t.name} verifies`)
  }
  for (const t of dsa.verify_context.tests) {
    const args = [unhex(t.publicKey), unhex(t.message), unhex(t.signature), unhex(t.context)]
    if (args[3].length > 255) {
      // The binding rejects an over-long context as a bad argument; the SDKs map that to false.
      assert.equal(t.expectedValid, false, t.name)
      assertBadArg(() => mldsa87.verify(...args))
      continue
    }
    assert.equal(mldsa87.verify(...args), t.expectedValid, t.name)
  }
  for (const t of dsa.acvp_keygen.tests) {
    assert.equal(hex(advanced.mldsa87Keypair(unhex(t.seed)).publicKey), t.expectedPublicKey, t.name)
  }
  for (const t of dsa.acvp_sigver.tests) {
    const verdict = mldsa87.verify(unhex(t.publicKey), unhex(t.message), unhex(t.signature), unhex(t.context))
    assert.equal(verdict, t.expectedValid, `${t.name} (${t.reason})`)
  }
})

// ---------------------------------------------------------------------------------------------
// T7 and the matrix CLI (run as child processes against the same package and backend)

test('T7 examples/quickstart.mjs prints ok', () => {
  const out = execFileSync(process.execPath, [join(HERE, '..', 'examples', 'quickstart.mjs')], { encoding: 'utf8' })
  assert.equal(out, 'ok\n')
})

test('bin/kcore-cli.mjs follows the matrix CLI contract', () => {
  const cli = join(HERE, '..', 'bin', 'kcore-cli.mjs')
  const dir = mkdtempSync(join(HERE, '.cli-'))
  try {
    let n = 0
    const file = (bytes) => { const f = join(dir, `${n++}.hex`); writeFileSync(f, `${hex(bytes)}\n`); return f }
    const run = (...args) => {
      const r = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', maxBuffer: 1 << 26 })
      return { status: r.status, out: r.stdout }
    }
    assert.deepEqual(run('version'), { status: 0, out: '0.5.0 0 1\n' })
    const s = master.shake256[1]
    assert.deepEqual(run('shake256', s.in ? file(unhex(s.in)) : '-', String(s.outLen)), { status: 0, out: `${s.out}\n` })
    const o = master.mlkemOpen.find((t) => t.valid && t.aad && t.plaintext)
    assert.deepEqual(run('mlkem-open', String(o.set), file(unhex(o.secretKey)), file(unhex(o.sealed)), file(unhex(o.aad))),
      { status: 0, out: `${o.plaintext}\n` })
    const bad = master.mlkemOpen.find((t) => !t.valid)
    assert.deepEqual(run('mlkem-open', String(bad.set), file(unhex(bad.secretKey)), file(unhex(bad.sealed)), bad.aad ? file(unhex(bad.aad)) : '-'),
      { status: 3, out: 'REJECTED\n' })
    assert.deepEqual(run('mlkem-open', '1024', file(new Uint8Array(3168)), file(new Uint8Array(1595)), '-'), { status: 2, out: 'BADARG\n' })
    assert.deepEqual(run('mlkem-open', '512', '-', '-', '-'), { status: 2, out: 'BADARG\n' })
    assert.deepEqual(run('random', '0'), { status: 2, out: 'BADARG\n' })
    assert.deepEqual(run('random', '1048577'), { status: 2, out: 'BADARG\n' })
    assert.deepEqual(run('nonsense'), { status: 2, out: 'BADARG\n' })
    assert.deepEqual(run('version', 'extra'), { status: 2, out: 'BADARG\n' })
    assert.deepEqual(run('shake256', join(dir, 'missing.hex'), '32'), { status: 2, out: 'BADARG\n' })
    writeFileSync(join(dir, 'upper.hex'), 'AB\n')
    assert.deepEqual(run('shake256', join(dir, 'upper.hex'), '32'), { status: 2, out: 'BADARG\n' })
    const big = run('random', '1048576')
    assert.equal(big.status, 0)
    assert.equal(big.out.length, 2 * 1048576 + 1, 'a 2 MiB hex line reaches the pipe whole')
    const [pk, sk] = run('mlkem-generate', '768').out.trim().split(' ')
    const sealed = run('mlkem-seal', '768', file(unhex(pk)), file(utf8('cli')), '-').out.trim()
    assert.deepEqual(run('mlkem-open', '768', file(unhex(sk)), file(unhex(sealed)), '-'), { status: 0, out: `${hex(utf8('cli'))}\n` })
    const [dpk, dsk] = run('mldsa-generate').out.trim().split(' ')
    const sig = run('mldsa-sign', file(unhex(dsk)), file(utf8('m')), '-').out.trim()
    assert.deepEqual(run('mldsa-verify', file(unhex(dpk)), file(utf8('m')), file(unhex(sig)), '-'), { status: 0, out: 'true\n' })
    assert.deepEqual(run('mldsa-verify', file(unhex(dpk)), file(utf8('n')), file(unhex(sig)), '-'), { status: 0, out: 'false\n' })
    assert.deepEqual(run('mldsa-verify', file(unhex(dpk)), '-', file(unhex(sig)), file(new Uint8Array(256))), { status: 2, out: 'BADARG\n' })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
