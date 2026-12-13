// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
'use strict'
// @wishknish/knishio-kcore: Node binding of Knish.IO Crypto Core (kcore 0.5.0).
//
// Two backends with one internal interface and one set of error codes:
//   napi  prebuilds/<target>/kcore.node, the C library statically linked into a Node-API addon
//         (or an explicit Node-API addon path in KNISHIO_KCORE_ADDON, e.g. a libkcore-fips addon;
//         setting KNISHIO_KCORE_ADDON refuses fallback to WASM)
//   wasm  kcore.wasm, instantiated synchronously with exactly one import,
//         wasi_snapshot_preview1.random_get, served from crypto.getRandomValues
// KNISHIO_KCORE_BACKEND = auto (napi, then wasm) | napi | wasm, read once at load. When nothing loads,
// requiring this module throws an Error with code KCORE_UNAVAILABLE; there is no other fallback.
//
// The binding only marshals arguments: kcore generates every random value (keys, IVs, coins, hedged
// signing) and builds and parses every sealed message. This file checks types and lengths first
// (KCORE_BAD_ARG, TypeError; KCORE_BAD_SET, RangeError, for an ML-KEM set other than 1024/768 in
// `advanced`), so a -1 from kcore afterwards is KCORE_REJECTED (Error): a failed tag or key check, or
// no randomness available.
const fs = require('node:fs')
const path = require('node:path')
const { webcrypto } = require('node:crypto')

const ABI_VERSION = 1
const KCORE_VERSION = '0.5.0'
const SETS = {
  1024: { pk: 1568, sk: 3168, ct: 1568, overhead: 1596 },
  768: { pk: 1184, sk: 2400, ct: 1088, overhead: 1116 }
}
const SEED = 64
const COINS = 32
const SS = 32
const MLDSA87 = { pk: 2592, sk: 4896, sig: 4627 }
const MLDSA_SEED = 32
const MLDSA_RND = 32
const MLDSA_CTX_MAX = 255
const MODULE_INFO_MAX = 256
const AES_KEY = 32
const AES_OVERHEAD = 28 // 12-byte IV + 16-byte tag
const AEAD_MAX = 1073741824 // KCORE_AEAD_MAX: plaintext, sealed body and aad limit, 1 GiB each
const RANDOM_MAX = 1048576 // KCORE_RANDOM_MAX
const RANDOM_GET_CHUNK = 65536 // crypto.getRandomValues fills at most 65536 bytes per call
const EMPTY = new Uint8Array(0)

function codedError (Ctor, code, message) {
  const err = new Ctor(message)
  err.code = code
  return err
}
const badArg = (message) => codedError(TypeError, 'KCORE_BAD_ARG', message)
const badSet = () => codedError(RangeError, 'KCORE_BAD_SET', 'parameter set must be 1024 or 768')
const rejected = (fn) => codedError(Error, 'KCORE_REJECTED', `${fn} rejected its arguments`)

function napiTarget () {
  const { platform, arch } = process
  if (arch !== 'x64' && arch !== 'arm64') return null
  if (platform === 'darwin') return 'darwin-universal'
  if (platform === 'win32') return arch === 'x64' ? 'windows-x64' : null
  if (platform === 'linux') {
    const glibc = process.report.getReport().header.glibcVersionRuntime
    return `linux-${arch}-${glibc ? 'gnu' : 'musl'}`
  }
  return null
}

function loadNapi () {
  const override = process.env.KNISHIO_KCORE_ADDON
  let file
  if (override) {
    file = path.resolve(override)
  } else {
    const target = napiTarget()
    if (target === null) throw new Error(`no prebuild for ${process.platform}-${process.arch}`)
    file = path.join(__dirname, 'prebuilds', target, 'kcore.node')
  }
  const addon = require(file)
  if (addon.abiVersion() !== ABI_VERSION) throw new Error(`ABI version ${addon.abiVersion()}, expected ${ABI_VERSION}`)
  return { name: 'napi', file, impl: addon }
}

// The one import kcore.wasm may have. A module asking for anything else, or for nothing (a build
// that cannot reach a random source), is refused.
const WASM_IMPORTS = 'function wasi_snapshot_preview1.random_get'

function loadWasm () {
  const file = path.join(__dirname, 'kcore.wasm')
  const module = new WebAssembly.Module(fs.readFileSync(file))
  const imports = WebAssembly.Module.imports(module).map((i) => `${i.kind} ${i.module}.${i.name}`).join(', ')
  if (imports !== WASM_IMPORTS) throw new Error(`kcore.wasm imports [${imports}], expected [${WASM_IMPORTS}]`)
  let memory
  // WASI random_get(buf, len) -> errno 0; the pointer arrives as a signed i32.
  const randomGet = (buf, len) => {
    const base = buf >>> 0
    const total = len >>> 0
    for (let off = 0; off < total; off += RANDOM_GET_CHUNK) {
      webcrypto.getRandomValues(new Uint8Array(memory.buffer, base + off, Math.min(RANDOM_GET_CHUNK, total - off)))
    }
    return 0
  }
  const instance = new WebAssembly.Instance(module, { wasi_snapshot_preview1: { random_get: randomGet } })
  const ex = instance.exports
  memory = ex.memory
  ex._initialize()
  if (ex.kcore_abi_version() !== ABI_VERSION) throw new Error(`ABI version ${ex.kcore_abi_version()}, expected ${ABI_VERSION}`)

  // Copies `inputs` into fresh WASM regions, adds zeroed regions of `outputs` bytes and runs
  // fn(pointers). Returns fn's rc and, when rc is 0, copies of the output regions (with
  // `readInputs`, of every region: kcore_chains_hex works in place on its input). Every region is
  // zero-filled before it is freed, so secret keys, seeds, coins, shared secrets and plaintexts do
  // not linger in the instance's memory.
  function call (inputs, outputs, fn, readInputs = false) {
    const sizes = [...inputs.map((b) => b.length), ...outputs]
    const ptrs = []
    try {
      for (const n of sizes) {
        const p = ex.malloc(Math.max(n, 1))
        if (p === 0) throw new Error('kcore.wasm: out of memory')
        ptrs.push(p)
      }
      let mem = new Uint8Array(memory.buffer)
      inputs.forEach((b, i) => mem.set(b, ptrs[i]))
      outputs.forEach((n, j) => mem.fill(0, ptrs[inputs.length + j], ptrs[inputs.length + j] + n))
      const rc = fn(ptrs)
      if (rc !== 0) return { rc, regions: [] }
      mem = new Uint8Array(memory.buffer)
      const first = readInputs ? 0 : inputs.length
      return { rc, regions: sizes.slice(first).map((n, i) => mem.slice(ptrs[first + i], ptrs[first + i] + n)) }
    } finally {
      const mem = new Uint8Array(memory.buffer)
      ptrs.forEach((p, i) => { mem.fill(0, p, p + sizes[i]); ex.free(p) })
    }
  }

  // call() for an entry point whose -1 means KCORE_REJECTED; returns the output regions.
  function run (name, inputs, outputs, fn) {
    const { rc, regions } = call(inputs, outputs, fn)
    if (rc !== 0) throw rejected(name)
    return regions
  }

  const kemFns = (set) => set === 1024
    ? { keypair: ex.kcore_mlkem1024_keypair, encaps: ex.kcore_mlkem1024_encaps, decaps: ex.kcore_mlkem1024_decaps, generate: ex.kcore_mlkem1024_generate, seal: ex.kcore_mlkem1024_seal, open: ex.kcore_mlkem1024_open }
    : { keypair: ex.kcore_mlkem768_keypair, encaps: ex.kcore_mlkem768_encaps, decaps: ex.kcore_mlkem768_decaps, generate: ex.kcore_mlkem768_generate, seal: ex.kcore_mlkem768_seal, open: ex.kcore_mlkem768_open }

  const impl = {
    abiVersion: () => ex.kcore_abi_version(),
    fipsMode: () => ex.kcore_fips_mode(),
    lastIndicator: () => ex.kcore_last_indicator(),
    moduleInfo () {
      const [info] = run('kcore_module_info', [], [MODULE_INFO_MAX], ([o]) => ex.kcore_module_info(o, MODULE_INFO_MAX))
      return Buffer.from(info.subarray(0, info.indexOf(0))).toString('utf8')
    },
    shake256: (input, outLen) =>
      run('kcore_shake256', [input], [outLen], ([i, o]) => ex.kcore_shake256(i, input.length, o, outLen))[0],
    chainsHex (chunks, counts) {
      const countBytes = new Uint8Array(counts.buffer, counts.byteOffset, counts.byteLength)
      const { rc, regions } = call([chunks, countBytes], [], ([c, k]) => ex.kcore_chains_hex(c, k, counts.length, 4), true)
      if (rc !== 0) throw rejected('kcore_chains_hex')
      return regions[0]
    },
    wotsAddress: (key) => run('kcore_wots_address', [key], [64], ([k, o]) => ex.kcore_wots_address(k, o))[0],
    wotsAddressV2: (key) => run('kcore_wots_address_v2', [key], [64], ([k, o]) => ex.kcore_wots_address_v2(k, o))[0],
    mlkemKeypair: (set, seed) =>
      run('kcore_mlkem_keypair', [seed], [SETS[set].pk, SETS[set].sk], ([s, pk, sk]) => kemFns(set).keypair(s, pk, sk)),
    mlkemEncaps: (set, pk, coins) =>
      run('kcore_mlkem_encaps', [pk, coins], [SETS[set].ct, SS], ([p, c, ct, ss]) => kemFns(set).encaps(p, c, ct, ss)),
    mlkemDecaps: (set, ct, sk) =>
      run('kcore_mlkem_decaps', [ct, sk], [SS], ([c, s, ss]) => kemFns(set).decaps(c, s, ss))[0],
    mldsa87Keypair: (seed) =>
      run('kcore_mldsa87_keypair', [seed], [MLDSA87.pk, MLDSA87.sk], ([s, pk, sk]) => ex.kcore_mldsa87_keypair(s, pk, sk)),
    mldsa87Sign: (sk, message, rnd, context) =>
      run('kcore_mldsa87_sign', [sk, message, rnd, context], [MLDSA87.sig], ([k, m, r, c, sig]) =>
        ex.kcore_mldsa87_sign(k, m, message.length, c, context.length, r, sig))[0],
    mldsa87Verify (pk, message, signature, context) {
      return call([pk, message, signature, context], [], ([p, m, s, c]) =>
        ex.kcore_mldsa87_verify(p, m, message.length, c, context.length, s)).rc === 0
    },
    random: (n) => run('kcore_random', [], [n], ([o]) => ex.kcore_random(o, n))[0],
    aes256gcmSeal: (key, plaintext, aad) =>
      run('kcore_aes256gcm_seal', [key, aad, plaintext], [plaintext.length + AES_OVERHEAD], ([k, a, p, o]) =>
        ex.kcore_aes256gcm_seal(k, a, aad.length, p, plaintext.length, o))[0],
    aes256gcmOpen: (key, sealed, aad) =>
      run('kcore_aes256gcm_open', [key, aad, sealed], [sealed.length - AES_OVERHEAD], ([k, a, s, o]) =>
        ex.kcore_aes256gcm_open(k, a, aad.length, s, sealed.length, o))[0],
    mlkemGenerate: (set) =>
      run('kcore_mlkem_generate', [], [SETS[set].pk, SETS[set].sk], ([pk, sk]) => kemFns(set).generate(pk, sk)),
    mlkemSeal: (set, pk, plaintext, aad) =>
      run('kcore_mlkem_seal', [pk, aad, plaintext], [plaintext.length + SETS[set].overhead], ([k, a, p, o]) =>
        kemFns(set).seal(k, a, aad.length, p, plaintext.length, o))[0],
    mlkemOpen: (set, sk, sealed, aad) =>
      run('kcore_mlkem_open', [sk, aad, sealed], [sealed.length - SETS[set].overhead], ([k, a, s, o]) =>
        kemFns(set).open(k, a, aad.length, s, sealed.length, o))[0],
    mldsa87Generate: () =>
      run('kcore_mldsa87_generate', [], [MLDSA87.pk, MLDSA87.sk], ([pk, sk]) => ex.kcore_mldsa87_generate(pk, sk)),
    mldsa87SignHedged: (sk, message, context) =>
      run('kcore_mldsa87_sign_hedged', [sk, message, context], [MLDSA87.sig], ([k, m, c, sig]) =>
        ex.kcore_mldsa87_sign_hedged(k, m, message.length, c, context.length, sig))[0]
  }

  return { name: 'wasm', file, impl }
}

function selectBackend () {
  const override = process.env.KNISHIO_KCORE_ADDON
  const choice = (process.env.KNISHIO_KCORE_BACKEND || 'auto').toLowerCase()
  if (!['auto', 'napi', 'wasm'].includes(choice)) {
    throw codedError(Error, 'KCORE_UNAVAILABLE', `KNISHIO_KCORE_BACKEND must be auto, napi or wasm, got '${choice}'`)
  }
  if (override) {
    if (choice === 'wasm') {
      throw codedError(Error, 'KCORE_UNAVAILABLE', 'KNISHIO_KCORE_ADDON cannot be combined with KNISHIO_KCORE_BACKEND=wasm')
    }
    try {
      return loadNapi()
    } catch (e) {
      throw codedError(Error, 'KCORE_UNAVAILABLE', `@wishknish/knishio-kcore: KNISHIO_KCORE_ADDON failed (${e && e.message})`)
    }
  }
  const reasons = []
  for (const [name, load] of [['napi', loadNapi], ['wasm', loadWasm]]) {
    if (choice !== 'auto' && choice !== name) continue
    try {
      return load()
    } catch (e) {
      reasons.push(`${name}: ${e && e.message}`)
    }
  }
  throw codedError(Error, 'KCORE_UNAVAILABLE', `@wishknish/knishio-kcore: no usable backend (${reasons.join('; ')})`)
}

const backend = selectBackend()
const impl = backend.impl

function u8 (value, name, length) {
  if (!(value instanceof Uint8Array)) throw badArg(`${name} must be a Uint8Array`)
  if (length !== undefined && value.length !== length) throw badArg(`${name} must be ${length} bytes`)
  return value
}

function ascii (value, name) {
  if (typeof value !== 'string' || !/^[\x00-\x7f]*$/.test(value)) throw badArg(`${name} must be an ASCII string`)
  return Buffer.from(value, 'latin1')
}

function view (b) {
  return new Uint8Array(b.buffer, b.byteOffset, b.byteLength)
}

function keyPair ([pk, sk]) {
  return { publicKey: view(pk), secretKey: view(sk) }
}

function mlkemSet (set) {
  const m = SETS[set]
  if (m === undefined) throw badSet()
  return m
}

// Plaintext or associated data: a Uint8Array of at most 1 GiB; aad omitted means empty.
function aeadInput (value, name) {
  if (value === undefined && name === 'aad') return EMPTY
  u8(value, name)
  if (value.length > AEAD_MAX) throw badArg(`${name} must be at most ${AEAD_MAX} bytes`)
  return value
}

// Sealed input: the overhead plus at most 1 GiB.
function sealedInput (value, overhead) {
  u8(value, 'sealed')
  if (value.length < overhead) throw badArg(`sealed must be at least ${overhead} bytes`)
  if (value.length - overhead > AEAD_MAX) throw badArg(`sealed must be at most ${AEAD_MAX + overhead} bytes`)
  return value
}

// The optional ML-DSA context (0..255 bytes); omitted means the empty context.
function mldsaContext (context) {
  if (context === undefined) return EMPTY
  u8(context, 'context')
  if (context.length > MLDSA_CTX_MAX) throw badArg(`context must be at most ${MLDSA_CTX_MAX} bytes`)
  return context
}

function random (n) {
  if (!Number.isInteger(n) || n < 1 || n > RANDOM_MAX) throw badArg(`n must be an integer in 1..${RANDOM_MAX}`)
  return view(impl.random(n))
}

function shake256 (input, outLen) {
  u8(input, 'input')
  if (!Number.isInteger(outLen) || outLen < 1 || outLen > 1048576) throw badArg('outLen must be an integer in 1..1048576')
  return view(impl.shake256(input, outLen))
}

// ML-KEM sealed messages for one parameter set: KEM ciphertext || IV || AES-256-GCM ciphertext || tag.
function mlkem (set) {
  const m = SETS[set]
  return Object.freeze({
    generate: () => keyPair(impl.mlkemGenerate(set)),
    seal (publicKey, plaintext, aad) {
      u8(publicKey, 'publicKey', m.pk)
      aeadInput(plaintext, 'plaintext')
      return view(impl.mlkemSeal(set, publicKey, plaintext, aeadInput(aad, 'aad')))
    },
    open (secretKey, sealed, aad) {
      u8(secretKey, 'secretKey', m.sk)
      sealedInput(sealed, m.overhead)
      return view(impl.mlkemOpen(set, secretKey, sealed, aeadInput(aad, 'aad')))
    }
  })
}

const mldsa87 = Object.freeze({
  generate: () => keyPair(impl.mldsa87Generate()),
  // Hedged signing: kcore draws the 32-byte rnd itself.
  sign (secretKey, message, context) {
    u8(secretKey, 'secretKey', MLDSA87.sk)
    u8(message, 'message')
    return view(impl.mldsa87SignHedged(secretKey, message, mldsaContext(context)))
  },
  // false for an invalid signature and for a public key or signature of the wrong length.
  verify (publicKey, message, signature, context) {
    u8(publicKey, 'publicKey')
    u8(message, 'message')
    u8(signature, 'signature')
    const ctx = mldsaContext(context)
    if (publicKey.length !== MLDSA87.pk || signature.length !== MLDSA87.sig) return false
    return impl.mldsa87Verify(publicKey, message, signature, ctx)
  }
})

// AES-256-GCM with a random 96-bit IV generated inside kcore: IV || ciphertext || tag. NIST SP 800-38D
// limits one key to 2^32 seal calls; kcore keeps no count, the caller must.
const aes256gcm = Object.freeze({
  seal (key, plaintext, aad) {
    u8(key, 'key', AES_KEY)
    aeadInput(plaintext, 'plaintext')
    return view(impl.aes256gcmSeal(key, plaintext, aeadInput(aad, 'aad')))
  },
  open (key, sealed, aad) {
    u8(key, 'key', AES_KEY)
    sealedInput(sealed, AES_OVERHEAD)
    return view(impl.aes256gcmOpen(key, sealed, aeadInput(aad, 'aad')))
  }
})

// Seeded and deterministic calls for known-answer tests, interoperability and the ledger SDKs. The
// caller supplies the randomness, so reusing a seed, coins or rnd repeats keys, shared secrets or
// signatures.
const advanced = Object.freeze({
  mlkemKeypair (set, seed) {
    mlkemSet(set)
    u8(seed, 'seed', SEED)
    return keyPair(impl.mlkemKeypair(set, seed))
  },
  mlkemEncaps (set, publicKey, coins) {
    const m = mlkemSet(set)
    u8(publicKey, 'publicKey', m.pk)
    u8(coins, 'coins', COINS)
    const [ct, ss] = impl.mlkemEncaps(set, publicKey, coins)
    return { cipherText: view(ct), sharedSecret: view(ss) }
  },
  mlkemDecaps (set, cipherText, secretKey) {
    const m = mlkemSet(set)
    u8(cipherText, 'cipherText', m.ct)
    u8(secretKey, 'secretKey', m.sk)
    return view(impl.mlkemDecaps(set, cipherText, secretKey))
  },
  mldsa87Keypair (seed) {
    u8(seed, 'seed', MLDSA_SEED)
    return keyPair(impl.mldsa87Keypair(seed))
  },
  mldsa87Sign (secretKey, message, rnd, context) {
    u8(secretKey, 'secretKey', MLDSA87.sk)
    u8(message, 'message')
    u8(rnd, 'rnd', MLDSA_RND)
    return view(impl.mldsa87Sign(secretKey, message, rnd, mldsaContext(context)))
  },
  chainsHex (chunks, counts) {
    const bytes = ascii(chunks, 'chunks')
    if (counts === null || typeof counts !== 'object' || typeof counts.length !== 'number') {
      throw badArg('counts must be an array of integers')
    }
    const list = Array.from(counts)
    if (!list.every(Number.isInteger)) throw badArg('counts must be integers')
    if (list.length < 1 || list.length > 64 || bytes.length !== 128 * list.length) {
      throw badArg('chunks must hold 128 characters per count (1..64 chains)')
    }
    return Buffer.from(impl.chainsHex(bytes, Int32Array.from(list))).toString('latin1')
  },
  wotsAddress (key) {
    const bytes = ascii(key, 'key')
    if (bytes.length !== 2048) throw badArg('key must be 2048 hex characters')
    return Buffer.from(impl.wotsAddress(bytes)).toString('latin1')
  },
  wotsAddressV2 (key) {
    const bytes = ascii(key, 'key')
    if (bytes.length !== 8192) throw badArg('key must be 8192 hex characters')
    return Buffer.from(impl.wotsAddressV2(bytes)).toString('latin1')
  }
})

module.exports = {
  backend: backend.name,
  libraryPath: backend.file,
  kcoreVersion: KCORE_VERSION,
  abiVersion: () => impl.abiVersion(),
  // 0 in the default build, 1 when the package carries the FIPS build of kcore.
  fipsMode: () => impl.fipsMode(),
  // kcore's indicator is per thread and per call; here it reflects the last kcore call made through
  // this binding (1 approved, 0 not approved, -1 the build has no indicator).
  lastIndicator: () => impl.lastIndicator(),
  moduleInfo: () => impl.moduleInfo(),
  random,
  shake256,
  mlkem1024: mlkem(1024),
  mlkem768: mlkem(768),
  mldsa87,
  aes256gcm,
  advanced
}
