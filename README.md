# @wishknish/knishio-kcore

Node binding of **Knish.IO Crypto Core** ([KnishIO-Crypto-Core](https://github.com/WishKnish/KnishIO-Crypto-Core) 0.5.0), a C library that implements FIPS 203 (ML-KEM-1024 and ML-KEM-768, on mlkem-native v1.2.0) and FIPS 204 (ML-DSA-87, on mldsa-native v2.1.0), plus AES-256-GCM, SHAKE256 and the WOTS+ chains of the KnishIO ledger. kcore generates every key, IV and hedged-signing value itself from the operating system's random generator; this package only passes arguments to it.

## Quick start

```js
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// Quick start: seal a message to an ML-KEM-1024 public key and open it, then sign it with ML-DSA-87
// and verify the signature. Prints "ok".
import { mlkem1024, mldsa87 } from '@wishknish/knishio-kcore'

const message = new TextEncoder().encode('hello, post-quantum world')

// Encryption: the recipient publishes publicKey and keeps secretKey.
const recipient = mlkem1024.generate()
const sealed = mlkem1024.seal(recipient.publicKey, message)
const opened = mlkem1024.open(recipient.secretKey, sealed)
if (Buffer.compare(opened, message) !== 0) throw new Error('open returned other bytes')

// Signatures: the signer publishes publicKey and keeps secretKey.
const signer = mldsa87.generate()
const signature = mldsa87.sign(signer.secretKey, message)
if (!mldsa87.verify(signer.publicKey, message, signature)) throw new Error('signature did not verify')

console.log('ok')
```

This is `examples/quickstart.mjs`; the test suite runs it.

## Backends

| backend | what loads | when |
|---|---|---|
| `napi` | `prebuilds/<target>/kcore.node`, kcore statically linked into a Node-API addon | linux-x64-gnu, linux-arm64-gnu (glibc ≥ 2.17), linux-x64-musl, linux-arm64-musl, darwin-universal (macOS ≥ 11, arm64 + x86_64), windows-x64 |
| `wasm` | `kcore.wasm`, instantiated synchronously with one import, `wasi_snapshot_preview1.random_get`, served from `crypto.getRandomValues` | any other platform, or when the prebuild fails to load |

`KNISHIO_KCORE_BACKEND` = `auto` (default: `napi`, then `wasm`), `napi` or `wasm`, read once at load. If no backend loads, `require('@wishknish/knishio-kcore')` throws an `Error` with `code` `KCORE_UNAVAILABLE`; there is no other fallback. The loader refuses a `kcore.wasm` whose imports are anything other than exactly `random_get`. Node ≥ 20. The package has no dependencies and no install scripts.

## API

```js
const kcore = require('@wishknish/knishio-kcore') // or: import kcore from '@wishknish/knishio-kcore'
```

| export | |
|---|---|
| `backend`, `libraryPath`, `kcoreVersion`, `abiVersion()` | what loaded; kcore `0.5.0`, ABI `1` |
| `random(n)` → `Uint8Array` | `n` (1..1048576) random bytes from the operating system's generator |
| `shake256(input, outLen)` → `Uint8Array` | SHAKE256, `outLen` 1..1048576 bytes |
| `mlkem1024.generate()` → `{ publicKey, secretKey }` | ML-KEM-1024 key pair (public key 1568 bytes, secret key 3168) |
| `mlkem1024.seal(publicKey, plaintext, aad?)` → `Uint8Array` | sealed message: KEM ciphertext ‖ IV ‖ AES-256-GCM ciphertext ‖ tag, `plaintext.length + 1596` bytes; the ML-KEM shared secret is the AES-256 key; `aad` is authenticated, not encrypted |
| `mlkem1024.open(secretKey, sealed, aad?)` → `Uint8Array` | the plaintext; `KCORE_REJECTED` when the key, the `aad` or any byte of the message does not match |
| `mlkem768.*` | the same with ML-KEM-768 (public key 1184, secret key 2400, overhead 1116) |
| `mldsa87.generate()` → `{ publicKey, secretKey }` | ML-DSA-87 key pair (public key 2592 bytes, expanded secret key 4896) |
| `mldsa87.sign(secretKey, message, context?)` → `Uint8Array` | hedged pure ML-DSA-87 signature (4627 bytes); `context` 0..255 bytes, default empty |
| `mldsa87.verify(publicKey, message, signature, context?)` → `boolean` | `false` for an invalid signature, or a public key or signature of the wrong length |
| `aes256gcm.seal(key, plaintext, aad?)` → `Uint8Array` | IV ‖ ciphertext ‖ tag (`plaintext.length + 28` bytes) under a 32-byte key, with a random 96-bit IV generated inside kcore. **NIST SP 800-38D limits one key to 2^32 seals; kcore keeps no count, the caller must.** |
| `aes256gcm.open(key, sealed, aad?)` → `Uint8Array` | the plaintext; `KCORE_REJECTED` when the tag does not verify |
| `fipsMode()` → `number` | `0` in the default build (mlkem-native and mldsa-native), `1` in the FIPS build of kcore |
| `lastIndicator()` → `number` | approved-service indicator of the last kcore call made through this binding: `1` approved, `0` not approved, `-1` no module operation (always `-1` in the default build) |
| `moduleInfo()` → `string` | which libraries perform the cryptography, e.g. `kcore native: mlkem-native 1.2.0 (0ba906cb), mldsa-native 2.1.0 (c9999d77), AES-256-GCM OpenSSL 3.5.9 libcrypto (default provider)` |

Plaintext, sealed input and `aad` are limited to 1 GiB each (plus the overhead for sealed input). Byte results are plain `Uint8Array`s.

### `advanced`: seeded and deterministic calls

For known-answer tests, interoperability and the KnishIO ledger SDKs. **The caller supplies the randomness here: reusing a seed, `coins` or `rnd` repeats keys, shared secrets or signatures.**

| `advanced.` | |
|---|---|
| `mlkemKeypair(set, seed)` → `{ publicKey, secretKey }` | deterministic key pair from a 64-byte seed |
| `mlkemEncaps(set, publicKey, coins)` → `{ cipherText, sharedSecret }` | `coins` must be 32 fresh random bytes on every call |
| `mlkemDecaps(set, cipherText, secretKey)` → `Uint8Array` | 32-byte shared secret (implicit rejection) |
| `mldsa87Keypair(seed)` → `{ publicKey, secretKey }` | deterministic ML-DSA-87 key pair from a 32-byte seed |
| `mldsa87Sign(secretKey, message, rnd, context?)` → `Uint8Array` | `rnd` is 32 fresh random bytes (hedged) or 32 zero bytes (the FIPS 204 deterministic variant) |
| `chainsHex(chunks, counts)` → `string` | advances `counts.length` WOTS+ chains of 128 hex characters each, `counts[i]` steps (0..64) of `hex(SHAKE256(chunk, 64 bytes))` |
| `wotsAddress(key)` / `wotsAddressV2(key)` → `string` | WOTS+ address (64 hex) of a 2048-hex (16-chain) or 8192-hex (64-chain) key |

`set` is `1024` or `768`.

### Errors

Every error has a `code`:

| code | class | when |
|---|---|---|
| `KCORE_BAD_ARG` | `TypeError` | wrong type or length, checked before kcore runs: wrong key length, sealed input shorter than the overhead, over 1 GiB, a context over 255 bytes, `random(0)` |
| `KCORE_BAD_SET` | `RangeError` | an ML-KEM set other than 1024 or 768 (`advanced` only) |
| `KCORE_REJECTED` | `Error` | kcore refused: a failed tag or key check, a WOTS+ count outside 0..64, no randomness available |
| `KCORE_UNAVAILABLE` | `Error` | thrown by `require`/`import` when no backend loads |

### Changes from 0.2.1

The 0.2.1 names moved under `advanced` (`mlkemKeypair`, `mlkemEncaps`, `mlkemDecaps`, `chainsHex`, `wotsAddress`, `wotsAddressV2`); `abiVersion`, `shake256`, `kcoreVersion`, `backend` and `libraryPath` stay at the top level. No aliases remain. ML-DSA-87 (`mldsa87.*`, and `advanced.mldsa87Keypair` / `advanced.mldsa87Sign`), the sealed-message, AES-256-GCM and `random` calls and the introspection calls are new.

## Building from source

```sh
npm ci --ignore-scripts
node scripts/fetch-kcore.mjs all          # sha256-pinned kcore Release packages -> vendor/, kcore.wasm, licences
bash scripts/build-addon.sh <target>      # zig 0.16.0 (linux-*, windows-x64) or Xcode clang (darwin-universal)
npm test                                  # KNISHIO_KCORE_BACKEND=wasm npm test for the WebAssembly backend
```

Before a kcore version is published, `node scripts/fetch-kcore.mjs --from-dir <dir> all` reads the packages from a local directory. It still checks every extracted file against the package's `SHAKE256SUMS`, but it cannot check a sha256 pin, so it leaves `vendor/<target>/UNPINNED`, and `.github/scripts/check-version.sh` (the release gate) fails until the packages are fetched again against pins.

## License

GPL-3.0-or-later, as kcore (`LICENSE`). The binaries also contain mlkem-native v1.2.0 and mldsa-native v2.1.0 (`LICENSE-mlkem-native`, `LICENSE-mldsa-native`), OpenSSL 3.5.9 libcrypto in the prebuilt addons (`LICENSE-openssl.txt`) and BearSSL in `kcore.wasm` (`LICENSE-bearssl`); the licence files are copied from the kcore 0.5.0 packages. See `NOTICE`.
