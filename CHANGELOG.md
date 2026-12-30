# Changelog

All notable changes to `@wishknish/knishio-kcore` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `scripts/kcore-pins.json` records the sha256 of `kcore.wasm` itself (`memberSha256.wasm32`), next to
  the pin of the release archive it comes from. `scripts/fetch-kcore.mjs` checks both, so a missing or
  outdated `kcore.wasm` in a checkout can be recognised without the archive.

## [0.5.0] — 2026-12-08

### Added

- kcore 0.5.0's calls whose randomness comes from inside kcore, in both backends: `random(n)`;
  `mlkem1024` and `mlkem768` with `generate()`, `seal(publicKey, plaintext, aad?)` and
  `open(secretKey, sealed, aad?)` (sealed message = KEM ciphertext ‖ IV ‖ AES-256-GCM ciphertext ‖ tag);
  `mldsa87` with `generate()`, hedged `sign(secretKey, message, context?)` and
  `verify(publicKey, message, signature, context?)`; `aes256gcm.seal/open(key, …, aad?)` with a random
  IV generated inside kcore (NIST SP 800-38D: at most 2^32 seals per key; the caller counts).
  Plaintext, sealed input and aad are limited to 1 GiB each.
- `KCORE_UNAVAILABLE`: the code of the error `require`/`import` throws when no backend loads.
- The WebAssembly backend supplies kcore.wasm's one import, `wasi_snapshot_preview1.random_get`, from
  `crypto.getRandomValues`, and refuses a module with any other import set.
- `LICENSE-openssl.txt` (OpenSSL 3.5.9 libcrypto, statically linked into every prebuilt addon) and
  `LICENSE-bearssl` (BearSSL in `kcore.wasm`) ship in the package, copied from the kcore packages;
  `NOTICE` and the SBOM list both libraries.
- `scripts/fetch-kcore.mjs --from-dir <dir>` reads kcore packages from a local directory before a
  release exists; it leaves `vendor/<target>/UNPINNED`, and the version gate fails while one exists.

### Changed

- **Breaking:** the seeded and deterministic calls moved under `advanced` with no aliases:
  `advanced.mlkemKeypair`, `.mlkemEncaps`, `.mlkemDecaps`, `.mldsa87Keypair`, `.mldsa87Sign`,
  `.chainsHex`, `.wotsAddress`, `.wotsAddressV2`. `mldsa87Verify(...)` is now `mldsa87.verify(...)`.
- The bundled kcore is 0.5.0 (ABI version unchanged, 1). Its native static archives carry OpenSSL
  libcrypto, so the linux-*-gnu addons link libpthread and the windows-x64 addon advapi32 and user32.
- `scripts/kcore-pins.json` lists each target's member under `members`; `targets` holds only the
  sha256 pins.

## [0.4.0] — 2026-12-07

Not released on its own: 0.4.0 was never published to npm, and these changes ship in 0.5.0.

### Added

- ML-DSA-87 (FIPS 204, pure variant) from kcore on mldsa-native v2.1.0, in both backends:
  `mldsa87Keypair(seed)`, `mldsa87Sign(secretKey, message, rnd, context?)` and
  `mldsa87Verify(publicKey, message, signature, context?)`. Verification returns `false` for a public key
  or signature of the wrong length. `LICENSE-mldsa-native` ships in the package.
- `NOTICE` (copyright and third-party components) ships in the package.
- kcore 0.4.0's introspection calls, in both backends: `fipsMode()` (0 in the default build, 1 in the FIPS
  build), `lastIndicator()` (kcore's approved-service indicator of the last kcore call made through this
  binding; -1 in the default build) and `moduleInfo()` (one-line description of the library that performs
  the cryptography, e.g. `kcore native: mlkem-native 1.2.0 (0ba906cb), mldsa-native 2.1.0 (c9999d77)`).

### Changed

- The bundled kcore is 0.4.0 (ABI version unchanged, 1).
- The version gate (`.github/scripts/check-version.sh`) also requires the loader's `kcoreVersion`, the type
  declaration, `scripts/kcore-pins.json` and the README to name the package version.

### Notes

- No 0.3.0 was published. The package follows the version of the kcore it bundles, and kcore 0.3.0 was never
  released (its changes first ship in kcore 0.4.0), so this package goes from 0.2.1 to 0.4.0.

## [0.2.1] — 2026-11-12

### Added

- CI generates a CycloneDX SBOM listing the KnishIO-Crypto-Core packages (from
  `scripts/kcore-pins.json`) built into every addon and `kcore.wasm`, and OSV scans the pinned mlkem-native
  commit on every push and weekly. Each GitHub Release attaches it as `knishio-kcore-js-<version>.cdx.json`.

### Changed

- The bundled kcore is 0.2.1 (ABI version unchanged, 1): every prebuilt addon and `kcore.wasm` is
  built from the KnishIO-Crypto-Core 0.2.1 packages, which zero ML-KEM secrets, WOTS+ chain preimages
  and Keccak state on the stack before each call returns. Outputs are unchanged.

## [0.2.0] — 2026-10-13

### Added

- `wotsAddressV2(key)`: the WOTS+ address of a 64-chain (8192-hex) key (kcore 0.2.0).

### Changed

- The bundled kcore is 0.2.0 (ABI version unchanged, 1).

## [0.1.0] — 2026-10-04

### Added

- Node binding of kcore 0.1.0 (KnishIO-Crypto-Core): `shake256`, `chainsHex`, `wotsAddress`, and
  `mlkemKeypair` / `mlkemEncaps` / `mlkemDecaps` for ML-KEM-1024 and ML-KEM-768, plus `backend`,
  `libraryPath`, `kcoreVersion` and `abiVersion()`. Byte results are plain `Uint8Array`s; errors
  carry `KCORE_BAD_ARG`, `KCORE_BAD_SET` or `KCORE_REJECTED`.
- Node-API prebuilds with kcore statically linked, for linux-x64-gnu and linux-arm64-gnu (glibc
  ≥ 2.17), linux-x64-musl, linux-arm64-musl, darwin-universal (macOS ≥ 11) and windows-x64; built
  from the sha256-pinned kcore 0.1.0 Release packages, exporting only the Node-API entry points.
  The windows-x64 addon imports nothing from `node.exe`: it resolves Node-API from the host
  process when it loads, so host executables with another name (Electron, pkg, a renamed
  `node.exe`) load it as well.
- `kcore.wasm` fallback, instantiated synchronously, used where no prebuild loads.
  `KNISHIO_KCORE_BACKEND` = `auto` | `napi` | `wasm` selects the backend.
- CommonJS and ESM entry points and TypeScript declarations. No dependencies, no install scripts.
  mlkem-native's license text ships as `LICENSE-mlkem-native`.

[0.5.0]: https://github.com/WishKnish/KnishIO-Kcore-JS/releases/tag/0.5.0
[0.2.1]: https://github.com/WishKnish/KnishIO-Kcore-JS/releases/tag/0.2.1
[0.2.0]: https://github.com/WishKnish/KnishIO-Kcore-JS/releases/tag/0.2.0
[0.1.0]: https://github.com/WishKnish/KnishIO-Kcore-JS/releases/tag/0.1.0
