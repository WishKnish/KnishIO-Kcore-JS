# Contributing to Knish.IO Crypto Core for Node.js

Thank you for helping. Security problems are not reported through issues or pull requests: follow [SECURITY.md](SECURITY.md).

## Build and test

```bash
npm ci --ignore-scripts
node scripts/fetch-kcore.mjs all          # sha256-pinned kcore Release packages -> vendor/, kcore.wasm
bash scripts/build-addon.sh <target>      # zig 0.16.0 (linux-*, windows-x64) or Xcode clang (darwin-universal)
npm test                                  # KNISHIO_KCORE_BACKEND=wasm npm test for the fallback
```

CI (`.github/workflows/ci.yml` and `build.yml`) also runs `bash .github/scripts/check-version.sh`, which checks that the declared versions agree, and `node scripts/check-pack.mjs` on the packed tarball.

## Commits and changelog

- Commit subjects follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): subject`, for example `fix(mlkem): reject a short ciphertext`.
- Any change a consumer can see (API, behaviour, packaging, platforms, toolchain floors) gets an entry under `## [Unreleased]` in `CHANGELOG.md`.
- Every change must keep the test suite (`npm test`, on both the native addon and the WebAssembly fallback) green.

## Licensing and the Contributor Licence Agreement

This project is dual-licensed: under GPL-3.0-or-later (see `LICENSE`), or under a commercial licence from WishKnish Corp. (see `NOTICE`).

To keep that possible, every contributor signs the WishKnish Contributor Licence Agreement before we merge a pull request. If you contribute as part of your job, your employer signs too. Open an issue or a draft pull request and we will send you the agreement. You keep the copyright in your contribution; the agreement gives WishKnish a licence to it.
