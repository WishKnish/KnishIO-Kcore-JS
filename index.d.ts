/** ML-KEM parameter set: 1024 (default in KnishIO) or 768. */
export type MlKemSet = 1024 | 768

/** A key pair; both keys are plain Uint8Arrays. */
export interface KeyPair {
  publicKey: Uint8Array
  secretKey: Uint8Array
}

/**
 * Errors thrown by this package carry `code`:
 * - `KCORE_BAD_ARG` (TypeError): wrong type or length, checked before kcore runs;
 * - `KCORE_BAD_SET` (RangeError): an ML-KEM set other than 1024 or 768 (`advanced` only);
 * - `KCORE_REJECTED` (Error): kcore refused the input (failed tag or key check, no randomness);
 * - `KCORE_UNAVAILABLE` (Error): thrown by `require`/`import` when no backend loads.
 */
export type KcoreErrorCode = 'KCORE_BAD_ARG' | 'KCORE_BAD_SET' | 'KCORE_REJECTED' | 'KCORE_UNAVAILABLE'

/** Backend that loaded: the Node-API prebuild or the WebAssembly module. */
export declare const backend: 'napi' | 'wasm'
/** Absolute path of the loaded kcore.node or kcore.wasm. */
export declare const libraryPath: string
/** Version of the bundled kcore C library. */
export declare const kcoreVersion: '0.5.0'
/** kcore ABI version (1). */
export declare function abiVersion (): number
/** 0 in the default build (mlkem-native, mldsa-native); 1 in the FIPS build of kcore. */
export declare function fipsMode (): number
/**
 * kcore's approved-service indicator of the last kcore call made through this binding: 1 approved,
 * 0 not approved, -1 when that call made no module operation (always -1 in the default build).
 */
export declare function lastIndicator (): number
/** One-line description of the library that performs the cryptography (name, version, build). */
export declare function moduleInfo (): string

/** n (1..1048576) random bytes from the operating system's generator, read inside kcore. */
export declare function random (n: number): Uint8Array
/** SHAKE256(input) truncated to outLen bytes (1..1048576). */
export declare function shake256 (input: Uint8Array, outLen: number): Uint8Array

/**
 * ML-KEM (FIPS 203) sealed messages: KEM ciphertext || IV || AES-256-GCM ciphertext || tag, with the
 * shared secret as the AES-256 key. Plaintext and aad up to 1 GiB each; aad is authenticated, not
 * encrypted, and defaults to empty.
 */
export interface MlKem {
  /** A key pair from kcore's own randomness. */
  generate (): KeyPair
  /** Seals `plaintext` to `publicKey`; the result is plaintext.length + overhead (1596 for 1024, 1116 for 768) bytes. */
  seal (publicKey: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array
  /** Opens a sealed message; throws KCORE_REJECTED when the key, the aad or any byte does not match. */
  open (secretKey: Uint8Array, sealed: Uint8Array, aad?: Uint8Array): Uint8Array
}
export declare const mlkem1024: MlKem
export declare const mlkem768: MlKem

/** ML-DSA-87 (FIPS 204, pure variant). Context 0..255 bytes, default empty. */
export declare const mldsa87: {
  /** A key pair from kcore's own randomness (public key 2592 bytes, expanded secret key 4896). */
  generate (): KeyPair
  /** Hedged signature (4627 bytes); kcore draws the 32-byte rnd itself. */
  sign (secretKey: Uint8Array, message: Uint8Array, context?: Uint8Array): Uint8Array
  /** True when valid; false for an invalid signature or a public key or signature of the wrong length. */
  verify (publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array, context?: Uint8Array): boolean
}

/**
 * AES-256-GCM with a random 96-bit IV generated inside kcore: IV || ciphertext || tag (plaintext + 28
 * bytes). Because the IV is random, NIST SP 800-38D limits one key to 2^32 seal calls; kcore keeps no
 * count, the caller must.
 */
export declare const aes256gcm: {
  seal (key: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array
  open (key: Uint8Array, sealed: Uint8Array, aad?: Uint8Array): Uint8Array
}

/**
 * Seeded and deterministic calls for known-answer tests, interoperability and the KnishIO ledger
 * SDKs. The caller supplies the randomness: reusing a seed, coins or rnd repeats keys, shared
 * secrets or signatures.
 */
export declare const advanced: {
  /** Deterministic ML-KEM key pair from a 64-byte seed (d || z). */
  mlkemKeypair (set: MlKemSet, seed: Uint8Array): KeyPair
  /** ML-KEM encapsulation. `coins` must be 32 fresh random bytes on every call. */
  mlkemEncaps (set: MlKemSet, publicKey: Uint8Array, coins: Uint8Array): { cipherText: Uint8Array, sharedSecret: Uint8Array }
  /** ML-KEM decapsulation (implicit rejection: a bad ciphertext yields a pseudo-random secret). */
  mlkemDecaps (set: MlKemSet, cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array
  /** Deterministic ML-DSA-87 key pair from a 32-byte seed; secretKey is the 4896-byte expanded key. */
  mldsa87Keypair (seed: Uint8Array): KeyPair
  /**
   * Pure ML-DSA-87 signature (4627 bytes) of `message` under `context` (0..255 bytes, default empty).
   * `rnd` must be 32 fresh random bytes (hedged signing) or 32 zero bytes (the FIPS 204 deterministic variant).
   */
  mldsa87Sign (secretKey: Uint8Array, message: Uint8Array, rnd: Uint8Array, context?: Uint8Array): Uint8Array
  /**
   * Advances counts.length WOTS+ chains of 128 hex characters each: chunk i becomes
   * hex(SHAKE256(chunk, 64 bytes)) applied counts[i] times. counts 0..64, 1..64 chains.
   */
  chainsHex (chunks: string, counts: ArrayLike<number>): string
  /** WOTS+ address (64 hex characters) of a 2048-hex-character key. */
  wotsAddress (key: string): string
  /** WOTS+ address (64 hex characters) of an 8192-hex-character (64-chain) key. */
  wotsAddressV2 (key: string): string
}

declare const kcore: {
  backend: typeof backend
  libraryPath: typeof libraryPath
  kcoreVersion: typeof kcoreVersion
  abiVersion: typeof abiVersion
  fipsMode: typeof fipsMode
  lastIndicator: typeof lastIndicator
  moduleInfo: typeof moduleInfo
  random: typeof random
  shake256: typeof shake256
  mlkem1024: typeof mlkem1024
  mlkem768: typeof mlkem768
  mldsa87: typeof mldsa87
  aes256gcm: typeof aes256gcm
  advanced: typeof advanced
}
export default kcore
