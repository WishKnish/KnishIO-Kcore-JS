/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp. */
/*
 * N-API binding of kcore (Knish.IO Crypto Core), statically linked. One wrapper per kcore entry point;
 * Uint8Array (Buffer included) in, Buffer out. Argument checks throw before kcore runs; a kcore -1
 * throws afterwards. index.cjs checks every argument before it calls here; these checks repeat the
 * length rules so the addon never hands kcore a buffer shorter than kcore reads. Every error carries
 * a code:
 *   KCORE_BAD_ARG   TypeError: wrong type or length
 *   KCORE_BAD_SET   RangeError: ML-KEM parameter set other than 1024 or 768
 *   KCORE_REJECTED  Error: kcore returned -1 (failed tag check, counts out of range, NUL in hex,
 *                   failed key check, no randomness)
 *
 *   abiVersion() -> number
 *   shake256(in, outLen) -> Buffer
 *   chainsHex(asciiChunks, Int32Array counts) -> Buffer (a new copy; 4-way Keccak)
 *   wotsAddress(asciiKey2048) -> Buffer (64 hex bytes)
 *   wotsAddressV2(asciiKey8192) -> Buffer (64 hex bytes)
 *   mlkemKeypair(set, seed64) -> [pk, sk]
 *   mlkemEncaps(set, pk, coins32) -> [ct, ss]
 *   mlkemDecaps(set, ct, sk) -> ss
 *   ML-DSA-87 (FIPS 204, pure; needs about 110 KiB of stack, which Node's main thread has):
 *   mldsa87Keypair(seed32) -> [pk, sk]
 *   mldsa87Sign(sk, message, rnd32[, context]) -> signature (context 0..255 bytes, default empty)
 *   mldsa87Verify(pk, message, signature[, context]) -> boolean (a public key or signature of the
 *     wrong length is false, not an error)
 *   Since kcore 0.5.0, randomness generated inside kcore (aad, plaintext and sealed input up to
 *   KCORE_AEAD_MAX bytes each):
 *   random(n) -> Buffer (n 1..1048576)
 *   aes256gcmSeal(key32, plaintext, aad) -> IV || ciphertext || tag
 *   aes256gcmOpen(key32, sealed, aad) -> plaintext
 *   mlkemGenerate(set) -> [pk, sk]
 *   mlkemSeal(set, pk, plaintext, aad) -> sealed message
 *   mlkemOpen(set, sk, sealed, aad) -> plaintext
 *   mldsa87Generate() -> [pk, sk]
 *   mldsa87SignHedged(sk, message, context) -> signature
 *   Introspection:
 *   fipsMode() -> number (0 default build, 1 FIPS build)
 *   lastIndicator() -> number (approval indicator of the last kcore call on this thread; -1 when the
 *     build has none)
 *   moduleInfo() -> string (the backend's one-line description)
 */
#define NAPI_VERSION 8
#include <node_api.h>
#include <stdint.h>
#include <string.h>

#include "kcore.h"

#ifdef _WIN32
/* On Windows the addon imports nothing from a DLL named NODE.EXE. Such an import breaks in a host
 * executable with another name (Electron, pkg, a renamed node.exe): Windows resolves it by searching
 * for node.exe, may load a second, uninitialised copy from PATH, and the addon then calls into that
 * copy. Instead every napi_* entry point the addon uses is resolved once, at module init, from the
 * host process itself (GetModuleHandle(NULL)), which is the executable that loaded the addon and
 * exports Node-API. If the host does not export them, init returns NULL and the package falls back
 * to its WASM backend. The build links no node.exe import library, so a napi_* call that bypassed
 * this table would fail to link. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define KN_NAPI_FNS(X)                                                                         \
    X(napi_create_array_with_length) X(napi_create_buffer) X(napi_create_int32)                 \
    X(napi_create_string_utf8)                                                                  \
    X(napi_define_properties) X(napi_get_boolean) X(napi_get_cb_info) X(napi_get_typedarray_info) \
    X(napi_get_value_int32) X(napi_get_value_int64) X(napi_is_typedarray) X(napi_set_element)    \
    X(napi_throw_error) X(napi_throw_range_error) X(napi_throw_type_error)

#define KN_PTR(f) static __typeof__(f) *kn_##f;
KN_NAPI_FNS(KN_PTR)

/* 0 when every entry point resolved from the host executable. */
static int kn_resolve_host(void) {
    HMODULE host = GetModuleHandleW(NULL);
    if (host == NULL) return -1;
#define KN_GET(f) \
    if ((kn_##f = (__typeof__(f) *)(void (*)(void))GetProcAddress(host, #f)) == NULL) return -1;
    KN_NAPI_FNS(KN_GET)
    return 0;
}

#define napi_create_array_with_length (*kn_napi_create_array_with_length)
#define napi_create_buffer (*kn_napi_create_buffer)
#define napi_create_int32 (*kn_napi_create_int32)
#define napi_create_string_utf8 (*kn_napi_create_string_utf8)
#define napi_define_properties (*kn_napi_define_properties)
#define napi_get_boolean (*kn_napi_get_boolean)
#define napi_get_cb_info (*kn_napi_get_cb_info)
#define napi_get_typedarray_info (*kn_napi_get_typedarray_info)
#define napi_get_value_int32 (*kn_napi_get_value_int32)
#define napi_get_value_int64 (*kn_napi_get_value_int64)
#define napi_is_typedarray (*kn_napi_is_typedarray)
#define napi_set_element (*kn_napi_set_element)
#define napi_throw_error (*kn_napi_throw_error)
#define napi_throw_range_error (*kn_napi_throw_range_error)
#define napi_throw_type_error (*kn_napi_throw_type_error)
#endif

#define BAD_ARG(env, msg) do { napi_throw_type_error((env), "KCORE_BAD_ARG", (msg)); return NULL; } while (0)
#define REJECTED(env, fn) do { napi_throw_error((env), "KCORE_REJECTED", fn " rejected its arguments"); return NULL; } while (0)

typedef int (*aead_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);

struct mlkem_set {
    size_t pk, sk, ct, overhead;
    int (*keypair)(const uint8_t *, uint8_t *, uint8_t *);
    int (*encaps)(const uint8_t *, const uint8_t *, uint8_t *, uint8_t *);
    int (*decaps)(const uint8_t *, const uint8_t *, uint8_t *);
    int (*generate)(uint8_t *, uint8_t *);
    aead_fn seal, open;
};

static const struct mlkem_set MLKEM1024 = {KCORE_MLKEM1024_PK,      KCORE_MLKEM1024_SK,      KCORE_MLKEM1024_CT,
                                           KCORE_MLKEM1024_SEAL_OVERHEAD, kcore_mlkem1024_keypair, kcore_mlkem1024_encaps,
                                           kcore_mlkem1024_decaps,  kcore_mlkem1024_generate, kcore_mlkem1024_seal,
                                           kcore_mlkem1024_open};
static const struct mlkem_set MLKEM768 = {KCORE_MLKEM768_PK,      KCORE_MLKEM768_SK,      KCORE_MLKEM768_CT,
                                          KCORE_MLKEM768_SEAL_OVERHEAD, kcore_mlkem768_keypair, kcore_mlkem768_encaps,
                                          kcore_mlkem768_decaps,  kcore_mlkem768_generate, kcore_mlkem768_seal,
                                          kcore_mlkem768_open};

#define AES_OVERHEAD (KCORE_GCM_IV + KCORE_GCM_TAG)

/* 0 when v is a Uint8Array (or Buffer); fills its data pointer and byte length. */
static int get_u8(napi_env env, napi_value v, uint8_t **data, size_t *len) {
    bool is;
    napi_typedarray_type type;
    napi_value ab;
    size_t off;
    void *p;
    if (napi_is_typedarray(env, v, &is) != napi_ok || !is) return -1;
    if (napi_get_typedarray_info(env, v, &type, len, &p, &ab, &off) != napi_ok || type != napi_uint8_array) return -1;
    *data = p;
    return 0;
}

/* The ML-KEM set named by v, or NULL after throwing. */
static const struct mlkem_set *get_set(napi_env env, napi_value v) {
    int32_t set;
    if (napi_get_value_int32(env, v, &set) != napi_ok || (set != 1024 && set != 768)) {
        napi_throw_range_error(env, "KCORE_BAD_SET", "parameter set must be 1024 or 768");
        return NULL;
    }
    return set == 1024 ? &MLKEM1024 : &MLKEM768;
}

static napi_value new_buffer(napi_env env, size_t len, uint8_t **data) {
    napi_value out;
    void *p;
    if (napi_create_buffer(env, len, &p, &out) != napi_ok) return NULL;
    *data = p;
    return out;
}

static napi_value pair(napi_env env, napi_value a, napi_value b) {
    napi_value arr;
    if (napi_create_array_with_length(env, 2, &arr) != napi_ok) return NULL;
    if (napi_set_element(env, arr, 0, a) != napi_ok || napi_set_element(env, arr, 1, b) != napi_ok) return NULL;
    return arr;
}

static napi_value js_abi_version(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value out;
    napi_create_int32(env, kcore_abi_version(), &out);
    return out;
}

static napi_value js_fips_mode(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value out;
    napi_create_int32(env, kcore_fips_mode(), &out);
    return out;
}

static napi_value js_last_indicator(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value out;
    napi_create_int32(env, kcore_last_indicator(), &out);
    return out;
}

static napi_value js_module_info(napi_env env, napi_callback_info info) {
    (void)info;
    char buf[KCORE_MODULE_INFO_MAX];
    napi_value out;
    if (kcore_module_info(buf, sizeof buf) != 0) REJECTED(env, "kcore_module_info");
    if (napi_create_string_utf8(env, buf, NAPI_AUTO_LENGTH, &out) != napi_ok) return NULL;
    return out;
}

static napi_value js_shake256(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    uint8_t *in, *out;
    size_t inlen;
    int64_t outlen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 2 || get_u8(env, argv[0], &in, &inlen) != 0) BAD_ARG(env, "shake256(Uint8Array, outLen)");
    if (napi_get_value_int64(env, argv[1], &outlen) != napi_ok || outlen < 1 || outlen > 1048576) {
        BAD_ARG(env, "outLen must be an integer in 1..1048576");
    }
    napi_value res = new_buffer(env, (size_t)outlen, &out);
    if (res == NULL) return NULL;
    if (kcore_shake256(in, inlen, out, (size_t)outlen) != 0) REJECTED(env, "kcore_shake256");
    return res;
}

static napi_value js_chains_hex(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    uint8_t *chunks, *out;
    size_t clen, n, off;
    bool is_ta;
    napi_typedarray_type type;
    void *counts;
    napi_value ab;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 2 || get_u8(env, argv[0], &chunks, &clen) != 0) BAD_ARG(env, "chainsHex(Uint8Array, Int32Array)");
    if (napi_is_typedarray(env, argv[1], &is_ta) != napi_ok || !is_ta) BAD_ARG(env, "counts must be an Int32Array");
    if (napi_get_typedarray_info(env, argv[1], &type, &n, &counts, &ab, &off) != napi_ok || type != napi_int32_array) {
        BAD_ARG(env, "counts must be an Int32Array");
    }
    if (n < 1 || n > 64 || clen != n * 128) BAD_ARG(env, "chunks must hold 128 characters per count (1..64 chains)");
    napi_value res = new_buffer(env, clen, &out);
    if (res == NULL) return NULL;
    memcpy(out, chunks, clen);
    if (kcore_chains_hex((char *)out, counts, n, 4) != 0) REJECTED(env, "kcore_chains_hex");
    return res;
}

static napi_value js_wots_address(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    uint8_t *key, *out;
    size_t klen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 1 || get_u8(env, argv[0], &key, &klen) != 0 || klen != 2048) {
        BAD_ARG(env, "wotsAddress(Uint8Array of 2048 hex bytes)");
    }
    napi_value res = new_buffer(env, 64, &out);
    if (res == NULL) return NULL;
    if (kcore_wots_address((const char *)key, (char *)out) != 0) REJECTED(env, "kcore_wots_address");
    return res;
}

static napi_value js_wots_address_v2(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    uint8_t *key, *out;
    size_t klen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 1 || get_u8(env, argv[0], &key, &klen) != 0 || klen != 8192) {
        BAD_ARG(env, "wotsAddressV2(Uint8Array of 8192 hex bytes)");
    }
    napi_value res = new_buffer(env, 64, &out);
    if (res == NULL) return NULL;
    if (kcore_wots_address_v2((const char *)key, (char *)out) != 0) REJECTED(env, "kcore_wots_address_v2");
    return res;
}

static napi_value js_mlkem_keypair(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    uint8_t *seed, *pk, *sk;
    size_t len;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 2) BAD_ARG(env, "mlkemKeypair(set, seed)");
    const struct mlkem_set *m = get_set(env, argv[0]);
    if (m == NULL) return NULL;
    if (get_u8(env, argv[1], &seed, &len) != 0 || len != KCORE_MLKEM_SEED) BAD_ARG(env, "seed must be 64 bytes");
    napi_value jpk = new_buffer(env, m->pk, &pk);
    napi_value jsk = new_buffer(env, m->sk, &sk);
    if (jpk == NULL || jsk == NULL) return NULL;
    if (m->keypair(seed, pk, sk) != 0) REJECTED(env, "kcore_mlkem_keypair");
    return pair(env, jpk, jsk);
}

static napi_value js_mlkem_encaps(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    uint8_t *pk, *coins, *ct, *ss;
    size_t pklen, clen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 3) BAD_ARG(env, "mlkemEncaps(set, publicKey, coins)");
    const struct mlkem_set *m = get_set(env, argv[0]);
    if (m == NULL) return NULL;
    if (get_u8(env, argv[1], &pk, &pklen) != 0 || pklen != m->pk) BAD_ARG(env, "public key has the wrong length");
    if (get_u8(env, argv[2], &coins, &clen) != 0 || clen != KCORE_MLKEM_COINS) BAD_ARG(env, "coins must be 32 bytes");
    napi_value jct = new_buffer(env, m->ct, &ct);
    napi_value jss = new_buffer(env, KCORE_MLKEM_SS, &ss);
    if (jct == NULL || jss == NULL) return NULL;
    if (m->encaps(pk, coins, ct, ss) != 0) REJECTED(env, "kcore_mlkem_encaps");
    return pair(env, jct, jss);
}

static napi_value js_mlkem_decaps(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    uint8_t *ct, *sk, *ss;
    size_t ctlen, sklen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 3) BAD_ARG(env, "mlkemDecaps(set, cipherText, secretKey)");
    const struct mlkem_set *m = get_set(env, argv[0]);
    if (m == NULL) return NULL;
    if (get_u8(env, argv[1], &ct, &ctlen) != 0 || ctlen != m->ct) BAD_ARG(env, "ciphertext has the wrong length");
    if (get_u8(env, argv[2], &sk, &sklen) != 0 || sklen != m->sk) BAD_ARG(env, "secret key has the wrong length");
    napi_value jss = new_buffer(env, KCORE_MLKEM_SS, &ss);
    if (jss == NULL) return NULL;
    if (m->decaps(ct, sk, ss) != 0) REJECTED(env, "kcore_mlkem_decaps");
    return jss;
}

/* Optional context argument at argv[i]: absent (argc <= i) is the empty context. -1 after throwing. */
static int get_ctx(napi_env env, size_t argc, napi_value *argv, size_t i, uint8_t **ctx, size_t *ctxlen) {
    *ctx = NULL;
    *ctxlen = 0;
    if (argc <= i) return 0;
    if (get_u8(env, argv[i], ctx, ctxlen) != 0 || *ctxlen > KCORE_MLDSA_CTX_MAX) {
        napi_throw_type_error(env, "KCORE_BAD_ARG", "context must be a Uint8Array of 0..255 bytes");
        return -1;
    }
    return 0;
}

static napi_value js_mldsa87_keypair(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    uint8_t *seed, *pk, *sk;
    size_t len;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 1 || get_u8(env, argv[0], &seed, &len) != 0 || len != KCORE_MLDSA_SEED) {
        BAD_ARG(env, "mldsa87Keypair(Uint8Array of 32 bytes)");
    }
    napi_value jpk = new_buffer(env, KCORE_MLDSA87_PK, &pk);
    napi_value jsk = new_buffer(env, KCORE_MLDSA87_SK, &sk);
    if (jpk == NULL || jsk == NULL) return NULL;
    if (kcore_mldsa87_keypair(seed, pk, sk) != 0) REJECTED(env, "kcore_mldsa87_keypair");
    return pair(env, jpk, jsk);
}

static napi_value js_mldsa87_sign(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    uint8_t *sk, *msg, *rnd, *ctx, *sig;
    size_t sklen, msglen, rndlen, ctxlen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 3 && argc != 4) BAD_ARG(env, "mldsa87Sign(secretKey, message, rnd[, context])");
    if (get_u8(env, argv[0], &sk, &sklen) != 0 || sklen != KCORE_MLDSA87_SK) BAD_ARG(env, "secret key must be 4896 bytes");
    if (get_u8(env, argv[1], &msg, &msglen) != 0) BAD_ARG(env, "message must be a Uint8Array");
    if (get_u8(env, argv[2], &rnd, &rndlen) != 0 || rndlen != KCORE_MLDSA_RND) BAD_ARG(env, "rnd must be 32 bytes");
    if (get_ctx(env, argc, argv, 3, &ctx, &ctxlen) != 0) return NULL;
    napi_value jsig = new_buffer(env, KCORE_MLDSA87_SIG, &sig);
    if (jsig == NULL) return NULL;
    if (kcore_mldsa87_sign(sk, msglen ? msg : NULL, msglen, ctxlen ? ctx : NULL, ctxlen, rnd, sig) != 0) {
        REJECTED(env, "kcore_mldsa87_sign");
    }
    return jsig;
}

static napi_value js_mldsa87_verify(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    uint8_t *pk, *msg, *sig, *ctx;
    size_t pklen, msglen, siglen, ctxlen;
    napi_value out;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 3 && argc != 4) BAD_ARG(env, "mldsa87Verify(publicKey, message, signature[, context])");
    if (get_u8(env, argv[0], &pk, &pklen) != 0) BAD_ARG(env, "public key must be a Uint8Array");
    if (get_u8(env, argv[1], &msg, &msglen) != 0) BAD_ARG(env, "message must be a Uint8Array");
    if (get_u8(env, argv[2], &sig, &siglen) != 0) BAD_ARG(env, "signature must be a Uint8Array");
    if (get_ctx(env, argc, argv, 3, &ctx, &ctxlen) != 0) return NULL;
    bool valid = pklen == KCORE_MLDSA87_PK && siglen == KCORE_MLDSA87_SIG &&
                 kcore_mldsa87_verify(pk, msglen ? msg : NULL, msglen, ctxlen ? ctx : NULL, ctxlen, sig) == 0;
    if (napi_get_boolean(env, valid, &out) != napi_ok) return NULL;
    return out;
}

/* kcore accepts NULL only together with a zero length, and a zero-length typed array may report any
 * data pointer; an empty buffer is always passed as NULL. */
static const uint8_t *nz(const uint8_t *p, size_t n) { return n > 0 ? p : NULL; }

/* 0 when v is a Uint8Array of at most KCORE_AEAD_MAX bytes (plaintext, aad). */
static int get_aead(napi_env env, napi_value v, uint8_t **p, size_t *n) {
    return get_u8(env, v, p, n) != 0 || *n > KCORE_AEAD_MAX ? -1 : 0;
}

/* fn(key, aad, plaintext) -> a new buffer of plaintext + overhead bytes. */
static napi_value seal_with(napi_env env, aead_fn fn, const uint8_t *key, napi_value jpt, napi_value jaad,
                            size_t overhead, const char *rejected) {
    uint8_t *pt, *aad, *out;
    size_t ptlen, aadlen;
    if (get_aead(env, jpt, &pt, &ptlen) != 0) BAD_ARG(env, "plaintext must be a Uint8Array of at most 1 GiB");
    if (get_aead(env, jaad, &aad, &aadlen) != 0) BAD_ARG(env, "aad must be a Uint8Array of at most 1 GiB");
    napi_value res = new_buffer(env, ptlen + overhead, &out);
    if (res == NULL) return NULL;
    if (fn(key, nz(aad, aadlen), aadlen, nz(pt, ptlen), ptlen, out) != 0) {
        napi_throw_error(env, "KCORE_REJECTED", rejected);
        return NULL;
    }
    return res;
}

/* fn(key, aad, sealed) -> a new buffer of sealed - overhead bytes. */
static napi_value open_with(napi_env env, aead_fn fn, const uint8_t *key, napi_value jin, napi_value jaad,
                            size_t overhead, const char *rejected) {
    uint8_t *in, *aad, *pt;
    size_t inlen, aadlen;
    if (get_u8(env, jin, &in, &inlen) != 0 || inlen < overhead || inlen - overhead > KCORE_AEAD_MAX) {
        BAD_ARG(env, "sealed input must be a Uint8Array of overhead .. overhead + 1 GiB bytes");
    }
    if (get_aead(env, jaad, &aad, &aadlen) != 0) BAD_ARG(env, "aad must be a Uint8Array of at most 1 GiB");
    napi_value res = new_buffer(env, inlen - overhead, &pt);
    if (res == NULL) return NULL;
    if (fn(key, nz(aad, aadlen), aadlen, in, inlen, inlen > overhead ? pt : NULL) != 0) {
        napi_throw_error(env, "KCORE_REJECTED", rejected);
        return NULL;
    }
    return res;
}

static napi_value js_random(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    int64_t n;
    uint8_t *out;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 1 || napi_get_value_int64(env, argv[0], &n) != napi_ok || n < 1 || n > (int64_t)KCORE_RANDOM_MAX) {
        BAD_ARG(env, "random(n): n must be an integer in 1..1048576");
    }
    napi_value res = new_buffer(env, (size_t)n, &out);
    if (res == NULL) return NULL;
    if (kcore_random(out, (size_t)n) != 0) REJECTED(env, "kcore_random");
    return res;
}

static napi_value js_aes256gcm_seal(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    uint8_t *key;
    size_t keylen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 3) BAD_ARG(env, "aes256gcmSeal(key, plaintext, aad)");
    if (get_u8(env, argv[0], &key, &keylen) != 0 || keylen != KCORE_AES256_KEY) BAD_ARG(env, "key must be 32 bytes");
    return seal_with(env, kcore_aes256gcm_seal, key, argv[1], argv[2], AES_OVERHEAD,
                     "kcore_aes256gcm_seal rejected its arguments");
}

static napi_value js_aes256gcm_open(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    uint8_t *key;
    size_t keylen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 3) BAD_ARG(env, "aes256gcmOpen(key, sealed, aad)");
    if (get_u8(env, argv[0], &key, &keylen) != 0 || keylen != KCORE_AES256_KEY) BAD_ARG(env, "key must be 32 bytes");
    return open_with(env, kcore_aes256gcm_open, key, argv[1], argv[2], AES_OVERHEAD,
                     "kcore_aes256gcm_open rejected its arguments");
}

static napi_value js_mlkem_generate(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    uint8_t *pk, *sk;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 1) BAD_ARG(env, "mlkemGenerate(set)");
    const struct mlkem_set *m = get_set(env, argv[0]);
    if (m == NULL) return NULL;
    napi_value jpk = new_buffer(env, m->pk, &pk);
    napi_value jsk = new_buffer(env, m->sk, &sk);
    if (jpk == NULL || jsk == NULL) return NULL;
    if (m->generate(pk, sk) != 0) REJECTED(env, "kcore_mlkem_generate");
    return pair(env, jpk, jsk);
}

static napi_value js_mlkem_seal(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    uint8_t *pk;
    size_t pklen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 4) BAD_ARG(env, "mlkemSeal(set, publicKey, plaintext, aad)");
    const struct mlkem_set *m = get_set(env, argv[0]);
    if (m == NULL) return NULL;
    if (get_u8(env, argv[1], &pk, &pklen) != 0 || pklen != m->pk) BAD_ARG(env, "public key has the wrong length");
    return seal_with(env, m->seal, pk, argv[2], argv[3], m->overhead, "kcore_mlkem_seal rejected its arguments");
}

static napi_value js_mlkem_open(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    uint8_t *sk;
    size_t sklen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 4) BAD_ARG(env, "mlkemOpen(set, secretKey, sealed, aad)");
    const struct mlkem_set *m = get_set(env, argv[0]);
    if (m == NULL) return NULL;
    if (get_u8(env, argv[1], &sk, &sklen) != 0 || sklen != m->sk) BAD_ARG(env, "secret key has the wrong length");
    return open_with(env, m->open, sk, argv[2], argv[3], m->overhead, "kcore_mlkem_open rejected its arguments");
}

static napi_value js_mldsa87_generate(napi_env env, napi_callback_info info) {
    size_t argc = 0;
    uint8_t *pk, *sk;
    napi_get_cb_info(env, info, &argc, NULL, NULL, NULL);
    if (argc != 0) BAD_ARG(env, "mldsa87Generate()");
    napi_value jpk = new_buffer(env, KCORE_MLDSA87_PK, &pk);
    napi_value jsk = new_buffer(env, KCORE_MLDSA87_SK, &sk);
    if (jpk == NULL || jsk == NULL) return NULL;
    if (kcore_mldsa87_generate(pk, sk) != 0) REJECTED(env, "kcore_mldsa87_generate");
    return pair(env, jpk, jsk);
}

static napi_value js_mldsa87_sign_hedged(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    uint8_t *sk, *msg, *ctx, *sig;
    size_t sklen, msglen, ctxlen;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc != 3) BAD_ARG(env, "mldsa87SignHedged(secretKey, message, context)");
    if (get_u8(env, argv[0], &sk, &sklen) != 0 || sklen != KCORE_MLDSA87_SK) BAD_ARG(env, "secret key must be 4896 bytes");
    if (get_u8(env, argv[1], &msg, &msglen) != 0) BAD_ARG(env, "message must be a Uint8Array");
    if (get_ctx(env, argc, argv, 2, &ctx, &ctxlen) != 0) return NULL;
    napi_value jsig = new_buffer(env, KCORE_MLDSA87_SIG, &sig);
    if (jsig == NULL) return NULL;
    if (kcore_mldsa87_sign_hedged(sk, nz(msg, msglen), msglen, nz(ctx, ctxlen), ctxlen, sig) != 0) {
        REJECTED(env, "kcore_mldsa87_sign_hedged");
    }
    return jsig;
}

NAPI_MODULE_INIT() {
#ifdef _WIN32
    if (kn_resolve_host() != 0) return NULL;
#endif
    napi_property_descriptor props[] = {
        {"abiVersion", NULL, js_abi_version, NULL, NULL, NULL, napi_default, NULL},
        {"shake256", NULL, js_shake256, NULL, NULL, NULL, napi_default, NULL},
        {"chainsHex", NULL, js_chains_hex, NULL, NULL, NULL, napi_default, NULL},
        {"wotsAddress", NULL, js_wots_address, NULL, NULL, NULL, napi_default, NULL},
        {"wotsAddressV2", NULL, js_wots_address_v2, NULL, NULL, NULL, napi_default, NULL},
        {"mlkemKeypair", NULL, js_mlkem_keypair, NULL, NULL, NULL, napi_default, NULL},
        {"mlkemEncaps", NULL, js_mlkem_encaps, NULL, NULL, NULL, napi_default, NULL},
        {"mlkemDecaps", NULL, js_mlkem_decaps, NULL, NULL, NULL, napi_default, NULL},
        {"mldsa87Keypair", NULL, js_mldsa87_keypair, NULL, NULL, NULL, napi_default, NULL},
        {"mldsa87Sign", NULL, js_mldsa87_sign, NULL, NULL, NULL, napi_default, NULL},
        {"mldsa87Verify", NULL, js_mldsa87_verify, NULL, NULL, NULL, napi_default, NULL},
        {"fipsMode", NULL, js_fips_mode, NULL, NULL, NULL, napi_default, NULL},
        {"lastIndicator", NULL, js_last_indicator, NULL, NULL, NULL, napi_default, NULL},
        {"moduleInfo", NULL, js_module_info, NULL, NULL, NULL, napi_default, NULL},
        {"random", NULL, js_random, NULL, NULL, NULL, napi_default, NULL},
        {"aes256gcmSeal", NULL, js_aes256gcm_seal, NULL, NULL, NULL, napi_default, NULL},
        {"aes256gcmOpen", NULL, js_aes256gcm_open, NULL, NULL, NULL, napi_default, NULL},
        {"mlkemGenerate", NULL, js_mlkem_generate, NULL, NULL, NULL, napi_default, NULL},
        {"mlkemSeal", NULL, js_mlkem_seal, NULL, NULL, NULL, napi_default, NULL},
        {"mlkemOpen", NULL, js_mlkem_open, NULL, NULL, NULL, napi_default, NULL},
        {"mldsa87Generate", NULL, js_mldsa87_generate, NULL, NULL, NULL, napi_default, NULL},
        {"mldsa87SignHedged", NULL, js_mldsa87_sign_hedged, NULL, NULL, NULL, napi_default, NULL},
    };
    if (napi_define_properties(env, exports, sizeof props / sizeof props[0], props) != napi_ok) return NULL;
    return exports;
}
