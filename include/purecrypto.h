/*
 * purecrypto C ABI.
 *
 * Build the library with, e.g.:
 *   cargo rustc --lib --release --features ffi --crate-type staticlib   (-> libpurecrypto.a)
 *   cargo rustc --lib --release --features ffi --crate-type cdylib      (-> libpurecrypto.so)
 *
 * Functional areas exposed by this header:
 *   - Hashing      — SHA-2/3, BLAKE2/3, Keccak, SM3, SHA-1, MD5, RIPEMD-160
 *                    (pc_digest, pc_hash_*, pc_hmac, pc_hmac_verify)
 *   - Comparison   — constant-time equality (pc_ct_eq)
 *   - KDFs         — HKDF, PBKDF2, scrypt, Argon2, SP 800-108 KBKDF
 *                    (pc_hkdf/pc_pbkdf2/pc_scrypt/pc_argon2/pc_kbkdf_*)
 *   - AEAD         — AES-GCM/CCM, ChaCha20-Poly1305, AEGIS-128L/256,
 *                    Ascon-AEAD128 (pc_aead_*)
 *   - MACs         — AES-CMAC (pc_cmac), GMAC (pc_gmac), with *_verify
 *   - AES key wrap — RFC 3394 / 5649 (pc_aes_kw_*, pc_aes_kwp_*)
 *   - Ascon XOFs   — Ascon-XOF128 / -CXOF128 (pc_ascon_xof / pc_ascon_cxof)
 *   - Randomness   — pc_rand_bytes
 *   - Library heap — pc_malloc / pc_free (for wasm hosts; see below)
 *   - RSA          — keygen, PKCS#1 v1.5 + PSS sign/verify, OAEP enc/dec
 *   - ECDSA / Ed25519 / Ed448 — keygen + sign/verify
 *   - ECDH / X25519 / X448 — pc_ecdh, pc_x25519, pc_x448
 *   - SM2          — GB/T 32918 / RFC 8998 keygen, sign, verify, enc/dec (pc_sm2_*)
 *   - ML-KEM       — FIPS 203 keygen, encaps, decaps (pc_mlkem_*)
 *   - ML-DSA       — FIPS 204 keygen, sign, verify (pc_mldsa_*)
 *   - SLH-DSA      — FIPS 205 keygen, sign, verify (pc_slhdsa_*)
 *   - LMS / HSS    — RFC 8554 STATEFUL hash-based signatures (pc_lms_* / pc_hss_*)
 *   - XMSS / XMSS^MT — RFC 8391 STATEFUL hash-based signatures (pc_xmss_* / pc_xmssmt_*)
 *   - CSR          — PKCS#10 build / parse / self-sig verify (pc_csr_*)
 *   - X.509        — pc_cert_*
 *   - CRL          — pc_crl_*
 *   - TLS/DTLS     — 1.2/1.3 client + server, memory-BIO style (pc_tls_*)
 *
 * Conventions:
 *  - Most functions return pc_status (0 = PC_OK, negative = error).
 *    Pointer-returning constructors return NULL on failure. Some queries
 *    return a scalar directly. Handle release functions return void.
 *  - Variable-length output uses the in/out length convention: pass a buffer and
 *    set *out_len to its capacity; on return *out_len is the actual length, or
 *    (on PC_BUFFER_TOO_SMALL) the required length. Call with out_len capacity 0
 *    to query the size first.
 *  - Opaque handles are created and freed by the library; pair every
 *    new/generate/from_* with the matching *_free.
 *  - Every entry point catches panics (returned as PC_INTERNAL), except
 *    pc_malloc, pc_free and the *_free functions, where a panic aborts the
 *    process. That barrier is the Rust unwinder: a build with panic=abort (or
 *    any host that opts out of unwinding) turns a would-be PC_INTERNAL into a
 *    process abort instead.
 *  - WebAssembly has no unwinder: a panic is a trap (a RuntimeError in
 *    JavaScript). Discard the module instance after a trap and instantiate a
 *    new one. Nothing was cleaned up: handles can be half-updated, and keys and
 *    plaintext are left unwiped in its linear memory.
 *
 * Threading:
 *   The opaque handles minted by this library (PcHash, PcRsaKey, PcEcKey,
 *   PcEd25519Key, PcEd448Key, PcMlKem, PcMlDsa, PcSlhDsa, PcSm2, PcLms,
 *   PcHss, PcXmss, PcXmssMt, PcCsr, PcCert, PcCrl, PcTlsCfg, PcTls,
 *   PcQuicCfg, PcQuic) are NOT safe for concurrent use from multiple
 *   threads. The underlying Rust types are !Sync. Callers using the
 *   library from a threaded program MUST serialize every call that
 *   touches the same handle (e.g. with pthread_mutex_t). Different
 *   handles are independent and may be used concurrently on separate
 *   threads. The one-shot entry points that take no handle at all
 *   (pc_digest, pc_ct_eq, the MACs and their *_verify, the pc_aead_* /
 *   pc_aes_kw_* / pc_aes_kwp_* calls, the KDFs, pc_rand_bytes) keep no state
 *   between calls and are safe to call from any thread.
 */
#ifndef PURECRYPTO_H
#define PURECRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result codes. */
typedef enum {
  PC_OK = 0,
  PC_NULL_POINTER = -1,
  PC_BUFFER_TOO_SMALL = -2,
  PC_BAD_ENCODING = -3,
  PC_VERIFICATION = -4,
  PC_UNSUPPORTED = -5,
  PC_INTERNAL = -6,
  /* TLS/DTLS engine status codes. */
  PC_WANT_READ = -7,       /* engine has nothing to emit; feed more bytes */
  PC_WANT_WRITE = -8,      /* engine has bytes to send; drain via pc_tls_pop */
  PC_WANT_HANDSHAKE = -9,  /* application I/O attempted before handshake done */
  PC_CLOSED = -10,         /* connection closed: the peer's close_notify was
                              processed (TLS-level EOF), pc_tls_close /
                              pc_quic_close was called on this handle, or a
                              QUIC connection is closing / draining / closed */
  PC_TLS_ALERT = -11,      /* a fatal TLS alert was received */
  PC_BAD_CONFIG = -12,     /* cfg incomplete for its role (pc_tls_cfg_validate) */
  PC_KEY_MISMATCH = -13    /* private key is not the leaf certificate's key
                              (pc_tls_cfg_set_certificate / pc_quic_cfg_set_certificate) */
} pc_status;

/* Out-parameter contract.
 *
 * Every out-parameter a function takes is written before it returns,
 * whatever the status, so a caller never reads an uninitialised value:
 *
 *   - In/out lengths (`size_t *out_len` and the like: capacity on entry,
 *     length on return) hold the delivered length on PC_OK, the required
 *     length on PC_BUFFER_TOO_SMALL, and 0 on every other status. A stale
 *     capacity is never left behind as if it were a length.
 *   - Every other scalar out-parameter (`int32_t *`, `uint64_t *`,
 *     `uint16_t *`, `size_t *written_out`, ...) is 0 on every non-OK status.
 *   - The one exception is the out-parameter that is itself NULL: the call
 *     returns PC_NULL_POINTER and, having nowhere to write, writes nothing.
 *   - Count-of-input-consumed out-parameters report what was taken even on
 *     failure: pc_tls_feed's `*consumed` holds the number of bytes the
 *     engine buffered before the error (today always `in_len`), not 0, so
 *     the caller neither re-feeds nor drops bytes.
 *
 * Output *buffers* (`uint8_t *out`) are only written on PC_OK, with one
 * exception: when the scrypt / Argon2 core itself rejects a parameter,
 * pc_scrypt and pc_argon2 may already have filled part of `out`, and zero
 * the whole buffer before returning PC_UNSUPPORTED (see PC_KDF_MAX_MEM_KIB).
 *
 * Output buffers must not overlap input buffers. The entry points that take
 * inputs and a plain-length output at once (pc_hkdf, pc_pbkdf2, pc_scrypt,
 * pc_argon2, pc_kbkdf_counter, pc_kbkdf_feedback, pc_ascon_xof,
 * pc_ascon_cxof) detect an `out` range that overlaps any input range and
 * return PC_NULL_POINTER without writing; for every other function overlap
 * is a caller error with unspecified results. */

/* AEAD algorithm identifiers (for pc_aead_encrypt / pc_aead_decrypt). */
typedef enum {
  PC_AEAD_AES128_GCM = 1,
  PC_AEAD_AES256_GCM = 2,
  PC_AEAD_CHACHA20_POLY1305 = 3,
  PC_AEAD_AES128_CCM = 4,
  PC_AEAD_AES256_CCM = 5,
  PC_AEAD_AES128_CCM8 = 6,
  PC_AEAD_AES256_CCM8 = 7,
  PC_AEAD_AES128_GCM_SIV = 8,
  PC_AEAD_AES256_GCM_SIV = 9,
  PC_AEAD_XCHACHA20_POLY1305 = 10,
  PC_AEAD_AES128_SIV = 11,  /* 32-byte key; any nonce length; output is V||ct */
  PC_AEAD_AES256_SIV = 12,  /* 64-byte key */
  PC_AEAD_AEGIS128L = 13,   /* 16-byte key, 16-byte nonce */
  PC_AEAD_AEGIS256 = 14,    /* 32-byte key, 32-byte nonce */
  PC_AEAD_ASCON_AEAD128 = 15 /* 16-byte key, 16-byte nonce */
} pc_aead_id;

/* Argon2 variant (for pc_argon2). */
typedef enum {
  PC_ARGON2D = 4,
  PC_ARGON2I = 5,
  PC_ARGON2ID = 6
} pc_argon2_variant;

/* Hash algorithm identifiers (for pc_digest, pc_hash_new, pc_hmac, RSA sign). */
typedef enum {
  PC_SHA224 = 1,
  PC_SHA256 = 2,
  PC_SHA384 = 3,
  PC_SHA512 = 4,
  PC_SHA512_224 = 5,
  PC_SHA512_256 = 6,
  PC_SHA3_224 = 7,
  PC_SHA3_256 = 8,
  PC_SHA3_384 = 9,
  PC_SHA3_512 = 10,
  PC_KECCAK256 = 11,
  PC_BLAKE2B256 = 12,
  PC_BLAKE2B512 = 13,
  PC_BLAKE2S256 = 14,
  PC_BLAKE3 = 15,
  PC_SM3 = 16,
  PC_SHA1 = 17,
  PC_MD5 = 18,
  PC_RIPEMD160 = 19,
  PC_ASCON_HASH256 = 20,
  PC_MD2 = 21,
  PC_WHIRLPOOL = 22,
  PC_STREEBOG256 = 23,
  PC_STREEBOG512 = 24
} pc_hash_id;

/* PRF selectors for the SP 800-108 KBKDF (pc_kbkdf_counter / _feedback). */
typedef enum {
  PC_KBKDF_HMAC_SHA256 = 1,
  PC_KBKDF_HMAC_SHA384 = 2,
  PC_KBKDF_HMAC_SHA512 = 3,
  PC_KBKDF_CMAC_AES128 = 4,  /* requires a 16-byte KI */
  PC_KBKDF_CMAC_AES256 = 5   /* requires a 32-byte KI */
} pc_kbkdf_prf;

/* Elliptic curve identifiers. */
typedef enum {
  PC_P256 = 1,
  PC_P384 = 2,
  PC_P521 = 3,
  PC_SECP256K1 = 4
} pc_curve;

/* ML-KEM parameter sets. */
typedef enum {
  PC_ML_KEM_512 = 1,
  PC_ML_KEM_768 = 2,
  PC_ML_KEM_1024 = 3
} pc_mlkem_set;

/* ML-DSA parameter sets. */
typedef enum {
  PC_ML_DSA_44 = 1,
  PC_ML_DSA_65 = 2,
  PC_ML_DSA_87 = 3
} pc_mldsa_set;

/* SLH-DSA parameter sets (FIPS 205 — 12 sets). */
typedef enum {
  PC_SLH_DSA_SHA2_128S = 1,
  PC_SLH_DSA_SHA2_128F = 2,
  PC_SLH_DSA_SHA2_192S = 3,
  PC_SLH_DSA_SHA2_192F = 4,
  PC_SLH_DSA_SHA2_256S = 5,
  PC_SLH_DSA_SHA2_256F = 6,
  PC_SLH_DSA_SHAKE_128S = 7,
  PC_SLH_DSA_SHAKE_128F = 8,
  PC_SLH_DSA_SHAKE_192S = 9,
  PC_SLH_DSA_SHAKE_192F = 10,
  PC_SLH_DSA_SHAKE_256S = 11,
  PC_SLH_DSA_SHAKE_256F = 12
} pc_slhdsa_set;

/* LMS parameter sets (RFC 8554 §5.1 typecodes; tree height h). */
typedef enum {
  PC_LMS_SHA256_M32_H5 = 5,
  PC_LMS_SHA256_M32_H10 = 6,
  PC_LMS_SHA256_M32_H15 = 7,
  PC_LMS_SHA256_M32_H20 = 8,
  PC_LMS_SHA256_M32_H25 = 9
} pc_lms_type;

/* LM-OTS parameter sets (RFC 8554 §4.1 typecodes; Winternitz width w). */
typedef enum {
  PC_LMOTS_SHA256_N32_W1 = 1,
  PC_LMOTS_SHA256_N32_W2 = 2,
  PC_LMOTS_SHA256_N32_W4 = 3,
  PC_LMOTS_SHA256_N32_W8 = 4
} pc_lmots_type;

/* Opaque handles. */
typedef struct PcHash PcHash;
typedef struct PcRsaKey PcRsaKey;
typedef struct PcEcKey PcEcKey;
typedef struct PcEd25519Key PcEd25519Key;
typedef struct PcEd448Key PcEd448Key;
typedef struct PcCert PcCert;
typedef struct PcMlKem PcMlKem;
typedef struct PcMlDsa PcMlDsa;
typedef struct PcSlhDsa PcSlhDsa;
typedef struct PcSm2 PcSm2;
typedef struct PcLms PcLms;     /* STATEFUL — see pc_lms_* contract below */
typedef struct PcHss PcHss;     /* STATEFUL — see pc_hss_* contract below */
typedef struct PcXmss PcXmss;   /* STATEFUL — see pc_xmss_* contract below */
typedef struct PcXmssMt PcXmssMt; /* STATEFUL — see pc_xmssmt_* contract below */
typedef struct PcCsr PcCsr;
typedef struct PcCrl PcCrl;
typedef struct PcTlsCfg PcTlsCfg;
typedef struct PcTls PcTls;
typedef struct PcQuicCfg PcQuicCfg;
typedef struct PcQuic PcQuic;

/* TLS / DTLS role + version selectors. */
typedef enum { PC_TLS_CLIENT = 0, PC_TLS_SERVER = 1 } pc_tls_role;
typedef enum {
  PC_TLS_1_2 = 0x0303,
  PC_TLS_1_3 = 0x0304,
  PC_DTLS_1_2 = (int)0xFEFD,
  PC_DTLS_1_3 = (int)0xFEFC
} pc_tls_version;

/* IANA "TLS Supported Groups" codepoints of the key-exchange groups the
 * engines implement, for pc_tls_cfg_set_groups / pc_tls_negotiated_group.
 * The TLS 1.3 client offers them all, in this order, with key shares for
 * the first four; the TLS 1.2 engines use the plain curves only. */
typedef enum {
  PC_GROUP_X25519MLKEM768 = 0x11EC,     /* RFC 10024 hybrid, ML-KEM part first */
  PC_GROUP_X25519 = 0x001D,
  PC_GROUP_SECP256R1 = 0x0017,
  PC_GROUP_SECP384R1 = 0x0018,
  PC_GROUP_SECP256R1MLKEM768 = 0x11EB,  /* RFC 10024 hybrid, ECDH part first */
  PC_GROUP_SECP384R1MLKEM1024 = 0x11ED, /* RFC 10024 hybrid, ECDH part first */
  PC_GROUP_SECP521R1 = 0x0019,
  /* RFC 7919 finite-field groups: TLS 1.3 / DTLS 1.3 only, and only when
   * listed in pc_tls_cfg_set_groups (never offered or accepted by default). */
  PC_GROUP_FFDHE2048 = 0x0100,
  PC_GROUP_FFDHE3072 = 0x0101,
  PC_GROUP_FFDHE4096 = 0x0102,
  PC_GROUP_FFDHE6144 = 0x0103,
  PC_GROUP_FFDHE8192 = 0x0104
} pc_tls_group;

/* ---- Hashing ---- */
pc_status pc_digest(int32_t alg, const uint8_t *data, size_t data_len,
                    uint8_t *out, size_t *out_len);
PcHash *pc_hash_new(int32_t alg);
pc_status pc_hash_update(PcHash *h, const uint8_t *data, size_t len);
pc_status pc_hash_finish(PcHash *h, uint8_t *out, size_t *out_len);
void pc_hash_free(PcHash *h);

/* ---- Constant-time comparison ----
 * PC_OK when the two byte strings are equal, PC_VERIFICATION when a byte or
 * the length differs. The time taken depends only on the lengths. Use it
 * wherever one side is secret: a truncated MAC tag, a password hash
 * re-derived with pc_argon2 / pc_scrypt / pc_pbkdf2, a bearer token. memcmp
 * stops at the first difference, which lets an attacker who can time it find
 * the expected value byte by byte. */
pc_status pc_ct_eq(const uint8_t *a, size_t a_len,
                   const uint8_t *b, size_t b_len);

/* ---- HMAC (SHA-1, SHA-2, SHA-3, SM3, RIPEMD-160) ----
 * To check a received tag use pc_hmac_verify, not pc_hmac + memcmp. It
 * returns PC_OK or PC_VERIFICATION and accepts the full-length tag only; for
 * a protocol that truncates, compute the tag, cut it to the length the
 * protocol fixes (never the length received) and call pc_ct_eq. */
pc_status pc_hmac(int32_t alg, const uint8_t *key, size_t key_len,
                  const uint8_t *msg, size_t msg_len, uint8_t *out,
                  size_t *out_len);
pc_status pc_hmac_verify(int32_t alg, const uint8_t *key, size_t key_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *tag, size_t tag_len);

/* ---- AEAD ciphers (AES-GCM/CCM, ChaCha20-Poly1305) ----
 *
 * pc_aead_encrypt writes ciphertext+tag in one buffer (tag appended). On
 * success *ct_and_tag_len = pt_len + tag_len (16 by default, 8 for CCM8).
 * pc_aead_decrypt verifies the tag before any plaintext is written and returns
 * PC_VERIFICATION on mismatch (CCM additionally wipes the working buffer).
 * A nonce length the algorithm does not accept (empty for AES-GCM, outside
 * 7..=13 bytes for AES-CCM, anything but the fixed size for the others;
 * AES-SIV takes any length) is PC_UNSUPPORTED from both, with nothing written
 * to the output buffer.
 * pc_aead_decrypt input shorter than the tag (for AES-SIV: the 16-byte
 * synthetic IV) is PC_BAD_ENCODING.
 *
 * AES-SIV (RFC 5297) authenticates a list of headers: here [aad, nonce], or
 * [nonce] alone when aad_len == 0. Earlier releases ignored a non-empty `aad`
 * for the two SIV ids, in both directions: ciphertexts they produced were
 * never bound to it, and now open only with aad_len == 0.
 */
pc_status pc_aead_encrypt(int32_t alg, const uint8_t *key, size_t key_len,
                          const uint8_t *nonce, size_t nonce_len,
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *pt, size_t pt_len,
                          uint8_t *ct_and_tag, size_t *ct_and_tag_len);
pc_status pc_aead_decrypt(int32_t alg, const uint8_t *key, size_t key_len,
                          const uint8_t *nonce, size_t nonce_len,
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                          uint8_t *pt, size_t *pt_len);

/* ---- AES key wrap (RFC 3394) and key wrap with padding (RFC 5649) ----
 * kek_len = 16 or 32 selects AES-128 or AES-256.
 * pc_aes_kw_unwrap: a ct_len below 24 or not a multiple of 8 is
 * PC_BAD_ENCODING; an integrity-check failure is PC_VERIFICATION.
 */
pc_status pc_aes_kw_wrap(const uint8_t *kek, size_t kek_len,
                         const uint8_t *key, size_t key_len,
                         uint8_t *out, size_t *out_len);
pc_status pc_aes_kw_unwrap(const uint8_t *kek, size_t kek_len,
                           const uint8_t *ct, size_t ct_len,
                           uint8_t *out, size_t *out_len);
pc_status pc_aes_kwp_wrap(const uint8_t *kek, size_t kek_len,
                          const uint8_t *key, size_t key_len,
                          uint8_t *out, size_t *out_len);
pc_status pc_aes_kwp_unwrap(const uint8_t *kek, size_t kek_len,
                            const uint8_t *ct, size_t ct_len,
                            uint8_t *out, size_t *out_len);

/* ---- Block-cipher MACs ----
 * pc_cmac: AES-CMAC (RFC 4493). key_len 16/32 selects AES-128/256; 16-byte tag.
 * pc_gmac: GMAC (NIST SP 800-38D). key_len 16/32 selects AES-128/256; the nonce
 *          MUST be 12 bytes and unique per (key, message); 16-byte tag.
 * pc_cmac_verify / pc_gmac_verify recompute the tag and compare it in constant
 * time: PC_OK, or PC_VERIFICATION on a mismatch or a tag_len other than 16.
 * Use them on received tags rather than memcmp (see pc_ct_eq).
 */
pc_status pc_cmac(const uint8_t *key, size_t key_len,
                  const uint8_t *msg, size_t msg_len,
                  uint8_t *out, size_t *out_len);
pc_status pc_cmac_verify(const uint8_t *key, size_t key_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *tag, size_t tag_len);
pc_status pc_gmac(const uint8_t *key, size_t key_len,
                  const uint8_t *nonce, size_t nonce_len,
                  const uint8_t *data, size_t data_len,
                  uint8_t *out, size_t *out_len);
pc_status pc_gmac_verify(const uint8_t *key, size_t key_len,
                         const uint8_t *nonce, size_t nonce_len,
                         const uint8_t *data, size_t data_len,
                         const uint8_t *tag, size_t tag_len);

/* ---- Ascon XOFs (NIST SP 800-232) ----
 * Squeeze exactly out_len bytes (out_len is the requested length, not an in/out
 * capacity). pc_ascon_cxof takes a customization string (at most 256 bytes).
 * out must not overlap data / custom (PC_NULL_POINTER otherwise).
 */
pc_status pc_ascon_xof(const uint8_t *data, size_t data_len,
                       uint8_t *out, size_t out_len);
pc_status pc_ascon_cxof(const uint8_t *custom, size_t custom_len,
                        const uint8_t *data, size_t data_len,
                        uint8_t *out, size_t out_len);

/* ---- KDFs ----
 * out_len is the requested output length for every KDF, and out must not
 * overlap any input (salt, ikm, info, pw, ki, iv, label, context): an
 * overlapping out is refused with PC_NULL_POINTER and nothing is written.
 * pc_hkdf returns PC_UNSUPPORTED when out_len exceeds the RFC 5869 ceiling of
 * 255 * HashLen bytes; pc_pbkdf2 returns PC_UNSUPPORTED when iterations is 0
 * (RFC 8018 requires at least one PRF round). Neither writes to out in that
 * case. */
pc_status pc_hkdf(int32_t hash,
                  const uint8_t *salt, size_t salt_len,
                  const uint8_t *ikm, size_t ikm_len,
                  const uint8_t *info, size_t info_len,
                  uint8_t *out, size_t out_len);
pc_status pc_pbkdf2(int32_t hash,
                    const uint8_t *pw, size_t pw_len,
                    const uint8_t *salt, size_t salt_len,
                    uint32_t iterations,
                    uint8_t *out, size_t out_len);
/* The two memory-hard KDFs size their working buffer directly from the cost
 * parameters, so both cap it at PC_KDF_MAX_MEM_KIB (4 GiB) and return
 * PC_UNSUPPORTED above that. An allocation failure in Rust aborts the process
 * rather than unwinding, which no status code could report — and the normal way
 * to VERIFY a password hash is to re-derive using the cost parameters stored in
 * the hash string, which an attacker who controls that record controls too.
 * scrypt's working set is 128 * r * n bytes; Argon2's is m_cost kibibytes.
 * Pointer, overlap and cost-cap rejections happen before dispatch and write
 * nothing; but a parameter the KDF core itself rejects may be reported after
 * partial output was written, so on that path both zero the whole of out
 * (the one exception to the "written only on PC_OK" rule above). */
#define PC_KDF_MAX_MEM_KIB (4u * 1024u * 1024u)
pc_status pc_scrypt(const uint8_t *pw, size_t pw_len,
                    const uint8_t *salt, size_t salt_len,
                    uint32_t n, uint32_t r, uint32_t p,
                    uint8_t *out, size_t out_len);
pc_status pc_argon2(int32_t variant,
                    const uint8_t *pw, size_t pw_len,
                    const uint8_t *salt, size_t salt_len,
                    uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
                    uint8_t *out, size_t out_len);
/* SP 800-108 KBKDF. prf is a pc_kbkdf_prf. Counter-mode fixed input is
 * [i]_32 || Label || 0x00 || Context || [L]_32; feedback-mode prepends K(i-1)
 * with K(0) = iv (which may be empty). out_len is the requested output length. */
pc_status pc_kbkdf_counter(int32_t prf,
                           const uint8_t *ki, size_t ki_len,
                           const uint8_t *label, size_t label_len,
                           const uint8_t *context, size_t context_len,
                           uint8_t *out, size_t out_len);
pc_status pc_kbkdf_feedback(int32_t prf,
                            const uint8_t *ki, size_t ki_len,
                            const uint8_t *iv, size_t iv_len,
                            const uint8_t *label, size_t label_len,
                            const uint8_t *context, size_t context_len,
                            uint8_t *out, size_t out_len);

/* ---- Randomness ---- */
pc_status pc_rand_bytes(uint8_t *out, size_t len);

/* ---- Library heap ----
 * Exposed chiefly for WebAssembly hosts: JavaScript cannot allocate inside the
 * wasm linear memory on its own, so it calls pc_malloc to reserve space for the
 * buffers the pc_* entry points read and write, then releases it with pc_free.
 * Native C callers can simply use their own malloc/free.
 *
 * pc_malloc returns `size` UNINITIALIZED bytes, or NULL if `size` is 0 or the
 * allocation fails. The pointer is 16-byte aligned, so the buffer may hold any
 * scalar out-parameter type (size_t, uint16_t, int32_t, uint64_t, ...) as well
 * as raw bytes. The allocation is untracked, so the caller MUST remember
 * `size` and pass the identical value to pc_free; passing a different size, a
 * pointer that did not come from pc_malloc, or freeing twice is undefined
 * behaviour. A NULL pointer or a zero size makes pc_free a no-op. Buffers from
 * pc_malloc must NOT be released with the C library's free(), and vice versa. */
uint8_t *pc_malloc(size_t size);
void pc_free(uint8_t *ptr, size_t size);

/* ---- RSA ---- */
PcRsaKey *pc_rsa_generate(uint32_t bits); /* 2048 | 3072 | 4096 */
PcRsaKey *pc_rsa_from_pem(const uint8_t *pem, size_t len);
pc_status pc_rsa_private_to_pem(const PcRsaKey *key, uint8_t *out,
                               size_t *out_len);
pc_status pc_rsa_public_to_pem(const PcRsaKey *key, uint8_t *out,
                              size_t *out_len);
pc_status pc_rsa_sign_pkcs1(const PcRsaKey *key, int32_t alg,
                            const uint8_t *msg, size_t msg_len, uint8_t *out,
                            size_t *out_len);
pc_status pc_rsa_verify_pkcs1(const uint8_t *spki, size_t spki_len, int32_t alg,
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t *sig, size_t sig_len);
void pc_rsa_free(PcRsaKey *key);

/* ---- ECDSA ---- */
PcEcKey *pc_ec_generate(int32_t curve);
PcEcKey *pc_ec_from_pem(const uint8_t *pem, size_t len);
pc_status pc_ec_private_to_pem(const PcEcKey *key, uint8_t *out,
                              size_t *out_len);
pc_status pc_ec_public_to_pem(const PcEcKey *key, uint8_t *out, size_t *out_len);
pc_status pc_ec_sign(const PcEcKey *key, const uint8_t *msg, size_t msg_len,
                     uint8_t *out, size_t *out_len);
pc_status pc_ec_verify(const uint8_t *spki, size_t spki_len, const uint8_t *msg,
                       size_t msg_len, const uint8_t *sig, size_t sig_len);
void pc_ec_free(PcEcKey *key);

/* ---- ECDH (NIST P-256/P-384/P-521/secp256k1) ----
 * `priv_be` is the big-endian private scalar (field_len bytes for the curve).
 * `peer_spki` is the peer's SPKI DER.
 * Output is the affine x-coordinate of the shared point, big-endian.
 */
pc_status pc_ecdh(int32_t curve, const uint8_t *priv_be, size_t priv_len,
                  const uint8_t *peer_spki, size_t peer_spki_len,
                  uint8_t *out, size_t *out_len);

/* ---- X25519 (RFC 7748) ----
 * Returns PC_VERIFICATION when `peer` is a small-order point.
 */
pc_status pc_x25519(const uint8_t *scalar, const uint8_t *peer, uint8_t *out);
pc_status pc_x25519_public(const uint8_t *scalar, uint8_t *out);

/* ---- X448 (RFC 7748) ----
 * 56-byte scalar / peer / output. Returns PC_VERIFICATION when `peer` is a
 * small-order point.
 */
pc_status pc_x448(const uint8_t *scalar, const uint8_t *peer, uint8_t *out);
pc_status pc_x448_public(const uint8_t *scalar, uint8_t *out);

/* ---- Ed25519 ---- */
PcEd25519Key *pc_ed25519_generate(void);
PcEd25519Key *pc_ed25519_from_pem(const uint8_t *pem, size_t len);
pc_status pc_ed25519_private_to_pem(const PcEd25519Key *key, uint8_t *out,
                                    size_t *out_len);
pc_status pc_ed25519_public_to_pem(const PcEd25519Key *key, uint8_t *out,
                                   size_t *out_len);
pc_status pc_ed25519_sign(const PcEd25519Key *key, const uint8_t *msg,
                          size_t msg_len, uint8_t *out, size_t *out_len);
pc_status pc_ed25519_verify(const uint8_t *spki, size_t spki_len,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig, size_t sig_len);
void pc_ed25519_free(PcEd25519Key *key);

/* ---- Ed448 ----
 * Signatures are the raw 114-byte R||S; the empty context is used (pure
 * Ed448, RFC 8032 section 5.2).
 */
PcEd448Key *pc_ed448_generate(void);
PcEd448Key *pc_ed448_from_pem(const uint8_t *pem, size_t len);
pc_status pc_ed448_private_to_pem(const PcEd448Key *key, uint8_t *out,
                                  size_t *out_len);
pc_status pc_ed448_public_to_pem(const PcEd448Key *key, uint8_t *out,
                                 size_t *out_len);
pc_status pc_ed448_sign(const PcEd448Key *key, const uint8_t *msg,
                        size_t msg_len, uint8_t *out, size_t *out_len);
pc_status pc_ed448_verify(const uint8_t *spki, size_t spki_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len);
void pc_ed448_free(PcEd448Key *key);

/* ---- X.509 ---- */
PcCert *pc_cert_from_pem(const uint8_t *pem, size_t len);
PcCert *pc_cert_from_der(const uint8_t *der, size_t len);
pc_status pc_cert_to_der(const PcCert *cert, uint8_t *out, size_t *out_len);
/* PEM includes the final newline and no trailing NUL. */
pc_status pc_cert_to_pem(const PcCert *cert, uint8_t *out, size_t *out_len);
/* Exact DER from the certificate, suitable for public-key pins. */
pc_status pc_cert_public_key_spki(const PcCert *cert, uint8_t *out,
                                  size_t *out_len);
/* Match a DNS name or IP literal (UTF-8 without a NUL) using the TLS name
 * matcher. PC_VERIFICATION means the name could not be verified. Does not
 * check trust, signatures, dates or key usage. */
pc_status pc_cert_check_host(const PcCert *cert, const char *host, size_t host_len);
/* Check just the signature with the issuer's public key.
 *
 * The object being verified names its own signature algorithm, so this,
 * pc_crl_verify_with, pc_crl_verify_at and pc_csr_verify_self_signed apply the
 * library's default policy for TLS certificate chains. PC_VERIFICATION also
 * means a refused algorithm or key: SHA-1, RSA keys under 2048 bits, curves
 * under 256 bits, binary-field curves, and the schemes that policy leaves out
 * (RSA PKCS#1 v1.5 with SHA-512, RSA-PSS with SHAKE, SLH-DSA, SM2). */
pc_status pc_cert_verify(const PcCert *cert, const PcCert *issuer);
/* Writes a JSON summary of `cert` to `out` (out-buffer convention). Fields:
 * subject/issuer ({cn, o, ou, c, email} — the PKCS#9 emailAddress attribute
 * as `email`; each null when absent), validity (Unix seconds), serial (hex),
 * key {algorithm, curve, bits}, signature algorithm OID, subjectAltName
 * DNS/IP/email/URI lists, basic constraints, keyUsage bits, extended key
 * usage OIDs. self_issued compares the original issuer and subject names
 * byte for byte. It does not check the signature.
 * The exact JSON shape is NOT part of the stable ABI — parse defensively. */
pc_status pc_cert_analyze(const PcCert *cert, uint8_t *out, size_t *out_len);
void pc_cert_free(PcCert *cert);

/* Convenience: issue a self-signed ECDSA certificate (DNS SAN = `cn`,
 * basicConstraints CA = false, validity = `days` days from now). The PEM
 * is suitable both for pc_tls_cfg_set_certificate's chain and (when reused
 * by the other endpoint) for pc_tls_cfg_add_root_pem's trust anchor. */
pc_status pc_ec_self_signed_pem(const PcEcKey *key, const char *cn,
                                uint32_t days, uint8_t *out, size_t *out_len);

/* ---- RSA-PSS sign / verify ---- */
pc_status pc_rsa_sign_pss(const PcRsaKey *key, int32_t alg,
                          const uint8_t *msg, size_t msg_len,
                          uint8_t *out, size_t *out_len);
pc_status pc_rsa_verify_pss(const uint8_t *spki, size_t spki_len, int32_t alg,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig, size_t sig_len);

/* ---- RSA-OAEP encrypt / decrypt ----
 * hash selects both EME and MGF1 (SHA-256/384/512).
 * label may be empty (NULL with label_len == 0).
 * pc_rsa_encrypt_oaep: a plaintext longer than k - 2*hLen - 2 bytes is
 * PC_BAD_ENCODING. */
pc_status pc_rsa_encrypt_oaep(const uint8_t *spki, size_t spki_len, int32_t hash,
                              const uint8_t *label, size_t label_len,
                              const uint8_t *pt, size_t pt_len,
                              uint8_t *out, size_t *out_len);
pc_status pc_rsa_decrypt_oaep(const PcRsaKey *key, int32_t hash,
                              const uint8_t *label, size_t label_len,
                              const uint8_t *ct, size_t ct_len,
                              uint8_t *out, size_t *out_len);

/* ---- ML-KEM (FIPS 203) ---- */
PcMlKem *pc_mlkem_generate(int32_t set);
PcMlKem *pc_mlkem_from_pkcs8_pem(const uint8_t *pem, size_t len);
pc_status pc_mlkem_private_to_pem(const PcMlKem *k, uint8_t *out, size_t *out_len);
pc_status pc_mlkem_public_to_pem(const PcMlKem *k, uint8_t *out, size_t *out_len);
pc_status pc_mlkem_public_to_der(const PcMlKem *k, uint8_t *out, size_t *out_len);
/* pc_mlkem_encaps expects ek_spki to be a raw SPKI DER blob (not PEM). */
pc_status pc_mlkem_encaps(int32_t set, const uint8_t *ek_spki, size_t ek_spki_len,
                          uint8_t *ct, size_t *ct_len, uint8_t ss[32]);
pc_status pc_mlkem_decaps(const PcMlKem *k, const uint8_t *ct, size_t ct_len, uint8_t ss[32]);
void pc_mlkem_free(PcMlKem *k);

/* ---- ML-DSA (FIPS 204) ---- */
PcMlDsa *pc_mldsa_generate(int32_t set);
PcMlDsa *pc_mldsa_from_pkcs8_pem(const uint8_t *pem, size_t len);
pc_status pc_mldsa_private_to_pem(const PcMlDsa *k, uint8_t *out, size_t *out_len);
pc_status pc_mldsa_public_to_pem(const PcMlDsa *k, uint8_t *out, size_t *out_len);
pc_status pc_mldsa_sign(const PcMlDsa *k, const uint8_t *msg, size_t msg_len,
                        uint8_t *out, size_t *out_len);
/* `set` MUST match the parameter set declared by the SPKI's algorithm OID;
 * a mismatch (or unknown `set`) returns PC_UNSUPPORTED rather than silently
 * verifying under the key's own set. */
pc_status pc_mldsa_verify(int32_t set, const uint8_t *spki, size_t spki_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len);
void pc_mldsa_free(PcMlDsa *k);

/* ---- SLH-DSA (FIPS 205) ---- */
PcSlhDsa *pc_slhdsa_generate(int32_t set);
PcSlhDsa *pc_slhdsa_from_pkcs8_pem(const uint8_t *pem, size_t len);
pc_status pc_slhdsa_private_to_pem(const PcSlhDsa *k, uint8_t *out, size_t *out_len);
pc_status pc_slhdsa_public_to_pem(const PcSlhDsa *k, uint8_t *out, size_t *out_len);
pc_status pc_slhdsa_sign(const PcSlhDsa *k, const uint8_t *msg, size_t msg_len,
                         uint8_t *out, size_t *out_len);
pc_status pc_slhdsa_verify(const uint8_t *spki, size_t spki_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig, size_t sig_len);
void pc_slhdsa_free(PcSlhDsa *k);

/* ---- SM2 (GB/T 32918 / RFC 8998) ----
 * SM2 is NOT routed through pc_ec_* (which rejects the SM2 curve). These use
 * SM2-DSA (with the Z_A signer identity) and SM2 hybrid PKE. Private keys are
 * SEC1 'EC PRIVATE KEY' PEM; public keys are 'PUBLIC KEY' SPKI DER. Signatures
 * are DER Ecdsa-Sig-Value.
 * id: id == NULL with id_len == 0 selects the default 1234567812345678. A
 * non-NULL id with id_len == 0 is the EMPTY identity, a different one: a
 * signature made under it does not verify under the default. Signer and
 * verifier must pass the same identity.
 */
PcSm2 *pc_sm2_generate(void);
PcSm2 *pc_sm2_from_pem(const uint8_t *pem, size_t len);
pc_status pc_sm2_private_to_pem(const PcSm2 *k, uint8_t *out, size_t *out_len);
pc_status pc_sm2_public_to_pem(const PcSm2 *k, uint8_t *out, size_t *out_len);
pc_status pc_sm2_sign(const PcSm2 *k, const uint8_t *id, size_t id_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t *out, size_t *out_len);
pc_status pc_sm2_verify(const uint8_t *spki, size_t spki_len,
                        const uint8_t *id, size_t id_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len);
pc_status pc_sm2_encrypt(const uint8_t *spki, size_t spki_len,
                         const uint8_t *pt, size_t pt_len,
                         uint8_t *out, size_t *out_len);
pc_status pc_sm2_decrypt(const PcSm2 *k, const uint8_t *ct, size_t ct_len,
                         uint8_t *out, size_t *out_len);
void pc_sm2_free(PcSm2 *k);

/* ============================================================================
 * STATEFUL hash-based signatures: LMS / HSS (RFC 8554) and XMSS / XMSS^MT
 * (RFC 8391). These keys carry a one-time-key index that ADVANCES on every
 * signature. The signing handle's state lives in memory only; there is no
 * in-library persistence.
 *
 * CONTRACT — after EVERY successful *_sign:
 *   1. re-serialize the handle with the matching *_private_to_bytes, and
 *   2. durably persist those bytes (overwriting the prior copy)
 * BEFORE the produced signature is released or used. Signing two different
 * messages from the same persisted state reuses a one-time key and can leak
 * the signing key — catastrophic. The private-key serialization embeds the
 * live index; the public-key blob from *_public_to_bytes is self-describing
 * (it carries the parameter set) so *_verify needs no extra parameter.
 * ==========================================================================*/

/* ---- LMS (single tree) ---- */
PcLms *pc_lms_generate(int32_t lms_param, int32_t lmots_param); /* pc_lms_type, pc_lmots_type */
PcLms *pc_lms_from_bytes(const uint8_t *bytes, size_t len); /* plain or cached form */
pc_status pc_lms_private_to_bytes(const PcLms *k, uint8_t *out, size_t *out_len);
/* Same state plus the signer's Merkle node cache (2 KiB for H5, 64 KiB for
 * H10, ~2 MiB for H15 and above): a handle loaded from these bytes signs at
 * once, where one loaded from the plain form first re-derives its tree (a
 * full key generation: seconds for H15, minutes for H20, hours for H25).
 * Prefer it when each signature runs in a fresh process. */
pc_status pc_lms_private_to_bytes_with_cache(const PcLms *k, uint8_t *out, size_t *out_len);
pc_status pc_lms_public_to_bytes(const PcLms *k, uint8_t *out, size_t *out_len);
/* Advances the handle's index; persist via pc_lms_private_to_bytes before use.
 * The output capacity is checked BEFORE signing: a size query (*out_len == 0)
 * or too-small buffer returns PC_BUFFER_TOO_SMALL with the required length in
 * *out_len and does NOT consume a one-time key. */
pc_status pc_lms_sign(PcLms *k, const uint8_t *msg, size_t msg_len,
                      uint8_t *out, size_t *out_len);
pc_status pc_lms_verify(const uint8_t *pubkey, size_t pubkey_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len);
void pc_lms_free(PcLms *k);

/* ---- HSS (multi-level LMS) ---- */
PcHss *pc_hss_generate(size_t levels, int32_t lms_param, int32_t lmots_param); /* levels 1..8 */
PcHss *pc_hss_from_bytes(const uint8_t *bytes, size_t len); /* plain or cached form */
pc_status pc_hss_private_to_bytes(const PcHss *k, uint8_t *out, size_t *out_len);
/* Cached form, one node cache per level (see pc_lms_private_to_bytes_with_cache). */
pc_status pc_hss_private_to_bytes_with_cache(const PcHss *k, uint8_t *out, size_t *out_len);
pc_status pc_hss_public_to_bytes(const PcHss *k, uint8_t *out, size_t *out_len);
/* Advances the handle's state; persist via pc_hss_private_to_bytes before use.
 * Capacity is checked BEFORE signing (see pc_lms_sign): a size query never
 * consumes a one-time key. */
pc_status pc_hss_sign(PcHss *k, const uint8_t *msg, size_t msg_len,
                      uint8_t *out, size_t *out_len);
pc_status pc_hss_verify(const uint8_t *pubkey, size_t pubkey_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len);
void pc_hss_free(PcHss *k);

/* ---- XMSS (single tree) ----
 * oid is the RFC 8391 numeric parameter-set OID (e.g. 1 = XMSS-SHA2_10_256).
 */
PcXmss *pc_xmss_generate(uint32_t oid);
PcXmss *pc_xmss_from_bytes(const uint8_t *bytes, size_t len);
pc_status pc_xmss_private_to_bytes(const PcXmss *k, uint8_t *out, size_t *out_len);
pc_status pc_xmss_public_to_bytes(const PcXmss *k, uint8_t *out, size_t *out_len);
/* Advances the handle's index; persist via pc_xmss_private_to_bytes before use.
 * Capacity is checked BEFORE signing (see pc_lms_sign): a size query never
 * consumes a one-time key. */
pc_status pc_xmss_sign(PcXmss *k, const uint8_t *msg, size_t msg_len,
                       uint8_t *out, size_t *out_len);
pc_status pc_xmss_verify(const uint8_t *pubkey, size_t pubkey_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len);
void pc_xmss_free(PcXmss *k);

/* ---- XMSS^MT (multi-tree) ---- */
PcXmssMt *pc_xmssmt_generate(uint32_t oid);
PcXmssMt *pc_xmssmt_from_bytes(const uint8_t *bytes, size_t len);
pc_status pc_xmssmt_private_to_bytes(const PcXmssMt *k, uint8_t *out, size_t *out_len);
pc_status pc_xmssmt_public_to_bytes(const PcXmssMt *k, uint8_t *out, size_t *out_len);
/* Advances the handle's state; persist via pc_xmssmt_private_to_bytes before use.
 * Capacity is checked BEFORE signing (see pc_lms_sign): a size query never
 * consumes a one-time key. */
pc_status pc_xmssmt_sign(PcXmssMt *k, const uint8_t *msg, size_t msg_len,
                         uint8_t *out, size_t *out_len);
pc_status pc_xmssmt_verify(const uint8_t *pubkey, size_t pubkey_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig, size_t sig_len);
void pc_xmssmt_free(PcXmssMt *k);

/* ---- CSR (PKCS#10) ---- */
PcCsr *pc_csr_create_rsa(const PcRsaKey *rsa_key, const char *subject_cn,
                         const char *const *dns_names, size_t dns_count);
/* The PEM and DER constructors check framing. Call pc_csr_verify_self_signed
 * separately before relying on the contents of a request; it refuses the same
 * algorithms and key sizes as pc_cert_verify. */
PcCsr *pc_csr_from_der(const uint8_t *der, size_t len);
pc_status pc_csr_to_der(const PcCsr *csr, uint8_t *out, size_t *out_len);
/* Extract the original SubjectPublicKeyInfo DER without decoding the key. */
pc_status pc_csr_public_key_spki(const PcCsr *csr, uint8_t *out, size_t *out_len);
PcCsr *pc_csr_from_pem(const uint8_t *pem, size_t len);
pc_status pc_csr_to_pem(const PcCsr *csr, uint8_t *out, size_t *out_len);
pc_status pc_csr_verify_self_signed(const PcCsr *csr);
pc_status pc_csr_subject_cn(const PcCsr *csr, uint8_t *out, size_t *out_len);
/* Writes a JSON summary of everything the request asks for to `out`
 * (out-buffer convention). Fields: subject ({cn, o, ou, c, email}, each null
 * when absent), subject_attributes (every subject attribute in order, as
 * {oid, name, value}), sans (every requested subjectAltName in order, as
 * {type, value} with type dns, ip, email, uri or dirname; a dirname value is
 * an object shaped like subject), is_ca and path_len of a requested
 * basicConstraints (null when absent), extensions (every requested extension,
 * as {oid, name, critical, value}, value being its DER in hex),
 * other_attributes (request attributes other than extensionRequest, as
 * {oid, name}; their contents are not decoded), key {algorithm, curve, bits},
 * spki_pin ("sha256//" + Base64) and sig_alg_oid. name is null for OIDs the
 * library has no short name for.
 * Returns PC_BAD_ENCODING when the subject, the extension request, a
 * subjectAltName or basicConstraints does not decode, and PC_UNSUPPORTED when
 * a requested subjectAltName has a form that cannot be reported faithfully
 * (e.g. otherName). Nothing is reported in part. It does not check the
 * signature: call pc_csr_verify_self_signed as well.
 * The exact JSON shape is NOT part of the stable ABI — parse defensively. */
pc_status pc_csr_analyze(const PcCsr *csr, uint8_t *out, size_t *out_len);
void pc_csr_free(PcCsr *csr);

/* One-shot CSR builders: sign with the given key and write the PKCS#10 PEM
 * straight to `out` (out-buffer convention), without minting a PcCsr handle.
 * `cn`/`cn_len` is the subject common name (UTF-8, not NUL-terminated).
 * `sans`/`sans_len` is an optional newline-separated list of subjectAltName
 * requests. Pass NULL/0 for none. Blank lines and surrounding whitespace
 * are ignored. Entries may be DNS names, IPv4/IPv6 literals or explicitly
 * tagged DNS:, IP:, email: and URI: values. Use DNS: to request a DNS entry
 * that looks like an IPv4 address. Invalid entries return PC_BAD_ENCODING.
 * The older pc_csr_create_rsa function still accepts DNS names only.
 *
 * NOTE for CA operators: a subjectAltName in a CSR is a *request*, not an
 * entitlement. Never copy these names into an issued certificate without
 * checking the requester is authorised for each one. */
pc_status pc_csr_create_rsa_pem(const PcRsaKey *rsa_key,
                                const char *cn, size_t cn_len,
                                const char *sans, size_t sans_len,
                                uint8_t *out, size_t *out_len);
pc_status pc_csr_create_ec_pem(const PcEcKey *ec_key,
                               const char *cn, size_t cn_len,
                               const char *sans, size_t sans_len,
                               uint8_t *out, size_t *out_len);
pc_status pc_csr_create_ed25519_pem(const PcEd25519Key *ed_key,
                                    const char *cn, size_t cn_len,
                                    const char *sans, size_t sans_len,
                                    uint8_t *out, size_t *out_len);

/* ---- CRL ---- */
PcCrl *pc_crl_from_pem(const uint8_t *pem, size_t len);
PcCrl *pc_crl_from_der(const uint8_t *der, size_t len);
/* The list's thisUpdate / nextUpdate as Unix seconds. nextUpdate is optional:
 * without it pc_crl_next_update returns PC_OK with *has_next == 0.
 * PC_BAD_ENCODING when a field does not decode to a time from 1970 on. */
pc_status pc_crl_this_update(const PcCrl *crl, uint64_t *unix_out);
pc_status pc_crl_next_update(const PcCrl *crl, uint64_t *unix_out, int32_t *has_next);
/* Authenticate the CRL as the current list of the CA in `issuer`, at
 * `now_unix` (Unix seconds, e.g. time(NULL)). PC_OK only if
 *   - the signature verifies under the issuer's key (algorithm and key size
 *     as for pc_cert_verify),
 *   - the CRL's issuer name is the certificate's subject name,
 *   - the certificate's keyUsage, when present, includes cRLSign, and
 *   - thisUpdate <= now_unix <= nextUpdate;
 * PC_VERIFICATION otherwise. `issuer` itself must already be trusted: its
 * chain and validity period are not checked. A CRL without nextUpdate never
 * goes stale here; refuse it with pc_crl_next_update if you need a bound. */
pc_status pc_crl_verify_at(const PcCrl *crl, const PcCert *issuer, uint64_t now_unix);
/* Checks the signature ONLY. An old list replayed from before a revocation,
 * or one issued under another name with the same key, returns PC_OK. Use
 * pc_crl_verify_at before acting on pc_crl_is_revoked. */
pc_status pc_crl_verify_with(const PcCrl *crl, const PcCert *issuer);
/* Returns 1 (revoked), 0 (not revoked), or -1 (no answer: a NULL argument, a
 * serial_be of length 0, or a CRL whose entries do not parse). Refuse the
 * certificate unless the result is 0: a test for `== 1` accepts it when there
 * was no answer.
 * serial_be is the serial number as unsigned big-endian bytes. Leading zero
 * bytes do not count, so the INTEGER contents from the certificate (with or
 * without its 0x00 sign byte) and a fixed-width, zero-padded form such as an
 * 8-byte integer or a 20-byte database column all name the same serial.
 * The CRL is not authenticated here: call pc_crl_verify_at first. */
int pc_crl_is_revoked(const PcCrl *crl, const uint8_t *serial_be, size_t len);
void pc_crl_free(PcCrl *crl);

/* ============================================================================
 * TLS / DTLS (memory-BIO style — the underlying engine is sans-I/O).
 *
 * Usage pattern:
 *   1. PcTlsCfg *cfg = pc_tls_cfg_new(role, version);
 *      configure (roots, cert, SNI, ALPN, …);
 *   2. PcTls *ssl = pc_tls_new(cfg);            // may be called repeatedly
 *   3. loop:
 *        pc_tls_handshake(ssl);
 *        // if WANT_WRITE: pc_tls_pop(ssl, buf, &n); send(buf, n) to peer
 *        // if WANT_READ:  recv(buf, &n); pc_tls_feed(ssl, buf, n, NULL)
 *        // if OK:         handshake done
 *   4. pc_tls_send(ssl, app_in, n);             // post-handshake
 *      pc_tls_pop(ssl, wire_out, &m);           // drain & transmit
 *      pc_tls_feed(ssl, wire_in, k, NULL);      // peer's reply
 *      pc_tls_recv(ssl, app_out, &j);           // decrypted bytes;
 *                                               // PC_CLOSED = TLS-level EOF
 *   5. pc_tls_close(ssl);
 *      pc_tls_free(ssl);
 *      pc_tls_cfg_free(cfg);
 *
 * Truncation: a TCP EOF is only a clean end of stream if the peer's
 * close_notify was seen first — pc_tls_recv returned PC_CLOSED, or
 * pc_tls_received_close_notify(ssl) == 1. EOF without it means the stream
 * was cut (RFC 8446 §6.1) and EOF-delimited application data must not be
 * trusted.
 *
 * DTLS servers additionally need, before pc_tls_new:
 *      pc_dtls_cfg_set_cookie_secret(cfg, secret, 32);
 *      pc_dtls_cfg_set_peer_addr(cfg, ip, 4 or 16, port);  // from recvfrom
 * (or pc_dtls_cfg_set_no_cookie for tests); pc_tls_cfg_validate reports a
 * missing piece as PC_BAD_CONFIG, and pc_tls_new returns NULL for it.
 * ========================================================================== */

PcTlsCfg *pc_tls_cfg_new(int32_t role, int32_t version);
void pc_tls_cfg_free(PcTlsCfg *cfg);

pc_status pc_tls_cfg_add_root_pem(PcTlsCfg *cfg, const uint8_t *pem, size_t len);
pc_status pc_tls_cfg_set_server_name(PcTlsCfg *cfg, const char *sni);
/* Installs the cert chain (PEM, leaf first) + its private key (PEM). The key
 * may be PKCS#1 RSA, SEC1 EC, or PKCS#8 (RSA, EC, Ed25519, Ed448). The key
 * MUST be the leaf's key: a key from a different pair is rejected up front
 * with PC_KEY_MISMATCH (both still parse, so this is distinct from
 * PC_BAD_ENCODING), instead of failing on the peer after a handshake. */
pc_status pc_tls_cfg_set_certificate(PcTlsCfg *cfg,
                                     const uint8_t *chain_pem, size_t chain_len,
                                     const uint8_t *key_pem, size_t key_pem_len);
pc_status pc_tls_cfg_set_alpn(PcTlsCfg *cfg, const char *const *protocols, size_t n);
/* Key-exchange groups (pc_tls_group codepoints) in preference order: the
 * client's offer, the server's accept-set and selection order. n == 0
 * restores the defaults; an unknown codepoint is PC_UNSUPPORTED.
 * NO EFFECT on a PC_TLS_1_2 cfg, although it returns PC_OK there: the TLS 1.2
 * engines always negotiate from X25519, P-256, P-384 and P-521. To restrict
 * the group, use TLS 1.3, or check pc_tls_negotiated_group after the
 * handshake. PC_DTLS_1_2 honours the plain curves in the list. */
pc_status pc_tls_cfg_set_groups(PcTlsCfg *cfg, const uint16_t *codepoints, size_t n);
pc_status pc_tls_cfg_set_verify_certificates(PcTlsCfg *cfg, int32_t verify);
pc_status pc_tls_cfg_set_client_auth(PcTlsCfg *cfg, int32_t required,
                                     const uint8_t *roots_pem, size_t roots_pem_len);
pc_status pc_tls_cfg_add_crl_pem(PcTlsCfg *cfg, const uint8_t *pem, size_t len);
/* TLS 1.2 secure renegotiation (RFC 5746). enabled != 0 accepts the peer's
 * requests and allows pc_tls_renegotiate; 0 (the default) declines them
 * with a warning no_renegotiation alert. Server only: at most `limit`
 * client-initiated renegotiations per `window_secs` seconds (PHP's
 * reneg_limit / reneg_window; limit < 0 lifts it; default 2 per 300 s);
 * on_exceeded 0 closes the connection (pc_tls_feed fails; the default),
 * 1 declines the renegotiation and keeps the session, 2 lets it proceed
 * and only sets pc_tls_renegotiation_limit_exceeded (PHP's
 * reneg_limit_callback hook). Renegotiation additionally requires Extended
 * Master Secret and the same peer certificate. Inert on TLS 1.3 / DTLS.
 * PC_UNSUPPORTED for an unknown on_exceeded. */
pc_status pc_tls_cfg_set_renegotiation(PcTlsCfg *cfg, int32_t enabled, int32_t limit,
                                       uint32_t window_secs, int32_t on_exceeded);

/* DTLS server only: cookie-exchange secret. `secret_len` MUST be 32; any
 * other length is rejected with PC_UNSUPPORTED. The explicit-length form
 * replaces an earlier null-terminator-less 32-byte fixed signature so the
 * size mismatch is visible at the C ABI rather than silently reading past
 * the end of a short caller buffer. */
pc_status pc_dtls_cfg_set_cookie_secret(PcTlsCfg *cfg,
                                        const uint8_t *secret, size_t secret_len);
/* DTLS server only: disable the cookie round-trip (HelloVerifyRequest / HRR
 * cookie). Recommended only for tests — without it a single spoofed
 * ClientHello draws the full multi-KB server flight (15-30x reflection). */
pc_status pc_dtls_cfg_set_no_cookie(PcTlsCfg *cfg);
/* DTLS server only: the transport address the datagrams arrive from, bound
 * into every cookie so the exchange proves return-routability. `addr` is
 * 4 bytes (IPv4) or 16 bytes (IPv6, IPv4-mapped accepted); any other length
 * is PC_UNSUPPORTED. `port` is host byte order. Stored canonically
 * (v4-mapped IPv6 || port_be). A connection is single-peer: set the address
 * (from recvfrom) immediately before each pc_tls_new that must serve it.
 * Required whenever the cookie exchange is on (the default). */
pc_status pc_dtls_cfg_set_peer_addr(PcTlsCfg *cfg,
                                    const uint8_t *addr, size_t addr_len,
                                    uint16_t port);
/* DTLS, either role: negotiate RFC 9146 connection IDs, receiving under
 * exactly the `cid_len` bytes at `cid` (0 bytes: this side sends with the
 * peer's CID but asks for none; `cid` may then be NULL; more than 20 bytes
 * is PC_UNSUPPORTED) — or under a random `len`-byte one (1..=20) drawn per
 * connection, the recommended form: unguessable, and one length for every
 * connection so a server can route any datagram by
 * pc_dtls_peek_connection_id. Whether CIDs were negotiated is read back
 * with pc_dtls_local_connection_id / pc_dtls_peer_connection_id. */
pc_status pc_dtls_cfg_set_connection_id(PcTlsCfg *cfg,
                                        const uint8_t *cid, size_t cid_len);
pc_status pc_dtls_cfg_set_connection_id_len(PcTlsCfg *cfg, size_t len);
/* PC_OK, or PC_BAD_CONFIG when a cookie-requiring DTLS server cfg lacks its
 * cookie secret or peer address (pc_tls_new returns NULL for the same). */
pc_status pc_tls_cfg_validate(const PcTlsCfg *cfg);

PcTls *pc_tls_new(const PcTlsCfg *cfg);
void pc_tls_free(PcTls *tls);

/* Feed wire bytes from the peer into the engine. If `consumed` is non-NULL,
 * the count of bytes accepted into the engine's input buffer is written
 * before this call returns — including on the error path (today the engines
 * buffer eagerly, so on error `*consumed == in_len`). Callers MUST consult
 * `*consumed` after a non-`Ok` return so they neither re-feed already-
 * buffered bytes nor lose the still-unbuffered tail.
 * A fatal alert from the peer returns PC_TLS_ALERT (PC_CLOSED for a
 * close_notify the engine surfaces as an error); other engine failures are
 * PC_INTERNAL. A close_notify processed normally returns PC_OK and is then
 * visible through pc_tls_recv / pc_tls_received_close_notify. */
pc_status pc_tls_feed(PcTls *tls, const uint8_t *wire_in, size_t in_len, size_t *consumed);
/* pc_tls_pop / pc_tls_recv: a PC_BUFFER_TOO_SMALL return (including the
 * size-query call with *out_len == 0) is non-destructive — the pending
 * chunk is retained and re-served by the next call, with *out_len set to
 * the required length. */
pc_status pc_tls_pop(PcTls *tls, uint8_t *wire_out, size_t *out_len);
/* PC_WANT_HANDSHAKE before the handshake completes; PC_CLOSED once the
 * peer's close_notify has been received or pc_tls_close was called on this
 * handle (TLS and DTLS alike) — nothing is queued in either case, and
 * PC_INTERNAL is reserved for genuine engine faults. */
pc_status pc_tls_send(PcTls *tls, const uint8_t *app_in, size_t in_len);
/* PC_CLOSED (with *out_len == 0) once no plaintext is pending AND the
 * peer's close_notify has been processed — the TLS-level EOF. Plaintext
 * received before the close_notify is always delivered first. DTLS
 * reports PC_CLOSED the same way once the peer's close_notify (a protected
 * record) has been authenticated; a datagram transport has no EOF and the
 * alert can be lost, so its absence proves nothing there. */
pc_status pc_tls_recv(PcTls *tls, uint8_t *app_out, size_t *out_len);
/* PC_OK complete, PC_WANT_WRITE / PC_WANT_READ to keep pumping, PC_TLS_ALERT
 * / PC_CLOSED / PC_INTERNAL on engine failure (see pc_tls_feed). */
pc_status pc_tls_handshake(PcTls *tls);
/* Queues a close_notify and marks the handle closed: every later
 * pc_tls_send returns PC_CLOSED. Drain the alert with pc_tls_pop; plaintext
 * the peer sent before its own close_notify stays readable through
 * pc_tls_recv. Idempotent.
 * DTLS sends the close_notify too, as one protected record — so only once
 * the handshake has completed: before that nothing is queued (a plaintext
 * alert would be spoofable) and the handle is just marked closed. A DTLS 1.3
 * client holds the alert back while pc_dtls_handshake_flight_pending reports
 * 1 (see there). The alert is a single datagram and is not retransmitted. */
pc_status pc_tls_close(PcTls *tls);
/* Aborts with a fatal alert of code `alert` (48 unknown_ca, 42
 * bad_certificate, 45 certificate_expired, ...) — e.g. after the caller's
 * own check of pc_tls_peer_certificate failed — and marks the handle closed
 * like pc_tls_close. The alert is queued: drain it with pc_tls_pop and send
 * it before closing the socket, so the peer sees the alert rather than an
 * unexpected EOF. Later pc_tls_feed / pc_tls_handshake fail and pc_tls_send
 * returns PC_CLOSED. Idempotent. PC_UNSUPPORTED on DTLS. */
pc_status pc_tls_abort(PcTls *tls, uint8_t alert);
/* 1 once the peer's close_notify has been processed, 0 otherwise, -1 on a
 * NULL handle. A transport EOF with 0 here is a truncated stream. DTLS
 * reports the peer's authenticated close_notify the same way; since
 * datagrams can be lost (and there is no transport EOF), 0 on DTLS does not
 * mean the peer is still there. */
int pc_tls_received_close_notify(const PcTls *tls);
/* TLS 1.2 renegotiation: a client sends a new ClientHello, a server a
 * HelloRequest; keep pumping pc_tls_pop / pc_tls_feed (pc_tls_send data is
 * held back until it completes). PC_UNSUPPORTED unless enabled with
 * pc_tls_cfg_set_renegotiation on an established TLS 1.2 session with
 * Extended Master Secret; PC_CLOSED after pc_tls_close. */
pc_status pc_tls_renegotiate(PcTls *tls);
/* Completed TLS 1.2 renegotiations, -1 on a NULL handle. */
int pc_tls_renegotiation_count(const PcTls *tls);
/* Server: 1 once the client exceeded the renegotiation limit (sticky), 0
 * otherwise, -1 on a NULL handle. */
int pc_tls_renegotiation_limit_exceeded(const PcTls *tls);

int pc_tls_is_handshake_complete(const PcTls *tls);
pc_status pc_tls_negotiated_version(const PcTls *tls, uint16_t *out);
pc_status pc_tls_negotiated_cipher_suite(const PcTls *tls, uint16_t *out);
/* The IANA SignatureScheme code point the peer's handshake signature was
 * verified under (0x0807 ed25519, 0x0403 ecdsa_secp256r1_sha256, ...): the
 * server's CertificateVerify / ServerKeyExchange on a client, the client's
 * CertificateVerify on a server with client authentication. 0 before it was
 * verified, on a resumed session, or without client authentication. */
pc_status pc_tls_peer_signature_scheme(const PcTls *tls, uint16_t *out);
pc_status pc_tls_negotiated_cipher_suite_name(const PcTls *tls,
                                              uint8_t *out, size_t *out_len);
/* The key-exchange group the handshake used (a pc_tls_group codepoint, or
 * 0 before the ServerHello and on a resumed TLS 1.2 session). */
pc_status pc_tls_negotiated_group(const PcTls *tls, uint16_t *out);
pc_status pc_tls_negotiated_group_name(const PcTls *tls, uint8_t *out, size_t *out_len);
pc_status pc_tls_alpn_selected(const PcTls *tls, uint8_t *out, size_t *out_len);
/* Server: the host name the client sent in its SNI extension; *out_len = 0
 * with PC_OK when there is none (or on a client). The client is not
 * authenticated and can send any bytes, so only a name made of letters,
 * digits, '-' and '_' in non-empty dot-separated labels is returned. Anything
 * else (NUL, CR/LF, '/', "..", an IPv6 literal, non-ASCII) is PC_BAD_ENCODING
 * with *out_len = 0. The result is a claim: look it up in the list of names
 * you serve. */
pc_status pc_tls_peer_server_name(const PcTls *tls, uint8_t *out, size_t *out_len);
/* The peer's leaf certificate (DER), or PC_BAD_ENCODING when there is none.
 * Depending on the protocol version it is available as soon as the message
 * arrives, BEFORE it has been verified or the peer has proved it holds the
 * key, and stays available after a handshake that failed on it. Do not act on
 * it (pinning, authorization) until pc_tls_is_handshake_complete returns 1. */
pc_status pc_tls_peer_certificate(const PcTls *tls, uint8_t *out, size_t *out_len);

/* DTLS-only: timeout machinery. All three functions use one monotonic clock of
 * the caller's that starts at 0 with the connection: pc_dtls_next_timeout
 * reports the time at which to call pc_dtls_on_timeout, not how long to wait,
 * and *has_timeout == 0 when neither a retransmission nor the deadline of an
 * unfinished handshake is scheduled. */
pc_status pc_dtls_next_timeout(const PcTls *tls,
                               uint64_t *seconds_out, uint32_t *nanos_out,
                               int32_t *has_timeout);
pc_status pc_dtls_on_timeout(PcTls *tls, uint64_t now_seconds, uint32_t now_nanos);
/* Advances the engine's clock (the one pc_dtls_next_timeout / on_timeout
 * use). Call it before pc_tls_feed: a flight queued while a datagram is
 * processed arms its retransmission timer relative to the last time the
 * engine was told. Older times are ignored.
 * A server's address-validation cookies do not age on this clock but on the
 * system clock. Only where there is no system clock (wasm32-unknown-unknown)
 * are they stamped and validated with it as well: there it must not start at
 * 0 with the connection but be an absolute, advancing clock shared by all of
 * a listener's connections, or a captured cookie stays valid until the cookie
 * secret is replaced. */
pc_status pc_dtls_set_now(PcTls *tls, uint64_t now_seconds, uint32_t now_nanos);
/* *pending = 1 while the handshake is not known to be over on BOTH sides
 * (a DTLS 1.3 client's Finished is unacknowledged, a server's client has not
 * been seen to move on, a flight or KeyUpdate is in the air), 0 otherwise.
 * While it is 1 the connection must still be driven for the peer's handshake
 * to complete; pc_tls_close on a DTLS 1.3 client holds its close_notify back
 * until it turns 0 (keep feeding / timing / popping until then). */
pc_status pc_dtls_handshake_flight_pending(const PcTls *tls, int32_t *pending);

/* DTLS connection IDs (RFC 9146; RFC 9147 §9 on DTLS 1.3), once negotiated:
 * the CID the peer puts in its records to us (`local`; what a server routes
 * incoming datagrams by) and the one we put in ours (`peer`). Both write the
 * bytes like pc_tls_alpn_selected; *out_len = 0 with PC_OK is a negotiated
 * zero-length CID (that direction carries none), PC_UNSUPPORTED means CIDs
 * were not negotiated (or not yet, or TLS). */
pc_status pc_dtls_local_connection_id(const PcTls *tls, uint8_t *out, size_t *out_len);
pc_status pc_dtls_peer_connection_id(const PcTls *tls, uint8_t *out, size_t *out_len);
/* *allowed = 1 when the datagram most recently fed carried a connection ID,
 * authenticated, and was newer than every record before it — the RFC 9146
 * §6 record-layer conditions for moving the peer's address to that
 * datagram's source (a reordered or replayed datagram must not move it).
 * The engine never sees addresses: compare the source with the address you
 * send to, and when they differ and this is 1 you may adopt it — but do not
 * send more to the new address than you received from it before it has
 * answered (a reachability test, RFC 9147 §9): a spoofed source must not
 * turn this endpoint into a reflector. PC_UNSUPPORTED on TLS. */
pc_status pc_dtls_datagram_allows_peer_address_update(const PcTls *tls, int32_t *allowed);
/* Stateless: the connection ID at the front of `datagram`, for a server to
 * find the connection it belongs to before any key is touched. `cid_len` is
 * the length this server issues (the record does not carry it). *out_len =
 * 0 with PC_OK when the first record carries no CID (a plaintext handshake
 * record, a CID-less protected record) or the datagram is too short. */
pc_status pc_dtls_peek_connection_id(const uint8_t *datagram, size_t datagram_len,
                                     size_t cid_len, uint8_t *out, size_t *out_len);
/* DTLS 1.3 only (PC_UNSUPPORTED otherwise): ask the peer for `num` fresh
 * CIDs to send with (RequestConnectionId, ahead of a path change; one
 * request at a time), count the spares it issued, and switch the CID this
 * side sends with to the next spare (a new CID for a new path). */
pc_status pc_dtls_request_connection_ids(PcTls *tls, uint8_t num);
pc_status pc_dtls_spare_connection_ids(const PcTls *tls, size_t *count);
pc_status pc_dtls_use_spare_connection_id(PcTls *tls);

/* ============================================================================
 * QUIC v1 (RFC 9000 / 9001 / 9002 / 9221) — memory-BIO style. The underlying
 * engine is sans-I/O; the host wires it to a `UdpSocket`.
 *
 * Usage pattern:
 *   1. PcQuicCfg *cfg = pc_quic_cfg_new(role);
 *      configure (roots, cert, server_name, ALPN, transport params, ...);
 *   2. PcQuic *q = pc_quic_new(cfg);
 *      pc_quic_set_peer_addr(q, peer_ipv6_16, 16, peer_port);  // server: from recvfrom
 *                                                 // (mandatory with Retry)
 *   3. loop:
 *        pc_quic_handshake(q);
 *        // drain outbound:
 *        while (pc_quic_pop_datagram(q, buf, &n), n > 0) sendto(peer, buf, n);
 *        // recv:  recvfrom(...);  pc_quic_feed_datagram(q, buf, n);
 *        // tick:  pc_quic_on_timeout(q, secs, nanos);
 *   4. pc_quic_open_bidi(q, &id);
 *      pc_quic_stream_write(q, id, data, len, &written);
 *      pc_quic_stream_finish(q, id);
 *      pc_quic_stream_read(q, id, app, &m, &fin);
 *   5. pc_quic_free(q); pc_quic_cfg_free(cfg);
 *
 * QUIC v1 (RFC 9000) and v2 (RFC 9369) are supported, with RFC 9368
 * compatible version negotiation. By default v1 is used on the wire and v2
 * is offered for a compatible upgrade; pc_quic_cfg_set_versions overrides
 * the set and order, and pc_quic_version reports the negotiated version.
 * ========================================================================== */

/* QUIC wire versions (long-header Version field). */
#define PC_QUIC_V1 0x00000001
#define PC_QUIC_V2 ((int32_t)0x6b3343cf)

PcQuicCfg *pc_quic_cfg_new(int32_t role);     /* PC_TLS_CLIENT | PC_TLS_SERVER */
void       pc_quic_cfg_free(PcQuicCfg *cfg);

pc_status pc_quic_cfg_add_root_pem(PcQuicCfg *cfg, const uint8_t *pem, size_t len);
pc_status pc_quic_cfg_set_server_name(PcQuicCfg *cfg, const char *sni);
/* Exactly as pc_tls_cfg_set_certificate (the two share one key loader):
 * the key may be PKCS#1 RSA, SEC1 EC, or PKCS#8 (RSA, EC, Ed25519, Ed448),
 * and a key that is not the leaf's returns PC_KEY_MISMATCH. */
pc_status pc_quic_cfg_set_certificate(PcQuicCfg *cfg,
                                      const uint8_t *chain_pem, size_t chain_len,
                                      const uint8_t *key_pem,  size_t key_len);
pc_status pc_quic_cfg_set_alpn(PcQuicCfg *cfg, const char *const *protocols, size_t n);
pc_status pc_quic_cfg_set_verify_certificates(PcQuicCfg *cfg, int32_t verify);

/* Transport parameters are QUIC varints: a value above 2^62 - 1 is refused
 * with PC_UNSUPPORTED (the stream-count limit is capped at 2^60, RFC 9000
 * §18.2) rather than clamped when the parameters are encoded. */
pc_status pc_quic_cfg_set_max_idle_timeout_ms(PcQuicCfg *cfg, uint64_t ms);
pc_status pc_quic_cfg_set_initial_max_data(PcQuicCfg *cfg, uint64_t bytes);
pc_status pc_quic_cfg_set_initial_max_streams_bidi(PcQuicCfg *cfg, uint64_t streams);
pc_status pc_quic_cfg_set_max_datagram_frame_size(PcQuicCfg *cfg, uint64_t bytes);
/* Server only: validate the client's address with a Retry packet (RFC 9000
 * §8.1.2) before doing any work for it. The token is bound to that address, so
 * pc_quic_set_peer_addr is MANDATORY on every connection, before its first
 * datagram: pc_quic_feed_datagram returns PC_BAD_CONFIG without it. */
pc_status pc_quic_cfg_set_require_retry(PcQuicCfg *cfg, int32_t require);
/* QUIC versions in preference order (RFC 9368/9369); each PC_QUIC_V1 or
 * PC_QUIC_V2, the first the client's first-flight version. Empty/unknown/
 * duplicate -> PC_UNSUPPORTED. Default {PC_QUIC_V1, PC_QUIC_V2}. */
pc_status pc_quic_cfg_set_versions(PcQuicCfg *cfg, const int32_t *versions, size_t n);

PcQuic *pc_quic_new(const PcQuicCfg *cfg);
void    pc_quic_free(PcQuic *q);

/* Forged or malformed datagrams are dropped with PC_OK. PC_BAD_CONFIG: Retry
 * is required but pc_quic_set_peer_addr was not called; the datagram was not
 * processed and can be fed again once it was. Any other error means the
 * connection ended. */
pc_status pc_quic_feed_datagram(PcQuic *q, const uint8_t *dg, size_t len);
/* pc_quic_pop_datagram / pc_quic_recv_datagram: a PC_BUFFER_TOO_SMALL return
 * (including the size-query call with *out_len == 0) is non-destructive —
 * the pending datagram/payload is retained and re-served by the next call,
 * with *out_len set to the required length. */
pc_status pc_quic_pop_datagram(PcQuic *q, uint8_t *out, size_t *out_len);
pc_status pc_quic_handshake(PcQuic *q);
pc_status pc_quic_is_handshake_complete(const PcQuic *q, int32_t *out);

/* Timers. pc_quic_next_timeout reports WHEN the next timer fires, not how long
 * to wait: *seconds_out / *nanos_out is the time since pc_quic_new, on a
 * monotonic clock. *has_timeout == 0 (and both 0) when no timer is armed.
 * Record a monotonic time T0 right after pc_quic_new, wait until T0 + the
 * deadline (at once if it has passed), then call pc_quic_on_timeout with the
 * time elapsed since T0 (seconds, plus nanoseconds below 10^9). Ask again after
 * every feed, pop and on_timeout: the deadline moves. */
pc_status pc_quic_next_timeout(const PcQuic *q,
                               uint64_t *seconds_out, uint32_t *nanos_out,
                               int32_t  *has_timeout);
pc_status pc_quic_on_timeout(PcQuic *q,
                             uint64_t since_start_secs, uint32_t since_start_nanos);

/* Every send-side call below — open_bidi / open_uni, stream_write,
 * stream_finish, stream_send_capacity, stream_reset, stream_stop_sending,
 * send_datagram, initiate_key_update — returns PC_CLOSED once the
 * connection is closing (pc_quic_close was called), draining (the peer
 * closed) or closed (idle timeout / stateless reset / lingering period
 * over). Nothing is queued then; PC_INTERNAL is reserved for genuine
 * engine faults (unknown stream id, finished/reset send side, ...). */
pc_status pc_quic_open_bidi(PcQuic *q, uint64_t *id_out);
pc_status pc_quic_open_uni(PcQuic *q, uint64_t *id_out);
pc_status pc_quic_stream_write(PcQuic *q, uint64_t id,
                               const uint8_t *data, size_t len,
                               size_t *written_out);
pc_status pc_quic_stream_finish(PcQuic *q, uint64_t id);
/* Bytes pc_quic_stream_write would accept right now (0 = flow-control
 * blocked; poll again after a pop/feed cycle surfaces fresh credit). */
pc_status pc_quic_stream_send_capacity(const PcQuic *q, uint64_t id, size_t *out);
/* *out_len is capacity in, bytes copied out; *fin_seen becomes 1 once every
 * byte through FIN has been delivered. At most 1 MiB is delivered per call:
 * a larger capacity is clamped to that ceiling (a short read; call again).
 * On any non-OK status *fin_seen == 0 and *out_len == 0. An unknown stream
 * id is PC_INTERNAL. */
pc_status pc_quic_stream_read(PcQuic *q, uint64_t id,
                              uint8_t *out, size_t *out_len,
                              int32_t *fin_seen);
pc_status pc_quic_stream_reset(PcQuic *q, uint64_t id, uint64_t app_error);
pc_status pc_quic_stream_stop_sending(PcQuic *q, uint64_t id, uint64_t app_error);

pc_status pc_quic_send_datagram(PcQuic *q, const uint8_t *data, size_t len);
pc_status pc_quic_recv_datagram(PcQuic *q, uint8_t *out, size_t *out_len);

pc_status pc_quic_initiate_key_update(PcQuic *q);

/* Connection close (RFC 9000 §10.2 immediate close).
 *
 * pc_quic_close queues an application CONNECTION_CLOSE; drain it with
 * pc_quic_pop_datagram, then keep driving pc_quic_on_timeout until
 * pc_quic_is_closed reports 1 (the connection lingers 3xPTO to repeat the
 * close). Idempotent. `reason` may be NULL when reason_len == 0.
 *
 * pc_quic_close_info reports why the connection ended, for a close from
 * either side: *initiator_out is 0 local / 1 peer / 2 idle timeout /
 * 3 stateless reset, *is_app_out is 1 for an application close (frame
 * 0x1d) and 0 for a transport close (0x1c). It returns PC_WANT_READ while
 * the connection is still live, and PC_BUFFER_TOO_SMALL (non-destructively,
 * with *reason_len set to the required length) if the reason does not fit.
 * When the peer closed, `reason` is its text, unfiltered: it can hold NUL,
 * newlines, terminal escapes or markup. It is not NUL-terminated. Escape it
 * before logging or displaying it. */
pc_status pc_quic_close(PcQuic *q, uint64_t error_code,
                        const uint8_t *reason, size_t reason_len);
pc_status pc_quic_is_closed(const PcQuic *q, int32_t *out);
pc_status pc_quic_close_info(const PcQuic *q,
                             uint64_t *code_out, int32_t *initiator_out,
                             int32_t *is_app_out,
                             uint8_t *reason, size_t *reason_len);

/* The peer's UDP address, `port` in host byte order. Mandatory before the
 * first pc_quic_feed_datagram on a server with pc_quic_cfg_set_require_retry.
 * `ipv6_bytes_len` MUST be 16 (an IPv6 representation; IPv4-mapped
 * `::ffff:a.b.c.d` is fine). Any other length is rejected with
 * PC_UNSUPPORTED. The explicit-length form replaces the earlier 16-byte
 * fixed signature for the same reason as pc_dtls_cfg_set_cookie_secret. */
pc_status pc_quic_set_peer_addr(PcQuic *q,
                                const uint8_t *ipv6_bytes, size_t ipv6_bytes_len,
                                uint16_t port);

/* Negotiated ALPN protocol id (e.g. "h3"), written to `out`. While the
 * handshake has not selected one yet, `*out_len` is set to 0 and PC_OK is
 * returned. The peer leaf certificate is the DER as presented in the TLS
 * 1.3 handshake, or PC_BAD_ENCODING when the peer has sent none. It is
 * available as soon as the message arrives, BEFORE it has been verified or
 * the peer has proved it holds the key, and stays available after a handshake
 * that failed on it. Do not act on it (pinning, authorization) until
 * pc_quic_is_handshake_complete reports 1. Both follow the usual
 * out-buffer convention: `*out_len` is capacity in, length out
 * (PC_BUFFER_TOO_SMALL when the capacity is insufficient). */
pc_status pc_quic_negotiated_alpn(const PcQuic *q, uint8_t *out, size_t *out_len);
pc_status pc_quic_peer_certificate(const PcQuic *q, uint8_t *out, size_t *out_len);
/* The QUIC version in use (PC_QUIC_V1 / PC_QUIC_V2): the negotiated version
 * once the handshake settles (RFC 9368), else the first-flight version. */
pc_status pc_quic_version(const PcQuic *q, int32_t *out);

#ifdef __cplusplus
}
#endif

#endif /* PURECRYPTO_H */
