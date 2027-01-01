# purecrypto

[![CI](https://github.com/KarpelesLab/purecrypto/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/purecrypto/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/purecrypto.svg)](https://crates.io/crates/purecrypto)
[![docs.rs](https://img.shields.io/docsrs/purecrypto)](https://docs.rs/purecrypto)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A cryptography toolkit written **entirely in Rust**, with no foreign code.
It is built from the ground up, from constant-time primitives through
hashing, ciphers, bignum arithmetic, the classical and post-quantum
asymmetric stacks, ASN.1, X.509, TLS, DTLS and QUIC, and it is usable three
ways:

- as a **Rust library** (`no_std` core, every layer feature-gated),
- as a **C library** (`cdylib` / `staticlib` with a C ABI, also compiled to
  WebAssembly), and
- as a **command-line tool** (`purecrypto`: hashing, key generation
  including post-quantum, CSRs, a small CA, TLS / DTLS / QUIC test clients
  and servers).

It has OpenSSL-like breadth, but unlike a monolithic binary dependency an
application compiles in only the parts it needs.

## Quick start

Rust:

```rust
use purecrypto::hash::{Digest, Sha256};
use purecrypto::mldsa::MlDsa65PrivateKey;
use purecrypto::mlkem::MlKem768DecapsKey;
use purecrypto::rng::OsRng;

let digest = Sha256::digest(b"abc");

let (sk, pk) = MlDsa65PrivateKey::generate(&mut OsRng);
let sig = sk.sign(&mut OsRng, b"hello", b"").unwrap();
assert!(pk.verify(&sig, b"hello", b""));

let (dk, ek) = MlKem768DecapsKey::generate(&mut OsRng);
let (ct, ss_a) = ek.encapsulate(&mut OsRng);
assert_eq!(dk.decapsulate(&ct), ss_a);
```

A TLS client that verifies against the embedded root store:

```rust,no_run
use purecrypto::rng::OsRng;
use purecrypto::tls::{Config, Connection, RootCertStore};
use std::sync::Arc;

let cfg = Config::builder()
    .tls_only()
    .rng(Arc::new(OsRng))                 // no default: the entropy source is explicit
    .roots(RootCertStore::with_embedded_roots())
    .server_name("example.com")
    .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
    .build();
let mut conn = Connection::client(&cfg).unwrap();
// Write bytes from conn.pop() to the transport and pass incoming bytes to conn.feed().
```

For a complete blocking TCP client, see [`examples/tls_get.rs`](examples/tls_get.rs).
The `tokio` and `mio` features provide adapters for their respective runtimes.

Command line:

```sh
cargo install purecrypto
purecrypto hash sha256 file.txt
purecrypto genpkey -algorithm ML-DSA-65 -out mldsa.pem
purecrypto s_client -connect example.com:443 -alpn h2
```

C:

```sh
cargo rustc --lib --release --features ffi --crate-type staticlib
cc app.c -I include target/release/libpurecrypto.a -lpthread -ldl -lm -o app
```

## Documentation

- **[Command-line reference](docs/cli.md)**: every subcommand, with a
  cookbook (CA setup, mTLS, PQC keys, password-based encryption).
- **[Signature registry and policy](docs/signature-registry.md)**: which
  signature algorithms X.509 and TLS verifiers accept, and how to change it.
- **[Recommended usage](docs/recommended-usage.md)**: the opinionated safe
  path, blessed defaults versus compatibility-only versus hazmat. As of
  December 2026 it treats 256-bit elliptic curves (P-256, secp256k1,
  Ed25519, X25519 outside a hybrid) as compatibility-only, after that
  year's sharp drop in quantum resource estimates: new keys should be
  ML-DSA (alone, or as an RFC 10073 composite with P-384) / ML-KEM
  hybrids, or P-384 / Ed448 where a classical key is unavoidable. CA keys in particular must not be P-256: Chrome refuses
  publicly trusted chains through a P-256 CA from 15 March 2027.
- **[Validation and assurance matrix](docs/validation.md)**: per module,
  test vectors, interop targets, fuzzing, negative-input coverage,
  constant-time posture, known limitations.
- **[Threat model](docs/threat-model.md)**: what is and is not defended
  against.
- **[Benchmarks](docs/benchmarks.md)**: per-algorithm numbers and the
  constant-time trade-offs behind them.
- **[Security policy](SECURITY.md)**: how to report a vulnerability, and the
  audit status.
- **[Demo site](https://karpeleslab.github.io/purecrypto/)**: the real
  library running in the browser through the C ABI compiled to WebAssembly
  (source in [`web/`](web/)).
- **[API reference](https://docs.rs/purecrypto)** on docs.rs.

## Design principles

- **No foreign code.** No C, no assembly borrowed from other libraries, no
  third-party crypto crates. Everything is implemented here, in Rust. The
  only dependencies are two sibling pure-Rust `no_std` crates under the
  same maintainership, `compcol` (the zlib, brotli and zstd codecs for RFC
  8879 certificate compression) and `cacrt` (the embedded root bundle), plus the optional
  `tokio` / `mio` I/O adapters.
- **Constant time by default.** Secret-dependent values flow through the
  [`ct`](src/ct) layer (branchless equality, selection, ordering). Where an
  algorithm is intrinsically variable-time (RSA key generation, the
  extended-Euclid inverse), it is used only on one-time or key-generation
  paths and documented as such.
- **`no_std` core.** The crate is `#![no_std]`; `alloc` and `std` are
  opt-in features (`std` is the default and implies `alloc`). Most
  primitives, and the fixed-curve half of `ec`, need no allocator at all.
  The x86_64 hardware backends (SHA-NI, AES-NI, PCLMULQDQ, AVX2/AVX-512)
  are detected with `CPUID` and work without `std`. A `no_std` aarch64
  build cannot ask the OS, so it uses the SHA-1/SHA-2 instructions when
  the target enables them at compile time (`-C target-feature=+sha2,+sha3`);
  its other crypto-extension kernels still need `std`.
- **Validated.** Where a standard publishes test vectors they run in CI
  (RFC 8439, RFC 8032, RFC 8448, FIPS 203/204/205 ACVP, BIP340, and more),
  the **entire** [Wycheproof](https://github.com/C2SP/wycheproof) corpus
  (all 343 files, 145 000+ cases) runs through the public API, and the
  X.509, TLS and PQC stacks are cross-checked against OpenSSL 3.5.
  See [docs/validation.md](docs/validation.md).

## What is inside

Single crate, one Cargo feature per module. Details, test-vector sources and
known limitations for each row live in [docs/validation.md](docs/validation.md).

| Feature | What it provides |
| --- | --- |
| `ct` (always on) | Branchless equality, selection, ordering, and `Choice` |
| `hex` (always on) | Lowercase and uppercase hexadecimal, strict decoding into caller buffers, owned conversions with `alloc` |
| `zeroize` (always on) | `Zeroize` / `ZeroizeOnDrop` traits and the `Zeroizing<T>` guard: volatile-store secret wiping, a drop-in for the `zeroize` crate |
| `hash` | SHA-2, SHA-3 / Keccak, SHAKE, cSHAKE, KMAC, TupleHash, ParallelHash, TurboSHAKE, KangarooTwelve, BLAKE2b/2s/2X, BLAKE3, SM3, Whirlpool, Streebog, MD2/4/5, SHA-1, RIPEMD-160; HMAC and the `Mac` trait |
| `legacy-hashes` | The rest of PHP `hash()`'s digests: RIPEMD-128/256/320, Tiger (3/4 passes, 128/160/192-bit), Snefru-256, GOST R 34.11-94 (test and CryptoPro S-boxes), HAVAL (128–256-bit × 3/4/5 passes); byte-compatible with PHP 8, interop only (opt-in) |
| `cipher` | AES (constant-time, table-free), SM4, Camellia, ARIA; CBC/CFB/OFB/CTR; AES-GCM (4–16-byte tags), CCM, EAX, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV (incl. OpenSSL's AES-192 variant), AES-SIV, AEGIS-128L/256, AES-CBC-HMAC-SHA2; ChaCha20 (IETF, original 64-bit-nonce, OpenSSL counter carry), XChaCha20, Salsa20/XSalsa20/HSalsa20 and NaCl secretbox (XSalsa20-Poly1305); XTS (IEEE 1619, and GB/T 17964 for SM4-XTS); AES-KW/KWP (custom IV / AIV prefix, inverse-cipher `-INV` variants); DES/3DES for legacy interop |
| `legacy-ciphers` | SEED (table-free), TEA/XTEA/XXTEA, IDEA (branch-free), Blowfish, CAST5, RC2 (with effective key bits; also the PKCS#12 RC2 PBEs), CFB-64/OFB-64 modes, MORUS-640/1280, AEGIS-128 and the v1.2 Ascon-128/128a/80pq AEADs (with `ascon`): interop and test-vector coverage only (opt-in) |
| `mac` | AES-CMAC, GMAC, UMAC-64/128, SipHash-c-d / SipHashX |
| `vmac` | VMAC-64/128 (draft-krovetz-vmac-01) (opt-in) |
| `kdf` | HKDF, PBKDF2, scrypt, Argon2id/2d/2i, SP 800-108 KBKDF, PBES2 |
| `rng` | `RngCore`/`CryptoRng`, HMAC-DRBG, `OsRng` (Unix, Linux `getrandom(2)`, Windows, Apple, WASI, browser wasm) |
| `bignum` | Const-generic `Uint` and runtime `BoxedUint`, Montgomery arithmetic, constant-time modexp |
| `rsa` | Key generation (512 to 65536 bits), PKCS#1 v1.5, OAEP, PSS, RSA-KEM (ISO/IEC 18033-2, RFC 9690; KDF1/KDF2/KDF3), blinded CRT with fault check, PKCS#1 DER/PEM; opt-in `*_insecure` loaders for legacy keys down to 256 bits (default floor 1024) |
| `dh` | Finite-field DH over RFC 3526 groups 14 to 18, RFC 7919 `ffdhe2048`–`ffdhe8192` (also negotiable in TLS 1.3 / DTLS 1.3), plus RFC 4419 group exchange |
| `dsa` | FIPS 186-4 DSA (2048/224, 2048/256, 3072/256) with RFC 6979 nonces, for legacy interop (opt-in) |
| `bls` | BLS12-381 pairing, RFC 9380 hash-to-curve, BLS signatures (Basic, message augmentation, proof of possession, aggregation) (opt-in) |
| `bn254` | BN254 (`alt_bn128`) pairing, EIP-196/197 encodings and the `ecPairing` check, RFC 9380 SVDW hash-to-curve, BLS signatures (`min_pk` / `min_sig`, all three draft schemes, aggregation; non-standard documented ciphersuite IDs); gnark-crypto-compatible; ~100-bit security, for interop (opt-in, allocator-free) |
| `bls12-377` | BLS12-377 pairing (G1, G2, GT, multi-pairing), gnark-crypto-compatible hash-to-curve and encodings plus arkworks encodings, BLS signatures (`min_pk` / `min_sig`, all three draft schemes, aggregation; non-standard documented ciphersuite IDs); allocator-free (opt-in) |
| `fpe` | NIST SP 800-38G FF1 format-preserving encryption over AES, any radix up to 65536 (opt-in) |
| `chunked` | C2SP chunked encryption (Cobblestone-128/256): streaming, seekable, key-committing AES-GCM (opt-in) |
| `jose` | JWK / JWK Sets, JWS and JWE (RFC 7515-7518, 8037) with a strict self-contained JSON parser |
| `ec` | ECDSA/ECDH on P-224, P-256, P-384, P-521, secp256k1, Brainpool (224–512); X25519, X448, Ed25519, Ed448; SM2 signature and encryption (P-256 and secp256k1 ECDSA — with Bitcoin/Ethereum key recovery — need no `alloc`); with `legacy-ec`: P-192, secp160/192/224 (k1/r1/r2) and ECDSA/ECDH on every OpenSSL binary curve (SEC 2 sect113r1–sect571r1, X9.62 c2pnb/c2tnb, WTLS 1/3/4/5/10/11) |
| `*-table` | Precomputed lookup tables, on by default, trade flash for speed. `ed25519-table` (~115 KB), `ed448-table` (~98 KB), `p256-table` (~52 KB), `secp256k1-table` (~61 KB), `zkp-h-table` (~61 KB when used), `streebog-table` and `whirlpool-table` (16 KB each). Disabling a table preserves the outputs and constant-time guarantees. Ed25519, Ed448 and P-256 verification also benefit from their tables. |
| `legacy-ec` | Curves below the 112-bit level or deprecated by SP 800-186: secp160k1/r1/r2, secp192k1, P-192, secp224k1 and the 40 binary-field curves of OpenSSL (`ec::binary`: ECDSA, ECDH, SEC 1 / PKCS#8 / SPKI, X.509); interop with old certificates only (opt-in) |
| `ec-custom` | ECDSA/ECDH on curves built from explicit parameters (`ec::BoxedCurve::from_params`, prime field up to 576 bits, any cofactor), and SEC1/PKCS#8 keys with explicit `specifiedCurve` parameters: secp112/128, prime192v2/v3, prime239v1–3, WTLS, Brainpool t1, ... (opt-in) |
| `gost` | GOST R 34.10-2012 signatures (256/512-bit, Streebog; every TC26 / CryptoPro parameter set plus the standard's test curves) and VKO GOST R 34.10-2012 key agreement (RFC 7836), at `ec::gost`; no `alloc` needed (opt-in) |
| `bip340` | BIP340 Schnorr signatures over secp256k1 |
| `zkp-*` | Experimental secp256k1 extensions mirroring `secp256k1-zkp`: sign-to-contract, ECDSA adaptor signatures, Pedersen commitments, Borromean range proofs, asset surjection proofs, half-aggregation, ring-signature whitelisting (`zkp` enables all; no semver guarantee) |
| `ristretto255` | The RFC 9496 prime-order group (stable API) |
| `hazmat-*` | Low-level secp256k1, edwards25519, edwards448 and ML-DSA arithmetic for threshold / FROST work (no semver guarantee) |
| `mlkem` | ML-KEM-512/768/1024 (FIPS 203), no allocator needed |
| `ntru` | NTRU KEM (NIST round-3 finalist): ntruhps2048509/2048677/4096821, ntruhrss701, no allocator needed (opt-in) |
| `frodokem` | FrodoKEM and ephemeral eFrodoKEM, 640/976/1344 × AES/SHAKE (ISO/IEC 18033-2 Amd 2), no allocator needed (opt-in) |
| `ntruprime` | NTRU Prime round 3: Streamlined NTRU Prime sntrup653–1277 (sntrup761 is OpenSSH's) and NTRU LPRime ntrulpr653–1277, no allocator needed (opt-in) |
| `mceliece` | Classic McEliece KEM, all ten round-4 parameter sets (348864 … 8192128f), constant time (opt-in) |
| `bike` | BIKE Level 1/3/5 code-based KEM (spec v5.2, plus the round-4 v5.1 in `bike::v51`; official KATs of both), constant-time, no allocator needed (opt-in) |
| `hqc` | HQC-1/3/5 code-based KEM (specification v5.1, NIST-selected 2025), no allocator needed (opt-in) |
| `mldsa` | ML-DSA-44/65/87 (FIPS 204), hedged and deterministic |
| `mldsa-composite` | Composite ML-DSA (RFC 10073): ML-DSA-44/65/87 paired with ECDSA (P-256/384/521, brainpoolP256r1/P384r1) or Ed25519/Ed448 under one OID, both halves required to verify; keys, signatures, X.509, PKCS#8 and CLI |
| `slhdsa` | SLH-DSA, all 12 parameter sets (FIPS 205) |
| `falcon` | Falcon-512/1024 (FN-DSA, FIPS 206 draft) with a constant-time emulated-float sampler |
| `cross` | CROSS signatures (NIST additional signatures round 2, spec v2.2): all 18 R-SDP / R-SDP(G) sets, KAT-exact (opt-in) |
| `mayo` | MAYO_1/2/3/5 multivariate signatures (NIST additional signatures, Round 3 spec), allocation-free (opt-in) |
| `faest` | FAEST v3 (NIST additional signatures, round 3): VOLE-in-the-head signatures over AES and Even–Mansour Rijndael, all 12 parameter sets (opt-in) |
| `mqom` | MQOM v3 (NIST additional signatures, round 3): MQ-based MPC-in-the-head signatures, all 18 parameter sets (GF(2)/GF(16), L1/L3/L5, `-ct`/`-ot`), KAT-exact (opt-in) |
| `sqisign` | SQIsign (NIST additional signatures, round 3) levels I/III/V, byte-exact with the official KATs. Signatures are malleable (EUF-CMA, **not** SUF-CMA): do not use signature bytes as unique identifiers |
| `uov` | UOV (Unbalanced Oil and Vinegar, NIST additional signatures round 3, spec v3.0): uov-Is/Ip/III/V × classic / pkc / pkc+skc, byte-exact with the official KATs (opt-in) |
| `csidh` | CSIDH-512 / CSIDH-1024 isogeny key exchange with a constant-time group action, matching the authors' reference. **Not standardized; CSIDH-512's quantum security is estimated below NIST level 1** (Peikert; Bonnetain–Schrottenloher) — research / hybrid use only (opt-in) |
| `qruov` | QR-UOV (NIST additional signatures, round 3, spec v3.0): quotient-ring UOV over GF(7)/GF(31)/GF(127), all 15 parameter sets with the AES and SHAKE PRGs, KAT-exact (opt-in) |
| `snova` | SNOVA multivariate signatures (NIST additional signatures, round 3, spec v3.1): all 18 recommended sets (SHAKE / AES), KAT-exact, allocation-free (opt-in) |
| `sdith` | SDitH v3 (NIST additional signatures, round 3): syndrome-decoding-in-the-head (VOLEitH over GF(2)) signatures, all 12 parameter sets, byte-exact with the official KATs (opt-in) |
| `lms`, `xmss` | LMS/HSS and XMSS/XMSS^MT stateful hash-based signatures (SP 800-208) |
| `ascon` | Ascon-AEAD128, Ascon-Hash256, XOF128, CXOF128 (SP 800-232) |
| `aez` | AEZ v5 robust authenticated encryption |
| `hpke` | RFC 9180: 4 KEMs, 3 KDFs, 3 AEADs, all four modes |
| `key` | An `EVP_PKEY`-style `PrivateKey`/`PublicKey` facade over every asymmetric key, with generic PKCS#8/SPKI decoding |
| `der` | DER reader/writer, Base64 and Base64url with caller buffers, PEM |
| `x509` | Certificates, CSRs, CRLs, OCSP, SCTs, chain building with name constraints and policy processing, CA issuance |
| `pkcs12` | PKCS#12 / PFX archives, both directions |
| `tls` | TLS 1.2 and 1.3, client and server, sans-I/O; mTLS, ALPN, resumption, 0-RTT, KeyUpdate, exporters, raw public keys, the RFC 10024 ML-KEM hybrids |
| `dtls` | DTLS 1.2 and 1.3 (RFC 6347 / RFC 9147): cookies, fragmentation, replay windows, ACK-driven retransmission, KeyUpdate |
| `quic` | QUIC v1 (RFC 9000/9001/9002), v2 (RFC 9369) and DATAGRAM (RFC 9221), sans-I/O |
| `ech` | Encrypted Client Hello (RFC 9849), client and server |
| `cert-compression` | RFC 8879 certificate compression (zlib, zstd; brotli with `std`), both directions |
| `embedded-roots` | A curated root-certificate bundle (`RootCertStore::with_embedded_roots()`) |
| `tls-legacy` | SSL 3.0 / TLS 1.0 / TLS 1.1 with CBC suites. **Deprecated and insecure**, off by default, for talking to legacy devices only |
| `tokio`, `mio` | Async and non-blocking I/O adapters for `tls` |
| `ffi` | The C ABI (`include/purecrypto.h`) |
| `cli` | The `purecrypto` binary |

## Cargo features

The default feature set includes `std`, most modules and the CLI. The `cli`
feature enables `quic`. Opt-in features include `hpke`, `ech`, `falcon`,
`ristretto255`, `bip340`, the
`zkp-*` set, the `hazmat-*` set, the additional post-quantum schemes (`ntru`,
`ntruprime`, `frodokem`, `hqc`, `bike`, `mceliece`, `mayo`, `uov`, `cross`,
`faest`, `sqisign`, `qruov`, `snova`, `sdith`, `mqom`), `dsa`, `bls`, `bn254`,
`bls12-377`, `fpe`, `chunked`,
`legacy-ec`, `ec-custom`, `gost`, `csidh`, `legacy-ciphers`, `legacy-hashes`, `vmac`,
`tls-legacy`, `wasi-getrandom`, `ffi`, `tokio` and `mio`. Disable the defaults
for a `no_std` build and re-enable only what you need:

```toml
# Bare no_std, no allocator: `ct` plus whatever primitives you turn on.
purecrypto = { version = "0.10", default-features = false, features = ["hash", "cipher"] }

# no_std ML-KEM-768, no allocator:
purecrypto = { version = "0.10", default-features = false, features = ["mlkem"] }

# no_std elliptic curves without an allocator: P-256 ECDSA/ECDH, X25519,
# X448, Ed25519, Ed448. Add `alloc` for the runtime multi-curve path
# (P-384/P-521/secp256k1/Brainpool) and SM2. Add `der` alongside `alloc`
# for DER/PEM codecs. The optional tables above speed up signing.
purecrypto = { version = "0.10", default-features = false, features = ["ec"] }

# Post-quantum signing only:
purecrypto = { version = "0.10", default-features = false, features = ["mldsa", "slhdsa"] }

# TLS engine for a no_std target with an allocator:
purecrypto = { version = "0.10", default-features = false, features = ["tls", "dtls"] }
```

Each feature pulls in only what it needs. `alloc` is required by anything
that must size buffers at runtime (DH, X.509, TLS, the boxed RSA/EC paths);
`ct`, `hash`, `cipher`, `kdf`, `mlkem`, `mldsa`, `slhdsa`, `lms`, `xmss`,
`aez`, `rsa` and the fixed-curve half of `ec` build without it.
Enable both `alloc` and `der` for ML-KEM, ML-DSA and SLH-DSA key codecs.
The `der` feature alone provides `Base64::Standard` (padded) and
`Base64::UrlSafe` (unpadded) with `encode_into` and `decode_into` methods
that work without an allocator. Both reject whitespace when decoding.
Use `der::base64_decode` with `alloc` to read folded standard Base64.

## Building

```sh
cargo build                                          # default: std + CLI binary
cargo build --no-default-features                    # bare no_std
cargo build --no-default-features --features alloc   # no_std + alloc
cargo test                                           # default features
cargo test --all-features                            # include optional modules
cargo test --release -- --ignored                    # heavy KATs (SLH-DSA 's' sets, RSA keygen)
```

Run the Wycheproof tests from a Git checkout. The published crate omits
the large vector files those tests load at runtime.

Requires Rust 1.95 or newer (edition 2024). The MSRV is declared in
`Cargo.toml` and enforced in CI, which also builds bare-metal
ARM, RISC-V, x86-64, AArch64, wasm32 and WASI targets. On soft-float
x86-64 and AArch64, builds omit SIMD code that the target ABI forbids.
On `thumbv6m-none-eabi` and `riscv32imc-unknown-none-elf`, RSA private
keys use single-owner state because the targets lack atomic read-modify-write.
Those keys require external synchronization when shared. TLS needs an
allocator and pointer-width atomics for `Arc` on all platforms.

From a Git checkout, you can run an [allocator-free application](tools/bare-metal/smoke.rs)
on emulated Cortex-M0, Cortex-M4 and Cortex-A53 boards. It checks SHA-256,
AES-128, hex, Base64 and Base64url. The A53 runs twice, with SIMD enabled
and with it disabled for the soft-float build. On Linux, install
`qemu-system-aarch64` (the `qemu-system-arm` package on Ubuntu) and GNU
`timeout`, then run the following commands.

```sh
rustup target add thumbv6m-none-eabi thumbv7em-none-eabi aarch64-unknown-none aarch64-unknown-none-softfloat
bash tools/bare-metal/run.sh
```

For WebAssembly, build the `ffi` feature as a `cdylib` for
`wasm32-unknown-unknown`; the module imports one host function,
`purecrypto.random_get`, for entropy. [`web/`](web/) is a complete example.
For `wasm32-wasip1` or `wasm32-wasip1-threads`, add `wasi-getrandom` to
use the WASI preview 1 `random_get` import when building the FFI or CLI.

From a Git checkout, run the WASI CLI smoke test with Node.js 22. It
preopens a temporary directory, checks file conversions and checksums,
generates an Ed25519 key and verifies a certificate request.

```sh
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1 --features wasi-getrandom --bin purecrypto
node tools/interop/wasi-smoke.mjs
```

## Command-line tool

One binary with OpenSSL-style subcommands. Use `-` to pipe data through
commands that accept stream input or output. New private key files use mode
0600 on Unix. See [docs/cli.md](docs/cli.md) for required paths and the
rules for updating stateful keys.

| Subcommand | Purpose | Example |
| --- | --- | --- |
| `hash` / `dgst` | Streaming digests and extendable output (XOFs) | `purecrypto hash sha3-256 file` |
| `base64` | Encode or decode Base64 and Base64url | `purecrypto base64 -A file.bin` |
| `hex` | Encode or decode hexadecimal | `purecrypto hex -d file.hex -out data.bin` |
| `sum` | Create or verify GNU-style checksum files | `purecrypto sum sha256 -check SHA256SUMS` |
| `mac` | Compute or verify HMAC, CMAC, GMAC, KMAC and keyed BLAKE2 | `purecrypto mac -alg hmac-sha256 -keyfile k -in msg` |
| `kdf` | HKDF, PBKDF2, scrypt, Argon2, KBKDF | `purecrypto kdf argon2 -variant 2id -password-file - -salt HEX -t-cost 3 -m-cost 65536 -len 32` |
| `enc` | AEAD encrypt/decrypt, AES key wrap | `purecrypto enc -alg AES-256-GCM -keyfile k -nonce HEX -in plain -out ct` |
| `rand` | OS randomness | `purecrypto rand 32` |
| `genpkey` | Keys for RSA, EC, SM2, Ed25519/448, X25519/448, ML-DSA, ML-KEM, SLH-DSA, LMS/HSS, XMSS | `purecrypto genpkey -algorithm EC -curve P-384 -out ec.pem` |
| `pkey` | Inspect or convert a key | `purecrypto pkey -in key.pem -pubout` |
| `pkcs12` | Import and export PKCS#12 archives | `purecrypto pkcs12 -in id.p12 -passin file:password -info` |
| `pkeyutl` | Sign, verify, encrypt, decrypt with any key | `purecrypto pkeyutl sign -inkey k.pem -in msg -out msg.sig` |
| `kem` | ML-KEM keygen / encaps / decaps | `purecrypto kem encaps -peer ek.bin -out-ct ct -out-ss ss` |
| `kex` | X25519, X448, ECDH shared secrets | `purecrypto kex -alg X25519 -key my.x25519 -peer their.x25519.pub -out ss.bin` |
| `req` | Generate, verify and convert PKCS#10 requests | `purecrypto req -key leaf.pem -subj /CN=leaf -out leaf.csr` |
| `verify` | Verify a TLS chain offline | `purecrypto verify -CAfile ca.crt -verify_hostname leaf.example leaf.crt` |
| `x509` | Self-signed certs, issue from CSR, inspect | `purecrypto x509 -req -in leaf.csr -CA ca.crt -CAkey ca.pem -san leaf.example -out leaf.crt` |
| `ca` | A directory-backed development CA with revocation and CRLs | `purecrypto ca init -dir ./myca -cn "My CA"` |
| `crl` | Parse, verify, query CRLs | `purecrypto crl -in x.crl -verify -CAfile ca.crt` |
| `generate-ech` (feature `ech`) | Generate ECH keys and configuration | `purecrypto generate-ech -public-name example.com -out-ech-config-list list.bin -out-ech-config config.bin -out-private-key key.bin` |
| `s_client`, `s_server` | TLS 1.3 / 1.2 test client and server (also DTLS and QUIC via flags) | `purecrypto s_client -connect example.com:443 -alpn h2` |
| `s_dtls_client`, `s_dtls_server` | DTLS 1.2 / 1.3 | `purecrypto s_dtls_server -dtls1_3 -accept 0.0.0.0:5685 -cert c.pem -key k.pem` |
| `q_client`, `q_server` | QUIC v1 and v2 | `purecrypto q_client -connect localhost:4434 -alpn h3` |

Behaviours worth knowing: `s_client` verifies the server certificate by
default (against the embedded roots or `-CAfile`) and prints a loud warning
under `-insecure`, and a TCP close without a TLS `close_notify` is reported
as a possible truncation with a non-zero exit. When issuing from a CSR
(`x509 -req`, `ca sign-csr`) the request's subjectAltName is not certified
unless you pass `-copy-csr-san`, and a leaf with no vetted DNS SAN whose CSR
commonName looks like a DNS name, wildcard, or IP literal is refused: name
the SANs with `-san`, replace the subject with `-subj /CN=...`, or override
with `-allow-cn-hostname`. See [docs/cli.md](docs/cli.md#subject-and-san-vetting-on--req).

## Library usage

The idiomatic Rust API is documented on
[docs.rs/purecrypto](https://docs.rs/purecrypto). Runtime algorithm
selection is available where it helps:

```rust
use purecrypto::hash::HashAlgorithm;

// `HashAlgorithm` selects a fixed-size digest. `Hasher` holds the state
// inline (no allocation) and implements `hash::DynDigest`.
let alg: HashAlgorithm = "sha256".parse().unwrap();
let mut h = alg.hasher();                 // also an io::Write / fmt::Write sink
h.update(b"a");
h.update(b"bc");
assert_eq!(format!("{}", h.finalize()).len(), 64);   // hex via Display
```

With `alloc`, `hash::MultiHasher` accepts a slice of algorithms and computes
all selected digests in one pass. It preserves their order and supports
`std::io::copy` when `std` is enabled.

### Replacing `subtle` and `zeroize`

`purecrypto::ct` mirrors the `subtle` crate (`Choice`, `CtOption`,
`ConstantTimeEq`, `ConstantTimeGreater`/`Less`, `ConditionallySelectable`,
`ConditionallyNegatable`) and `purecrypto::zeroize` mirrors the `zeroize` crate
(`Zeroize`, `ZeroizeOnDrop`, `Zeroizing<T>`, `DefaultIsZeroes`), so a project
that already depends on this crate needs neither. Two differences to know:

- `ct::ConditionallySelectable::conditional_select(a, b, choice)` returns `a`
  when `choice` is true — the opposite of `subtle`. Ported code should call
  `conditional_select_b_if_true`, which has `subtle`'s argument order.
- There is no `#[derive(Zeroize)]`: implement `Zeroize` by wiping each field,
  add a two-line `Drop` that calls `self.zeroize()`, or hold secret fields as
  `Zeroizing<T>` and let them wipe themselves.

### TLS, DTLS and QUIC configuration

All four handshake versions (TLS 1.2, TLS 1.3, DTLS 1.2, DTLS 1.3) and both
roles share one API: `tls::Config` plus `tls::Connection`. The version range
is chosen with `versions(min, max)` (or the `tls_only()` / `dtls()`
shorthands); the role is chosen when the connection is built with
`Connection::client(&cfg)` or `Connection::server(&cfg)`. QUIC reuses the
same `Config` for its TLS layer.

```text
// Client (TLS or DTLS, any version):
Config::builder()
    .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
    .rng(Arc::new(OsRng))                     // required; or a TPM/HSM EntropySource
    .roots(roots)
    .server_name("example.com")
    .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
    .record_size_limit(4096)                  // RFC 8449
    .try_identity(client_chain, client_key)?  // mTLS; checks the key matches the leaf
    .build();

// Server:
Config::builder()
    .tls_only()
    .rng(Arc::new(OsRng))
    .try_identity(chain, SigningKey::Ecdsa(key))?   // Rsa, Ecdsa, Ed25519, Ed448, MlDsa*, External
    .alpn(...)
    .ticket_key([0u8; 32])                    // enables NewSessionTicket (rotate; see docs)
    .max_early_data(16384)                    // accept up to N bytes of 0-RTT
    .client_auth(ClientAuth { roots, required: true })   // mTLS
    .build();

// DTLS server (one Connection per peer address):
Config::builder()
    .dtls()
    .rng(Arc::new(OsRng))
    .try_identity(chain, key)?
    .cookie_secret(current)                   // amplification defence
    .previous_cookie_secret(old)              // optional: honour cookies across a rotation
    .peer_socket_addr(peer)                   // required whenever cookies are on
    .max_record_size(1200)                    // MTU ceiling
    .build();
```

There is no implicit RNG: `Connection::client` / `Connection::server` return
`MissingEntropySource` unless `rng(...)` was set, which is what lets a TPM or
HSM supply entropy instead of the OS. `try_identity` and `try_private_key` fail at configuration time when the
private key does not belong to the leaf certificate; the older `identity` /
`private_key` builders skip that check. A cookie-requiring DTLS server needs
`peer_socket_addr` (or `peer_address`), because the cookie binds the
client's address; without it, `Connection::server` refuses to start rather
than silently becoming a UDP reflection amplifier.

After a handshake completes, both sides expose:

- `alpn_selected()`: the negotiated ALPN name, if any.
- `tls_exporter(label, context, out)`: RFC 8446 §7.5 / RFC 5705 keying
  material.
- `peer_certificates()`: the validated chain, leaf first (also restored on a
  resumed mTLS session).
- `received_close_notify()`: whether the peer closed cleanly. A transport
  EOF without it is a truncation.
- DTLS: `handshake_flight_pending()`: whether the *peer* may still be
  inside its handshake. `is_handshake_complete()` speaks for this side
  only, and the last flight of a handshake can be lost like any other: keep
  reading datagrams, calling `on_timeout(now)` at `next_timeout()` and
  sending what `pop()` returns until it is `false` (bound the wait on a
  server). Tell the engine the time with `set_now(now)` before each
  `feed`, so that retransmission timers are armed from it. `close()` on a
  DTLS 1.3 client holds the close_notify back until the server has
  acknowledged the client's Finished.
- Client only: `take_session()` returns a `ResumptionSession` derived from
  the server's NewSessionTicket; pass it to `resumption_session(...)` next
  time (TLS 1.3 PSK or TLS 1.2 RFC 5077 ticket). `write_early_data(&[u8])`
  sends 0-RTT on such a resumed connection.

**0-RTT replay caveat.** RFC 8446 §8: an active attacker can replay 0-RTT
data. The built-in `ReplayWindow` blocks repeated binders within one
process; cross-process defences are the application's job. Only send
idempotent requests through `write_early_data`.

### QUIC connection IDs after a live handover

When processes share a UDP socket, each can use a `ConnectionIdGenerator`
with its own routing prefix. Keep the same ID length across processes.
After `QuicConnection::import_established`, call `rotate_local_cids()?`
to advertise IDs from the importing process on the next 1-RTT packets.
The peer can keep sending packets addressed to old IDs during the switch.

For a custom router, register the imported connection's `local_cids()`
immediately. Refresh that set after `pop_datagram()` **before sending** its
output, and after `feed_datagram()` processes retirements. Remove an old
route only when its ID disappears from the iterator. `QuicServer` updates
its own routing table automatically.

`retiring_local_cids()` lists the subset still awaiting retirement. A second
import during that overlap preserves the list. Keep routing every ID in
`local_cids()`, since both generations may now have foreign prefixes. Once
the retiring set is empty and the connection is stable, request the next
rotation. A request made before the previous rotation finishes returns
`Error::InappropriateState` without scheduling a third generation.

### Signature algorithms

X.509 and TLS verification dispatch through a registry of signature
algorithms gated by a strict whitelist, `SignaturePolicy`. The default
(`modern()`) is the IANA-blessed set plus ML-DSA, with RSA keys of 2048 bits
or more. These examples configure signature policy for a legacy peer and
for ML-DSA-65 alone. Supply trust roots and an RNG before connecting.

```rust
use purecrypto::signature_registry::SignaturePolicy;
use purecrypto::tls::{Config, RootCertStore};

let legacy = Config::builder()
    .roots(RootCertStore::new())
    .signature_policy(SignaturePolicy::modern().permit("rsa-pkcs1-sha1").with_min_rsa_bits(1024))
    .build();

let pqc_only = Config::builder()
    .roots(RootCertStore::new())
    .signature_policy(SignaturePolicy::empty().permit("ml-dsa-65"))
    .build();
```

The full registry table and `try_permit` (for ids that come from
configuration) are in [docs/signature-registry.md](docs/signature-registry.md).

## C library

Prebuilt archives (the CLI, the static and shared C libraries, and the
header) are attached to each
[GitHub release](https://github.com/KarpelesLab/purecrypto/releases) for
Linux, macOS and Windows. To build them yourself:

```sh
cargo rustc --lib --release --features ffi --crate-type cdylib    # target/release/libpurecrypto.so
cargo rustc --lib --release --features ffi --crate-type staticlib # target/release/libpurecrypto.a
cc app.c -I include target/release/libpurecrypto.a -lpthread -ldl -lm -o app
```

The API is declared in [`include/purecrypto.h`](include/purecrypto.h):
hashing, HMAC/CMAC/GMAC, KDFs, randomness, AEADs and key wrap, RSA, ECDSA,
Ed25519/Ed448, X25519/X448, SM2, ML-KEM, ML-DSA, SLH-DSA, LMS/HSS, XMSS,
CSRs, X.509 and CRLs, and sans-I/O TLS, DTLS and QUIC.

Most operations return `pc_status` with `PC_OK` on success or a negative
code such as `PC_KEY_MISMATCH` when a certificate is configured with the
wrong key. Pointer-returning constructors return an opaque handle on success
or `NULL` on failure. Release handles with the corresponding `void` free
function. Some queries return scalar values directly. See the header for
each return type and the in/out length convention for variable-length output.
Status-returning functions report caught panics as `PC_INTERNAL`. A build
with `panic=abort` aborts the process instead.

The TLS surface mirrors OpenSSL's memory BIO: the caller pumps wire bytes
through `pc_tls_feed` / `pc_tls_pop` and application bytes through
`pc_tls_send` / `pc_tls_recv`. A DTLS server with cookies enabled needs
`pc_dtls_cfg_set_peer_addr` for each peer. The smoke tests in
[`tests/`](tests/) (`ffi_smoke.c`, `ffi_tls_smoke.c`, `ffi_dtls_smoke.c`,
`ffi_quic_smoke.c`) are complete, runnable examples.

In a Git checkout on Linux, compare exported function names against the
header with GNU `nm` and Node.js. The same check accepts the browser
WebAssembly file. Compile and run the C examples to exercise calls through
the header.

```sh
node tools/interop/check-ffi.mjs target/release/libpurecrypto.a target/release/libpurecrypto.so
```

## Security status

This crate has not had a third-party human audit and is not FIPS
validated. Whole-codebase automated audits are run regularly and their
fixes land on `master`; see [SECURITY.md](SECURITY.md) and
[docs/validation.md](docs/validation.md) for what that does and does not
cover, and report vulnerabilities privately through GitHub's security
advisories.

## License

Licensed under the [MIT License](LICENSE).
