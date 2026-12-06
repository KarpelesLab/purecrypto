# Recommended usage (the safe path)

The crate is broad and ships compatibility/legacy algorithms on purpose. This is
the opinionated "use exactly this" guide; the factual coverage is in
[`validation.md`](validation.md) and the boundaries are in
[`threat-model.md`](threat-model.md).

The crate exposes a lot. Most of it you should not reach for. Three tiers:

1. **Blessed** — modern, safe defaults. Use these.
2. **Compatibility-only** — present for interop with existing systems. Do not
   use for new designs unless you must talk to something that requires them.
3. **Hazmat** — low-level, no semver, no constant-time guarantee. Avoid unless
   you specifically know why.

## TL;DR — blessed defaults

| Task | Use | Notes |
|---|---|---|
| Hash | SHA-256 / SHA-512, or SHA3-256; BLAKE3 for speed | `crate::hash` |
| AEAD | **AES-256-GCM** (with AES-NI) or **ChaCha20-Poly1305** | `crate::cipher`; XChaCha20-Poly1305 for random/long-lived nonces |
| Nonce-misuse safety | AES-GCM-SIV or AES-SIV | when you can't guarantee unique nonces |
| MAC | HMAC-SHA-256 (verify via the constant-time `Mac::verify`) | `crate::hash` |
| Randomness | `OsRng` | `crate::rng`; or an HMAC-DRBG seeded from it |
| Signature | **ML-DSA-65**, or **composite ML-DSA-65 + ECDSA P-384** to keep a classical safety net | `crate::mldsa`, `crate::mldsa::composite`; or SLH-DSA for a conservative hash-based choice. See [256-bit curves](#256-bit-elliptic-curves-are-compatibility-only) |
| Signature (classical, where a peer cannot take ML-DSA yet) | **Ed448** or **ECDSA P-384** | `crate::ec`; not quantum-safe, a stopgap only. Ed25519 / P-256 / secp256k1 for existing ecosystems only |
| Key agreement | **ML-KEM hybrid**: X25519MLKEM768 (or SecP384r1MLKEM1024) | the TLS default; for a custom protocol, ML-KEM-768 combined with X25519 / X448 through HKDF. Never a classical-only exchange for data that must stay secret for years |
| Public-key encryption | **ML-KEM** + AEAD, or **RSA-OAEP** (SHA-256) | never PKCS#1 v1.5 encryption |
| Key derivation (from a strong secret) | **HKDF-SHA-256** | `crate::kdf` |
| Password hashing / KDF | **Argon2id** | `crate::kdf`; scrypt acceptable |
| Transport | **TLS 1.3** | set `min_version` to 1.3 |
| Load a key of unknown type | `key::AnyKey::from_pkcs8_der` / `_pem` → operate via the `key` facade | type-honest, covers KEM keys too |
| Wipe secrets you hold yourself | `zeroize::Zeroizing<T>`, or `Zeroize` in your `Drop` | `crate::zeroize`; volatile stores, so the wipe survives optimisation (best-effort against copies elsewhere) |

## Per-domain

- **Hashing.** Prefer the concrete types (`Sha256`, `Sha3_256`, `Blake3`) so the
  algorithm is fixed at compile time. When it genuinely comes from outside — a
  certificate, a protocol field, a config file — name it with
  `hash::HashAlgorithm` and gate on `is_legacy()`, which flags the digests
  (MD2/MD4/MD5/SHA-1, RIPEMD-160) that must never back a new signature or
  commitment.
- **Symmetric encryption.** Default to `Aes256Gcm` where AES-NI is available,
  `ChaCha20Poly1305` otherwise. If nonce uniqueness is hard to guarantee, use the
  misuse-resistant `AesGcmSiv`/`AesSiv`. For random 192-bit nonces use
  `XChaCha20Poly1305`. Always treat a decryption error as "reject the message,"
  never branch on *why*.
- **Signatures.** ML-DSA-65 is the default for new keys: balanced size and
  speed, FIPS 204. If you would rather not rest on ML-DSA alone while it is
  young, use a **composite** key (RFC 10073, `mldsa::composite`):
  `MlDsa65EcdsaP384Sha512` (or `MlDsa87EcdsaP384Sha512` /
  `MlDsa87Ed448Shake256` for long-lived roots) carries an ML-DSA key and a
  classical key under one OID, and a signature verifies only if both halves
  do, so a forger has to break both. It costs one extra classical signature
  (about 100 bytes) and is not yet understood by browsers or other TLS
  stacks: use it for a private PKI, or for a root above classical or ML-DSA
  intermediates. SLH-DSA is slower and larger but rests only on hash
  assumptions. Where a peer or an ecosystem cannot verify ML-DSA yet, use
  Ed448 or ECDSA P-384 as a classical stopgap, and plan the move. Keep
  Ed25519, ECDSA P-256 and secp256k1 for systems that already depend on them
  (WebPKI leaves, Bitcoin / Ethereum, SSH, existing protocols); do not choose
  them for a new design, and above all not for long-lived keys such as
  roots, firmware signing or identity keys (see
  [below](#256-bit-elliptic-curves-are-compatibility-only)). Prefer RSA-**PSS** over
  PKCS#1 v1.5 if you must use RSA. For uniform handling across algorithms,
  the `key::PrivateKey` / `key::PublicKey` facade is the recommended entry
  point.
- **Key agreement.** Use an ML-KEM hybrid. In TLS the default already
  negotiates **X25519MLKEM768**: keep it, and do not restrict `groups` to the
  classical curves. Captured traffic can be stored now and decrypted once a
  quantum computer exists ("harvest now, decrypt later"). In a custom
  protocol, run ML-KEM-768 next to X25519 (or ML-KEM-1024 next to X448) and
  feed both shared secrets to HKDF. The X25519 half of a hybrid is fine:
  ML-KEM carries the quantum resistance, and the curve guards against a flaw
  in ML-KEM. X25519 *on its own* is compatibility-only.
- **Public-key encryption / key transport.** Prefer a KEM: ML-KEM-768 →
  derive a key with HKDF → AEAD. If you must use RSA, use **OAEP** (SHA-256).
  **Do not** use RSA PKCS#1 v1.5 encryption (Bleichenbacher oracle).
- **Key derivation & passwords.** HKDF for deriving keys from a high-entropy
  secret. **Argon2id** for passwords. PBKDF2 only for compatibility.
- **TLS / DTLS / QUIC.** Set `Config` `min_version` to TLS 1.3 for new
  deployments; the default suites (AES-GCM / ChaCha20-Poly1305) and groups are
  the right set. Enable mTLS via client certificates where appropriate. Note:
  the DTLS 1.2 / QUIC v1 server directions interop with OpenSSL 3.5, but the
  client directions and DTLS 1.3 are loopback-validated only (see validation
  matrix) — pilot accordingly.
- **TLS 1.3 session resumption.** Keep the default `psk_dhe_ke`-only
  `Config::psk_modes`: every resumed connection then mixes in a fresh
  (EC)DHE / ML-KEM secret, so a resumption ticket (or the server's
  `ticket_key`) that leaks later does not decrypt earlier traffic. Add
  `PskKeyExchangeMode::PskKe` **only** for a constrained device that cannot
  afford the public-key operation, and understand what it costs: with
  `psk_ke` the PSK is the only secret in the key schedule (RFC 8446 §7.1),
  so **there is no forward secrecy** — whoever learns the PSK or the ticket
  key can decrypt every recorded connection made under it — and the
  post-quantum hybrid group drops out of the resumed handshake.
- **External (out-of-band) PSKs** (`Config::external_psk`, RFC 8446
  §4.2.11). Authenticate the handshake by a key alone, without
  certificates. The key **must be high-entropy** — at least 128 bits from a
  CSPRNG (RFC 9257 §4.1, §6): a binder derived from it rides on the wire in
  every ClientHello, so a passive observer can test guesses offline, and a
  password or short token is recovered at once (use a PAKE for those, not
  TLS-PSK). Provision **one key per pair of peers** (any holder can
  impersonate any other), treat the identity as public (it travels in the
  clear and links a client's connections), and fix one hash per key. Prefer
  `psk_dhe_ke` here too for forward secrecy. `ExternalPsk::import` (RFC 9258)
  binds a key to a hash/protocol when it was not provisioned with one — use
  it to interoperate with a peer that imports (e.g. BoringSSL).
- **X.509 / signature policy.** Use the default modern signature policy
  (whitelist). Do **not** enable SHA-1 signature algorithms except for explicit,
  scoped legacy verification.

## Recommended parameters

- **RSA**: ≥ 3072-bit for new keys (2048 is the floor, for legacy interop). PSS
  with salt length = digest length, SHA-256.
- **RSA-OAEP**: SHA-256 label/MGF1.
- **CA keys**: for a private PKI whose relying parties accept it, composite
  ML-DSA-65 + P-384 (or ML-DSA-87 + P-384 / Ed448 for roots), or plain
  ML-DSA-65 / ML-DSA-87. Otherwise P-384 or RSA ≥ 3072, **never P-256**: Chrome stops
  accepting chains through P-256 CA keys on 15 March 2027 (see
  [above](#256-bit-elliptic-curves-are-compatibility-only)).
- **Elliptic curves**: for new classical keys, P-384 or Ed448 / X448 at
  least. 256-bit curves (P-256, secp256k1, brainpoolP256r1, SM2, Ed25519,
  X25519) only to interoperate with what already uses them.
  `purecrypto genpkey -algorithm EC` and `purecrypto ca init` default to
  P-384.
- **ML-DSA**: ML-DSA-65 by default; ML-DSA-87 for keys that must outlive
  everything else (roots). **ML-KEM**: ML-KEM-768; ML-KEM-1024 to pair with
  P-384 / X448. Under NSA's CNSA 2.0, only ML-DSA-87 and ML-KEM-1024 count
  (see [below](#us-national-security-systems-cnsa-20)).
- **Argon2id**: tune to your latency budget; a reasonable server baseline is
  m = 64 MiB, t = 3, p = 1 (raise memory/time toward ~250 ms+).
- **scrypt**: N = 2¹⁵ (32768), r = 8, p = 1 as a minimum.
- **PBKDF2** (compat only): ≥ 600 000 iterations with SHA-256.
- **TLS**: `min_version = TLS 1.3` for anything not pinned to a legacy peer.

## 256-bit elliptic curves are compatibility-only

*Updated December 2026.*

Shor's algorithm breaks every elliptic-curve and RSA key once a large
enough fault-tolerant quantum computer exists. What changed in 2026 is
the estimate of how large is "large enough" for a **256-bit curve**.
Resource estimates published during the year by Google Quantum AI
(March), a Chinese group (July) and IonQ (September) fell sharply. A
break of secp256k1 or P-256 now needs somewhere between a few hundred
thousand superconducting qubits (running for minutes) and a few tens of
thousands of trapped-ion or neutral-atom qubits (running for days),
with well under 1 000 to about 1 500 logical qubits. These are
estimates, not demonstrated attacks, and no machine of that size exists
today. Still, the distance between estimate and hardware is now short
enough that a key generated today on a 256-bit curve should be assumed to
fall within its useful life.

What that means here:

- **Signatures**: a forged signature only matters once the attacker has
  the machine, but certificates, firmware images and identity keys are
  trusted for years, and moving an ecosystem takes years. Start new
  designs on ML-DSA (or SLH-DSA). Where you still need a classical key,
  P-384 or Ed448 buys some margin: a larger curve needs more logical
  qubits and more gates. It is **not** a quantum-safe fix, only a
  stopgap until ML-DSA can be deployed.
- **Key agreement and encryption**: recorded ciphertext can be decrypted
  later, so the deadline is already here for data that must stay secret
  for years. Use an ML-KEM hybrid (the TLS default) or ML-KEM alone.
- **What is affected**: every ~256-bit curve the crate offers: ECDSA and
  ECDH on P-256, secp256k1 and brainpoolP256r1; Ed25519; X25519 on its
  own; SM2; BIP340 Schnorr and the `zkp-*` / `hazmat-*` secp256k1 and
  edwards25519 constructions; ristretto255. The smaller `legacy-ec` curves
  are affected more, and RSA and finite-field DH are affected too (a
  2048-bit modulus needs more qubits than a 256-bit curve, but not
  fundamentally more).
- **WebPKI certificate authorities: a hard deadline.** The Chrome Root
  Program announced on 3 December 2026 that from **15 March 2027,
  00:00 UTC** (Chrome 164 and later), Chrome refuses a TLS server
  certificate whose chain to a Chrome Root Store root contains **any CA
  certificate with an ECDSA P-256 key**, root or intermediate. Leaf
  (subscriber) P-256 keys are not affected for now. Chrome asks CAs to
  use P-384 or RSA ≥ 3072 (CNSA 1.0). A 90-day certificate issued from a
  P-256 CA after mid-December 2026 will break in Chrome before it
  expires. If you run a publicly trusted CA, or you build chains that go to
  one, move off P-256 CA keys now. A private CA is not in the Chrome Root
  Store, so the rule does not apply to it, but follow it anyway.
- **Nothing is removed or rejected.** These curves remain fully
  supported, constant-time and validated, and the default X.509 / TLS
  signature policy still accepts them, because the WebPKI, Bitcoin and
  much else run on them. The change is to what this guide recommends for
  *new* keys and designs. In particular, this crate's chain verifier does
  **not** apply Chrome's P-256 CA rule, and the embedded root store
  (`cacrt` 0.1.4) still holds three P-256 roots: Amazon Root CA 3,
  e-Szigno Root CA 2017 and GlobalSign ECC Root CA R4. To refuse P-256 issuers, set
  `SignaturePolicy::modern().with_min_ec_bits(384)`. That floor is
  stricter than Chrome's: it applies to every key the policy checks,
  including the peer's own TLS handshake signature, so it refuses P-256
  leaves too (along with secp256k1, brainpoolP256r1 and SM2). See
  [`signature-registry.md`](signature-registry.md).

## US national security systems (CNSA 2.0)

NSA's **CNSA 2.0** suite (2022) is the target for US national security
systems, and the December 2026 advisory (PP-26-4956) tells their owners and
vendors to move to it now: new acquisitions must comply from 1 January 2027,
and everything must be quantum-resistant by 2035. A common misreading is that
NSA says "use RSA or P-384". That is **CNSA 1.0** (2016), now only the
classical baseline for the transition, not the destination.

| CNSA 2.0 | Use in this crate |
|---|---|
| Signatures: **ML-DSA-87** | `mldsa::MlDsa87PrivateKey`; `genpkey -algorithm ML-DSA-87` |
| Key establishment: **ML-KEM-1024** | `mlkem::MlKem1024DecapsKey`; in TLS the hybrid `SecP384r1MLKEM1024` group |
| Firmware / software signing: **LMS or XMSS** (SP 800-208) | `lms`, `xmss`. NSA recommends LMS with SHA-256/192; this crate implements only the SHA-256/256 LMS sets, which are also approved |
| Symmetric: **AES-256**; hashing: **SHA-384 / SHA-512** | `Aes256Gcm`, `Sha384` / `Sha512`; in TLS 1.3, `TLS_AES_256_GCM_SHA384` |

Things to watch:

- **The general defaults in this guide are not CNSA 2.0.** ML-DSA-65 and
  ML-KEM-768 are sound choices, but CNSA 2.0 approves only the top
  parameter sets. Neither EdDSA, X25519 / X448, SLH-DSA nor composite
  ML-DSA signatures are among the CNSA 2.0 algorithms.
- **During the transition**, classical algorithms must still meet CNSA 1.0:
  ECDSA / ECDH on **P-384**, RSA and finite-field DH at **3072 bits** or
  more. Hybrid key exchange is allowed. For TLS 1.3, restrict the groups
  to `SecP384r1MLKEM1024` (`Config::key_exchange_groups`), the suites to
  `TLS_AES_256_GCM_SHA384` (`Config::cipher_suites`), and the certificates
  to ML-DSA-87 (or P-384 until the peer can take ML-DSA).

## Compatibility-only — do not use in new designs

Present for talking to existing systems; each has a documented weakness:

- **256-bit elliptic curves for new keys** (P-256, secp256k1,
  brainpoolP256r1, SM2, Ed25519, X25519 outside a hybrid): the quantum
  timeline above. Fine for verifying and interoperating with what
  already exists.

- `tls-legacy` feature: SSL 3.0 / TLS 1.0 / 1.1 — BEAST, POODLE, Lucky13 residue,
  MD5/SHA-1 PRF, static-RSA key transport. Off by default; requires lowering
  `min_version` at runtime.
- **RSA PKCS#1 v1.5 *encryption*** — Bleichenbacher padding oracle.
- **SHA-1 / MD5 / MD4 / RIPEMD-160** for signing — not collision-resistant.
  (Verification of legacy signatures is fine.)
- `legacy-hashes` feature: RIPEMD-128/256/320, Tiger, Snefru, GOST R 34.11-94
  and HAVAL, for byte-compatibility with PHP's `hash()`. Old designs, several
  with practical collisions (3-pass HAVAL) or differential attacks (Snefru);
  Tiger, Snefru and GOST use data-indexed S-box tables, so do not key them
  (HMAC) with secrets an attacker can time.
- **DES / 3DES**, RC2 — broken / disallowed; interop only.
- **Finite-field `dh`** (RFC 3526 MODP) — prefer an ML-KEM hybrid for new code.
- **SM2** — use only for GB/T 32918 / RFC 8998 regional compliance.
- **Keccak-256** (the Ethereum pre-standard variant) — use SHA3-256 unless you
  need the Ethereum variant specifically.
- **RSA < 2048-bit** — do not generate.

## Hazmat — do not use unless you know why

The `hazmat-secp256k1`, `hazmat-edwards25519`, `hazmat-edwards448`, and
`hazmat-mldsa` features expose low-level scalar/point/polynomial arithmetic
for threshold/FROST-style callers.
They carry **no semver stability and no constant-time guarantee** — you own
correctness and timing discipline. The stable `ristretto255` module is the safe
prime-order-group choice for FROST-like protocols.
