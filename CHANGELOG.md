# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.11](https://github.com/KarpelesLab/purecrypto/compare/v0.10.10...v0.10.11) - 2027-01-02

### Fixed

- *(sdith)* separate the Arm limb product from the loop flags

### Other

- *(cli)* tolerate one missed DTLS shutdown on loopback

## [0.10.10](https://github.com/KarpelesLab/purecrypto/compare/v0.10.9...v0.10.10) - 2027-01-01

### Added

- *(cli)* print the nextUpdate of every CRL `ca crl` writes
- *(cli)* warn when the issuing CA certificate is outside or short of validity
- *(ffi)* verify HMAC, CMAC and GMAC tags in constant time
- *(ffi)* verify CRL freshness, issuer and cRLSign with pc_crl_verify_at
- *(tls)* expose accepted 0-RTT data through TlsStream
- *(tls)* add a handshake deadline to the mio adapter
- *(jose)* report which JWS signature and key verified
- *(ffi)* report everything a certificate request asks for
- *(web)* expose algorithm selection and distinguish key copy and download actions
- *(web)* add keyboard navigation and keep full filenames visible on mobile
- *(cli)* verify streamed digest and MAC files in binary or text formats
- *(web)* run RSA key and request generation in cancellable workers
- *(web)* verify PEM and DER requests and create CSRs with typed names
- *(x509)* share typed SAN parsing and expose DER request and SPKI codecs to C
- *(web)* restore visible certificate fields and inspect PEM bundles, names and pins
- *(ffi)* export certificate PEM, match names and preserve exact SPKI bytes
- *(cli)* add Base64 and URL-safe hash, MAC, KDF and random output
- *(sum)* support tagged and Base64 manifests and partial verification
- *(cli)* stream Base64, Base64url and hexadecimal file conversions
- *(web)* validate hash input and compare digests in hex, Base64 or Base64url
- *(req)* convert and verify DER requests, export SPKI and save reports
- *(tls)* verify server and client certificate chains offline in Rust and the CLI
- *(x509)* inspect certificate fields and pins, convert DER and check names and expiry
- *(web)* select file digests, compare checksums and export JSON locally
- *(cli)* exercise local CID rotation against quic-go in both roles ([#99](https://github.com/KarpelesLab/purecrypto/pull/99))
- *(quic)* expose outstanding CID retirements across live handovers ([#99](https://github.com/KarpelesLab/purecrypto/pull/99))
- *(tokio)* expose buffered TLS reads, negotiated ALPN and KeyUpdate
- *(hash)* compute multiple digests in one pass and verify CLI digests and XOFs
- *(cli)* create and check GNU-compatible checksum files with bounded reads
- *(cli)* export and validate CA templates without a signing key
- *(cli)* support X25519 and X448 PEM workflows and PKCS#8 ECDH
- *(cli)* stream digest, MAC and random output and expose XOF and MAC verification
- *(cli)* validate switches, add command help and version, honor early TLS closure
- *(cli)* support IPv6 transports and honor the final protocol selector
- *(quic)* rotate local connection IDs across process handovers ([#99](https://github.com/KarpelesLab/purecrypto/pull/99))

### Fixed

- *(quic)* keep a retired connection ID retired when it is announced again
- *(quic)* wait for an acknowledgment before initiating another key update
- *(quic)* refuse an imported connection whose stream state is out of range
- *(quic)* stop flow-control credit at the largest varint
- *(dtls)* report a DTLS 1.3 peer identity only once it is proven
- *(tls)* report the server's certificates only after its CertificateVerify
- *(tls)* take TLS 1.2 ticket time from the configured clock on wasm32-unknown-unknown
- *(dtls)* expire DTLS 1.2 session tickets under a pinned verification time
- *(dtls)* report a DTLS 1.2 peer identity only once it is proven
- *(tls,dtls)* refuse an over-long server name or ALPN entry in every client
- *(package)* leave maintainer-only documents out of the published archive
- *(sdith)* wipe the prover's MUX and check-unitary temporaries
- *(cli)* say why pkeyutl refuses a tall legacy LMS or HSS key
- *(cli)* use each Linux architecture's own O_NOFOLLOW value
- *(ec)* wipe the projective result of secret Ed25519 and Ed448 multiplications
- *(hash)* wipe the message schedule of the portable compression functions
- *(sqisign)* wipe the decoded private key and the random-stream buffers
- *(sqisign)* hedge the signing seed with the key and message
- *(sqisign)* verify each signature before releasing it and stop ignoring abort verdicts
- *(sqisign)* bound the torsion-basis hint searches so hostile inputs are rejected
- *(dtls)* keep an s_server session until its client has met a cookie challenge
- *(cli)* bound the TCP handshake as a whole, connects and stalled writes
- *(quic)* serve timers on every turn of the CLI loops and forget ended connections
- *(quic)* load the q_server identity once instead of for every Initial
- *(cli)* limit the raw ECN socket code to 64-bit ABIs and keep IPv6 scope ids
- *(cli)* drop over-long datagrams on Windows instead of ending the UDP servers
- *(tls)* fail a TLS 1.2 renegotiation that hits the record cap
- *(tls)* drop the TLS 1.2 ephemeral keys after the key exchange
- *(tls)* bound the TLS 1.2 fragment size and sequence number themselves
- *(tls)* refuse server certificates when the TLS 1.2 client has no clock
- *(tls)* expire TLS 1.2 session tickets under a pinned verification time
- *(tls)* wipe TLS 1.2 application data from the record buffers
- *(tls)* release the TLS 1.2 handshake buffers once connected
- *(tls)* report a TLS 1.2 peer identity only once it is proven
- *(tls)* refuse the TLS 1.2 exporter until the handshake completes
- *(quic)* refuse DATAGRAM payloads no packet can hold and bound their queue
- *(quic)* keep every datagram within its size budget
- *(quic)* derive tentative Initial keys at most once per datagram
- *(quic)* wipe traffic secrets and header-protection keys wherever they rest
- *(quic)* stop ACK frames from walking the lost-packet history
- *(quic)* keep loss detection inside its range and the dense ACK parser in tests
- *(snova,cross,mayo,uov,qruov)* wipe the remaining secret temporaries
- *(faest,sdith,mqom)* wipe stack copies of private keys and hidden seeds
- *(sdith)* wipe the dropped VOLE rows and MUX intermediates after signing
- *(dtls)* limit authentication failures per DTLS 1.3 epoch
- *(dtls)* refuse a server chain when the system clock is unusable
- *(dtls)* wipe the server configurations' cookie secrets on drop
- *(dtls)* drop the DTLS 1.3 handshake secrets once the handshake is over
- *(dtls)* expire handshakes the peer abandons after its first answer
- *(dtls)* skip the DTLS 1.3 cookie only for resumptions that are not replays
- *(dtls)* age cookies on a clock all of a listener's connections share
- *(tls)* fail closed when the system clock reads before 1970
- *(tls)* report a TLS 1.3 client's certificates only after the handshake completes
- *(tls)* reject a CertificateVerify without a certificate instead of indexing
- *(tls)* refuse an over-long server name or ALPN entry instead of panicking
- *(tls)* wipe key-schedule temporaries and decrypted records from the input buffer
- *(tls)* drop the key schedule and handshake secrets once the handshake completes
- *(tls)* continue the outer handshake when an HRR ECH confirmation does not match
- *(cli)* keep `-out` off the CA's state files and check template names
- *(cli)* wipe KEM and DH shared secrets and decrypted plaintext after use
- *(cli)* escape attribute separators inside displayed and recorded names
- *(cli)* escape template strings in error messages and counters in `ca show`
- *(cli)* keep the CA ledgers durable and refuse a CRL that un-revokes
- *(x509)* issue certificates and CRLs under the CA's exact subject bytes
- *(cli)* refuse options that belong to another `ca` subcommand or `x509` mode
- *(cli)* apply the 2048-bit RSA floor to RSASSA-PSS keys and to `ca issue`
- *(cli)* vet a CSR's commonName and emailAddress against the SAN types issued
- *(quic)* reject an imported connection whose state is inconsistent
- *(quic)* wipe the buffers an exported connection's blob outgrows
- *(quic)* send no stateless reset for a handed-over connection's IDs
- *(quic)* leave a duplicated connection ID routed to its first owner
- *(quic)* keep the original DCID unique among a QuicServer's connections
- *(ffi)* keep accepting SHA-512 RSA signatures in the standalone X.509 verifiers
- *(ffi)* report an empty serial as an error in pc_crl_is_revoked
- *(ffi)* return only host names from pc_tls_peer_server_name
- *(ffi)* refuse QUIC datagrams when Retry is required without a peer address
- *(ffi)* refuse weak signatures in the standalone X.509 verifiers
- *(ffi)* authenticate the associated data of AES-SIV
- *(slhdsa,xmss)* wipe the chain and FORS secrets the batched paths left
- *(xmss)* refuse to sign when the stored root does not match the seeds
- *(mldsa,mlkem,lms)* leave no unwiped key copy behind in the constructors
- *(lms)* bound the tree derivation a legacy HSS key file can demand
- *(kdf)* report an oversized Argon2 matrix before sizing its segments
- *(hash)* reject HMAC over a digest wider than its block at compile time
- *(rng)* let best-effort entropy draws fail instead of panicking or blocking
- *(rng)* check that the cached /dev/urandom descriptor is still the device
- *(kdf)* do not copy the KBKDF key when keying the CMAC PRFs
- *(cipher)* wipe per-message tag masks, AEGIS key copies and recomputed tags
- *(ascon)* wipe the AEAD permutation state once the tag is formed
- *(mac)* wipe the UMAC pad key and the raw L2/L3 key buffers after setup
- *(cipher)* keep the aarch64 GCM kernel's lagged GHASH pointer in bounds
- *(quic)* never address two paths with the same peer connection ID
- *(quic)* drop Initials when a Retry is required but the peer address is unknown
- *(quic)* apply the engine's packet acceptance rules when peeking the SNI
- *(quic)* read the system clock for Retry tokens unless the host supplies one
- *(quic)* give every accepted connection its own reset token and preferred-address CID
- *(quic)* return connection send credit for data a stream reset drops
- *(quic)* retire locally opened streams and release finished buffers
- *(quic)* keep finished receive halves terminal so stream credit returns
- *(quic)* abandon an unsent FIN when a stream's send half is reset
- *(tls)* stop reading from a TlsStream while replies cannot be sent
- *(tls)* keep a blocked writer registered when a TlsStream reader polls
- *(tls)* stop exporting and retaining the TLS 1.3 resumption secret
- *(tls)* declare poll's nfds_t with the width of each unix target
- *(tls)* refuse out-of-range values when importing an established session
- *(tls)* bound the ClientHello that peek_client_hello waits for
- *(csidh)* state the real headroom of the primes and assert it
- *(csidh)* wipe the ladder, isogeny and exponentiation registers
- *(mceliece)* wipe the product buffer of the Goppa polynomial search
- *(bike)* write the error vector into a buffer the KEM wipes
- *(bike)* wipe the threshold borrow and the moved-from powers of h0
- *(hqc)* wipe the Reed-Muller codec buffers
- *(ntruprime)* wipe the re-encryption scratch of decapsulation
- *(ntru)* wipe the ring product and the shared-secret copies of the KEM
- *(pkcs12)* charge legacy 3DES bags for all three KDF blocks
- *(pkcs12)* give the file MAC the same KDF cost as the key bag
- *(x509)* fail SCT verification cleanly for certificates of 16 MiB or more
- *(x509)* wipe the decoded PKCS#8 when loading an ML-KEM key from PEM
- *(x509)* parse a CSR's request info to its end and when verifying it
- *(x509)* match CRL serials whatever their zero padding
- *(bls)* wipe the remaining copies of secret scalars
- *(x25519)* wipe the inverse of the ladder's Z coordinate
- *(ec)* wipe the Ed448 nonce copy and the edwards25519 scalar product
- *(secp256k1)* wipe the intermediates of the secret-scalar preparation
- *(ec)* wipe the projective result of secret scalar multiplications
- *(sm2)* reject an all-zero key stream and a C3 mismatch with one verdict
- *(tls)* accept underscores in URI hosts under excluded name constraints
- *(hpke)* fail the setup when a key derivation step is refused
- *(rsa)* refuse an OAEP label set together with PKCS#1 v1.5 padding
- *(jose)* leave no copies of private keys behind when exporting a JWK
- *(jose)* hold keys converted from crate types to the JWK key policy
- *(jose)* detect duplicate kids in a JWK Set without a quadratic scan
- *(jose)* bound the crit and header-overlap checks by the header size
- *(jose)* hold the shared headers of a multi-recipient JWE only once
- *(tls)* refuse non-ASCII host names and common names in verify_hostname
- *(tls)* fail closed on ambiguous URIs under excluded name constraints
- *(tls)* refuse client chains when the system clock is unusable
- *(tls)* hold the leaf key to the signature policy in offline verification
- *(tls)* consult every configured CRL and skip stale ones before the budget
- *(rsa)* wipe the input copy the blinder derivation hashes
- *(rsa)* refuse RSA-KEM encapsulation to a modulus without a valid z
- *(dsa)* reject an overflowing q_len in DsaSignature::from_p1363
- *(rsa)* refuse PKCS#1 v1.5 and OAEP on a modulus narrower than the key type
- *(rsa)* derive the implicit-rejection secret independently of how d is stored
- *(bignum)* wipe the modulus copies and window tables of the exponentiation ladders
- *(rsa)* stop leaving d, p and q on the heap in RsaPrivateKey::to_boxed
- *(bignum)* wipe the private-exponent equivalent freed by inv_mod_ct_boxed
- *(cli)* wipe the server key PEM and AES key wrap output
- *(cli)* open -keylogfile through the library's hardened keylog sink
- *(cli)* keep enc and s_client outputs off their own key files
- *(cli)* do not print an option value that is not valid hex
- *(cli)* refuse raw public key allowlists that would not be applied
- *(cli)* refuse options the selected TLS, DTLS or QUIC driver does not implement
- *(web)* keep the demo key handle until its replacement exists
- *(web)* draw a fresh nonce for every AEAD demo encryption
- *(web)* do not retain pasted or exported private keys
- *(web)* show the names, key and extensions a verified request asks for
- *(web)* connect demo labels and improve contrast, focus and signature feedback
- *(web)* preserve buffer byte ranges and batch wasm input and output allocations
- *(web)* handle clipboard denial and discard stale copy feedback
- *(cli)* preserve messages and MAC key files when output aliases an input
- *(cipher)* select the 64-bit Poly1305 state for the x86-64 x32 ABI
- *(rsa)* support bare-metal targets without atomic read-modify-write operations
- *(x509)* share certificate bundle parsing and reject unfinished chains
- *(no_std)* omit SIMD backends on soft-float x86-64 and AArch64 targets
- *(interop)* create the server log before polling for a listening port
- *(cli)* report the negotiated QUIC version in both client banners
- *(x509)* preserve typed subject alternative names during explicit CSR issuance
- *(cli)* report failed payload writes, flushes and piped reads
- *(web)* cancel stale file reads and release streaming hash handles
- *(tls)* preserve queued bytes on Tokio handover and avoid duplicate writes
- *(mio)* finish the TLS handshake before reading a trailing EOF
- *(zkp)* compile Pedersen tests with std and no precomputed table
- *(sqisign)* keep biscalar recoding widths public on AArch64
- *(quic)* retransmit lost connection ID announcements and retirements
- *(package)* retain test fixtures when building from a source archive
- *(cli)* check Windows hard links and recheck paired outputs before writing
- *(cli)* honor ECDSA digest overrides and reject incompatible key options
- *(cli)* honor public key input and read stateless signing keys from stdin
- *(package)* include compile-time test vectors and check the crate archive
- *(cli)* protect the CA root key from certificate and CRL outputs
- *(cli)* reject stray inputs and support stdin for PKCS#12 export
- *(jose)* reject duplicate key operations in the JWK builder
- *(tokio)* return EOF after draining plaintext on close_notify
- *(cli)* record the final certificate SAN list in both CA issuance paths
- *(cli)* reject colliding key and output paths before writing
- *(cli)* read CA public keys, CSRs and certificate templates from stdin
- *(no_std)* gate post-quantum DER codecs on alloc
- *(key)* accept fixed and boxed P-256 peers in ECDH

### Other

- *(quic)* keep packet loss simulations on one monotonic clock
- *(deps)* update the fuzz lockfile to libfuzzer-sys 0.4.13 and compcol 0.8.4
- *(deps)* bump the web demo to vue 3.5.49, vite 8, plugin-vue 6 and jsdom 31
- *(quic)* update keys under loss and switch CIDs in the handover test
- *(tls,quic,ffi)* say when a peer certificate becomes available
- *(tls,ffi)* describe the DTLS timers, cookie clock and replay window
- say that the commonName check looks for a vetted DNS SAN
- *(cli)* look a CRL serial up through the library
- align the CSR analysis and URI host expectations with the combined fixes
- *(sqisign)* record why key norms and the second Qlapoty loop have no extra limit
- *(fuzz)* cover handover import, text codecs, SAN syntax and composite ML-DSA
- *(fuzz)* pin the cargo-fuzz version
- watch the web and fuzz lockfiles and build the site with Node 22
- *(ct)* fail the native smoke step when the harness does
- *(interop)* enforce certificate verification by OpenSSL's TLS 1.2 client
- *(tls)* state what the certificate decompression cap does and does not bound
- *(ffi)* correct the C header on groups, peer certificates, timers and traps
- *(kdf)* describe the partitioning oracle left by AES-GCM PBES2 envelopes
- *(bls)* note that the scalar type's Debug prints the value
- *(ed25519)* bound verify_libsodium to released libsodium versions
- *(zkp)* spell out what a range-proof nonce must be unique to
- *(curve25519)* make the AVX-512 IFMA entry points unsafe
- *(key)* require stateful signers to persist before releasing a signature
- *(no_std)* run allocator-free Arm applications under QEMU
- use portable QUIC and PSS lengths and exercise 32-bit Linux in CI
- *(ffi)* verify native and wasm exports and run C examples against both link modes
- *(wasi)* run CLI conversions, checksums and CSR round trips in CI
- *(web)* stream large files in cancellable workers with bounded progress updates
- *(web)* stream wasm compilation and allow retries after a failed load
- *(hex)* share allocation-free codecs and format digests in one write
- exercise RNG examples with and without std
- *(der)* add allocation-free Base64 and Base64url and encode PEM directly
- *(web)* reuse bounded WebAssembly buffers for streaming file digests
- *(ffi)* recycle delivered TLS buffers and preserve queued retries
- align CLI and C examples with supported formats and run guides as doctests
- *(quic)* verify and document live route updates during CID rotation
- *(cli)* handle a closed stdin pipe on early argument rejection
- *(cli)* explain key input rules, signing parameters and cookbook byte counts
- correct feature defaults, TLS usage and key decoding coverage
- cover minimal feature combinations and fix test dependencies

## [0.10.9](https://github.com/KarpelesLab/purecrypto/compare/v0.10.8...v0.10.9) - 2026-12-08

### Added

- *(quic)* export/import of an established server connection for live handover
- *(quic)* pluggable generator for server-issued connection IDs
- *(tls)* export/import established server connections for live handover

### Other

- *(quic)* cover connection export/import for live handover
- *(quic)* cover the connection-ID generator and peek_destination_cid

## [0.10.8](https://github.com/KarpelesLab/purecrypto/compare/v0.10.7...v0.10.8) - 2026-12-06

### Added

- *(ec)* hazmat-edwards448 — expose edwards448 group and scalar arithmetic
- *(cli)* default EC keys to P-384 in genpkey and ca init
- *(mldsa)* composite ML-DSA (RFC 10073) for X.509, PKCS#8, key facade and CLI
- *(sqisign)* constant-time PRNG reads of secret length

### Fixed

- *(sqisign)* keep MontCtx::sub's mask and secret shift amounts opaque
- *(sqisign)* constant-time Qlapoty and ideal-to-isogeny control flow
- *(sqisign)* constant-time ideal case splits, declassified search verdicts
- *(sqisign)* run the quaternion helpers in constant time
- *(sqisign)* fix the Newton square root's steps and Tonelli-Shanks' schedule
- *(sqisign)* run the BPSW stages in constant time, one verdict each
- *(sqisign)* evaluate Jacobi symbols and small residues in constant time
- *(sqisign)* compute gcd, xgcd and invmod with constant-time divsteps
- *(sqisign)* divide in constant time over the bounds' public widths
- *(sqisign)* decide the key-import and signing guards with one declassified verdict each
- *(sqisign)* run the strong Lucas chain over the public bound of d
- *(sqisign)* keep value-derived bounds public at the remaining roots
- *(sqisign)* draw secret-length bounds in constant time, test primes at public width
- *(sqisign)* constant-time Montgomery context and modular exponentiation
- *(sqisign)* compare and scan big integers without early exits

### Other

- *(ct-valgrind)* skip armv7 on arm64 hosts that cannot run AArch32
- add CNSA 2.0 guidance for US national security systems
- document Chrome's 15 March 2027 block on P-256 CA keys
- treat 256-bit elliptic curves as compatibility-only for new keys
- *(ct-valgrind)* cap VEX superblock size for the SQIsign levels III/V step
- *(ct-valgrind)* pass the job's suppressions to the SQIsign levels III/V step
- *(sqisign)* record step 6 and close the constant-time plan
- *(ct-valgrind)* run full SQIsign keygen + sign in CI at levels I, III, V
- *(sqisign)* record the constant-time step-5 results and the residual
- *(sqisign)* record the constant-time step-4 results and what remains
- *(sqisign)* record the constant-time step-3 results and what remains

### Changed

- *(cli)* `genpkey -algorithm EC` and `ca init` default to P-384 instead
  of P-256, following the guidance that 256-bit curves are
  compatibility-only for new keys. Pass `-curve P-256` to get the old
  behaviour.

### Added

- *(ec)* `ec::edwards448::hazmat` behind the new opt-in feature
  `hazmat-edwards448`, the Ed448 counterpart of `edwards25519::hazmat`:
  an order-`L` `Scalar` with full field arithmetic (add, sub, mul, negate,
  and constant-time safegcd `invert`, so FROST(Ed448, SHAKE256) can compute
  Lagrange coefficients), 57-byte canonical and 114-byte wide decoding; an
  `EdwardsPoint` with the group law, constant-time `mul` / `mul_base`,
  RFC 8032 compression, affine / extended coordinates, cofactor and torsion
  checks, the RFC 7748 4-isogeny `u = y²/x²` (the basepoint maps to the X448
  base point `u = 5`), and a vartime `[a]A + [b]B`; and a minimal
  GF(2⁴⁴⁸ − 2²²⁴ − 1) `FieldElement`. No semver guarantee.
- *(mldsa)* composite ML-DSA (RFC 10073) behind the new default feature
  `mldsa-composite`: `mldsa::composite::{CompositeAlgorithm,
  CompositePrivateKey, CompositePublicKey}` for the ten combinations with
  an ECDSA (P-256/384/521, brainpoolP256r1/P384r1) or EdDSA (Ed25519,
  Ed448) half. A signature verifies only if both its ML-DSA and its
  classical half do. Keys encode to the RFC's raw, PKCS#8 and SPKI forms
  and are parsed strictly; signing is hedged or deterministic. Checked
  against the LAMPS working-group vectors and, in both directions, against
  pyca/cryptography 50 with the construction built independently
  (`tools/composite-interop/`); key generation and signing are clean under
  the Valgrind constant-time harness.
- *(x509)* `AnyPublicKey::CompositeMlDsa`, `AnyPrivateKey::CompositeMlDsa`,
  `CertSigner::CompositeMlDsa` and ten signature-registry entries
  (`mldsa65-ecdsa-p384-sha512`, …), all on `SignaturePolicy::modern()`;
  the ECDSA half counts against `min_ec_bits`. No TLS code point yet: a
  composite CA can sign certificates, CRLs and OCSP responses that TLS
  verifies, but a TLS endpoint cannot sign `CertificateVerify` with one.
- *(key)* `Algorithm::CompositeMlDsa`, and the `key` facade traits for the
  composite keys.
- *(cli)* `genpkey -algorithm MLDSA65-ECDSA-P384` (any RFC 10073 name),
  `ca init -algorithm MLDSA65-ECDSA-P384`; `pkey`, `x509`, `req`, `ca` and
  `pkeyutl` load composite keys.

### Documentation

- 256-bit elliptic curves (P-256, secp256k1, brainpoolP256r1, Ed25519,
  X25519 outside a hybrid, SM2) are now compatibility-only for new keys
  in `docs/recommended-usage.md`, after 2026's sharp drop in quantum
  resource estimates for breaking them. The blessed defaults are ML-DSA-65
  for signatures and an ML-KEM hybrid for key agreement, with P-384 /
  Ed448 / X448 as a classical stopgap. The README quick start, the CLI
  cookbook (P-384 CA, ML-DSA-65 mTLS), the `ec` module docs and the threat
  model follow. Existing curves remain supported. The default EC curve
  for `genpkey` and `ca init` is now P-384.
- Chrome's block on P-256 CA keys in publicly trusted chains (from
  15 March 2027, Chrome 164) is documented in `recommended-usage.md`,
  `signature-registry.md` and `cli.md`: CA keys should be P-384, RSA ≥
  3072 or ML-DSA. The chain verifier does not apply that rule. The docs
  explain how `SignaturePolicy::with_min_ec_bits(384)` comes close, and
  that it also refuses P-256 leaves.
- `recommended-usage.md` gains a CNSA 2.0 section for US national
  security systems: ML-DSA-87, ML-KEM-1024, LMS / XMSS, AES-256,
  SHA-384/512, with CNSA 1.0's P-384 / RSA ≥ 3072 as the transition
  baseline only. It notes that the guide's general ML-DSA-65 / ML-KEM-768
  defaults do not meet CNSA 2.0, and how to configure TLS for it.
- *(cli)* the mTLS cookbook's client certificate step now passes
  `-subj "/CN=alice"`; without it the dotless commonName is screened as a
  host name and the issuance is refused.

### Security

- *(sqisign)* key generation and signing now run in constant time in
  secret data, except for one declassified verdict per trial of the
  protocol's search loops and abort verdicts only malformed input
  triggers (listed with their arguments in `docs/validation.md`; plan and
  history in `docs/sqisign-constant-time.md`). Covered: the field, curve,
  pairing, theta and lattice-reduction code; the big-integer layer
  (comparisons, division, gcd/xgcd/inversion by Bernstein–Yang divsteps,
  Montgomery exponentiation, Jacobi symbols, square roots, the BPSW
  stages, secret-length PRNG draws); and the quaternion, ideal, Qlapoty
  and ideal-to-isogeny layers. Outputs are unchanged (all 300 round-3
  KATs byte-exact); only edge cases no caller reaches differ from the
  reference: a remainder with a negative dividend carries the divisor's
  bound instead of one bit more, `gcd(0, 0)` keeps the inputs' bound
  instead of 1, and the modular square root of a non-residue returns 0.
  The Valgrind harness runs full key generation + signing at level I on
  every CI target and at levels III and V on x86_64 and aarch64. Cost:
  roughly 1.7–2× the previous signing and key-generation time.

## [0.10.7](https://github.com/KarpelesLab/purecrypto/compare/v0.10.6...v0.10.7) - 2026-12-03

### Added

- *(bike)* add the BIKE specification v5.1 sets (bike::v51)
- *(mqom)* MQOM v3 signatures, all 18 round-3 parameter sets
- *(sdith)* SDitH v3 signatures, all twelve round-3 parameter sets
- *(snova)* SNOVA v3.1 (round 3) signatures, all 18 recommended sets
- *(qruov)* QR-UOV round-3 signatures, all 30 official variants
- *(csidh)* CSIDH-512/1024 key exchange with a constant-time group action
- *(uov)* UOV round-3 signatures, all 12 instances, KAT-exact
- *(key)* wire GOST, MAYO, CROSS, FAEST, SQIsign and RSA-KEM into the key facade
- *(sqisign)* key generation and signing, byte-exact with the round-3 KATs
- *(sqisign)* SQIsign round-3 verification for NIST levels I/III/V
- *(faest)* add FAEST v3 signatures (all 12 parameter sets)
- *(rsa)* add RSA-KEM (ISO/IEC 18033-2 11.5, RFC 9690)
- *(ffi)* name the FFDHE groups in purecrypto.h
- *(tls)* negotiate the RFC 7919 FFDHE groups in TLS 1.3 and DTLS 1.3
- *(dh)* add the RFC 7919 FFDHE groups ffdhe2048 through ffdhe8192
- *(mayo)* MAYO_1/2/3/5 signatures (Round 3 specification)
- *(gost)* GOST R 34.10-2012 signatures and VKO key agreement
- *(hqc)* add HQC-1/3/5 KEM (specification v5.1)
- *(bike)* add BIKE Level 1/3/5 KEM (round-4 spec v5.2)
- *(mceliece)* additive-FFT decoder, README and CI lean-feature entry
- *(mceliece)* Classic McEliece KEM, all ten round-4 parameter sets
- *(cross)* CROSS signatures (spec v2.2), all 18 parameter sets
- *(ntruprime)* add Streamlined NTRU Prime and NTRU LPRime KEMs
- *(frodokem)* add FrodoKEM and eFrodoKEM (640/976/1344 x AES/SHAKE)
- *(ntru)* add the NTRU round-3 KEM (HPS-2048-509/677, HPS-4096-821, HRSS-701)

### Fixed

- *(sqisign)* select the A = 0 doubling in the bi-ladder without a branch
- *(sqisign)* declassify the published curves before the hint searches
- *(sqisign)* act on degenerate-point verdicts once, after the work
- *(sqisign)* run the 2^e pairing dlog without secret-dependent exits
- *(sqisign)* keep select_basis's independence tests opaque
- *(sqisign)* drop the zero-limb shortcut from Ibz::mul
- *(csidh)* compare public integers with a borrow chain (armv7 memcheck)
- *(csidh)* carry chains in GF(p) add/sub without secret branches
- *(ntru)* keep the sorting-network swap mask opaque
- *(mayo)* keep the scalar GF(16) masks opaque in mul_u64
- *(sqisign)* reject malformed private keys and stop signing from panicking or hanging
- *(tls)* bind TLS 1.3 session tickets to the listener's CRL store
- *(tls)* check QUIC handshake messages against their encryption level
- *(tls)* bind TLS 1.3 session tickets to the issuing SNI
- *(tls)* drop the TLS 1.3 client's ephemeral key-exchange secrets after ServerHello
- *(tls)* abort when ECH acceptance flips between HRR and ServerHello
- *(tls)* abort on a malformed outer ECH extension instead of ignoring it
- *(tls)* reject compressed P-256/P-384 key shares in TLS 1.3
- *(tls)* keep the preferred key-exchange group inside ServerConfig::groups
- *(tls)* refuse the TLS 1.3 exporter until the handshake completes
- *(sdith)* validate the witness and syndrome on private-key import
- *(uov)* check expanded private keys against their seed on import
- *(qruov)* hedge the signing seeds with the key and message
- *(mqom)* hedge the signing master seed and salt with the key and message
- *(sdith)* bounds-check the multi-key batch in release builds
- *(sdith)* hedge the signing salt and root seed with the key and message
- *(cross)* hedge the signing root seed and salt with the key and message
- *(dtls)* wipe the DTLS 1.3 client's ephemeral key-exchange secrets
- *(dtls)* bound the DTLS 1.3 server's post-cookie reassembly memory
- *(dtls)* drop plaintext Finished messages on the epoch-0 path
- *(tls-legacy)* wipe the legacy RNG seed, re-check client auth, close CCS window
- *(tls12,dtls)* accept only uncompressed EC points in ECDHE key exchange
- *(tls12)* reset negotiated certificate types on renegotiation
- *(tls-legacy)* refuse a non-empty renegotiation_info on legacy hellos
- *(tls12)* bind TLS 1.2 session tickets to the SNI they were issued for
- *(tls12,dtls)* bind session tickets to the listener's CRL store
- *(zkp)* require clear exponent bits in an exact-value rangeproof header
- *(zkp)* reject a whitelist ring key at infinity in verify
- *(ec)* debug-assert CPU support in the safe curve25519 IFMA wrappers
- *(ec)* reject bytes after the SPKI in the signature registry parsers
- *(ec)* tighten RFC 8410 PKCS#8 header parsing
- *(ec)* bound random scalar draws where the caller can fail
- *(sm2)* build the encryption shared secret without reallocating
- *(ec)* size the RFC 6979 candidate buffer to whole HMAC blocks
- *(tls/pki)* read a backslash in a URI authority both ways for name constraints
- *(tls/pki)* apply the store's distrust list to a delegated OCSP responder
- *(pkcs12)* wipe password-derived KDF temporaries, AES key copies and PBE IVs
- *(x509)* treat every inet_aton IPv4 spelling as IP-shaped; refuse empty DNS labels
- *(tls/pki)* a v3 anchor without basicConstraints is a CA only with keyCertSign
- *(hpke)* stop ignoring LabeledExpand's success flag
- *(jose)* verify RSA JWK dp, dq and qi against d, p and q at import
- *(jose)* reject non-minimal Base64urlUInt members in RSA JWKs
- *(dh)* bound the private-key ladder by the group width in from_bytes
- *(rsa)* reject private-key primes too small for the CRT path
- *(dh)* cap peer-supplied custom groups at 8192 bits
- *(cli)* refuse non-UTF-8 arguments instead of panicking
- *(cli)* drop truncated UDP datagrams in the QUIC socket reader
- *(cli)* wipe loaded private keys, derived keys and decrypted plaintext
- *(cli)* cap the reply q_client buffers at 64 MiB
- *(cli)* check CRL freshness, issuer and cRLSign in crl -verify
- *(cli)* escape the peer's QUIC close reason before logging it
- *(cli)* escape the client's SNI before printing it in s_server
- *(cli)* serialize CA ledger appends under the CA lock
- *(cli)* fail closed on a lost or corrupt CA revocation ledger
- *(mceliece)* wipe the Goppa polynomial copy in pk_gen
- *(csidh)* wipe the secret intermediates of the group action
- *(quic)* bound the handshake of address-validated server connections
- *(hash)* wipe the padded input block in KeccakXn::new
- *(rng,kdf)* skip raw syscalls on 32-bit-pointer x86_64/aarch64 ABIs
- *(aead)* fallible try_encrypt/try_decrypt for GCM-SIV and (X)ChaCha20-Poly1305; HPKE uses them
- *(simd)* gate the aarch64 NEON ChaCha20 and BLAKE3 kernels on NEON
- *(dtls)* checked CID range end in peek_connection_id
- *(ffi)* report malformed AEAD/KW/OAEP inputs as PC_BAD_ENCODING
- *(ffi)* clamp pc_quic_stream_read capacity; document pc_tls_feed consumed
- *(ffi)* read caller element arrays with read_unaligned
- *(ffi)* wipe pc_aead_decrypt's working buffer on every exit path
- *(key)* wipe the stack copy of KEM / ECDH shared secrets in facade impls
- *(test)* check testdata out without CRLF conversion
- *(rng)* silence the unused test import on architectures without a getrandom syscall path
- *(rsa)* build the tests in lean rsa / der / alloc combinations
- *(cross)* branch-free sample conversion and declassified public values
- *(sqisign)* keep GF(p) masks opaque so they stay branch-free
- *(mayo)* remove compiler-introduced secret branches in signing
- *(bike)* rotate the syndrome without a secret shift count
- *(hqc)* constant-time support expansion and declassified sampler verdict
- *(mceliece)* remove compiler-introduced secret branches
- rustfmt module order and gate GOST-only Weierstrass accessors

### Other

- *(sqisign)* record the constant-time rework plan and step-2 state
- *(ct-valgrind)* opt-in full SQIsign level-I keygen + sign case
- *(ct-valgrind)* suppress a Valgrind AArch32 false positive in SDitH
- *(sqisign)* document that signatures are malleable (not SUF-CMA)
- *(fuzz)* route CompressedCertificate decoding through the handshake-message dispatcher
- *(jose)* merge each JWE recipient's header once at parse time
- *(rsa)* note that an RSA-KEM key pair must not be reused elsewhere
- *(rng)* move the CTR_DRBG comment onto the nist_kat module
- *(fpe)* document FF1's quadratic cost in the message length
- *(falcon)* match verify's documented error contract to its behaviour
- *(lms,xmss)* warn that seeded stateful-key constructors restart at index 0
- *(ct)* MQOM key generation, key import and signing under memcheck
- *(ct)* SDitH key generation and signing under Valgrind memcheck
- *(ct)* cover SNOVA keygen and signing under Valgrind
- *(ct)* cover QR-UOV key generation and signing
- *(ct)* check the CSIDH-512 group action under Valgrind memcheck
- *(readme)* repair the opt-in feature list garbled by concurrent merges
- *(ct)* UOV keygen and signing under memcheck
- *(ct)* cover the new post-quantum KEMs, signatures and GOST under Valgrind
- *(interop)* run the RFC 7919 FFDHE groups against the peers that have them
- *(cli)* -groups / -key-shares parse the FFDHE group names
- clean up for Rust 1.100 rustfmt and clippy
- *(rng)* add the NIST PQCgenKAT AES-256 CTR_DRBG for reproducing PQC .rsp KATs

### Changed

- *(dh)* lower `DhGroup::MAX_CUSTOM_GROUP_BITS` from 16384 to 8192 (the largest named group, ffdhe8192/group18): `from_custom`, `from_custom_unchecked` and `from_params` now reject wider peer-supplied primes, which could cost 30-60 s of CPU to validate

### Fixed

- *(tls/pki)* a v3 trust anchor without `basicConstraints` no longer issues certificates unless its `keyUsage` asserts `keyCertSign` (OpenSSL `check_ca`). **Behaviour change:** such an anchor — typically a self-signed, SAN-only server certificate added to `RootCertStore` as a pin — now anchors only itself (with the existing pinned-identity rules); before, it could vouch for a leaf it signed for any host name. v1/v2 roots keep the legacy CA allowance.
- *(x509)* a dNSName SAN whose last label is all-numeric or `0x`-hex (every IPv4 spelling `inet_aton` accepts: `10.1`, `2130706433`, `0x7f.1`, octal) or that has an empty label (`victim.com..`, `a..b`) now makes the SAN malformed, and such names never match as DNS hosts (they used to dodge iPAddress / excluded dNSName name constraints).

## [0.10.6](https://github.com/KarpelesLab/purecrypto/compare/v0.10.5...v0.10.6) - 2026-11-11

### Other

- *(deps)* bump compcol to 0.8.0

## [0.10.5](https://github.com/KarpelesLab/purecrypto/compare/v0.10.4...v0.10.5) - 2026-11-09

### Fixed

- *(quic)* cap the congestion window at 10000 packets
- *(quic)* drop per-datagram table walks from the QuicServer router
- *(quic)* make stream loss handling linear in the lost batch
- *(quic)* no compatible version switch after Initial keys are discarded
- *(quic)* never adopt the Retry SCID as a connection ID
- *(ec)* wipe plaintext PKCS#8 intermediates in the Ed25519/Ed448/X25519/X448 codecs
- *(cli)* name the serial when ca fails to record a delivered cert
- *(cli)* zeroize the key bytes read by pkeyutl sign's stateful pre-check
- *(cli)* bound cmsg lengths with checked arithmetic in parse_ecn
- *(cli)* s_client treats a TCP reset mid-stream as a truncation
- *(cli)* bound q_server's buffering of peer uni streams
- *(cli)* print certificate-controlled strings terminal-safe
- *(cli)* crl runs every mode, normalises serials, separates errors
- *(cli)* bind -aad to AES-SIV ciphertexts in enc
- *(cli)* never read a flag's value as a flag (argument injection)
- *(dtls)* length-prefix the variable-length cookie MAC inputs
- *(dtls)* do not count a pinned verification_time as 0-RTT freshness
- *(dtls)* only resume a 1.3 PSK whose hash is the negotiated suite's
- *(dtls)* never deliver a plaintext-planted message after the 1.3 ServerHello
- *(chacha20)* scrub the partial-pass keystream of the x86 kernels
- *(poly1305)* wipe the IFMA kernel's powers of r and accumulators
- *(cpu)* never execute CPUID inside an SGX enclave; gate BMI on AVX
- *(pqc)* wipe plaintext PKCS#8 intermediates
- *(mldsa)* wipe raw sampler bytes in scalar expand_mask and RejBoundedPoly
- *(falcon)* wipe FFT temporaries that hold secret polynomials
- *(tls)* pair a session ticket only with its own handshake's master secret
- *(tls)* hold a resumed session's renegotiation to the original server leaf
- *(tls)* bound declined renegotiation requests in both roles
- *(tls)* stop delivering application data after a failed renegotiation
- *(tls)* stage renegotiation session state until Finished verifies
- *(dh)* scale from_params' Miller-Rabin rounds for q with its width
- *(dsa)* wipe private-key DER/PEM intermediates on export and import
- *(rsa)* wipe the prime-search window start and sieve residues
- *(ec)* accept 576-bit-order DER signatures under ec-custom; check key versions
- *(ec)* wipe private-scalar copies in boxed EC / SM2 key codecs and P-256 ECDH
- *(ec)* bound explicit curve parameters before any bignum arithmetic
- *(signature-registry)* refuse legacy-ec binary curves unless opted in
- *(tls/keylog)* refuse a pre-existing keylog file owned by another user
- *(tls/pki)* refuse a re-minted pin that drops the pin's SAN extension
- *(tls/pki)* honour fingerprint distrust for a root in the store
- *(tls)* do not count a pinned verification_time as 0-RTT freshness

### Other

- pin the BoringSSL and i686 Valgrind jobs to ubuntu-24.04
- *(cli)* compare the crl -text serial numerically
- *(ffi)* correct the Retry token lifetime and clock-less Retry wording
- *(quic)* correct Retry token lifetime and clock-less Retry wording
- *(tls)* the DTLS 1.3 server does tickets, PSK resumption and 0-RTT
- *(zkp)* rangeproof rewind wipes its scratch on every return path
- *(validation)* list the fuzz targets the at-a-glance matrix had missed
- *(ffi)* DTLS handles do exchange and report close_notify
- *(tls)* document the static-RSA exemption from min_rsa_key_bits
- *(fuzz)* cover binary curves, custom EC params, pairings, hasher state import, TLS 1.2 renegotiation
- *(fuzz)* rustfmt the existing targets

## [0.10.4](https://github.com/KarpelesLab/purecrypto/compare/v0.10.3...v0.10.4) - 2026-10-31

### Added

- *(ffi)* C API for TLS 1.2 renegotiation
- *(tls)* TLS 1.2 secure renegotiation (RFC 5746)
- *(x509,tls)* sub-1024-bit RSA certificate keys behind an explicit policy opt-in
- *(hash)* exportable state for the legacy-hashes digests
- *(tls)* matching alerts for rejected certificates, verifier hook, abort API
- *(tls)* server cipher-suite restriction everywhere, optional client order
- *(tls)* ConfigBuilder::min_rsa_key_bits per-Config RSA floor override
- *(tls)* ConfigBuilder::os_rng() as the std opt-in entropy source
- *(hash)* exportable hasher state, BLAKE2 salt/personal, raw compression
- *(cpu)* no_std run-time CPU feature detection for every hardware backend
- *(x509)* binary-curve keys and ECDSA certificates
- *(ec)* every OpenSSL binary curve, with ECDSA and key encodings
- *(pkcs12)* parse the RC2-CBC PBEs with legacy-ciphers
- *(cipher)* Blowfish, CAST5, IDEA and RC2 behind legacy-ciphers
- *(ec)* private-scalar getters for the boxed ECDSA/ECDH keys and P-256 ECDH
- *(rsa)* opt-in *_insecure constructors and parsers for sub-1024-bit keys
- *(kw)* custom IV / AIV prefix and inverse-cipher (WRAP-INV) variants
- *(xts)* GB/T 17964 tweak rule (OpenSSL xts_standard=GB), Sm4Xts
- *(gcm-siv)* AES-192 key-generating keys, as OpenSSL's aes-192-gcm-siv
- *(gcm)* truncated 4..=16-byte tags via try_{en,de}crypt_truncated
- *(hash)* name the legacy-hashes digests in HashAlgorithm
- *(hash)* legacy-hashes feature with PHP ext/hash's remaining digests
- *(cipher)* public Salsa20, HSalsa20, XSalsa20 and NaCl secretbox
- *(cipher)* original ChaCha20, XChaCha20 stream, no-panic counter handling
- *(edwards25519)* hazmat field elements, coordinates and vartime double-scalar mul
- *(ed25519)* libsodium key format, verification mode and X25519 conversion

### Fixed

- *(zkp)* make the rangeproof message fill branch-free per byte
- *(zkp)* wipe rangeproof prover/rewind secrets on every return path
- *(zkp)* stop leaving secret digests on the stack in nonce derivation
- *(curve25519)* wipe the final vector state of the IFMA X25519 ladder
- *(curve25519,curve448)* wipe scalar_muladd and Barrett intermediates
- *(curve448)* wipe the recoded scalar digits and gathered entries
- *(tls)* ignore TLS 1.2 input after the peer's close_notify
- *(fuzz)* give the TLS/DTLS feed targets an entropy source
- *(tls)* use the per-architecture O_NOFOLLOW value for the keylog file
- *(tls)* skip the TLS 1.3 NewSessionTicket when the sealed ticket overflows
- *(tls)* bound TLS 1.2 session tickets and make the ClientHello fallible
- *(tls)* bound the TLS 1.2 send queue during renegotiation
- *(quic)* seed the server's preferred-address CID at sequence 1
- *(quic)* saturate u64 flow-control credit when narrowing to usize
- *(quic)* route CIDs issued on transmit; gate by_addr on validation
- *(quic)* keep the AEAD integrity-failure count across key updates
- *(quic)* rotate off a retired DCID once its replacement is added
- *(quic)* discard a Version Negotiation packet listing our version
- *(quic)* drop malformed unauthenticated datagrams silently
- *(dsa)* reserve the RFC 6979 candidate buffer at its final size
- *(dsa)* cap non-standard p at 4096 bits
- *(bignum)* stop leaking resized operand copies of secrets to the allocator
- *(rsa)* keep RsaPrivateKey::generate's |p − q| check branch-free
- *(rsa)* reject fixed-width keys whose CRT relation cannot be evaluated
- *(rsa)* wipe private-key DER/PEM intermediates on export and import
- *(rsa)* bound private-key component sizes before multiplying primes
- *(mldsa)* document and debug-assert the hazmat NTT input range
- *(mldsa)* bound the rejection-loop nonce instead of overflowing u16
- *(pqc)* wipe hedged-signing randomness after ML-DSA / SLH-DSA sign
- *(pqc)* strict DER in ML-DSA / SLH-DSA / ML-KEM SPKI and PKCS#8 parsers
- *(dtls)* verify the DTLS 1.3 PSK binder before committing CH state
- *(dtls)* require pre_shared_key to be the last DTLS 1.3 CH extension
- *(dtls)* refuse tls_exporter before the handshake completes
- *(dtls)* commit DTLS 1.2 ServerHello state only after every check
- *(kdf)* pbkdf2 no longer panics after the last legal block
- *(kdf)* argon2 returns OutOfMemory instead of aborting
- *(xts)* wipe CTS plaintext locals in decrypt_sector
- *(umac)* reject bad nonce lengths in verify instead of panicking
- *(kw)* wipe local working blocks holding unwrapped key bytes
- *(tls/pki)* ignore a trailing dot in rfc822Name / URI name-constraint hosts
- *(pkcs12)* reject trailing bytes in the MAC's DigestInfo and MacData
- *(tls/pki)* normalize directoryName name-constraint comparison
- *(tls/pki)* a re-minted pin must not claim more names or EKUs than the anchor
- *(ec)* wipe the binary-curve ladder's last-bit flag; zeroize for ct::Choice
- *(jose)* let a JWK with "alg":"dir" be used for dir JWEs
- *(jose)* make PBES2 opt-in like RSA1_5
- *(jose)* bound RSA private JWK members and screen JWE epk before parsing
- *(ec)* wipe secret temporaries in binary-curve encoding/ladder and boxed ECDH
- *(ec)* bound the r-candidate walk in ECDSA/SM2 verify on custom curves
- *(cli)* show emailAddress in rendered distinguished names
- *(cli)* escape control characters in pkcs12 -info labels
- *(cli)* wipe transient plaintext private-key copies
- *(cli)* wipe secret buffers through the library's zeroize
- *(cli)* treat single-label CSR commonNames as host identifiers
- *(curve25519)* keep the comb table scan branch-free (Valgrind CT failure)
- *(hash)* let the legacy-hashes digests report no exportable state
- *(kdf)* scrypt returns OutOfMemory instead of aborting
- *(tls)* default TLS 1.3 server sends HelloRetryRequest for a missing share

### Other

- *(rsa)* gate the oversized-component timing check on std
- *(bls)* warn that PoP aggregate_verify needs pop_verify'd keys
- *(dtls)* pin that an oversized cached DTLS 1.2 ticket is never offered
- *(scrypt)* make the OutOfMemory test pass on 32-bit targets
- *(blake3)* SIMD extended output (long XOF reads ~9.4x)
- *(blake3)* 128-chunk batches on SIMD targets, 8 elsewhere
- *(blake3)* AVX-512VL rotations in the 8-lane kernel (4 KiB +30%)
- *(blake3)* SIMD parent nodes, subtree batching, lazy merges (~1.5-5x)
- report which SIMD tiers the Linux runner exercised
- fix intra-doc links the lean per-feature builds can't resolve
- *(curve25519)* 4-way AVX-512 IFMA edwards25519 point arithmetic
- *(x25519)* 4-way AVX-512 IFMA Montgomery ladder
- *(curve25519)* lazy reductions, cached/completed point forms, faster squaring
- gate the aes_modes example on cipher + std
- *(benchmarks)* RSA numbers on AVX-512 IFMA vs OpenSSL
- *(bignum)* use the shared cpu::avx512ifma probe for the IFMA backend
- *(rsa)* cached blinding pair and paired CRT exponentiations
- *(bignum)* AVX-512 IFMA backend for the runtime-width exponentiations
- *(tls)* don't link RenegotiationPolicy to the private reneg module
- *(benchmarks)* AES-GCM/CTR/CBC numbers on VAES/AVX-512 vs OpenSSL
- *(sde)* list the VAES/VPCLMULQDQ AES and GHASH kernels
- *(gcm)* keep the stitched loop round-major and the AES state in registers
- *(aes,gcm)* width-generic AES-NI/VAES/VPCLMULQDQ kernels for ECB, CTR, CBC and GCM
- *(bench)* P-256 numbers after the performance pass, next to OpenSSL
- *(p256)* product-form Z3 and one-pass small multiples in the Jacobian formulas
- *(p256)* 5-bit fixed-base comb, width-6 wNAF for G, cheaper field add
- *(p256)* Jacobian constant-time ladders, register-only mask barrier
- *(benchmarks)* ChaCha20/Poly1305 AVX-512 numbers vs OpenSSL
- *(chacha20poly1305)* stitch IFMA Poly1305 into the AVX-512 rounds
- *(poly1305)* AVX-512 IFMA kernel, 4x8 lanes in radix 2^44
- *(chacha20)* transpose AVX-512/AVX2 keystream in registers
- *(sha512)* vectorised two-block schedule with BMI2 rounds on x86_64
- *(tls)* renegotiation interop example against OpenSSL
- *(argon2)* AVX2/AVX-512 G, prefetch, huge pages, threaded lanes
- run the test profile at opt-level 2
- fix lean-feature and Windows CI breakage from the gap-issue merges
- *(whirlpool)* eight round tables and a SWAR table-free fallback
- *(md5)* take message word and constant off the round's dependency chain
- restore the #89 cipher/RSA capability notes lost in merge
- *(cipher)* surface the AES-192-GCM-SIV and XTS IV notes on public items
- list the legacy-hashes feature and its vector sources
- *(ct)* cover the Salsa20 family and ChaCha20 stream variants
- *(cipher)* move the ChaCha20 variant table onto the public type
- *(ffi)* give the TLS smoke server the client's group list

## [0.10.3](https://github.com/KarpelesLab/purecrypto/compare/v0.10.2...v0.10.3) - 2026-10-23

### Added

- *(pki)* distrust list on RootCertStore, loaded from cacrt's blocklist
- *(bn254,bls12_377)* BLS signatures, min_pk and min_sig variants
- *(bls12_377)* BLS12-377 pairing, hash-to-curve and encodings
- *(bn254)* BN254 pairing curve, EIP-196/197 encodings, SVDW hash-to-curve

### Fixed

- *(tls)* honour Config::max_version below TLS 1.2 on the server
- *(bn254)* straight-line Babai decomposition (armv7 memcheck)

### Other

- *(cli)* tolerate a lost close_notify after a DTLS rebind
- *(bls-sig)* BN254 and BLS12-377 BLS signature vectors
- *(bls12_377)* GLV/GLS multiplication against the ladder on edge scalars
- *(bn254)* GLV split for G1::mul and 4-D GLS split for G2::mul
- *(bls12-377)* black-box interop vectors and constant derivation
- *(bn254)* constant-time harness cases, CI wiring and docs
- *(bls)* move Montgomery core and expand_message_xmd to a shared module

## [0.10.2](https://github.com/KarpelesLab/purecrypto/compare/v0.10.1...v0.10.2) - 2026-10-22

### Added

- *(dh)* explicit-subgroup groups via DhGroup::from_params(p, g, q)
- *(dsa)* non-standard parameters, parameter generation, run-time digest
- *(rsa)* raw private/public primitives, any-size keygen, checked CRT-component constructor
- *(ec)* custom curves from explicit parameters (ec-custom)
- *(sm2,ct)* SM2 prehash signing and verification; BoxedUint constant-time ordering
- *(cipher)* TEA, XTEA and XXTEA behind legacy-ciphers

### Other

- gate lean-build-only code CI's per-feature checks flagged

### Added

- *(ec)* `BoxedCurve`, the curve a boxed ECDSA / ECDH key lives on; with the new opt-in `ec-custom` feature, `BoxedCurve::from_params(p, a, b, gx, gy, n, h)` builds and validates (SEC 1 §3.1.1.2.1, including cofactor, MOV and anomalous checks) any prime-field curve up to 576 bits on the constant-time engine. Keys on a cofactor curve reject points outside the generator's subgroup
- *(ec)* `BoxedCurve::{to_der, from_der}` for `ECParameters`; SEC1 and PKCS#8 EC private keys with explicit `specifiedCurve` parameters load (and encode), and explicit parameters equal to a named curve's map to its `CurveId` in every build
- *(ec)* `named_curve()` / `boxed_curve()` on the boxed keys; every boxed constructor and signature codec now takes `impl Into<BoxedCurve>` (a `CurveId` still works)
- *(sm2)* `Sm2PrivateKey::sign_prehash` / `sign_prehash_with_k` and `Sm2PublicKey::verify_prehash`: sign / verify a bare digest without `ZA`, as OpenSSL 3 does
- *(ct)* `ConstantTimeGreater` / `ConstantTimeLess` for `BoxedUint`; `CtOption::into_public_option` is public
- *(rsa)* `BoxedRsaPrivateKey::raw_private` / `BoxedRsaPublicKey::raw_public`: the unpadded RSA primitives (`RSA_NO_PADDING`), on the same blinded, fault-checked CRT path as the padded schemes; input `≥ n` is rejected
- *(rsa)* `BoxedRsaPrivateKey::from_crt_components`: checked constructor from `(n, e, d, p, q, dP, dQ, qInv)`, and the `crt_params` accessor for `(dP, dQ, qInv)`
- *(rsa)* `BoxedRsaPrivateKey::try_generate`: fallible key generation for 256..=16384-bit moduli
- *(dsa)* non-standard domain parameters (512..=10000-bit `p`, 160..=256-bit `q`, `p` Miller-Rabin-tested) via `DsaParams::new_nonstandard` and `*_nonstandard` DER/PEM/SPKI/PKCS#8 parsers; the strict FIPS 186-4 paths are unchanged
- *(dsa)* `DsaParams::generate` parameter generation for standard and non-standard widths (e.g. 512/160, 768/160)
- *(dsa)* run-time digest selection: `DsaPrivateKey::sign_with` / `sign_prehash_with` and `DsaPublicKey::verify_with` take a `HashAlgorithm` and match the generic RFC 6979 signatures
- *(dh)* `DhGroup::from_params(p, g, q)` for explicit prime-order-subgroup groups (RFC 5114, X9.42): validates `p`, `q` prime, `q | p − 1`, `g^q ≡ 1`; private keys drawn from `[1, q − 1]`, peer values must satisfy `y^q ≡ 1`

### Changed

- *(ec)* `BoxedEcdsa*::curve()` panics on a key on a custom curve; use `named_curve()` or `boxed_curve()` where one can occur
- *(rsa)* `BoxedRsaPrivateKey::generate` accepts odd sizes (primes of ⌈bits/2⌉ and ⌊bits/2⌋ bits) and sizes down to 256 bits; it still panics below that or on a bad `e`

## [0.10.1](https://github.com/KarpelesLab/purecrypto/compare/v0.10.0...v0.10.1) - 2026-10-17

### Added

- *(bignum)* const-generic safegcd inversion up to nine limbs

### Fixed

- *(ct)* barriers and declassifications the Valgrind harness flagged after the perf pass
- *(cli)* q_client survives ICMP port-unreachable on its UDP socket
- *(hash)* gate BLAKE3 MSG_PERMUTATION to the SIMD backends that use it

### Other

- gate lean-build-only test and helper code after the perf pass
- forward compcol's alloc feature; gate lean-build-only dead code
- *(cli)* default certificate compression now reports zstd
- *(aes)* word-oriented key expansion, batched UMAC KDF, POLYVAL without the byte-reversal window
- *(aes)* register-resident AEGIS and AEZ kernels on a per-key AES-round backend
- *(gcm)* fused AES-CTR + GHASH kernel on aarch64 (PMULL interleaved into the AES rounds)
- *(cipher)* u128 CTR counter and XTS tweak arithmetic
- *(cipher)* whole-block CFB/OFB paths, windowed CFB decrypt, direct CMAC absorb
- *(aes)* const-generic round count, round-major 8-wide ARMv8 kernels
- *(chacha20)* leave two-block tails to the scalar loop
- *(des)* delta-swap IP/FP, rotate-and-mask E, P folded into nibble spreads
- *(scrypt)* keep the BlockMix chaining value in words
- *(cipher)* bitsliced S-boxes for ARIA, Camellia, SM4 and SEED
- *(poly1305)* radix-2^44 limbs with 2- and 4-stripe Horner on 64-bit
- *(chacha20)* NEON 2x4-way keystream kernel on aarch64
- add RSA-3072/4096 sign and DH group14 agree lines
- *(rsa)* incremental sieve keygen, bounded ladders, 256-prime fixed table
- *(rsa)* fixed-width keys cache their Montgomery contexts and sign via the CRT
- *(bignum)* R² by s+1 doublings and six squarings; fixed context at its significant width
- *(dh,dsa)* cache the Montgomery contexts in DhGroup and DsaParams
- *(bignum)* one opaque mask per multi-limb select, flat window table
- *(bignum)* merged two-rows-per-pass CIOS and squaring kernels
- *(quic)* prefer secp256r1 in the server-preferred-group test
- *(ec)* share the Weierstrass engine per limb width, keep only the field multiply per curve
- *(ec)* binary-field multiply on PMULL / PCLMULQDQ with a bit-sliced fallback
- *(ec)* no private intra-doc link from the public boxed module
- *(ec)* stack-based, per-curve monomorphised runtime Weierstrass engine
- *(curve25519)* signed 4-bit digits for the table-free scalar_mult
- *(ed25519)* Straus verification with a static wNAF-8 base table
- *(ed25519)* signed radix-16 Niels fixed-base table (115 KB -> 60 KB)
- *(x25519)* multiply by a24 as a small constant
- *(curve25519)* safegcd inversion for the field and the scalar ring
- *(curve25519)* one barriered mask per select, swap and table gather
- *(hash)* raw-compression short-message HMAC path for HKDF, HMAC-DRBG, KBKDF
- *(hash)* aarch64 two-stream SHA-256 / SHA-512 multi-buffer kernels
- *(hash)* aarch64 two-stream Keccak (FEAT_SHA3) and paired K12/M14 leaves
- *(hash)* BLAKE3 NEON 4-chunk kernel, slice-direct blocks, bounded wipe
- *(hash)* straight-line MD5, RIPEMD-160, SM3 and software SHA-1 rounds
- *(hash)* compile-time Keccak round count
- *(hash)* straight-line SHA-1/SHA-256 hardware kernels
- *(secp256k1)* lazily reduced field elements in the native backend
- *(zkp)* fixed-base comb for H behind `zkp-h-table`; two-comb rangeproof prover
- *(secp256k1)* static width-8 generator tables for the vartime verifier
- *(secp256k1)* constant-time GLV ladder, signed-digit comb, public-width mul
- *(falcon)* per-leaf sampler constants, const 1/(2σmax²), small Babai products
- *(slhdsa,xmss)* single-permutation SHAKE for one-block preimages
- *(mldsa)* lazy signed-i32 NTT and in-place matrix-vector products
- *(mlkem)* word-wise compress/decompress, cbd and from_bytes
- *(slhdsa,lms,xmss)* multi-buffer batchers on every 64-bit target
- *(bls)* do not link private div_rem_ct from public docs
- *(bls)* GLV split for G1::mul and 4-D GLS split for G2::mul
- *(bls)* one batched inversion to normalise all pairing inputs
- *(bls)* Fp2 square root by the norm method, two Fp exponentiations
- *(bls)* fused Miller-loop steps on the twist with mul_by_014 lines
- *(bls)* Fp2 multiplication by fused sums of products; 3b by additions
- *(bls)* Gt::pow by cyclotomic squaring and a masked 4-bit window
- *(bls)* sparse cyclotomic exponentiation in the final exponentiation
- *(quic)* delay 1-RTT ACKs per RFC 9000 §13.2 (every second packet)
- *(quic)* reuse the receive scratch, append delivered data by slices
- *(quic)* build and seal packets in place, carve stream data once
- *(quic)* read the clock once per feed/pop/timeout call
- *(quic)* O(1)-ish persistent-congestion check per loss batch
- *(tls)* do not link the private CompressedCertificateCache from the module docs
- *(tls)* decrypt TLS 1.2 records in place, encrypt straight into the output
- *(tls)* cursor-based Stream reads, moved write buffers in the tokio adapter
- *(tls)* scan TLS 1.3 inner plaintext padding 32 bytes at a time
- *(x509)* verify with the parsed key; DER-only key-size policy probes
- *(tls)* cache compressed Certificate messages, prefer zstd
- *(tls)* build the NIST hybrid client shares through the kex helpers
- *(tls)* derive the client's ML-KEM keys lazily, build each key share once
- *(tls)* drop the secp384r1 share from the default ClientHello
- *(p256)* odd signed-digit CT ladders, half-size comb, Jacobian verify
- *(p256)* Montgomery-form base field with a const-p reduction kernel
- *(curve448)* ed448-table fixed-base and wNAF-8 tables for Ed448
- *(curve448)* one opaque mask per point selection and ladder swap
- *(curve448)* dedicated 8x56-bit Solinas field for Ed448 and X448
- *(dtls)* ACK on flight end or timer, coalesce a flight's records per datagram
- *(dtls)* open and seal records in place, keep buffers across records
- *(dtls)* build DTLS 1.3 client key shares once, expand ML-KEM keys lazily
- raise MSRV to Rust 1.95
- *(deps)* bump compcol to 0.7.2

## [0.10.0](https://github.com/KarpelesLab/purecrypto/compare/v0.9.9...v0.10.0) - 2026-10-17

### Fixed

- *(dtls)* send an empty ticket when the client leaf cannot be sealed
- *(tls)* server sends bad_certificate and inappropriate_fallback alerts
- *(tls)* TLS 1.2 ticket, EMS-resumption and exporter hardening
- *(tls)* open the keylog file without following links and keep it 0600
- *(tls)* keep ECH config length prefixes consistent with their bodies
- *(tls)* shape the GREASE ECH `enc` as a real KEM encapsulation
- *(tls)* [**breaking**] make Readiness::from_raw_fd unsafe; use AsyncFd::register_with_interest
- *(tls)* use the RFC 6101 §5.6.8 CertificateVerify digest under SSL 3.0
- *(tls)* bound only retained bytes in the version-spanning front-ends
- *(tls)* tighten TLS 1.3 client key_share and HRR handling
- *(quic)* initiate a key update before the AEAD confidentiality limit
- *(quic)* keep every 1-RTT frame inside the room left for the packet
- *(quic)* pin the server SCID and drop client Initial keys per RFC 9001 §4.9.1
- *(quic)* keep the remote CID pool's active sequence in step with cids.peer
- *(quic)* enforce RFC 9001 §6.4 key ordering with KEY_UPDATE_ERROR
- *(quic)* cap the locally advertised initial_max_streams_* at 2^16
- *(dtls)* drop buffered reassembly once the 1.2 handshake completes
- *(ec)* finish the CurvePrivateKey reader and check the PKCS#8 v2 publicKey
- *(x509)* validate the parameters of non-PSS signature AlgorithmIdentifiers
- *(x509)* parse CSR extensionRequest attributes as strictly as cert extensions
- *(x509)* reject DEFAULT-valued BOOLEANs and non-minimal keyUsage BIT STRINGs
- *(x509,pkcs12)* wipe decrypted and PEM-decoded private-key buffers
- *(x509)* cap SCT list length and skip re-verifying an already-counted log
- *(jose)* cap general-JSON JWS signature count at MAX_SIGNATURES
- *(cli)* cap -mtu at 65535 and make s_client -read_timeout 0 explicit
- *(examples)* verify the OpenSSL server's certificate in tls_legacy_interop
- *(cli)* keep PSKs, PKCS#12 passwords and QUIC reset keys off argv
- *(cli)* bound s_server's TCP handshake and ignore foreign DTLS ClientHellos
- *(dtls)* make post-handshake message_seq exhaustion an error in 1.3
- *(dtls)* cap plaintext handshake reassembly below the default budget
- *(dtls)* keep epoch-0 handshake records readable after the 1.2 CCS
- *(zkp)* match the reference's Borromean verifier checks and whitelist parser
- *(zkp)* align range-proof parameter selection with the reference at two u64 edges
- *(hpke)* check the message limit before sealing/opening at seq == u64::MAX
- *(mlkem)* modulus-check the embedded ek in DecapsKey::from_bytes_validated
- *(cipher)* reject partial blocks in BlockCipher::{encrypt,decrypt}_blocks
- *(cipher)* make the fused CTR+GHASH buffer-length precondition a hard assert
- *(bignum)* keep secret limbs off the heap in BoxedUint::add and the RSA blinder
- *(ffi)* zero scalar out-params before the handle NULL check
- *(ffi)* cap pc_quic_cfg_set_versions' count before reading the list
- *(ffi)* align pc_malloc allocations to 16 bytes

### Other

- restore the MSRV toolchain pin Dependabot bumped to 1.120
- *(deps)* bump the actions group with 10 updates ([#77](https://github.com/KarpelesLab/purecrypto/pull/77))
- *(quic)* binary-search the persistent-congestion progress check
- *(cli)* describe -psk_file, -reset-key-file and the argv-secret warning
- *(x509)* use slice::from_ref in the CSR strictness test
- *(web)* npm audit fix for the demo-site lockfile
- add JOSE, SCT-list and chain-verifier targets
- match the unsafe-code and fuzzing claims to the code
- enable Dependabot for GitHub Actions
- *(fuzz)* pass the duration via env, run 300 s, persist the corpus
- *(release)* build release binaries from the release tag, not master HEAD
- *(rng)* say that a sandbox EPERM on getrandom(2) makes OsRng fail closed

## [0.9.9](https://github.com/KarpelesLab/purecrypto/compare/v0.9.8...v0.9.9) - 2026-10-03

### Fixed

- *(quic)* box the packet AEAD so QuicConnection fits a 1 MiB stack
- *(cli)* keep UDP servers alive across Windows' stray WSAECONNRESET
- *(bignum)* gate is_prime_boxed to its DSA / DH / test callers
- *(ct)* three Valgrind findings from today's performance landings
- *(interop)* retry a fixed-port peer server whose IPv4 bind collided
- *(secp256k1)* declassify the published R and s before signing branches on them

### Other

- cancel superseded runs when a newer commit is pushed
- *(zkp)* Scalar::invert is now the constant-time safegcd, not Fermat
- *(ct)* Valgrind case for the secp256k1 safegcd inversions
- *(p256)* safegcd base-field inversion
- *(p256)* safegcd scalar inversion for ECDSA
- *(secp256k1)* safegcd base-field inversion
- *(secp256k1)* constant-time safegcd scalar inversion
- *(tls)* key the legacy CBC record HMAC once per direction
- *(dtls)* build DTLS 1.3 protected records in place
- *(tls)* locate the padding's last nonzero byte once, after the word scan
- *(x509)* validate names without decoding them when walking extensions
- *(hpke)* key the context AEAD once, not on every Seal / Open
- *(tls)* scan the inner-plaintext padding eight bytes at a time
- *(tls)* parse TLS 1.3 records at a read cursor and protect them in place
- *(quic)* bulk-copy stream bytes and prune ACKed chunks by offset
- *(quic)* open packets in place and borrow the receive keys
- *(tls)* share RootCertStore and CrlStore contents behind an Arc
- *(dtls)* key the DTLS 1.3 sequence-number cipher once per epoch
- *(quic)* key the packet AEAD once per key, not once per packet
- *(ct)* cover the new symmetric fast paths in the Valgrind harness
- *(scrypt)* ping-pong the BlockMix buffers instead of copying back
- *(argon2)* read G's inputs in place, generate addresses on demand
- *(umac)* pre-convert the L1 key to words, hash chunks in place
- *(fpe)* hoist FF1's constant CBC-MAC prefix, batch the S extension
- *(kbkdf)* clone a keyed CMAC template per PRF block
- *(siv)* cache the keyed CMAC and D0, stream the final S2V block
- *(blake2)* store the SIGMA schedule as u8
- *(pbkdf2)* iterate HMAC on bare compressions for SHA-1/SHA-2
- *(aes-arm)* InvMixColumns the decryption schedule once per batch
- *(ccm)* generate the CTR keystream with the shared windowed loop
- *(xts)* XEX a window of blocks through the batched cipher
- *(cbc)* decrypt a window of blocks through decrypt_blocks
- *(gcm-siv)* hardware POLYVAL via the GHASH kernel, batched key derivation
- *(keccak)* squeeze whole lanes and absorb blocks straight from input
- *(rng)* key HMAC once per K in HMAC-DRBG
- *(aes)* run the key schedule's SubWord on the AES instruction
- *(aes)* bitsliced Boyar-Peralta S-box and word-level software rounds
- *(secp256k1)* check ECDSA x(R) mod n == r projectively
- *(secp256k1)* sliding-window scalar inversion over the public n - 2
- *(secp256k1)* opt-in precomputed comb table for [k]G (secp256k1-table)
- *(bls)* share one Miller loop across multi_pairing's pairs
- *(bls)* fixed-window powering for the public field exponents
- *(zkp)* back the Pedersen field with the native secp256k1 backend
- *(zkp)* walk rangeproof ring members by addition, not a ladder each
- *(secp256k1)* variable-time GLV + Straus double multiplication for verifiers
- *(secp256k1)* multiply by b3 = 21 with a single-limb product
- *(secp256k1)* fixed addition chains for field inversion and sqrt
- *(secp256k1)* one masked correction per field op, dedicated squaring
- *(xmss)* cap the signer's subtree cache at a 4 MiB top tier
- *(falcon)* store only the non-redundant half of each FFT spectrum
- *(falcon)* pin the signature bytes for a deterministic key and stream
- *(xmss)* build the RAND_HASH PRF midstate once per tree walk
- *(falcon)* build the signing target once, outside the resampling loop
- *(mlkem)* cache H(ek) in the encapsulation key
- *(mldsa)* cache tr = H(pk) in the public key
- *(mldsa)* compute c·s2 once per signing attempt
- *(falcon)* compute s2·h in verification with an NTT mod q
- *(rsa)* key the blinder HMAC once per private operation
- *(bignum)* one-sided in-place constant-time binary xgcd
- *(bignum)* sieve trial-division primes once per keygen, MR squarings in Montgomery form
- *(rsa,dsa)* fold the blinder inverse into a joint exponentiation
- *(dh)* skip the y^q consistency check for the RFC 3526 groups
- *(dh,dsa)* size secret-exponent ladders to the exponent's public bound
- *(bignum)* variable-time public-exponent ladder, bounded and joint CT ladders
- *(bignum)* Montgomery wide reduction and allocation-free long division
- *(bignum)* compute Montgomery R² by squarings instead of 2k doublings
- *(sm2)* derive the signer's public key once, read G's coordinates directly
- *(ec)* variable-time wNAF double-scalar multiplication for verification
- *(ec)* gather the scalar-multiplication window entry without per-entry allocations
- *(ec)* dedicated complete doubling and a-specialised addition formulas
- *(ec)* replace bit-serial reductions with a CT compare / one subtraction
- *(ec)* route runtime-curve P-256 and secp256k1 to the fixed backends
- *(ec)* cache the runtime curve contexts and the order Montgomery context
- *(x448)* multiply by A24 without a Montgomery multiplication
- *(p256)* decode the curve coefficient b at compile time
- *(ristretto255)* decode the RFC 9496 constants at compile time
- *(x25519)* derive public keys through the edwards25519 comb
- *(ed25519, ed448)* derive the public key once per private key
- *(ed448)* variable-time Straus double-scalar multiplication for verify
- *(ed448)* 4-bit fixed-window constant-time scalar multiplication
- *(ed448)* precompute the base point at compile time
- *(ed448)* fixed addition chains for inversion and square roots
- *(ed448)* square Z once in point doubling
- *(slhdsa)* absorb the SHA-2 PK.seed block once per operation
- *(ecdsa)* reduce 256-bit values mod n with one masked subtraction
- *(ecdsa)* build the P-256 order Montgomery context at compile time
- *(ed448)* Barrett scalar reduction and a compile-time field context
- *(ed25519)* constant-time Barrett reduction modulo L

## [0.9.8](https://github.com/KarpelesLab/purecrypto/compare/v0.9.7...v0.9.8) - 2026-10-03

### Other

- *(secp256k1)* build the scalar Montgomery context at compile time

## [0.9.7](https://github.com/KarpelesLab/purecrypto/compare/v0.9.6...v0.9.7) - 2026-09-29

### Added

- [**breaking**] mark TransportParameters and the parsed protocol structs non_exhaustive
- [**breaking**] mark the registry-backed public enums non_exhaustive
- *(dtls)* carry the verified client identity through DTLS resumption
- *(cli)* DTLS 1.2 resumption with -reconnect / -naccept
- *(dtls)* DTLS 1.2 session resumption by RFC 5077 ticket
- *(cli)* DTLS 1.3 -reconnect / -early_data / -naccept for s_client and s_server
- *(dtls)* DTLS 1.3 session resumption and 0-RTT (RFC 9147 + RFC 8446)
- *(cli)* certificate compression knobs and report for both directions
- *(tls)* RFC 8879 for the client certificate, with brotli and zstd
- *(ffi)* pc_tls_peer_signature_scheme
- *(tls)* EdDSA certificates in TLS 1.2 and DTLS 1.2 (RFC 8422)
- *(cli)* client certificates over DTLS
- *(tls)* expose DTLS client certificates through Config, Connection and the FFI
- *(dtls)* client certificates on DTLS 1.2
- *(dtls)* client certificates on DTLS 1.3
- *(cli)* -quic_versions flag and negotiated-version report for q_client/q_server
- *(ffi)* expose QUIC v2 and the negotiated version
- *(quic)* compatible and incompatible version negotiation (RFC 9368/9369)
- *(quic)* QUIC version 2 packet protection (RFC 9369)
- *(tls)* [**breaking**] make NamedGroup non_exhaustive
- *(ffi)* pc_tls_cfg_set_groups, pc_tls_negotiated_group and the PC_GROUP_* codepoints
- *(cli)* the new groups, -groups on q_client / q_server, group and HRR in the QUIC report
- *(tls)* secp521r1 and the RFC 10024 NIST-curve ML-KEM hybrids
- *(ffi)* DTLS connection-ID configuration and accessors
- *(cli)* -cid / -cid_len / -rebind and a movable peer address for the DTLS s_client / s_server
- *(dtls)* RFC 9146 connection IDs on DTLS 1.2 and 1.3, with the RFC 9147 §9 CID messages
- *(cli)* -psk_modes / -psk_identity / -psk / -psk_import for s_client and s_server
- *(tls)* PSK key-exchange modes and external PSKs (RFC 8446 §4.2.9/§4.2.11)

### Fixed

- *(cli)* ride out a server rebinding between -reconnect DTLS connections
- *(dtls)* match a resumption's cookie skip on the IP address (RFC 9147 §5.1)
- *(dtls)* never echo legacy_session_id in a DTLS 1.3 ServerHello
- *(ec)* declassify the boxed curves' scalar-sampling verdict for the Valgrind harness
- *(tls)* fall back to rsa_pkcs1 signatures in (D)TLS 1.2 when the peer offers no RSA-PSS scheme
- *(dtls)* sign the DTLS 1.2 ServerKeyExchange only under a scheme the client offered
- *(quic)* honour Config::key_exchange_groups, report the group and HRR

### Other

- *(validation)* the matrix counts after the rebase onto DTLS client certificates
- *(validation)* DTLS resumption and 0-RTT across OpenSSL, wolfSSL, the wolfSSL driver and Mbed TLS
- *(interop)* DTLS 1.2 resumption against Mbed TLS; drop by content type
- *(interop)* DTLS 1.2 resumption vs OpenSSL and wolfSSL, and resume-loss
- *(interop)* wolfssl-driver peer for DTLS resumption and 0-RTT, both roles
- *(interop)* run DTLS 1.3 resumption and 0-RTT against the wolfSSL examples
- DTLS 1.3 resumption and 0-RTT (validation, CLI, module notes)
- *(interop)* DTLS 1.3 resume / 0-RTT cases against wolfSSL
- *(interop)* stop the wolfSSL client spinning in its -w shutdown after -I
- *(interop)* require the HelloRetryRequest SChannel's client needs to reach P-521
- *(tls)* don't link DTLS connection-ID items from docs built without dtls
- *(interop)* compressed client certificates, brotli and zstd
- *(interop)* Mbed TLS DTLS 1.2 with an RSA identity in both roles
- *(interop)* TLS 1.2 and DTLS 1.2 with Ed25519 identities
- *(validation)* refresh the coverage-gap note after QUIC v2 and DTLS client certificates
- *(interop)* client certificates over DTLS against OpenSSL and wolfSSL
- *(tls)* share the client-certificate helpers with the DTLS engines
- *(validation)* QUIC v2 and version negotiation interop
- *(interop)* QUIC v2 and version negotiation vs quic-go
- *(interop)* P-521 and the RFC 10024 NIST hybrids across the TLS, DTLS and QUIC matrices
- *(ct)* the RFC 10024 hybrids and secp521r1 under Valgrind
- *(interop)* connection-ID cases against wolfSSL and Mbed TLS, and the DTLS 1.2 matrix for Mbed TLS
- *(interop)* un-SKIP resume-psk, add extpsk cases across the peer matrix
- PSK key-exchange modes and external PSKs (CLI, safe path, interop matrix)

### Added

- *(dtls)* RFC 9146 connection IDs on DTLS 1.2 and 1.3 (`Config::connection_id`, `ConfigBuilder::connection_id` / `connection_id_len`, `Connection::local_connection_id` / `peer_connection_id` / `datagram_allows_peer_address_update`, `dtls::peek_connection_id`), the RFC 9147 §9 `NewConnectionId` / `RequestConnectionId` messages (`Connection::request_connection_ids` / `spare_connection_ids` / `use_spare_connection_id`), the matching `pc_dtls_*` FFI, and `s_client` / `s_server -cid` / `-cid_len` with `s_client -rebind`

## [0.9.6](https://github.com/KarpelesLab/purecrypto/compare/v0.9.5...v0.9.6) - 2026-09-29

### Added

- *(cli)* negotiated-parameter report, -key_update and close_notify for the DTLS s_client / s_server
- *(dtls)* close_notify, KeyUpdate, group selection and negotiated-parameter accessors through Connection
- *(tls)* honour cipher_suites on the TLS 1.3 server
- *(cli)* pkcs12 subcommand to build and unpack PKCS#12 archives
- *(cli)* interop knobs and a negotiated-parameter report for s_client / s_server
- *(tls)* key-exchange group restriction and negotiated-parameter accessors
- *(cli)* drive the QUIC echo protocol end to end from q_client / q_server
- *(quic)* expose negotiation state, connection-ID switching and router events
- *(ct)* 32-bit client requests, portable-dispatch switch, protocol hooks and declassification points
- *(cli)* Encrypted Client Hello options and `generate-ech`
- *(tls)* ConfigBuilder::key_shares to pick the groups the client pre-shares
- *(ech)* load external key material and report ECH acceptance

### Fixed

- *(cli)* drive a DTLS connection until the handshake is over on both sides
- *(dtls)* say when the peer may still be in its handshake, and close accordingly
- *(tls)* verify (D)TLS 1.2 ECDSA signatures as hash/signature pairs, not curve-pinned schemes
- *(dtls)* put the cookie extension first in the second ClientHello
- *(dtls)* keep the DTLS 1.2 HelloVerifyRequest cookie within 32 bytes
- *(dtls)* derive DTLS 1.3 secrets under the "dtls13" HKDF label prefix
- *(cli)* s_client -reconnect takes tickets that arrive with the server's goodbye
- *(tls)* advertise psk_key_exchange_modes on every ClientHello
- *(quic)* send lost flow-control and stream control frames again
- *(dtls)* reassemble a fragmented ClientHello on the DTLS 1.2 cookie path
- *(quic)* reissue a connection ID when the peer retires one
- *(quic)* send a PING when a key update is initiated on an idle connection
- *(quic)* hold a server key update until HANDSHAKE_DONE is acknowledged
- *(quic)* answer a PATH_CHALLENGE on the path it arrived from
- *(tls)* honour TLS_EMPTY_RENEGOTIATION_INFO_SCSV in the TLS 1.2 server
- *(dtls)* hash the DTLS 1.2 handshake transcript over the DTLS headers
- *(tls)* derive the TLS 1.2 ChaCha20-Poly1305 nonce per RFC 7905
- *(dtls)* strip DTLS 1.3 record padding in constant time
- *(ech)* skip unusable ECHConfigs instead of rejecting the whole list
- *(ech)* enforce the RFC 9849 §7 checks on the inner and second hellos
- *(ech)* seal the ClientHello structure, not the handshake message

### Other

- *(interop)* lose the last flight of a DTLS handshake on purpose
- *(validation)* when the Apple peer's negotiated parameters are read
- *(interop)* read Apple's TLS metadata when the exchange is over
- *(interop)* follow the DTLS server's handshake line in the OpenSSL 1.2 matrix
- *(validation)* wolfSSL interop table — TLS 1.3, DTLS 1.2 and DTLS 1.3
- wolfSSL 5.9.4 in the interop matrix (TLS 1.3, DTLS 1.2, DTLS 1.3)
- *(interop)* wolfSSL adapter — TLS 1.3, DTLS 1.2 and DTLS 1.3, both roles
- *(interop)* DTLS 1.2 / 1.3 cases for peers that list them in `protos`
- GnuTLS interop jobs — apt 3.8.3 and 3.8.13 built with leancrypto
- *(interop)* keep the run going when a failure dump exceeds 200 lines
- *(interop)* GnuTLS adapter for the TLS 1.3 matrix, both roles
- *(validation)* LibreSSL 4.3 / 3.3 interop table
- LibreSSL interop jobs (4.3.2 from source, and the macOS system 3.3.6)
- *(interop)* LibreSSL adapter for the TLS 1.3 matrix
- TLS 1.3 interop matrix against Apple's Network.framework on macos-latest
- *(interop)* apple adapter — Network.framework client and server on macOS
- *(interop)* runner pins the server's suite too; adapters are files
- TLS 1.3 interop matrix against Windows SChannel
- *(interop)* Windows SChannel adapter via .NET SslStream
- *(interop)* let run.sh work under Git Bash on Windows
- TLS 1.3 interop job against Mbed TLS 4.2.0
- *(interop)* Mbed TLS adapter for the TLS 1.3 matrix
- TLS 1.3 interop matrix against OpenSSL 3.0, OpenSSL 3.6 and BoringSSL
- *(interop)* TLS 1.3 matrix framework with OpenSSL and BoringSSL adapters
- *(quic-interop)* generous deadlines for the loss cases, wall time per case
- *(cli)* remove the stderr/shutdown race in the s_server round-trip tests
- *(dtls)* exercise the fragmented ClientHello path against OpenSSL
- QUIC interop matrix against quic-go and OpenSSL
- *(interop)* QUIC v1 matrix against quic-go and OpenSSL in both roles
- TLS 1.2 / DTLS 1.2 cipher-suite interop matrix against OpenSSL
- *(ct)* cover the protocol record layers, the remaining schemes and the code-generation variants under Valgrind
- run the ECH interop matrix against BoringSSL
- *(ech)* interop matrix against BoringSSL's bssl tool

## [0.9.5](https://github.com/KarpelesLab/purecrypto/compare/v0.9.4...v0.9.5) - 2026-09-27

### Added

- *(ct)* Valgrind memcheck constant-time harness for x86_64 and aarch64

### Fixed

- *(bls)* keep the field arithmetic's masked reductions branch-free
- *(rsa)* compute |p - q| in key generation without branching on p < q
- *(mldsa)* decode a secret vector fully before rejecting a bad encoding
- *(bignum)* test the to_be_bytes width without branching on secret bytes
- *(rsa)* keep the barrel shifter and implicit-rejection merge branch-free

## [0.9.4](https://github.com/KarpelesLab/purecrypto/compare/v0.9.3...v0.9.4) - 2026-09-27

### Fixed

- *(tls)* fail closed on certificate validity without a clock under no_std
- *(tls)* send early_data only when the client actually offers 0-RTT
- *(tls)* release a TLS 1.2 session ticket only after the handshake completes
- *(tls)* do not let provide_signature revive a failed TLS 1.3 client
- *(ech)* never offer or accept TLS 1.2 on a real-ECH connection
- *(ech)* fail closed instead of sending cleartext SNI when no ECHConfig is usable
- *(x509)* accept only canonical dotted-quad IPv4 literals
- *(x509)* parse TBSCertificate and TBSCertList to the end
- *(signature)* floor EC curve strength in SignaturePolicy
- *(tls)* refuse certificates issued by a non-CA trust anchor
- *(tls)* wipe the formatted SSLKEYLOGFILE line
- *(tls)* wipe legacy CBC key material
- *(tls)* answer a burst of KeyUpdate requests with one KeyUpdate
- *(tls)* refuse records interleaved into a partial handshake message
- *(tls)* fragment handshake messages across records
- *(quic)* bound loss-detection work per ACK frame
- *(quic)* keep out-of-order stream fragments disjoint
- *(quic)* bound the retired-stream bookkeeping
- *(quic)* discard Version Negotiation that does not echo our CIDs
- *(quic)* drop undersized and short-DCID Initials before accepting
- *(quic)* apply the Retry decision to the first coalesced Initial
- *(tls)* resume raw-public-key client identities on TLS 1.2
- *(tls)* re-validate the carried client identity on TLS 1.3 resumption
- *(tls)* never evict a live binder from the 0-RTT replay window
- *(tls)* negotiate ALPN from the current ClientHello on TLS 1.2 resumption
- *(tls)* fail closed on client-cert verification without a clock
- *(tls)* refuse an external signature once the server connection is closed
- *(tls)* let the retry ClientHello re-present quic_transport_parameters
- *(jose)* document that a non-CRT RSA JWK runs without base blinding
- *(jose)* wipe private JWK text left in JSON parser intermediates
- *(jose)* make JSON duplicate-name checks n log n and cap object size
- *(jose)* bound JWE recipients and give PBES2 one budget per message
- *(dtls)* cap the pre-cookie ClientHello claim at 8 KiB
- *(dtls)* fail closed when verifying a chain with no clock on no_std
- *(dtls)* ignore post-handshake traffic under the retired handshake epoch
- *(dtls)* reject a second ClientKeyExchange once the master secret exists
- *(kdf)* return an error for a KBKDF PRF wider than the block buffer
- *(ffi)* refuse QUIC transport parameters outside the varint range
- *(ffi)* reject outputs that overlap inputs in the plain-length family
- *(ffi)* zero *out_len when pc_ec_self_signed_pem fails
- *(bls)* reject an empty DST in expand_message_xmd
- *(bls)* wipe scalar material left behind by scalar multiplication
- *(bls)* wipe PRK and the HKDF-Expand blocks in SecretKey::generate
- *(chunked)* wipe the decrypted prefix when one-shot decrypt fails
- *(cipher)* make the CTR counter increment branchless
- *(tls)* keep the TLS 1.2 offer when resuming a TLS 1.3 session
- *(tls)* scope stored TLS 1.2 sessions like TLS 1.3 ones
- *(tls)* resume a stored TLS 1.2 session from the version-spanning client
- *(tls)* request a session ticket when offering TLS 1.2
- *(tls)* never send an IP literal as SNI

### Other

- *(tls)* pin verification_time in fixtures so no_std test runs pass
- *(tls)* handle write_record's Result in the take_session regression test
- *(pki)* state that a missing verification time skips validity checks
- *(ffi)* document the scrypt/Argon2 zero-fill and the panic=abort caveat

## [0.9.3](https://github.com/KarpelesLab/purecrypto/compare/v0.9.2...v0.9.3) - 2026-09-27

### Added

- *(ec,hash)* make the P-256, Streebog and Whirlpool tables optional

## [0.9.2](https://github.com/KarpelesLab/purecrypto/compare/v0.9.1...v0.9.2) - 2026-09-26

### Added

- *(ec)* make the edwards25519 base table optional (ed25519-table)

## [0.9.1](https://github.com/KarpelesLab/purecrypto/compare/v0.9.0...v0.9.1) - 2026-09-17

### Added

- *(jose)* JWK, JWS and JWE (RFC 7515-7518, 8037)
- *(bls)* BLS12-381, RFC 9380 hash-to-curve and BLS signatures
- *(cipher)* AES-EAX, SEED, MORUS, AEGIS-128, Ascon v1.2 and AES-CBC-HMAC-SHA2
- *(ec)* secp160/192/224 (k1/r1/r2), brainpoolP224r1 and P320r1
- *(rsa)* multi-prime private keys and RFC 8702 SHAKE-PSS
- *(ec)* binary-field curves sect283/409/571 k1/r1 for ECDH
- *(dsa)* FIPS 186-4 DSA with RFC 6979 signing
- *(mac)* SipHash-c-d / SipHashX and VMAC-64/128
- *(chunked)* C2SP chunked encryption (Cobblestone-128/256)
- *(fpe)* NIST SP 800-38G FF1
- *(rsa)* PSS and OAEP with an MGF1 hash distinct from the message hash
- *(cipher)* AES-192-SIV (48-byte key) alongside the 128/256 forms

### Fixed

- *(ct)* route the ECH accept-signal and PKCS#12 MAC compares through ct_eq
- *(ct)* barrier symmetric-layer masks, wipe MAC/KDF scratch, UMAC verify, Falcon keygen docs
- *(ct)* constant-time RSA key generation and secret-offset copies
- *(ct)* branch-free ML-DSA hint bit and Falcon encode/sampler helpers

### Other

- *(chunked)* restore OsRng in the module example
- keep every single-feature build clippy- and rustdoc-clean; cover the new features in CI
- *(ec)* legacy-ec feature for the sub-112-bit and binary curves
- *(cipher,mac)* legacy-ciphers and vmac opt-in features; opt-in docs
- dsa, bls, fpe and chunked off by default; declare legacy-ec, legacy-ciphers and vmac
- full Wycheproof coverage (343 files) and the new modules in the validation matrix
- *(bignum)* gate the prime-testing helpers on the features that use them
- *(jose)* use cipher::CbcHmacSha2 for the CBC-HMAC content encryption
- scaffold dsa, bls, fpe, jose, chunked and binary-curve modules; convert the whole Wycheproof corpus
- Wycheproof coverage after the MGF-hash PSS/OAEP forms
- *(rsa)* drop the private-item link from the is_prime docs
- rustfmt the bignum re-exports
- *(bignum)* gate the alloc-only reciprocal helper so lean builds stay warning-free
- Wycheproof coverage and the 2026-09 constant-time review in validation.md
- *(wycheproof)* ECDH, X25519/X448 and EdDSA coverage
- *(wycheproof)* RSA PKCS#1 v1.5, PSS, OAEP and primality coverage
- *(wycheproof)* ML-KEM and ML-DSA coverage
- *(wycheproof)* ECDSA coverage for every supported curve and hash
- *(wycheproof)* HMAC, KMAC, HKDF, PBKDF2 and PBES2 coverage
- *(wycheproof)* AEAD family coverage
- *(wycheproof)* CBC, CMAC, SIV, key-wrap and XTS coverage
- *(wycheproof)* describe the vector format, policy and update procedure
- *(wycheproof)* register the per-family harness modules
- Wycheproof vector harness, converter and AES-GCM coverage

## [0.9.0](https://github.com/KarpelesLab/purecrypto/compare/v0.8.7...v0.9.0) - 2026-09-16

### Added

- *(cli)* email, URI and DN subtrees in template name constraints
- *(pkcs12)* caller-tunable parse work limits, MAC KDF on the budget
- *(fuzz)* reach the encrypted-flight TLS decoders directly
- *(quic)* [**breaking**] honour Config::cipher_suites and offer X25519MLKEM768
- *(x509,tls)* [**breaking**] enforce every nameConstraints form, critical or not
- *(tls)* [**breaking**] RFC 7250 raw public keys on TLS 1.2
- *(tls)* [**breaking**] rsa_pss_pss_* schemes, tied to the leaf's SPKI form
- *(x509)* [**breaking**] honour RSASSA-PSS-params on X.509 signatures
- *(cli)* [**breaking**] persist LMS/HSS keys in the cached form
- *(ffi)* pc_lms/pc_hss_private_to_bytes_with_cache
- *(lms)* serialize the Merkle node cache and add warm_cache()
- *(quic)* detect RFC 9002 §7.6 persistent congestion from lost packets
- *(lms)* [**breaking**] RFC 8554 §6 HSS with per-level state and a v3 key format
- *(quic)* [**breaking**] wipe the stateless-reset key on drop
- *(tls)* [**breaking**] RFC 8734 Brainpool signature schemes; refuse secp256k1/SM2 identities
- *(x509)* represent id-RSASSA-PSS public keys with their RFC 4055 restriction
- *(dtls)* negotiate ALPN over DTLS 1.2 and 1.3
- *(tls)* [**breaking**] wipe Config secrets on drop
- *(cli)* let the servers bind port 0 and report the bound port
- *(hash)* fallible BLAKE2 MAC/XOF and TurboSHAKE constructors
- *(cipher)* fallible AEAD parameter checks
- *(kdf)* add try_pbkdf2, try_hkdf and pbes2::try_encrypt
- *(tls)* extended master secret on the TLS 1.0/1.1 legacy path
- *(tls)* enforce our advertised record_size_limit on received records

### Fixed

- *(ffi)* emit the DN emailAddress in pc_cert_analyze
- *(cli)* tighten the template TOML parser to TOML 1.0
- *(cli)* refuse stray positionals, honour -pubin, `-` for every input
- *(ffi)* share the private-key loader between the TLS and QUIC configs
- *(ffi)* define every out-parameter on every return path
- *(ffi)* report PC_CLOSED on sends after a local close
- *(tls)* fail closed when only RawPublicKey was offered and the server stays silent
- *(tls)* bound KeyUpdate floods by run length, not a lifetime cap
- *(tls)* admit 2^14 + 2048-byte records under TLS 1.2 CBC suites
- *(ech)* reject a mis-sized HRR ECH extension with decode_error
- *(tls)* refuse send_application_data after our own close_notify
- *(tls)* answer a post-handshake HelloRequest with a warning, not a fatal alert
- *(quic)* map extension errors to their own CRYPTO_ERROR alerts
- *(quic)* recognise persistent congestion across loss batches
- *(tls)* offer rsa_pss_rsae_sha512 in signature_algorithms
- *(ffi)* refuse secp256k1 / SM2 identities at configuration time
- *(dtls)* enforce Extended Master Secret over DTLS 1.2
- *(cli)* name the accepted nonce range when enc rejects a nonce
- *(quic)* reject CID frames RFC 9000 19.15/19.16 forbid
- *(quic)* close stream-layer violations with their RFC 9000 error codes
- *(quic)* drive loss recovery from the RFC 9002 loss-detection timer
- *(quic)* queue CRYPTO retransmissions with their own offsets
- *(tls)* accept OCSP stapling on the TLS 1.0/1.1 legacy client and server
- *(tls)* abort with missing_extension on a ClientHello lacking mandatory extensions
- *(tls)* clamp a client record_size_limit above the maximum in the 1.2 server
- *(examples)* lean-feature builds and verified handshakes
- *(cli)* TOML `\b`/`\f` escapes, duplicate table headers, std IP parsing
- *(cli)* tighten PKI input validation and accept Ed448 signing keys
- *(cli)* validate the q_server identity before listening, keep one QUIC clock
- *(cli)* refuse a non-RSA/ECDSA key for `s_server -tls1_2` up front
- *(cli)* accept PKCS#8 RSA/EC private keys in the key loaders
- *(cli)* refuse `kdf pbkdf2 -iter 0` instead of panicking
- *(cli)* reject unknown keys in every certificate-template section
- *(cli)* treat -flag and --flag alike, refuse a trailing value flag
- *(cli)* keep CA state untouched when `ca issue` / `sign-csr` fail
- *(cli)* send close_notify when s_client / s_server echo mode exit
- *(cli)* emit IP subjectAltName entries as iPAddress, not dNSName
- *(ffi)* screen requested output lengths like input lengths
- *(ffi)* accept PKCS#8 EC private keys in set_certificate
- *(tls)* let the shared codec own the TLS 1.2 session_id bound
- *(tls)* pick the client CertificateVerify scheme from the CertificateRequest
- *(tls)* treat a change_cipher_spec before the first ClientHello as unexpected
- *(tls)* never let a stored session downgrade real ECH to a cleartext SNI
- *(tls)* build the ECH outer/inner ClientHello per draft-ietf-tls-esni-22 §6.1
- *(tls)* bound legacy_session_id to 32 bytes in the shared hello codec
- *(tls)* ignore everything received after the peer's close_notify
- *(tls)* abort on extensions the client never offered
- *(tls)* terminate on a bad Finished with decrypt_error
- *(tls)* only accept a CompressedCertificate algorithm the client advertised
- *(tls)* require the client CertificateVerify scheme to be one we offered
- *(tls)* clamp, not reject, a client record_size_limit above the protocol max
- *(tls)* echo the index of the PSK identity the server actually selected
- *(tls)* stop enforcing the sender's per-key record cap on the read side

### Other

- *(tls)* keep lean feature builds and docs clean after the sweep
- *(cli)* fail on a panic and name the expected error at every !ok site
- *(rsa)* gate the AnyPublicKey SPKI cross-check on x509
- *(lms)* fix an intra-doc link in the allocator-less build
- *(tls)* gate the master-secret test hook on tls-legacy
- *(lms)* cache Merkle nodes so signing is O(h) instead of a full keygen
- *(kdf)* gate pbes2 on the rng feature it uses
- *(tls)* split Config exhaustively for every engine builder
- *(cli)* take server ports from the listening banner and bound waits
- *(ffi,cli)* route parameter checks through the fallible KDF and AEAD APIs
- *(ffi)* say pc_quic_initiate_key_update waits for handshake confirmation
- *(tools)* correct the zkp-interop oracle instructions
- *(fuzz)* add pkcs12_parse, falcon_verify, mldsa_verify, slhdsa_verify
- *(cli)* fix claims that did not match the binary
- *(cli)* cover the key-loader, PKI-validation and QUIC/TLS 1.2 fixes
- *(cli)* wait for DTLS servers to report listening before connecting
- *(cli)* cover the DTLS retransmit backoff against a silent peer

### Changed

- *(x509)* **breaking:** `NameConstraints` is now `{ permitted, excluded }`
  of `NameSubtrees`, each listing the dNSName, iPAddress, rfc822Name,
  uniformResourceIdentifier and directoryName subtrees by form
  (`permitted_dns` → `permitted.dns`, and so on); the
  `has_unenforceable_*` flags are replaced by `NameSubtrees::unsupported_forms`,
  a bitmask over the `GeneralName` CHOICE index of the forms the crate
  cannot match (otherName, x400Address, ediPartyName, registeredID).
  `GeneralName` gains `DirectoryName(DistinguishedName)`; `DistinguishedName`
  gains `email_address` (PKCS#9 `emailAddress`, encoded as an IA5String
  after the CN) plus `with_organizational_unit` / `with_email_address`
  builders; `Certificate` gains `subject_alt_emails`, `subject_alt_uris`
  and `subject_alt_directory_names`.
- *(tls)* `RootCertStore::add_der` no longer refuses a root whose
  `nameConstraints` use a form other than dNSName / iPAddress: every form is
  now enforced, and the forms the validator cannot evaluate fail closed only
  for a certificate that presents a name of that form.

- *(tls)* **breaking:** `Config::ticket_key`, `Config::cookie_secret`,
  `Config::previous_cookie_secret` and `QuicConfig::retry_secret` are now
  `Option<tls::Secret32>` instead of `Option<[u8; 32]>`, so the keys are
  wiped when the config is dropped. The builder methods accept both a
  `[u8; 32]` and a `Secret32`; direct field writes need `.into()`.
- *(tls)* the DTLS engines now honour `Config::cipher_suites` (client) and
  negotiate `Config::alpn_protocols` (RFC 7301, both roles, DTLS 1.2 and
  1.3 — `Connection::alpn_selected` reports the result); a DTLS `Config` that
  sets a client identity, a `record_size_limit`, or RFC 7250 raw public
  keys / certificate-type preferences is refused with `InappropriateState`
  instead of silently ignored. `ConfigBuilder` documents which protocols
  honour each option, and every engine builder (TLS, DTLS, QUIC) consumes
  one exhaustive split of `Config` so a new option cannot be added without
  being classified for each protocol.

### Fixed

- *(tls)* name constraints (RFC 5280 §4.2.1.10, §6.1.4) are enforced for
  rfc822Name, uniformResourceIdentifier and directoryName subtrees, and
  whether or not the extension is critical. Previously only dNSName and
  iPAddress subtrees were evaluated; a chain carrying any other form was
  rejected outright when the extension was critical and silently
  unconstrained when it was not — so a CA/Browser Forum
  technically-constrained sub-CA (non-critical `nameConstraints` with a
  directoryName permitted subtree) received no directoryName / email / URI
  enforcement at all. rfc822Name subtrees take the mailbox, host and
  leading-dot domain forms and fall back to the subject's `emailAddress`
  attributes when the SAN has no rfc822Name; URI subtrees apply to the
  URI's host component (an IP-literal or host-less URI matches no
  permitted subtree); directoryName subtrees match by RDN prefix, each RDN
  compared byte-for-byte like issuer/subject chaining, against the subject
  DN and every directoryName SAN entry. An otherName / x400Address /
  ediPartyName / registeredID subtree now refuses only a subordinate
  certificate that actually presents a name of that form.
- *(tls)* a name form no in-scope CA constrains is unrestricted: a leaf whose
  SAN holds only rfc822Name / URI entries validates under a CA that permits
  only dNSName subtrees (it was refused as "nameless"). Only the leaf's
  commonName is held to dNSName subtrees — an intermediate's CN is a display
  name, never a hostname — so a SAN-less issuing CA below a
  dNSName-constrained root now validates; and, per RFC 5280 §6.1.3(b), a
  self-issued intermediate is not checked against the constraints.
- *(dtls)* enforce Extended Master Secret (RFC 7627 §5.3) over DTLS 1.2:
  the server refuses a ClientHello without the EMS offer and the client
  aborts when its offer is not echoed, unless
  `Config::require_extended_master_secret` is set to `false`. The engines
  offered and echoed EMS but never enforced it, so the default `true` was
  silently ignored over DTLS.

## [0.8.7](https://github.com/KarpelesLab/purecrypto/compare/v0.8.6...v0.8.7) - 2026-09-16

### Fixed

- *(dtls)* bound the DTLS 1.2 hello session_id to 32 bytes
- *(cli)* drive the DTLS retransmit timer from elapsed time, not the deadline
- *(dtls)* keep growing handshake partials across our own retransmits
- *(dtls)* re-issue a lost group HelloRetryRequest on the retransmitted ClientHello
- *(quic)* arm the PTO on the earliest per-space deadline
- *(quic)* keep the Initial packet number sequence across a Retry
- *(quic)* close with AEAD_LIMIT_REACHED instead of going silent
- *(quic)* send HANDSHAKE_DONE from the server and confirm the handshake on it
- *(quic)* pad every Initial-bearing datagram to 1200 bytes, not just the first
- *(quic)* scale the ACK Delay we send by our own ack_delay_exponent
- *(quic)* skip an unreadable coalesced packet, not the rest of the datagram
- *(quic)* never re-adopt a "first Initial" after Initial keys are discarded
- *(dtls)* refuse to build a DTLS connection from a Config that asks for ECH
- *(quic)* honour the tls::Config options the QUIC adapters dropped
- *(key)* let the boxed EC facade sign, verify and agree on Brainpool curves
- *(registry)* reject trailing junk in ML-DSA and SLH-DSA SPKIs
- *(falcon)* return an error from the key facade instead of panicking
- *(falcon)* bound compressed signatures by the reference maxsize, not sig_len
- *(tls)* apply the BEAST 1/n-1 record split to SSL 3.0 as well
- *(tls)* bound the SSL 3.0 CBC padding length by the block size
- *(tls)* signal RFC 5077 resumption through the session_id echo
- *(bignum)* make Uint repr(transparent) as its zeroize SAFETY argument assumes
- *(mac)* reduce the UMAC L3 key words without a secret-dependent division
- *(rng)* pad short wasm host entropy requests to the sentinel window
- *(x509)* enforce the PKCS#8 and PKCS#10 version fields
- *(pkcs12)* treat an absent PBES2 aes-ICVlen as the RFC 5084 default of 12
- *(pkcs12)* accept both wire encodings of an empty password
- *(x509)* make from_pem apply the same structural check as from_der
- *(x509)* reject empty SIZE (1..MAX) extension bodies
- *(x509)* cap the number of extensions per certificate
- *(xmss)* reserve the leaf index before producing a signature
- *(lms)* reserve the leaf index before producing a signature
- *(sm2)* make the SEC1 / SPKI key parsers strict
- *(rsa)* reject PKCS#1 RSAPrivateKey blobs whose version is not 0
- *(kdf)* implement core::error::Error for HkdfError and KbkdfError under no_std
- *(kdf)* treat an absent PBES2 aes-ICVlen as the RFC 5084 default of 12

### Other

- lint and document every opt-in feature on its own
- pin the signature-algorithm plumbing end to end for every key type
- match the x509, key and registry docs to what the code does
- *(falcon)* compile the test modules under alloc without std
- *(mldsa)* ACVP hedged external-interface sigGen vectors
- *(mlkem)* ACVP key-check vectors and an OpenSSL implicit-rejection pin
- *(falcon)* mutation smoke test over the whole verification surface
- *(mldsa)* pin the external interface against OpenSSL signatures
- *(zkp)* say which side accepts the degenerate whitelist case
- *(hpke)* pin the DHKEM public-key validation paths
- *(hpke)* pin the remaining RFC 9180 Appendix A vectors
- *(bignum)* cover the LE byte codec, shr1, divrem and boxed add/sub_mod
- *(hash)* add KMACXOF and long-message KMAC known-answer vectors
- *(rng)* describe which Linux entropy source the default build uses
- *(bignum)* state BoxedMontModulus::pow's actual loop bound
- *(zeroize)* wipe Box<[Z]> through the slice impl
- *(bignum)* keep inv_mod_boxed's Bézout coefficient at the modulus width
- *(slhdsa)* add ACVP signing vectors for the 192/256 sets and hedged mode
- *(ec)* pin more RFC 7748 / 8032 / 6979 vectors on untested paths
- *(ec)* state the RFC 7748 all-zero check as MAY, RFC 8446 as MUST
- *(dh)* state which protocols want the padded shared secret
- *(signature_registry)* assert ids, OIDs, and TLS schemes are unique
- *(der)* cover length-form, canonical-value, and OID-arc edge cases
- *(rsa)* pin strict full-EM comparison in PKCS#1 v1.5 verification
- *(cipher)* correct the AEZ and GCM hardware-acceleration notes
- *(cipher)* add the McGrew–Viega AES-256-GCM test cases 15 and 16
- *(cipher)* pin Poly1305's final reduction with the RFC 8439 A.3 edge cases

## [0.8.6](https://github.com/KarpelesLab/purecrypto/compare/v0.8.5...v0.8.6) - 2026-09-13

### Added

- *(falcon)* [**breaking**] verify without alloc; keep sign/keygen gated

### Fixed

- *(hash)* compile keccak_x4 only for ML-KEM, ML-DSA and SLH-DSA
- *(key)* compile dispatch_key_hash only with ec or rsa
- *(bignum)* compile is_safe_prime_boxed only for dh and tests
- *(hash)* compile the multi-buffer kernels only for their consumers
- *(cipher)* build and test cleanly without kdf, hash or alloc

### Other

- check clippy and rustdoc on every feature built on its own
- *(cli)* make the cli feature enable mldsa and slhdsa
- *(ec)* keep hazmat-edwards25519's ristretto255 links resolvable
- *(mldsa)* gate the hazmat packing tests on alloc
- keep intra-doc links resolvable in lean feature builds
- *(zkp)* gate the Vec-based zkp test suites on alloc
- *(tls)* gate tests on the features they exercise
- *(pkcs12)* gate the /tmp interop dump on std
- *(hpke)* gate the key-schedule tests on alloc
- *(ascon)* gate the SP 800-232 KAT suites on alloc
- *(xmss)* gate the signing doctest on alloc
- *(mlkem)* make the polynomial tests build without alloc
- *(rsa)* gate the encrypted-PKCS#8 round trips on kdf
- *(ec)* gate der- and std-dependent ec tests on those features
- *(kdf)* make kdf tests build without alloc
- *(zeroize)* run the Zeroizing<Vec<u8>> doctest only with alloc
- *(rng)* compile host_fill's native tests only with alloc
- let the shared hex decoders be unused in lean builds
- *(examples)* declare required-features for every example

## [0.8.5](https://github.com/KarpelesLab/purecrypto/compare/v0.8.4...v0.8.5) - 2026-09-13

### Added

- *(hpke)* [**breaking**] build without alloc
- *(zkp)* zkp-rangeproof no longer requires alloc
- *(zkp)* zkp-halfagg no longer requires alloc

### Fixed

- *(ec)* gate EC_PUBLIC_KEY_OID on the der feature
- *(zkp)* zkp-adaptor no longer requires alloc

### Other

- *(zkp)* record which modules need an allocator and why

## [0.8.4](https://github.com/KarpelesLab/purecrypto/compare/v0.8.3...v0.8.4) - 2026-09-13

### Added

- *(tls)* honour RFC 5937 trust-anchor self-constraints
- *(xts)* byte-key constructors that reject K1 == K2, plus checked sectors
- *(key)* facade impls for the fixed-curve secp256k1 ECDSA keys
- *(ec)* allocation-free secp256k1 ECDSA (`ec::secp256k1_ecdsa`)
- *(ct)* subtle-compatible select helper, ConditionallyNegatable, CtOption combinators
- *(zeroize)* add a public volatile-store `zeroize` module

### Fixed

- *(cli)* pkeyutl decrypt uses implicit rejection; s_server refuses -Verify under DTLS
- *(tls)* bound TLS 1.3 ticket lifetimes and bind tickets to the client-auth trust config
- *(quic)* hold back 0.5-RTT data when a client certificate is required
- *(quic)* scope stateless-reset detection, reject over-large stream limits
- *(quic)* enforce the final-size rule and charge flow control last
- *(quic)* bind PATH_RESPONSE to its path and charge it to the budget
- *(quic)* bound half-open connections in QuicServer
- *(quic)* harden the Retry path (bind the Retry SCID, shorter token life)
- *(quic)* only adopt keys and connection IDs from packets that authenticate
- *(quic)* close the connection on protocol and TLS errors
- *(quic)* never process 1-RTT packets before the handshake completes
- *(pqc)* wipe secret-derived intermediates on the signing and keygen paths
- *(xmss)* XmssMt::remaining() over-reported by one for the h=40 sets
- *(mldsa)* validate hazmat parameter inputs and overwrite the hint buffer
- *(falcon)* validate imported secret keys and bound the signing retry loop
- *(lms)* authenticate the HSS private-key file against child-level tampering
- *(tls)* keep the EMS-offered flag cfg-correct without the tls-legacy feature
- *(tls)* require the server's CCS before its Finished; fatal alerts are fatal
- *(tls)* per-AEAD record caps for TLS 1.2, and always allow the closing alert
- *(tls)* reject empty 1.2 handshake fragments and drain inbuf once per call
- *(tls)* harden the opt-in legacy (TLS 1.0/1.1) ServerHello path
- *(tls)* bind TLS 1.2 session tickets to the listener's trust config and clock
- *(tls)* fail closed when a DTLS server config carries client_auth
- *(tls)* never report a completed handshake after a pre-handshake close_notify
- *(tls)* wipe PSK/ticket secrets and scope sessions to their verification context
- *(tls)* tighten TLS 1.3 CertificateVerify / Certificate validation
- *(tls)* redact+wipe ECH private keys, bound the exporter's inputs
- *(tls)* bind 0-RTT to the ticket's cipher suite; reject KeyUpdate in QUIC
- *(tls)* authenticate client raw public keys against a server allowlist
- *(tls)* bound peer-influenced ClientHello inputs (HRR cookie, ticket, PSK scope)
- *(dtls)* expire retired 1.3 read epochs, refuse app data under epoch 2
- *(dtls)* drop spoofed epoch-0 server-flight messages at the 1.2 client
- *(dtls)* a spoofed ClientKeyExchange no longer drops the 1.2 server flight
- *(dtls)* commit the 1.3 client's ServerHello choices only after key agreement
- *(dtls)* a rejected spoofed ClientHello no longer wedges the 1.3 pre-cookie buffer
- *(x509)* reject trailing data in Validity and in PEM certificates
- *(tls)* normalize trailing dots and tighten dNSName matching
- *(tls)* correct RFC 5280 §6.1.5 policy wrap-up and intersection
- *(pkcs12)* enforce RFC 9579 PBMAC1 keyLength and PRF
- *(ffi)* wipe AEAD plaintext on every exit, harden slice(), zero wasm secrets
- *(cli)* refuse aliased stateful keys and stop leaking sentinel locks
- *(cli)* refuse to certify a requester-chosen host name via the CSR commonName
- *(rsa,rng,dh)* PSS-restricted keys, empty DRBG reseed, MR-base claim
- *(rsa)* never release an unverified private-op result; check e·d at parse
- *(dh)* reject a peer public key from another group
- *(dh)* require a >= 224-bit private exponent in DhGroup::from_custom
- *(rsa)* clamp Miller-Rabin rounds up to a FIPS-derived floor in keygen
- *(bignum,rsa,dh)* wipe secret moduli and exponents before free
- *(rsa)* mix fresh randomness into the private-op blinders
- *(rsa)* checked arithmetic for oversized PSS salt lengths
- *(key)* implicit rejection for facade PKCS#1 v1.5 decrypt; reject foreign MGF1
- *(rsa)* fold the expected-length check into PKCS#1 v1.5 implicit rejection
- *(ec)* validate the optional fields of SEC1 / PKCS#8 EC private keys
- *(zkp)* hedge the whitelist ring nonce against RNG failure
- *(zkp)* derive the asset generator without a parity branch
- *(ec)* branch-free window gathers and volatile wiping in scalar mult
- *(sm2)* stop signing from looping forever on permanent failures
- *(kdf)* cheap parameter validation for scrypt, KBKDF and PBES2
- *(hash,kdf)* wipe secret intermediates left by finalization
- *(hash)* floor the tag length the default Mac::verify accepts, and
- *(hash)* skip the BLAKE2 key block for an empty MAC key
- *(kdf)* key every KBKDF HMAC block from the same keyed state
- *(cipher,hpke)* wipe secret intermediates left on the stack and heap
- *(mac)* make UMAC's POLY and L3 arithmetic constant time
- *(gcm)* validate the untrusted hw AES schedule before the fused kernel

### Other

- *(zeroize)* wipe slices a machine word at a time
- *(cipher)* keep the ChaCha20-Poly1305 per-record OTK wipe non-volatile
- *(falcon,zkp,ffi,pkcs12)* wipe the last hand-rolled secret clears
- *(pqc,kdf,bignum)* wipe secrets through Zeroize
- *(ec)* wipe scalars, nonces and ladder state through Zeroize
- *(cipher)* wipe key schedules and mode state through Zeroize
- *(zeroize)* route the remaining local `wipe` helpers through Zeroize
- *(cli)* document CSR subject/SAN vetting, -subj, -allow-cn-hostname
- *(quic)* rustfmt, misplaced test attributes, export DEFAULT_MAX_HALF_OPEN
- *(tls)* rustfmt the new DTLS client-auth and close_notify tests
- *(dtls)* a mid-handshake close_notify can never report a complete handshake
- *(dtls)* keep the record-count grace test unchanged
- *(rsa)* rustfmt + clippy fixes for the audit changes
- *(ec,zkp)* drop two intra-doc links to private items
- *(hash)* make the hardware SHA backends unsafe fns
- *(cipher)* state the single AEAD buffer contract on tag failure
- *(deps)* bump compcol to 0.6
- *(cli)* widen the q_client retry window on the QUIC loopback test
- build docs.rs with all features; fix a default-features intra-doc link
- restructure the README; add CLI and signature-registry references

## [0.8.3](https://github.com/KarpelesLab/purecrypto/compare/v0.8.2...v0.8.3) - 2026-09-08

### Added

- *(dtls)* accept cookies under the previous cookie secret across a rotation
- *(dtls)* DTLS 1.3 post-handshake KeyUpdate and NewSessionTicket

### Fixed

- *(falcon)* make the FPEMU branch-free (constant-time fpr arithmetic)
- *(tls)* forward previous_cookie_secret and max_record_size to the DTLS engines
- *(dtls)* fragment handshake messages across MTU-sized records; hard-error record overflow
- *(dtls)* keep the epoch-2 read keys after the handshake so a retransmitted Finished is re-ACKed
- *(dtls)* make the DTLS 1.3 hello wire format match RFC 9147 §5.3
- *(tls)* surface truncation as UnexpectedEof in the blocking Stream adapter
- *(tls)* deliver read-path replies and fatal alerts on the tokio/mio surfaces
- *(tls)* bind the post-HRR PSK binder to the HRR-inclusive transcript
- *(cli)* stamp the persisted crlnumber counter into emitted CRLs as cRLNumber
- *(signature_registry)* add SignaturePolicy::try_permit for fallible allow-list ids
- *(cli)* require a real CA cert + its own key for x509 -req and ca issue/sign-csr
- *(tls)* verify the signing key matches the leaf certificate at config time
- *(quic)* let PTO probes past a full congestion window (RFC 9002 §7.5)
- *(quic)* per-path anti-amplification accounting (RFC 9000 §8.1, §9.3.1)

### Other

- *(falcon)* document the constant-time FPEMU contract
- *(falcon)* snapshot the variable-time fpr as a test-only reference

## [0.8.2](https://github.com/KarpelesLab/purecrypto/compare/v0.8.1...v0.8.2) - 2026-09-08

### Added

- *(x509)* CrlBuilder::crl_number emits the mandatory cRLNumber extension
- *(zkp)* Borromean-ring range proofs, byte-exact with the reference
- *(zkp)* implement asset surjection proofs (Confidential Assets)
- *(zkp)* half-aggregation of BIP340 Schnorr signatures
- *(zkp)* Pedersen commitments and Confidential Assets generators
- *(zkp)* ECDSA sign-to-contract over secp256k1, byte-exact with secp256k1-zkp
- *(zkp)* ECDSA adaptor signatures (encrypt/verify/decrypt/recover)
- *(zkp)* ring-signature address whitelisting (Elements/Liquid)
- *(secp256k1)* implement BIP340 Schnorr signatures
- *(zkp)* scaffold secp256k1 zero-knowledge extension modules

### Fixed

- *(ffi)* mark PcStatus #[non_exhaustive]
- *(dtls)* retransmit handshake records under fresh sequence numbers
- *(dtls)* harden the DTLS 1.2 engines' ClientHello and final-flight paths
- *(dtls)* harden the DTLS 1.3 engines' pre-key handshake paths
- *(dtls)* bound reassembler admission to the flight window and add eviction
- *(tls)* domain-separate session tickets and bind them to client authentication
- *(tls)* tighten ClientHello/HRR/EE validation, ticket caching and secret Debug output
- *(tls)* scan the version-peek buffer incrementally; reject zero-length handshake fragments
- *(tls)* refuse handshake bytes that span a read-key change
- *(tls)* reject early_data in EncryptedExtensions when the PSK was not selected
- *(tls)* park the TLS 1.2 engines in Closed on a received fatal alert
- *(tls)* TLS 1.2 client accepts exactly one NewSessionTicket per handshake
- *(cli,web)* screen CSR before allocating an index; unconditional -insecure warning; fail-closed random_get
- *(cli)* open the CA ledger and keylog with O_NOFOLLOW; refuse a permissive keylog
- *(cli)* s_client and tls_get fail on TCP EOF without close_notify
- *(ffi)* bound pc_ec_self_signed_pem validity; strict version range; AEAD doc
- *(ffi)* surface close_notify and fatal alerts through the C ABI
- *(ffi)* let DTLS cookie servers bind the peer address; refuse incomplete configs by name
- *(rsa)* tighten key-import/keygen validation and wipe private-op scratch
- *(dh)* interoperate with primitive-root generators; bound and speed up custom-group validation
- *(bignum)* branch-free window-index compare in the modexp table gathers
- *(pki)* cap the RFC 5280 policy tree and per-cert policy extension sizes
- *(ech)* bound GREASE enc+payload to the HKDF-SHA-256 expansion limit
- *(pki)* validate stapled OCSP against the leaf's real issuer, not cert_chain[1]
- *(mldsa)* gate the `Vec` imports on the features that use them
- *(slhdsa)* accept empty messages as FIPS 205 permits
- *(falcon)* reject compressed coefficients with magnitude >= 2048
- *(pqc)* zeroize secret temporaries in the ML-KEM, SLH-DSA, XMSS and LMS kernels
- *(cipher)* enforce the RFC 5297 S2V component limit in AES-SIV
- *(cipher)* wipe leftover key-material stack temporaries
- *(aez)* scrub output on tag failure, never write the genuine tag, bound tau
- *(cipher)* wipe ChaCha20 state and keystream stack temporaries
- *(zkp)* surjection initialize fails fast when no input matches
- *(zkp)* rangeproof::sign fails closed on a mismatched opening
- *(zkp)* make rangeproof parameter selection constant time in the value
- *(zkp)* wipe the remaining secret intermediates in the zkp provers
- *(zkp)* redact and wipe rangeproof::Rewound
- *(zkp)* reject an R on infinity in surjection and whitelist verify
- *(zkp)* reject rangeproofs with unused sign-bit padding set
- *(ec)* wipe scalar byte copies in 25519 hazmat mul; redact point Debug output
- *(secp256k1)* derive field-reduction masks without a branch
- *(secp256k1)* zeroise the BIP340 nonce hasher and the aux mask in sign()
- *(zkp)* halfagg inc_aggregate rejects a non-canonical input aggregate
- *(zkp)* wipe secret temporaries in Pedersen hash-to-curve and the RFC 6979 DRBG
- *(zkp)* adaptor verify/recover reject r = 0, zero DLEQ scalars; branch-free low-S
- *(zkp)* build the Pedersen generator H by construction, never by fallback
- *(ec)* SM2 re-encoders stay total for wide components; wipe SM2 transient secrets
- *(ec)* BoxedEcdhPrivateKey::curve() instead of recomputing d*G for the curve id
- *(key)* Ed448 facade signs via try_sign_ctx; oversize context is an error
- *(ec)* registry SPKI parsers reject trailing bytes like x509::pubkey does
- *(ec)* non-short-circuiting range check on secret P-256 scalars
- *(ec)* branch-free secret-index compare in the edwards25519 table gathers
- *(ec)* Ed448 PKCS#8 parser skips v2 attributes/publicKey and rejects trailing bytes
- *(ec)* wipe transient EdDSA / X25519 / X448 signing and DH secrets
- *(rng)* chunk wasm host entropy requests and verify each chunk was filled
- *(kdf)* report over-wide keyLength/ICV INTEGERs as BadEncoding
- *(rng)* fail closed when getrandom(2) returns an impossible byte count
- *(hash,kdf)* close secret-wiping gaps on the consuming finalize paths
- *(hash)* re-check CPU features inside the safe SIMD kernel wrappers
- *(hash)* validate the TurboSHAKE domain byte in release builds
- *(hash)* reject ParallelHash block size B == 0
- *(hash)* bound BLAKE2X output length and reject reads past it
- *(quic)* bounds-check wire lengths in u64 before narrowing to usize
- *(quic)* discard Retry after any server Initial/Handshake was processed

### Other

- *(mldsa)* negative tests for hint encoding, z-norm bound and context length
- *(cipher)* pin the CTS, long-AAD CCM, non-96-bit-IV GCM and multi-block GCM-SIV KATs
- *(cipher)* state the fused-path decrypt-then-restore caveat on Gcm::decrypt
- *(secp256k1)* describe the actual scalar-mul window and the native field backend
- *(ec)* reject non-canonical R/A encodings; document cofactored verify
- *(ec)* X25519/X448 small-order peer tests cover every low-order u
- *(zkp)* record rangeproof interop status; fix the harness README
- *(zkp)* record surjection-proof interop status
- *(zkp)* enable the halfagg module in the oracle build script

## [0.8.1](https://github.com/KarpelesLab/purecrypto/compare/v0.8.0...v0.8.1) - 2026-09-05

### Added

- *(x509)* make Certificate::has_subject_alt_name public
- *(x509)* Time::utc_checked, a validating calendar constructor
- *(x509)* OcspCheckOptions::with_max_age for responses without nextUpdate
- *(quic)* RFC 9000 §9.6 server preferred address
- *(quic)* RFC 9001 §4.6 0-RTT — session resumption and early data
- *(quic)* RFC 9000 §9 connection migration
- *(quic)* graceful close (RFC 9000 §10.2) and a stream writability signal

### Fixed

- *(key)* append the Brainpool Algorithm variants instead of inserting them
- *(ec)* SM2 all-zero KDF check on decrypt, and an encrypt hang on empty input
- *(ec)* reduce over-wide scalars in weierstrass::scalar_mul
- *(ec)* zeroize the ECDSA nonce and the RFC 6979 DRBG state
- *(rsa)* fresh per-operation blinder, CT qInv export, RFC 8017 range check
- *(ec)* bound r/s width when parsing DER ECDSA/SM2 signatures
- *(ec)* reject small-order Ed25519/Ed448 public keys in verify
- *(tls)* bound KeyUpdate, skip rejected 0-RTT, surface write-cap failures
- *(tls/ech)* don't fall back to the outer CH on post-authentication failures
- *(tls)* honour TLS_FALLBACK_SCSV in the TLS 1.2 server
- *(tls)* reject a repeated TLS 1.2 CertificateRequest, and SSLv3+SHA-256 CBC
- *(tls)* remove the secret-sized allocation from the Lucky13 equaliser
- *(cli)* templates stop copying CSR SANs by default; validate OID arcs (C-2, C-8.1)
- *(cli)* `rand -out FILE` must not be world-readable (C-7)
- *(cli)* share the hardened file-write helpers from util.rs (C-6)
- *(cli)* bound TOML value recursion and decode basic strings as UTF-8 (C-5, C-8.5)
- *(cli)* constrain `x509 -req -ca` and stop certifying CSR SANs (C-2, C-3, C-4)
- *(cli)* CA issuance hardening — random serials, SAN vetting, CSR policy (C-1, C-2, C-4, C-6, C-8)
- *(ffi)* compute the scrypt cost ceiling without overflowing (F-1 follow-up)
- *(rng)* fail closed when the wasm host entropy import writes nothing (F-3)
- *(rng)* make the armv7 getrandom(2) backend actually compile (F-2)
- *(ffi)* wipe the caller's private scalar in pc_x25519/pc_x448 (F-4)
- *(ffi)* cap the memory-hard KDF cost parameters (F-1)
- *(mldsa)* length-guard the hazmat decoders instead of panicking
- *(falcon)* bound generated f, g, F to what the compact encoding holds
- *(falcon)* pin the signature encoding to remove cross-format malleability
- *(falcon)* wipe the expanded key, and correct the constant-time claims
- *(pkcs12)* bound aggregate KDF work and bag counts on parse
- *(der)* validate the joint first sub-identifier in encode_oid_arcs
- *(der)* reject the X.690 high-tag-number identifier form
- *(key)* report the real curve for Brainpool and SM2 EC keys
- *(quic)* reject nonce-reusing Retry, degenerate preferred addresses, bogus RETIRE
- *(quic)* drain bytes_in_flight, keep ACKs flowing, and validate paths
- *(quic)* bound server-side connection state and always arm the idle timer
- *(quic)* stop the Retry reflection amplifier and path-scope the AMP budget
- wipe key-derived stack temporaries in Poly1305 AVX2 and 3 key schedules
- *(des)* cache-line-align the S-boxes; wipe Cbc64's chaining value
- *(aegis)* reject an oversized no-alloc ciphertext instead of aborting
- *(blake2)* enforce the MAC output length in release builds
- *(gmac)* stream the message into GHASH instead of buffering it
- *(hmac)* wipe the key-derived constructor temporaries
- *(ctr)* wipe the windowed keystream buffer before returning
- *(chacha20)* zeroize the key on drop
- *(keccak)* assert the wide-sponge absorb invariants in release builds
- *(blake3)* type-enforce the SIMD chunk-kernel input length
- *(x509)* cross-check CtLog.log_id against SHA-256(spki_der)
- *(x509)* bound and tighten CRL extension parsing
- *(x509)* reject an IssuingDistributionPoint CRL regardless of criticality
- *(x509)* count distinct CT logs in verify_embedded_scts, not SCT elements
- *(x509)* reject unrecognized critical OCSP extensions
- *(pki)* bound peer-controlled CRL verification work in check_revocation
- *(pki)* close the wildcard-SAN bypass of excluded name-constraint subtrees
- *(pki)* ignore commonName whenever a subjectAltName extension is present
- *(dtls)* security audit — clock fallback, cookie address binding, reassembly wedge
- *(quic)* bound peer-driven MAX_STREAMS growth and retire closed streams
- *(quic)* cap out-of-order receive buffering by bytes, not just fragments
- *(quic)* reject empty NEW_TOKEN and out-of-range STREAM extents
- *(quic)* harden the varint encoder against out-of-range values

### Other

- make the Intel SDE AVX-512 job manual-dispatch only
- *(ec)* cover the true edwards448 4-torsion set
- *(tls)* stop re-copying the buffered ClientHello on every peek
- *(cli)* regression coverage for the CA/x509 findings; update docs for the new defaults
- *(ffi)* declare the six undeclared exports in the public header (F-6)
- cargo fmt
- *(keccak)* wipe only the live prefix of the wide sponge state
- correct three misleading security caveats
- *(ascon)* describe what decrypt actually does to the caller's buffer
- exercise the AVX-512 kernels under Intel SDE, and announce every skip

## [0.8.0](https://github.com/KarpelesLab/purecrypto/compare/v0.7.0...v0.8.0) - 2026-09-03

### Fixed

- *(lint)* unbreak CI under Clippy 1.98's new lints

### Other

- *(bignum,rsa)* window the fixed-width modexp; cache the CRT Montgomery contexts
- *(keccak)* 8-way AVX-512 Keccak; wire ML-KEM/ML-DSA/SLH-DSA to it
- *(hash)* 16-lane AVX-512 multi-buffer SHA-256; use it in SLH-DSA/XMSS/LMS
- *(blake3)* AVX-512 16-chunk kernel (~1.45x over AVX2)
- *(chacha20)* AVX-512 16-block keystream kernel (1.9x over AVX2)
- [**breaking**] raise MSRV to Rust 1.89

## [0.7.0](https://github.com/KarpelesLab/purecrypto/compare/v0.6.29...v0.7.0) - 2026-08-13

### Added

- *(kdf)* multi-part HKDF extract/expand; document why dh needs alloc
- *(aez)* AEZ encryption and decryption without alloc
- *(slhdsa)* SLH-DSA keygen, signing and verification without alloc
- *(mldsa)* [**breaking**] ML-DSA keygen, signing and verification without alloc
- *(xmss)* XMSS / XMSS^MT verification without alloc
- *(lms)* single-tree LMS without alloc
- *(rsa)* allocator-free PKCS#1 v1.5, PSS and OAEP
- *(ec)* [**breaking**] make the fixed-curve primitives usable without alloc

### Fixed

- *(ct)* close constant-time gaps found in the secret-dependent paths
- *(rsa)* make `features = ["rsa"]` build without alloc, as it already claimed

### Other

- *(hash)* report skip-vs-run for the hardware SHA differential tests
- SHA-1 hardware acceleration (SHA-NI / ARMv8 sha1)

## [0.6.29](https://github.com/KarpelesLab/purecrypto/compare/v0.6.28...v0.6.29) - 2026-07-27

### Other

- one dispatch bridge for runtime-to-generic digest selection
- crate-wide HashAlgorithm enum, DynDigest trait, runtime Hasher
- fuller philosophy section

## [0.6.28](https://github.com/KarpelesLab/purecrypto/compare/v0.6.27...v0.6.28) - 2026-07-22

### Other

- X.509 analyzer tool
- pc_cert_analyze — JSON summary of an X.509 certificate
- real crypto tools + fix static ML-DSA demo
- JS-friendly CSR-to-PEM wrappers for EC / Ed25519 / RSA
- WebAssembly demo site + GitHub Pages deploy
- add pc_malloc / pc_free for WebAssembly hosts
- wasm support + modular TLS (mldsa/dtls opt-out)

## [0.6.27](https://github.com/KarpelesLab/purecrypto/compare/v0.6.26...v0.6.27) - 2026-07-10

### Other

- variable-time double-scalar multiplication in ECDSA verification
- native Solinas field backend + addition-chain inversion for P-256
- batch expand_mask through the 4-way Keccak kernel
- batch SHAKE WOTS+ and FORS through the 4-way Keccak kernel
- stitched AES-CTR+GHASH loop, Karatsuba PCLMUL, 8-block aggregation
- 51-bit-radix field, const constants, addition-chain inversion, vartime verify
- mlkem, mldsa: batch expansion XOFs through the 4-way Keccak kernel
- 4-way AVX2 KeccakP1600times4 kernel
- lane-complemented, fully unrolled Keccak-p round
- 4-way AVX2 multi-buffer SHA-512; batch all SHA-2 SLH-DSA sets
- precomputed fixed-base comb tables for P-256 and edwards25519 [k]G
- dedicated constant-time Montgomery squaring in both backends
- AVX2 two-stripe parallel-Horner evaluation (~2x MAC throughput)
- redact secrets from BoxedRsaPrivateKey's Debug output
- fixed 4-bit window scalar mul for secp256k1 and boxed Weierstrass
- fixed 4-bit window scalar mult; drop duplicate z-squaring
- fixed 4-bit window scalar mul + dedicated RCB Alg 6 doubling
- allocation-free CIOS core for the boxed exponentiation ladders
- CRT private op with per-prime Fermat-inverted blinding (3.7x sign)

## [0.6.26](https://github.com/KarpelesLab/purecrypto/compare/v0.6.25...v0.6.26) - 2026-07-04

### Other

- *(hash)* cross-check new digests against independent implementations
- make workflow_dispatch the sole trigger for release-binaries
- add Streebog, Whirlpool, MarsupilamiFourteen and MD2
- peek_initial_sni — handle coalesced Initial packets

## [0.6.25](https://github.com/KarpelesLab/purecrypto/compare/v0.6.24...v0.6.25) - 2026-06-25

### Other

- *(cli)* de-flake q_client_q_server_roundtrip on slow CI hosts
- add peek_initial_sni — pre-handshake SNI/ALPN for HTTP/3 cert selection
- client-side TLS 1.2/1.3 version negotiation (hybrid ClientHello + downgrade)

## [0.6.24](https://github.com/KarpelesLab/purecrypto/compare/v0.6.23...v0.6.24) - 2026-06-25

### Other

- lazy single-engine server front-end (build one engine, not both)
- negotiate TLS 1.2 or 1.3 from the ClientHello on a spanning server
- group hex literal to satisfy clippy::unusual_byte_groupings
- reject duplicate CertificateRequest in TLS 1.3 client
- *(tls)* flag verify_certificates(false) as MITM-open in docs
- zeroize XOF reader buffers on drop
- *(kdf/argon2)* note m_cost/t_cost are unbounded for untrusted input
- *(kdf/scrypt)* correct enforced-bound description, note p is unbounded
- reject empty salt and password
- correct overstated constant-time docs for the FPEMU
- validate imported secret keys against the NTRU equation
- reject trailing whole zero bytes in unpadded signatures
- add defense-in-depth debug_asserts
- reject trailing junk in EdDSA/X25519/X448 PKCS#8 parsers
- enforce cRLSign keyUsage on CRL signers (RFC 5280 §6.3.3)
- *(readme)* PQC PKCS#8 now fully interoperable with OpenSSL 3.5
- emit LAMPS CHOICE PKCS#8 private keys (OpenSSL 3.5 interop)
- *(readme)* drop ✅ badges from the capability table

## [0.6.23](https://github.com/KarpelesLab/purecrypto/compare/v0.6.22...v0.6.23) - 2026-06-25

### Other

- *(readme)* drop dated "Status: mostly stable" blockquote
- add non-consuming peek_client_hello for per-connection cert selection

## [0.6.22](https://github.com/KarpelesLab/purecrypto/compare/v0.6.21...v0.6.22) - 2026-06-25

### Other

- fix a broken intra-doc link in next_timeout's docs
- self_signed_with_sans accepts any signing key, not just RSA
- read & set IP ECN on the QUIC sockets (Linux)
- implement ECN — counting, ACK echo, CE reaction, validation
- wire ech_outer_extensions compression into the handshake
- drive q_server through the QuicServer router
- add a QuicServer connection router with stateless-reset emission
- derive stateless-reset tokens from a static key (RFC 9000 §10.3.1)
- send a RawPublicKey client certificate for mTLS (RFC 7250 §4.4)
- implement the RFC 9000 §10.1 idle timeout
- expose exporter, 0-RTT send, and resumption on the public Connection
- fix stale claims found in the documentation audit
- *(quic)* correct stale "Phase 4" capability claims in connection.rs
- let Miri run the getrandom path via the /dev/urandom fallback

## [0.6.21](https://github.com/KarpelesLab/purecrypto/compare/v0.6.20...v0.6.21) - 2026-06-24

### Other

- record OpenSSL DTLS/QUIC server interop and shipped ML-KEM ACVP corpus
- fix ServerHello interop with OpenSSL (legacy_version + renegotiation_info)
- *(mlkem)* add genuine NIST ACVP ML-KEM known-answer tests
- lead with the modular / feature-gated positioning in the README
- drop DRAFT notes from threat-model and recommended-usage
- add validation matrix, recommended-usage, threat model, benchmarks + SECURITY.md
- fix stated MSRV in README (1.88, not 1.95)

## [0.6.20](https://github.com/KarpelesLab/purecrypto/compare/v0.6.19...v0.6.20) - 2026-06-24

### Added

- *(key)* parse ML-KEM from PKCS#8/SPKI + unified outer AnyKey enum
- *(key)* parse X25519/X448 from PKCS#8 + SPKI (AnyPrivateKey/AnyPublicKey)

### Fixed

- *(x509)* gate the anykey module on `key`, not just `mlkem`

### Other

- list the `key` module in the README + fix its feature comment

## [0.6.19](https://github.com/KarpelesLab/purecrypto/compare/v0.6.18...v0.6.19) - 2026-06-24

### Added

- *(ec)* add X25519PrivateKey/X448PrivateKey::to_bytes
- *(key)* impl PrivateKey/PublicKey for AnyPrivateKey/AnyPublicKey
- *(key)* surface AnyPrivateKey/AnyPublicKey from key + into_dyn() bridges
- *(cli)* route pkeyutl sign/verify through the unified key traits
- *(key)* generic from_pkcs8/from_spki decoders + ECDSA/SM2 DER encoding option
- *(key)* unified asymmetric-key traits (PrivateKey/PublicKey + capabilities)

### Other

- *(tls)* deprecate the PrivateKey alias since 0.6.19, not 0.7.0
- *(key)* tighten the facade — drop capability traits, de-scope KEM/stateful, self-validating params

## [0.6.18](https://github.com/KarpelesLab/purecrypto/compare/v0.6.17...v0.6.18) - 2026-06-22

### Other

- export the fallible try_hkdf_expand / HkdfError publicly
- wipe interactive passphrase buffer; warn on weak work factors
- document non-thread-safety of stateful OTS signers
- clamp peer active_connection_id_limit to a sane ceiling
- clamp ack_delay to peer max_ack_delay in update_rtt
- reject send-half frames on peer-initiated uni streams before lazy creation
- make unpack_signed total with internal bounds check (audit Low #1)
- assert wots_msg_csum accumulator bound (audit Low #3)
- remove expand panic-on-mismatch; document X25519 validation gap (audit Low #2)
- add fallible try_hkdf_expand variant (audit Low #4)
- guard scalar_mul against over-wide scalars (Low, latent)
- fail loud on non-coprime qInv in to_pkcs1_der (Low)
- parse INTEGER length via DER reader, not a fixed offset
- decode DN attribute values per their ASN.1 string tag
- bound PBMAC1 keyLength before pre-auth PBKDF2/allocation
- fail closed on critical crlExtensions and entry extensions
- close hostname-skip, HRR-group, and session_id parity gaps
- reject SKE group not in offered supported_groups
- tls 1.2 server: enforce validated client cert when mTLS is required
- tls 1.2/1.3: scrub transient premaster, key_block and shared secrets
- key 0-RTT anti-replay window on the selected PSK binder
- larger default GREASE payload; bounds-safe outer-ext decode
- remap surviving parent indices in inhibited-mapping prune
- exclude self-issued from pathLen, chain EKU to intermediates
- surface truncation on EOF without close_notify; zeroize plaintext

## [0.6.17](https://github.com/KarpelesLab/purecrypto/compare/v0.6.16...v0.6.17) - 2026-06-22

### Other

- optional tokio + mio I/O surfaces over the sans-I/O engine
- require caller-provided entropy; the sans-I/O engine no longer defaults to OsRng
- expose Readiness via std AsFd/AsRawFd for clean async integration
- transparent pluggable private keys (PrivateKey trait + Connection::drive)
- tls_external_signing — TPM/HSM suspend/resume driver loop
- two-phase prepare/finish signing for offline (TPM/HSM) CA keys
- external ServerKeyExchange signing (suspend/resume)
- external CertificateVerify signing — DTLS 1.3 server
- external CertificateVerify signing — TLS 1.3 client mTLS
- external (suspend/resume) CertificateVerify signing — TLS 1.3 server

## [0.6.16](https://github.com/KarpelesLab/purecrypto/compare/v0.6.15...v0.6.16) - 2026-06-22

### Other

- injectable entropy source (Config::rng / EntropySource)
- narrow the state-machine modules' blanket allow to unreachable_pub
- narrow the server modules' blanket allow to unreachable_pub
- share the CT PKCS#1 v1.5 padding check and the rsaEncryption OID
- add SuiteParams::crypter to collapse RecordCrypter::new sites
- share limb helpers between boxed and boxed_montgomery
- share the windowed-CTR keystream loop between GCM and GCM-SIV
- dedup shared helpers (wipe, ALPN/cert/keylog loaders)
- share one big-endian hex decoder across the curve field modules
- funnel ServerConfig constructors through one from_key
- share the AVX2 8x8 transpose between SHA-256-MB and BLAKE3
- use public-exponent ladder for the public operation
- reuse keyed HMAC across iterations; reuse scrypt BlockMix scratch
- clear stale dead-code allows; scope the staged ones
- consolidate dead-code allows; drop vestigial helpers
- drop blanket dead-code allows; gate test-only helpers
- remove stale dead-code suppressions and dead bookkeeping

## [0.6.15](https://github.com/KarpelesLab/purecrypto/compare/v0.6.14...v0.6.15) - 2026-06-22

### Other

- fail closed on 0-RTT with no active anti-replay defense
- assert tree/leaf index lengths fit u64 in split_digest
- constant-time PKCS#7 padding strip; clarify MIN_ITERATIONS
- don't fatally close on STOP_SENDING/MAX_STREAM_DATA for an
- zeroize const-generic ECDSA/ECDH private keys on drop
- guard >=128 shifts in rint/floor/trunc (panic-DoS hardening)
- public keygen/sign API + compact key serialization (Phase 5)
- signing — ffSampling preimage + compression (Phase 4)
- key generation — NTRUGen/NTRUSolve/Reduce + public key (Phase 3)
- LDL tree (ffLDL) + fast-Fourier sampling (ffSampling) (Phase 2)
- FFT over emulated double + constant-time Gaussian sampler (Phase 1)
- emulated constant-time IEEE-754 double (Phase 0 of keygen+sign)
- wire Brainpool curves into pc_ec_sign/verify (integration fixup)
- add RFC 7292 PFX parse + build with OpenSSL interop
- add FN-DSA (FIPS 206) signature verification (verify-only)
- add RFC 5280 §6.1 policy-tree processing and RFC 6962 SCT/CT verification
- add Brainpool curves (RFC 5639) with ECDSA support
- add constant-time Camellia (RFC 3713) and ARIA (RFC 5794)

## [0.6.14](https://github.com/KarpelesLab/purecrypto/compare/v0.6.13...v0.6.14) - 2026-06-19

### Other

- lower to Rust 1.88 and add a CI job that enforces it

## [0.6.13](https://github.com/KarpelesLab/purecrypto/compare/v0.6.12...v0.6.13) - 2026-06-16

### Other

- fix Duration-overflow panic in out_of_order loss test (CI flake)
- strict-DER finish() on RSA SPKI + ct PATH_RESPONSE compare
- server SHOULD try all configs sharing a config_id before reject
- reject out-of-range AES-CCM nonce with clean die() instead of panic
- add differential test guarding aggregated-reduction GHASH
- scrub secret modexp Vec<Limb> scratch on drop

## [0.6.12](https://github.com/KarpelesLab/purecrypto/compare/v0.6.11...v0.6.12) - 2026-06-15

### Other

- widen stateful-sign lock budget 3s -> 30s (fix CI flake)
- fix aarch64 aggregated-GHASH block byte order
- 4-bit windowed constant-time modexp (~1.55x RSA-2048 sign)
- aggregated-reduction GHASH (~2.8x on AES-GCM)
- AVX2 8-way keystream (~2.2x on ChaCha20-Poly1305)
- 8-way multi-buffer PRF_keygen for expand_seed
- batch WOTS+ F-chains through 8-way SHA-256 kernel (SHA-2 n=16)
- batch LM-OTS public_key Winternitz chains through AVX2 multi-buffer SHA-256
- multi-buffer AVX2 SHA-256, batched into XMSS WOTS+
- AVX2 8-way SIMD chunk backend (~2.5x on bulk)
- register-resident multi-block SHA-NI / sha2 compression
- reject PSK binders that are not 32 or 48 bytes at parse
- add configurable salt-length sign/verify (strict default)
- enforce canonical DER INTEGER encoding on key import
- reject STOP_SENDING on receive-only stream as STREAM_STATE_ERROR
- park connection in Closed state on received fatal alert

## [0.6.11](https://github.com/KarpelesLab/purecrypto/compare/v0.6.10...v0.6.11) - 2026-06-11

### Fixed

- *(ct)* normalize Choice::from with branchless != 0 instead of & 1
- *(cmac)* make inherent Cmac::verify length-strict (reject truncated/empty tags)

### Other

- scrub per-call AEAD/key-wrap/MAC key copies on drop
- collapse nested if-let to satisfy clippy collapsible_if
- normalize rustfmt formatting on CLI -len cap paths
- enforce strict no-trailing-bytes finish() on ResponseData and SingleResponse
- route typed verify_signature through algid-consistency check
- reject trailing bytes after the iPAddress SAN SEQUENCE
- cap caller-controlled output lengths and reject empty AEAD nonce
- warn on world-readable private-key reads in pkey and pkeyutl
- scrub leftover secret-key and cookie/retry-secret stack copies
- reject NULL output before burning a stateful LMS/XMSS one-time key
- cap caller counts before reserving and validate ALPN entries
- wipe decrypted QUIC stream plaintext in pc_quic_stream_read
- zeroize seed copies in LmsPrivateKey/HssPrivateKey generate
- zeroize the random message m in encapsulate
- fix XMSS^MT h=40 leaf-index wrap to 0 at exhaustion (OTS reuse)
- reject app data after EndOfEarlyData but before client Finished
- cap EncryptedExtensions extension count to keep dup scan linear
- cap TLS 1.2 / legacy handshake reassembly buffer
- drop conflicting overlapping fragments, not genuine bytes
- silently drop spoofable plaintext handshake records mid-handshake
- fix L-3 conn flow-control leak for bytes discarded after STOP_SENDING
- fix L-2 retire_prior_to retiring the in-use outbound DCID
- fix L-1 unbounded ACK-range tracking (quadratic insert DoS)
- fix H-1 self-initiated key update desync + replay-window reset
- declare the API mostly stable and sync drifted sections

## [0.6.10](https://github.com/KarpelesLab/purecrypto/compare/v0.6.9...v0.6.10) - 2026-06-10

### Other

- wipe the minted QUIC retry secret stack copy
- zeroize TLS 1.3 key-schedule secrets on drop
- never leak the inner SNI on a non-confirming HelloRetryRequest
- real cookie max-age when the caller never drives the clock
- surface authenticated DTLS 1.3 alerts instead of discarding them
- release handshake flights on peer response so connections outlive GiveUp
- only acknowledge handshake records, never ACK-of-ACK (RFC 9147 §7)
- accept PKCS#8 RSA keys in pc_quic_cfg_set_certificate
- wire real negotiated ALPN and peer certificate through pc_quic
- restrict application CONNECTION_CLOSE (0x1d) to 0-RTT/1-RTT levels
- reject zero-length NEW_CONNECTION_ID CIDs and stream counts above 2^60
- warn when kdf reads a passphrase from an interactive terminal
- wipe private-key serialization temporaries and retained secrets
- fsync the parent directory after the stateful-key rename
- document the no-validation contract of the infallible constructors
- validate RSASSA-PSS params and stop OID-sharing on PSS-RSAE entries
- harden DN, time, nameConstraints, and OCSP responder parsing
- wipe transient secrets in sign, keygen, pk-derivation and seed gen
- wipe transient secrets in encaps, keygen, noise PRF and seed gen
- cap from_bytes root recompute to deny untrusted-blob CPU-DoS
- make GCM nonce cap compile on 16/32-bit targets; CI builds thumbv7em

## [0.6.9](https://github.com/KarpelesLab/purecrypto/compare/v0.6.8...v0.6.9) - 2026-06-10

### Other

- store root(s) in private-key serialization to avoid O(2^h) load
- harden pkeyutl pkcs1 decrypt oracle hygiene and warn on legacy modes
- zeroize the TLS 1.2 master secret in every long-lived holder
- fail closed when a cipher_suites restriction matches no supported suite
- fail closed on retry tokens when no clock is configured
- cover OCSP, QUIC-client, LMS/XMSS, and legacy-TLS attacker surfaces
- enforce nameConstraints declared on trust anchors
- make SM4 constant-time via an algebraic table-free S-box
- move PskTooShort to the enum tail to keep variant discriminants stable
- document BEAST exposure of TLS 1.0 CBC chained IVs
- cap extensions per handshake message to bound duplicate scan
- derive SH accept_confirmation per RFC 9849 §7.2 (extract from inner CH random)
- stop silently ignoring Config::require_extended_master_secret
- validate HelloRetryRequest legacy_session_id_echo
- enforce the RFC 8446 §8.2 ticket-age freshness window on 0-RTT
- reject 0-RTT when the negotiated ALPN differs from the ticket's session
- prune acked CRYPTO ranges from the crypto_buf sent-history
- reject CRYPTO frames whose offset + length exceeds 2^62-1
- stop rewriting peer_addr from arbitrary inbound datagrams
- enforce mandatory ALPN (RFC 9001 §8.1) at connection construction
- discard retained previous-phase rx keys after 3xPTO
- old-phase packets opened with retained keys no longer drive key-update commits
- document the amplification risk of disabling the cookie exchange
- cap pre-cookie reassembly at 32 KiB and one in-flight message
- silently drop spoofable epoch-0 handshake faults instead of erroring
- bind OCSP times to GeneralizedTime form; finish() extension readers
- fix temp-dir/key-perm hygiene and fixed-seed/fixed-path patterns
- write kdf hex output and pkeyutl-decrypt plaintext as private files
- stop short-circuiting zero/equality tests on secret EC scalars
- range-check levels in the free verify_hss function
- zeroize the implicit-rejection secret k_bar in decapsulation
- wipe ECDH/X25519/X448 shared secrets before they leave scope
- scrypt enforces its documented 32-bit block-counter bounds
- enforce RFC 9180 §9.5 32-byte PSK minimum in PSK / AuthPSK modes
- argon2 rejects salts shorter than RFC 9106's 8-byte minimum
- enforce SP 800-90A HMAC-DRBG bounds (per-request cap, entropy input)
- kdf, hpke: wipe secret intermediates left in freed memory
- cap attacker-controlled PBES2 iteration count at 10M on decrypt
- pbes2 accepts DER INTEGERs whose minimal form carries a 0x00 pad

## [0.6.8](https://github.com/KarpelesLab/purecrypto/compare/v0.6.7...v0.6.8) - 2026-06-10

### Other

- expose peer_certificates(), alpn_protocol(), negotiated_cipher_suite()
- expose received_close_notify() so callers can detect truncation
- wipe recovered plaintext / unwrapped keys in cipher decrypt paths
- pc_mldsa_verify enforces the caller-pinned parameter set
- check sign-buffer capacity before consuming a stateful one-time key
- make pc_tls_pop/recv and pc_quic_pop/recv_datagram non-destructive on BufferTooSmall
- converge argv/file secret hygiene on the enc conventions
- write unwrapped/derived key material with private file mode
- checked validity_days arithmetic (-days overflow)
- lock stateful pkeyutl sign against concurrent OTS index reuse
- RESET_STREAM charges connection flow control for final size
- anchor flow-control credit on consumption, not receipt
- enforce zero reserved header bits post-AEAD (RFC 9000 §17)
- reject duplicate transport parameters (RFC 9000 §7.4.1)
- cap ACK range-count preallocation by wire-length bound
- silently discard invalid records instead of failing the connection
- stop overclaiming a matched-pair ECDSA whitelist for X.509 chains
- bind Time body format to its ASN.1 tag when reading (RFC 5280 §4.1.2.5)
- evaluate subject CN against name constraints when leaf has no dNSName SAN
- enforce RFC 5246 7.4.7.1 premaster client_version rollback check
- fix Lucky13 equalizer off-by-one compression count
- pin the HelloRetryRequest cipher suite across to the ServerHello
- authenticate the server before surfacing retry_configs
- quarantine accepted 0-RTT early data away from 1-RTT plaintext
- wipe transient secrets before return in keygen/sign/decaps
- guard argon2 memory-matrix size with checked_mul
- validate keys parsed from SPKI/PKCS#8; fix FIPS 203 §7.2 modulus check
- Miller-Rabin safe-prime validation in DhGroup::from_custom
- reject non-canonical ristretto255 encodings (s >= p)
- remove secret-dependent memory access in implicit-rejection decrypt
- CMAC/GMAC — set Mac::OUTPUT_LEN so trait verify rejects truncated tags
- Mac::verify — reject empty expected tag for variable-output MACs
- fix HSS upper-level LM-OTS randomizer reuse (one-time-key reuse)
- recoverable ECDSA — sign_recoverable + public-key recovery (ecrecover)

## [0.6.7](https://github.com/KarpelesLab/purecrypto/compare/v0.6.6...v0.6.7) - 2026-06-08

### Other

- secp256k1 group arithmetic — compressed lift_x, point add, x-only tweak
- ECDSA sign_prehash / verify_prehash (sign an external digest)
- bump actions/cache v4 -> v5 (Node 24; clears deprecation warning)
- SSL 3.0 OpenSSL interop fixes + CI workflow

## [0.6.6](https://github.com/KarpelesLab/purecrypto/compare/v0.6.5...v0.6.6) - 2026-06-08

### Other

- fix TLS 1.0/1.1 interop bugs found against OpenSSL

## [0.6.5](https://github.com/KarpelesLab/purecrypto/compare/v0.6.4...v0.6.5) - 2026-06-08

### Other

- client-certificate mutual auth on the TLS 1.0/1.1 path

## [0.6.4](https://github.com/KarpelesLab/purecrypto/compare/v0.6.3...v0.6.4) - 2026-06-08

### Other

- generic PKCS#8 loader AnyPrivateKey (self-describing key type)
- client cipher-suite selection via Config::cipher_suites ([#23](https://github.com/KarpelesLab/purecrypto/pull/23))
- Certificate::spki_der() exposes the raw SubjectPublicKeyInfo ([#25](https://github.com/KarpelesLab/purecrypto/pull/25))
- PKCS#8 (incl. encrypted) loaders for BoxedEcdsaPrivateKey ([#24](https://github.com/KarpelesLab/purecrypto/pull/24))
- Lucky13 block-count equaliser for the CBC decrypt MAC
- document the tls-legacy feature (SSLv3/TLS1.0/1.1 interop)
- SSL 3.0 crypto profile + handshake (POODLE-caveated)
- BEAST 1/n-1 record split on the TLS 1.0 send path
- stop tracking .claude/ session state (committed in error)
- wire the TLS 1.0/1.1 handshake (client + server)
- static-RSA ClientKeyExchange codec
- version-branched ServerKeyExchange codec (no SigAndHashAlg)
- RecordProtection dispatch enum + negotiated_version threading
- CBC record crypter owns its explicit-IV CSPRNG
- legacy CBC cipher suites + key_block layout (phase 3)
- CBC MAC-then-encrypt record layer (phase 2 of legacy SSLv3/TLS1.0/1.1)
- require client server_name only when verifying certificates
- legacy PRF + raw PKCS#1v1.5 RSA sign (phase 1 of SSLv3/TLS1.0/1.1 interop)
- aarch64 SHA-256 (sha2) and SHA-512 (sha512) hardware
- aarch64 PMULL GHASH
- batch standalone CTR and GCM-SIV keystreams via encrypt_blocks
- hardware backend for the bare AES round (AEGIS/AEZ)
- add AEZ v5 (robust authenticated-encryption by enciphering)
- fix ARMv8 AES decryption (equivalent inverse cipher keys)
- size the public-exponent modexp to e, not the modulus (verify ~108x)
- hardware SHA-256 via x86_64 SHA-NI
- hardware-accelerated AES-GCM (AES-NI + ARMv8-AES + PCLMULQDQ GHASH)

## [0.6.3](https://github.com/KarpelesLab/purecrypto/compare/v0.6.2...v0.6.3) - 2026-06-06

### Other

- drop Copy from OcspCheckOptions to keep it growable
- pass OCSP check knobs via an OcspCheckOptions object
- fix rustdoc private-intra-doc-link warning in from_pkcs1_der
- use create_new for atomic key-overwrite temp file (LOW, defense in depth)
- cap per-epoch send records to prevent AEAD nonce reuse
- validate ServerHello session_id echo + pin post-HRR key_share group [LOW]
- harden expand_label PRK copy against length mismatch [LOW]
- reject keyUsage BIT STRING with non-zero unused trailing bits [LOW]
- reject non-minimal long-form length encoding [LOW]
- gate OCSP staple signatures by SignaturePolicy [MEDIUM]
- zeroize context key material and secret PRK (audit LOW)
- zeroize SharedSecret on drop (audit LOW)
- zeroize password-derived working buffers [LOW]
- make default verify length-strict for fixed-output MACs [LOW]
- validate keyed-MAC key length [MEDIUM]
- validate persisted signing keys in from_bytes (audit MEDIUM)
- bound inbound DATAGRAM queue, enforce DATAGRAM/Initial/TP rules
- admit stream before charging conn flow control [LOW]
- reject even/zero modulus and undersized const-generic keys on import [HIGH/LOW]
- enforce FIPS 186-5 |p-q| minimum distance in keygen [LOW]
- Remove the fullrust freestanding-target build path
- Depend on published fullrust crates instead of relative paths
- anchor at the first trusted CA in the chain, not only the top
- Build the CLI as a libc-free static binary on the fullrust target

## [0.6.2](https://github.com/KarpelesLab/purecrypto/compare/v0.6.1...v0.6.2) - 2026-06-05

### Other

- add EcdhPrivateKey::from_bytes for static ECDH scalars
- document the nonce/payload-length panics on encrypt/decrypt
- embedded root-CA trust store via the cacrt crate

## [0.6.1](https://github.com/KarpelesLab/purecrypto/compare/v0.6.0...v0.6.1) - 2026-06-03

### Other

- define EC public-key OID locally so SPKI builds without x509

## [0.6.0](https://github.com/KarpelesLab/purecrypto/compare/v0.5.1...v0.6.0) - 2026-06-03

### Added

- enable ascon/lms/xmss by default

### Fixed

- fix CI: rustfmt build_subtree signature + sm2 rustdoc link errors

### Other

- retry serial lock on Windows delete-pending PermissionDenied
- fix rustdoc intra-doc links broken by security-audit fixes
- document no-policy verify on AnyPublicKey/CSR entry points (Finding 4)
- hash full Name TLV + reject CA delegated responder (Findings 2, 3)
- enforce inner/outer signatureAlgorithm consistency in verify (Finding 1)
- validate GCM/CCM nonce length for AEAD parity
- zeroize recovered plaintext in pc_sm2_decrypt
- enforce RFC 8452 §6 input-length caps
- guard AES-KWP unwrap against <16-byte ciphertext
- silently drop per-packet AEAD failures (RFC 9000 §12.2)
- stash digest of over-long HMAC key instead of asserting
- zeroize secret k and v on drop
- reject over-long Export + poison context after message limit
- checked_mul the V-buffer size to avoid 32-bit overflow DoS
- verify leaf hostname against server_name (auth bypass)
- fail closed on multi-level HSS to stop LM-OTS key reuse
- manual rotate to avoid non-inlined intrinsic in debug
- cache built subtrees + PRF midstate so signing is O(h)
- mark AnyPublicKey/CertSigner/CurveId/SigningKey non_exhaustive
- document AEGIS/GMAC/SM4/Ascon/KBKDF/SM2/LMS/XMSS
- declare new pc_* + CLI round-trip tests
- wire SM2 and stateful LMS/XMSS signatures
- wire SP 800-108 KBKDF + Ascon hashes/XOFs
- wire AEGIS-128L/256, Ascon-AEAD128, and GMAC
- reject SM2 curve keys in generic ECDSA sign/verify
- add XMSS/XMSS^MT stateful hash-based signatures (RFC 8391)
- add LMS/HSS stateful hash-based signatures (RFC 8554)
- add Ascon-AEAD128 + Ascon-Hash256/XOF128/CXOF128 (NIST SP 800-232)
- add SM2 curve + signature + encryption (GB/T 32918, RFC 8998)
- add SP 800-108 KBKDF (counter + feedback, HMAC/CMAC PRF)
- add SM4 (GB/T 32907 / RFC 8998)
- add GMAC (NIST SP 800-38D)
- add AEGIS-128L/256 (draft-irtf-cfrg-aegis-aead)
- add ascon/lms/xmss feature gates + placeholder modules
- gate AES-SIV behind alloc and CMAC Mac impl behind hash
- document AES-CMAC/SIV/GCM-SIV/XChaCha20-Poly1305 and X448/Ed448
- add Ed448 (SignatureScheme 0x0808) certificate auth
- expose Ed448/X448
- register Ed448/X448 (OID, SPKI, signature registry)
- add curve448 backend + Ed448 (RFC 8032)
- add X448 Diffie-Hellman (RFC 7748)
- wire new AEADs into C ABI and enc verb
- add XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03)
- add AES-GCM-SIV (RFC 8452)
- add AES-SIV (RFC 5297)
- add AES-CMAC (RFC 4493)

### Added

- *(cipher)* AES-CMAC (RFC 4493) — generic over the block cipher, also exposed as a `Mac`
- *(cipher)* AES-SIV (RFC 5297) and AES-GCM-SIV (RFC 8452) nonce-misuse-resistant AEADs
- *(cipher)* XChaCha20-Poly1305 (extended 24-byte nonce, draft-irtf-cfrg-xchacha-03)
- *(ec)* X448 key agreement (RFC 7748) and Ed448 signatures (RFC 8032), with PKCS#8 DER/PEM
- *(x509,ec)* Ed448 SPKI parsing, signature-registry + cert-chain verify, self-signed/CA issuance (id-Ed448 1.3.101.113)
- *(tls)* Ed448 certificate authentication (TLS 1.3 SignatureScheme ed448 = 0x0808)
- *(ffi,cli)* expose the new AEADs (`enc`, `pc_aead_*`), AES-CMAC (`mac -alg cmac`, `pc_cmac`), Ed448 (`genpkey -alg ED448`, `pkeyutl`, `pc_ed448_*`) and X448 (`kex -alg X448`, `pc_x448`)
- *(cipher)* AEGIS-128L / AEGIS-256 (draft-irtf-cfrg-aegis-aead) and SM4 block cipher (GB/T 32907 / RFC 8998)
- *(cipher)* GMAC (NIST SP 800-38D)
- *(ascon)* Ascon (NIST SP 800-232): Ascon-AEAD128 + Ascon-Hash256 / Ascon-XOF128 / Ascon-CXOF128 — on by default
- *(kdf)* SP 800-108 KBKDF in counter and feedback modes, with HMAC and AES-CMAC PRFs
- *(ec)* SM2 signature (SM2DSA over SM3) + public-key encryption (GB/T 32918 / RFC 8998); sm2p256v1 curve, SPKI/cert-chain verify (id-sm2 1.2.156.10197.1.301, sm2sign-with-sm3 1.2.156.10197.1.501)
- *(lms)* LMS / HSS stateful hash-based signatures (RFC 8554, NIST SP 800-208) — on by default
- *(xmss)* XMSS / XMSS^MT stateful hash-based signatures (RFC 8391, NIST SP 800-208) — on by default
- *(ffi,cli)* expose AEGIS / Ascon-AEAD / SM4 (`enc`), GMAC (`mac -alg gmac`, `pc_gmac`), KBKDF (`kdf kbkdf`, `pc_kbkdf_*`), Ascon hashes (`hash`, `pc_ascon_xof/cxof`), SM2 (`genpkey -alg SM2`, `pkeyutl`, `pc_sm2_*`), and LMS/XMSS (`genpkey`, `pkeyutl` with persist-after-sign, `pc_lms_*`/`pc_xmss_*`)

## [0.5.1](https://github.com/KarpelesLab/purecrypto/compare/v0.5.0...v0.5.1) - 2026-06-01

### Other

- expose affine coordinates on EdwardsPoint
- guard from_seeds against short seeds with a clear panic
- forward Config.verification_time to server engines
- enable linux-getrandom by default
- warn when kdf passphrase is passed on argv (F7)
- reject ECH whose HPKE suite isn't in the published ECHConfig (F6)
- enforce delegated OCSP responder certificate validity period (F5)
- reject signature representative s>=n and strict PSS leading-octet check (F4)
- bound handshake message_seq to prevent pre-cookie DoS (F3)
- bound pending_retire and validate retire_prior_to (F2)
- enforce client certificate validity period in mTLS (F1)
- fix private-intra-doc-link errors in ec/mldsa module docs
- *(test)* update recv_pending_fragments_are_bounded for drop-on-overflow
- fix two bugs behind the flaky out-of-order stream test
- switch base field to the native Secp256k1Field backend
- add native pseudo-Mersenne field backend + differential tests
- *(release-plz)* use RELEASE_PLZ_TOKEN; restore workflow clobbered in 77e4b4a
- *(release-plz)* authenticate with RELEASE_PLZ_TOKEN PAT
- silence feature-gated lints exposed by hazmat-mldsa build combo
- *(curve25519)* fix feature-gated dead_code warnings on default build
- resolve merge conflict markers in mod.rs module declarations
- add ristretto255 (RFC 9496) stable prime-order group (Stage 6, Items 1+2)
- add edwards25519::hazmat low-level group/scalar API (Stage 5, Items 1+2)
- extract shared curve25519 backend from ed25519 (Stage 4, Items 1+2)
- *(secp256k1)* public scalar/point arithmetic + compressed SEC1 (Stage 2/3, Item 3)
- expose low-level primitives via mldsa::hazmat (Stage 1 / Item 5)
- *(design)* threshold/low-level primitives plan (hazmat, secp256k1 native, ristretto255)
- propagate nameConstraints to intermediates (RFC 5280 §6.1.4)
- explicit Drop wiping DhPrivateKey secret exponent
- wipe residual key-stream/subkey in cipher mode wrappers on drop
- *(client)* reject un-offered cipher suite / key-share group in ServerHello
- reject NUL/control chars in DistinguishedName attribute values
- reject NUL/control chars in nameConstraints dNSName subtrees
- harden ASN.1 time parsing and fail OCSP freshness closed on bad time
- regression tests for cookie fail-closed without secret
- fail closed when cookie exchange is required but no secret is set
- apply the emsa separator-index truncation fix to the scanners
- fix PKCS#1 v1.5 / OAEP separator-index truncation for keys > 2048-bit
- add regression test for ACK-range CPU-exhaustion DoS
- bound ACK-range processing — reject PNs never sent, iterate sparsely

## [0.5.0](https://github.com/KarpelesLab/purecrypto/compare/v0.4.0...v0.5.0) - 2026-05-30

### Other

- mark Config/Identity/ClientAuth/QuicConfig non_exhaustive
- *(mlkem)* qualify CryptoRng intra-doc link inside ml_kem_set! macro
- O_CLOEXEC on /dev/urandom + tighten CryptoRng bound on keygen
- zeroize BoxedEc/Ed25519 private keys; P-256 random_scalar rejection; BoxedEcdsa low-S
- wipe KMAC XOF / UMAC / BoxedRsa secrets on drop
- zeroize key handles on free; explicit length params for DTLS cookie + QUIC peer-addr
- reject zero divisor + guard truncating ops
- fix tree_idx_mask shift overflow + add KAT roundtrips
- validate from_bytes coefficients; branch-free inf_norm/vec_inf_norm/count_ones
- add -keyfile / -aadfile to avoid argv secret leak
- error on missing SNI; checked u16 length casts
- enforce role on HANDSHAKE_DONE and NEW_TOKEN (RFC 9000 §19.20/§19.7)
- *(kw)* constant-time KWP unwrap validation

### Security

- fix issues from parallel audit (DTLS/QUIC/TLS/RSA/X.509/FFI)

## [0.4.0](https://github.com/KarpelesLab/purecrypto/compare/v0.3.0...v0.4.0) - 2026-05-30

### Added

- *(cipher)* add DES, 3-DES (EDE3/EDE2) + Cbc64 for legacy interop
- *(tls,ech)* server-emitted HelloRetryRequest with ECH HRR confirmation

### Other

- *(readme)* bump example version pins to 0.3
- *(readme)* refresh module/feature table + Cargo.toml version pins

## [0.3.0](https://github.com/KarpelesLab/purecrypto/compare/v0.2.0...v0.3.0) - 2026-05-29

### Added

- *(tls,ech)* end-to-end ECH loopback example (wave 3b.5)
- *(tls,ech)* server EE retry_configs + client Error::EchRejected (wave 3b.4)
- *(tls,ech)* client SH accept-signal verification + transcript swap (wave 3b.3)
- *(tls,ech)* client real-ECH emission via seal_with (wave 3b.2)
- *(tls,ech)* server-side decap + accept-signal patching (wave 3b.1)
- *(tls)* RFC 8879 certificate compression (zlib via compcol)
- *(tls,ech)* HPKE seal pipeline for outer/inner ClientHello
- *(tls,ech)* ech_outer_extensions compressor and decompressor
- *(tls,ech)* ECH codec foundations + GREASE producer
- *(hpke)* RFC 9180 hybrid public key encryption
- *(tls)* RFC 7250 raw public keys for TLS 1.3
- *(tls,x509)* OCSP stapling (RFC 6066 + 6960)
- *(tls)* add P-384 ECDHE key exchange
- *(tls,dtls)* add RFC 5705 exporter for TLS 1.2 / DTLS 1.2 + DTLS 1.3
- *(mac)* add UMAC-64 and UMAC-128 (RFC 4418)
- *(dtls)* multi-sig signing for DTLS 1.2
- *(dtls)* multi-group ECDHE for DTLS 1.2
- *(dtls)* multi-suite negotiation for DTLS 1.2
- *(dtls)* clean up DTLS 1.3 signing path + add multi-sig coverage
- *(dtls)* multi-group key agreement for DTLS 1.3
- *(dtls)* multi-suite negotiation for DTLS 1.3
- *(x509)* enforce RFC 5280 nameConstraints across the chain
- *(tls,ffi)* expose peer SNI + cipher-suite accessors over the C ABI
- *(tls)* Connection::negotiated_cipher_suite[_name]
- *(rng)* use arc4random_buf on Apple targets
- *(rng)* linux-getrandom feature — getrandom(2) via raw syscall asm

### Fixed

- *(tls)* bound the handshake-message reassembly buffer
- *(x509,pki)* tighten nameConstraints IP mask + close SAN-less leaf bypass
- *(rsa)* validate p·q == n on PKCS#1 / PKCS#8 private-key import
- *(ffi)* accept PKCS#8-wrapped RSA private keys in pc_tls_cfg_set_certificate
- *(dh)* enforce MIN_CUSTOM_GROUP_BITS = 2048 in from_custom
- *(ffi,cli)* propagate PEM-trust-store parse failures
- *(rsa)* validate public exponent + harden PKCS#1 export
- *(rng)* scope arc4random_buf extern in a submodule
- *(crypto,pqc)* hygiene hardening — PBKDF2, BLAKE2 MAC, FIPS 203/204/205
- *(ffi,rng,cli)* FFI / RNG / CLI hygiene
- *(quic)* RFC 9000 §12.4 per-level frame restrictions + §13.2.5 ack_delay

### Other

- *(fuzz)* add ECH + cert-compression wire-parser targets
- *(tls,ech)* end-to-end Phase 5 cryptographic round-trip
- *(fuzz)* add cargo-fuzz workspace with 20 targets
- mark all public error enums #[non_exhaustive]
- *(docs)* add rustdoc-warnings-denied job + fix pre-existing links
- *(tls)* update module docs to reflect TLS 1.2/1.3 + DTLS + QUIC scope

## [0.2.0](https://github.com/KarpelesLab/purecrypto/compare/v0.1.1...v0.2.0) - 2026-05-27

### Added

- *(kdf)* encrypted PKCS#8 (RFC 5958 §3 / RFC 8018 PBES2)

### Fixed

- *(tls,dtls)* TLS / DTLS robustness hardening
- *(x509,der)* X.509 / DER strictness hardening

### Other

- BoxedRsaPublicKey::exponent + kdf::bcrypt_pbkdf path cleanup
- strict SAN parsing + iPAddress accessor + IP-aware host matcher

## [0.1.1](https://github.com/KarpelesLab/purecrypto/compare/v0.1.0...v0.1.1) - 2026-05-27

### Added

- *(dh)* finite-field Diffie-Hellman (RFC 3526 MODP groups)
- *(kdf)* bcrypt_pbkdf — OpenSSH-style PBKDF over Blowfish
- *(rsa)* SPKI + PKCS#8 + PEM round-trip helpers
- *(ec)* r/s component accessors on ECDSA + Ed25519 signatures

### Other

- ignore Cargo.lock (regression of 4a39a57)

## [0.1.0](https://github.com/KarpelesLab/purecrypto/compare/v0.0.7...v0.1.0) - 2026-05-27

### Added

- *(tls)* RFC 7627 Extended Master Secret for TLS 1.2 + DTLS 1.2
- *(quic,ffi)* C ABI surface (PcQuicCfg / PcQuic) + smoke test
- *(quic,cli)* q_client / q_server subcommands over UDP loopback
- *(quic)* key update + DATAGRAM frames + stateless reset recognition
- *(quic)* Retry + address validation + path challenge + CID rotation
- *(quic)* streams + flow control (RFC 9000 §2-§4)
- *(quic)* RFC 9002 loss recovery + NewReno + ACK frame builder
- *(quic)* QuicConnection — handshake-only client + server (RFC 9000 §17, §12)
- *(tls)* QuicHooks seam — engine_mode + per-level hooks for QUIC
- *(quic)* RFC 9001 §5 packet protection — crypto + pkt
- *(quic)* RFC 9000 foundations — varint, PN, frames, transport params
- *(tls)* SSLKEYLOGFILE support via Config::key_log
- *(ffi)* memory-BIO TLS 1.2/1.3 + DTLS 1.2/1.3 (sans-I/O C ABI)
- *(ffi)* ML-KEM, ML-DSA, SLH-DSA, RSA-PSS, RSA-OAEP, CSR, CRL
- *(ffi)* AEAD, KW, KDF, HMAC widening, ECDH, X25519
- *(cli)* kem, kex, pkeyutl, crl subcommands
- *(cli)* mac, kdf, enc subcommands for HMAC + HKDF/PBKDF2/scrypt/Argon2 + AEAD encryption

### Fixed

- *(tests)* gate run_capture with #[cfg(unix)]
- *(crypto,pqc,ffi,cli)* 10 MEDIUM hardening items
- *(tls,x509)* 7 MEDIUM hardening items
- *(quic)* 5 MEDIUM hardening items (Retry state, final_size, reset token,
- *(tls)* enforce 0-RTT byte budget + TLS 1.3 ticket expiry
- *(quic)* wire RFC 9002 loss recovery + NewReno into connection
- *(quic)* cap CRYPTO reassembly + propagate active_connection_id_limit
- *(ffi)* catch panics in pointer/i32-returning extern "C" functions
- *(quic)* verify peer's TP CID echoes (RFC 9000 §7.3) — CRITICAL
- *(cli)* s_client must drain pre-buffered plaintext before sock.read
- *(cli)* drain pre-buffered plaintext after handshake; non-blocking -www
- *(cli)* s_server -www must feed received bytes into TLS engine

### Other

- *(tls)* unified `tls::Config` for TLS+DTLS, client+server
- full CLI + C-API coverage table; tests/ffi_smoke ties to public surface

## [0.0.7](https://github.com/KarpelesLab/purecrypto/compare/v0.0.6...v0.0.7) - 2026-05-26

### Added

- *(cli)* -template / -template-file plumbing + ca list-templates + x509 -ext
- *(cli)* CertTemplate + 8 built-in profile catalog
- *(cli)* hand-rolled minimal TOML parser
- *(x509)* extension types + encoders + issue_with_extensions
- *(cli)* `purecrypto ca` — manage a development CA on disk
- *(tls)* CRL stapling on the TLS 1.3 Certificate message
- *(tls)* CrlStore + verify_chain_with_crls
- *(x509)* CRL types — CertificateRevocationList + CrlBuilder

### Other

- rustfmt sweep + clippy-clean across all targets
- *(cli)* pass -insecure to DTLS round-trip tests after audit fix

### Security

- residual LOW findings — DER strict tail, IA5 SAN, ct hygiene, drop wipes
- *(cli)* private-key file modes + DTLS verify required + rand cap + serial cleanup

## [0.0.6](https://github.com/KarpelesLab/purecrypto/compare/v0.0.5...v0.0.6) - 2026-05-26

### Added

- *(cli)* unified -tls / -dtls version flags
- *(dtls)* DTLS 1.3 client + server + cookie
- *(dtls)* DTLS 1.3 ACK + reliability
- *(dtls)* DTLS 1.3 record framing
- *(cli)* s_dtls_client / s_dtls_server binaries
- *(dtls)* DTLS 1.2 client + server
- *(dtls)* DTLS 1.2 retransmission
- *(dtls)* record layer + replay window + reassembly + cookie
- *(cli,tls)* -tls1_2 flag + live interop
- *(tls)* TLS 1.2 hostile-peer hardening
- *(tls)* TLS 1.2 mTLS + RFC 5077 session tickets
- *(tls)* TLS 1.2 server (ECDHE-AEAD)
- *(tls)* TLS 1.2 client (ECDHE-AEAD, server-cert-only)
- *(tls)* TLS 1.2 handshake-message codec
- *(tls)* TLS 1.2 cipher-suite codes, PRF, explicit-nonce AEAD
- *(signature_registry)* optional SHA-1-RSA + RSA-PSS-PSS keys
- *(tls)* ML-DSA in TLS 1.3 CertificateVerify
- *(x509)* SLH-DSA chain + secp256k1 + cross-hash ECDSA
- *(x509,signature_registry)* ML-DSA chain + issuance support
- *(x509,tls)* policy whitelist — SignaturePolicy
- SignatureAlgorithm registry — refactor verify dispatch
- *(cli)* keylogfile, ALPN, mTLS flags; new s_server binary
- *(tls)* mTLS / client certificate authentication
- *(tls)* 0-RTT (early_data)
- *(tls)* PSK session resumption (server + client)

### Other

- README — TLS 1.2, DTLS 1.2, DTLS 1.3
- README — signature registry, policy, supported algorithms
- README — TLS row to ✅, document the new features

### Security

- *(pqc)* ML-KEM EK input validation + ML-DSA ct_eq
- *(cipher,ec,rng)* ChaCha20/GCM length caps + P-521 rejection + DRBG reseed
- *(dtls)* replay window + cookie expiry + reassembly cap
- *(tls)* downgrade defenses + RSA-PKCS1 ban + plaintext-after-keys + mTLS purpose
- *(ec,der)* Ed25519 cofactored verify + OID canonicalization + PEM strictness
- *(x509,der)* DN raw-DER + strict-INTEGER + pathLen overflow + ECDSA strict DER + low-S
- *(x509)* inner/outer algid + critical-ext rejection + keyCertSign + EC coord reduction + chain cap
- *(ec,tls)* Fermat inverse on secret z + X25519 zero rejection
- *(rsa)* base blinding + constant-time PKCS#1 v1.5 + PSS ct_eq

## [0.0.5](https://github.com/KarpelesLab/purecrypto/compare/v0.0.4...v0.0.5) - 2026-05-26

### Added

- *(tls)* PSK key-schedule plumbing
- *(tls)* TLS-Exporter (RFC 5705 / RFC 8446 §7.5)
- *(tls)* record_size_limit (RFC 8449)
- *(tls)* ALPN (RFC 7301)
- *(x509,tls)* chain-validation completeness — basicConstraints, keyUsage, EKU
- *(tls)* hostile-peer record-layer hardening
- *(tls)* HelloRetryRequest — transcript rewrite + ClientHello retry
- *(tls)* KeyUpdate — full bidirectional rekey
- *(tls)* NewSessionTicket — parse and store post-handshake
- *(kdf,hash)* Argon2id / Argon2d / Argon2i (RFC 9106)
- *(cipher,kdf)* Salsa20/8 core + scrypt (RFC 7914)
- *(mlkem)* add ML-KEM-512 and ML-KEM-1024 (FIPS 203)
- *(rsa)* OAEP encryption / decryption (RFC 8017 §7.1)
- *(cipher)* AES-XTS — IEEE 1619-2007 / NIST SP 800-38E
- *(cipher)* AES-CCM AEAD (RFC 3610 / NIST SP 800-38C)
- *(cipher)* AES key wrap — RFC 3394 (KW) and RFC 5649 (KWP)

### Other

- cargo fmt --all
- flip cipher / rsa / kdf / mlkem rows to ✅

## [0.0.4](https://github.com/KarpelesLab/purecrypto/compare/v0.0.3...v0.0.4) - 2026-05-26

### Added

- *(cli,pq)* PKCS#8 + CLI for ML-DSA, ML-KEM-768, and SLH-DSA
- *(rsa)* runtime key generation for arbitrary modulus sizes
- *(slhdsa)* add SLH-DSA (FIPS 205) hash-based signatures — all 12 sets
- *(mldsa)* add ML-DSA (FIPS 204) signatures — 44/65/87
- *(tls,mlkem)* add hybrid X25519MLKEM768 key exchange + ML-KEM SPKI
- *(mlkem)* add ML-KEM-768 (FIPS 203), no_std and no-alloc
- *(ec)* add Ed25519 (EdDSA, RFC 8032) across the full stack
- *(cipher)* add ChaCha20-Poly1305 AEAD + TLS 1.3 suite
- *(rng)* add Windows OsRng via ProcessPrng (fixes Windows release builds)

### Fixed

- *(rng)* link bcryptprimitives via raw-dylib for Windows OsRng

### Other

- honest status table — flip completed rows to ✅, name the gaps
- comprehensive README — current state and CLI usage
- document ML-DSA and SLH-DSA
- document ChaCha20-Poly1305, Ed25519, ML-KEM-768 and hybrid TLS
- run tests and clippy on Windows and macOS

### Added

- *(rsa)* runtime RSA key generation (`BoxedRsaPrivateKey::generate`) for arbitrary moduli; `genpkey` now accepts any even size up to 65536 bits (e.g. 8192), falling back from the const-generic path
- *(slhdsa)* SLH-DSA (FIPS 205), all 12 parameter sets; ACVP + OpenSSL-interop validated
- *(mldsa)* ML-DSA-44/65/87 (FIPS 204); ACVP + OpenSSL-interop validated
- *(tls,mlkem)* hybrid X25519MLKEM768 (0x11ec) TLS 1.3 key exchange; ML-KEM-768 PKIX SPKI
- *(mlkem)* ML-KEM-768 (FIPS 203), `no_std`/no-alloc; OpenSSL 3.5 interop-validated
- *(ec)* Ed25519 (EdDSA, RFC 8032) — library, X.509, TLS 1.3, CLI, and C FFI
- *(cipher)* ChaCha20-Poly1305 AEAD (RFC 8439) + TLS_CHACHA20_POLY1305_SHA256

## [0.0.3](https://github.com/KarpelesLab/purecrypto/compare/v0.0.2...v0.0.3) - 2026-05-25

### Added

- *(cli)* add s_client TLS 1.3 test client
- *(cli)* add req and x509 tools (CSR + RSA/ECDSA CA management)
- *(cli)* add purecrypto binary with hash, rand, genpkey, pkey
- *(ffi)* add C ABI (hashing, HMAC, RNG, RSA/ECDSA, X.509)
- *(x509,ec,tls)* general (RSA+ECDSA) issuance, PKCS#10 CSR, EC key PEM, TLS accessors
- *(hash)* add TurboSHAKE and KangarooTwelve (12-round Keccak XOFs)
- *(hash)* add TupleHash and ParallelHash (SP 800-185)
- *(hash)* zeroize key/state material on drop for keyed types
- *(hash)* add unified Mac trait + constant-time verify for KMAC and BLAKE2 MACs
- *(hash)* add BLAKE3 (hash, keyed, derive-key; Digest + XOF)
- *(hash)* add keyed BLAKE2 (MAC) and BLAKE2X (XOF)
- *(hash)* add cSHAKE, KMAC128/256 and KMAC-XOF (SP 800-185)
- *(hash)* add SM3 (GB/T 32905)
- *(hash)* add XOF trait, SHAKE128/256, and Keccak-256

### Other

- attach release binaries — CLI, C library (.a/.so), and header
- document the C ABI + CLI, add a C-ABI smoke-test CI job
- *(hash)* document the completed hash module and mark it done

## [0.0.2](https://github.com/KarpelesLab/purecrypto/compare/v0.0.1...v0.0.2) - 2026-05-25

### Added

- *(hash)* add MD4, MD5, SHA-1, RIPEMD-160, SHA-3, and BLAKE2
- *(ec,tls)* verify real-world P-384 ECDSA chains; HTTPS GET example
- *(x509,tls)* wire multi-curve ECDSA into AnyPublicKey and TLS
- *(ec)* add runtime multi-curve ECDSA/ECDH (BoxedUint), keep fast P-256
- *(tls)* tolerate post-handshake messages on the client
- *(tls)* verify certificate validity period and host name
- *(rsa)* add BoxedRsaPrivateKey PKCS#1 DER/PEM loaders + TLS example
- *(tls)* add in-process loopback and blocking TCP Stream adapter
- *(tls)* add the TLS 1.3 server handshake state machine
- *(tls)* add sans-I/O connection core and TLS 1.3 client handshake
- *(tls)* add TLS 1.3 handshake signatures and certificate-chain verification
- *(tls)* add TLS 1.3 record protection (AEAD)
- *(tls)* add TLS 1.3 transcript hash and key schedule
- *(tls)* add TLS 1.3 wire codec, version and error scaffolding
- *(x509,ec)* DER ECDSA sigs, PKIX SPKI, EC certificate support
- *(rsa)* runtime-sized RSA keys (BoxedRsaPublicKey/PrivateKey)
- *(bignum)* runtime-sized BoxedUint + Montgomery modexp
- *(rsa)* RSA-PSS sign/verify; use RSA-2048 throughout
- *(ec)* X25519 Diffie-Hellman (RFC 7748)
- *(ec)* P-256 ECDH key agreement
- *(kdf)* HKDF (RFC 5869)

### Other

- *(tls)* remove the temporary dead_code allow and wire up loose ends

## [0.0.1](https://github.com/KarpelesLab/purecrypto/compare/v0.0.0...v0.0.1) - 2026-05-25

### Added

- *(x509)* self-signed/CA certificate issuance, parsing, verification
- *(der)* OID, BOOLEAN, string and time types for X.509
- *(rsa)* PKCS#1 DER and PEM key serialization
- *(der)* base64 and PEM encoding
- *(der)* minimal ASN.1 DER reader and writer
- *(rsa)* PKCS#1 v1.5 encryption and signatures
- *(rsa)* key types and key generation
- *(rsa)* Miller-Rabin primality and random prime generation
- *(bignum)* general modular inverse via binary extended GCD
- *(rng)* add RNG layer — RngCore, OsRng, HMAC-DRBG
- *(bignum)* constant-time modexp and Fermat modular inverse

### Fixed

- *(bignum)* general modular inverse (extended Euclid) + Uint::divrem

### Other

- Create FUNDING.yml
- use actions/checkout@v6
- add README badges; ci: bump checkout to v5
