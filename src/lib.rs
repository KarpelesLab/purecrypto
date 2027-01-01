//! `purecrypto` — a cryptography toolkit written entirely in Rust, depending on
//! no foreign code.
//!
//! The crate is built in layers, from the bottom up:
//!
//! 1. **Constant-time primitives** ([`ct`]) — branchless boolean logic,
//!    equality, selection and ordering. Everything secret-dependent rests on
//!    this layer. Its sibling [`zeroize`] wipes secrets with volatile stores.
//! 2. Hashing, symmetric ciphers, constant-time bignum arithmetic, asymmetric
//!    keys (RSA, ECDSA, EdDSA, X25519/X448, finite-field DH), the post-quantum
//!    schemes ML-KEM, ML-DSA, SLH-DSA, Falcon, LMS and XMSS, ASN.1, X.509 and
//!    PKCS#12, HPKE, and the TLS / DTLS / QUIC engines — each behind its own
//!    Cargo feature.
//!
//! `purecrypto` is usable as a Rust library, a C library, and a standalone
//! command-line tool.
//!
//! # `no_std`
//!
//! The crate is `#![no_std]` at its core. The `alloc` feature pulls in the
//! `alloc` crate for heap-backed types, and the `std` feature (enabled by
//! default, implies `alloc`) adds the pieces that genuinely need the operating
//! system, such as file I/O, the CLI, and system randomness. Build with
//! `--no-default-features` for a bare `no_std` target.
//!
//! Hardware acceleration does not depend on `std` on x86_64: SHA-NI, AES-NI,
//! PCLMULQDQ and the AVX2/AVX-512 kernels of the hash and cipher modules are
//! selected at run time from `CPUID` (with the `XGETBV` OS-support check for
//! the AVX state). On aarch64 a `std` build asks the OS; a `no_std` one uses
//! the SHA-1/SHA-256/SHA-512 instructions when the target enables them at
//! compile time (`-C target-feature=+sha2,+sha3`), while the other aarch64
//! kernels (AES, PMULL, NEON) and the multi-buffer kernels behind the
//! post-quantum schemes still require `std`.

#![no_std]
// `clippy::chunks_exact_to_as_chunks` (new in Clippy 1.98) fires ~80 times
// across the hash, cipher and TLS record code, which slices byte buffers with
// `chunks_exact(N)` throughout. The suggested `as_chunks::<N>()` yields
// `&[[u8; N]]` rather than `&[u8]`, so it is not a drop-in: it changes the
// iteration item type at every call site, and `cargo clippy --fix` cannot apply
// it. The lint has no correctness dimension (both forms drop the same trailing
// remainder); its argument is codegen, since a statically-known chunk length can
// vectorise better. Migrating the hash compression loops to `as_chunks` may well
// be worth it, but that is a measurable perf change across a lot of slicing code
// and belongs in its own pass with benchmarks, not a lint-silencing sweep.
#![allow(clippy::chunks_exact_to_as_chunks)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

// Run the published examples in the normal doctest job without repeating
// the full guides in the API documentation.
#[cfg(all(
    doctest,
    feature = "std",
    feature = "embedded-roots",
    feature = "mldsa"
))]
#[doc = include_str!("../README.md")]
mod readme_examples {}

#[cfg(all(doctest, feature = "tls", feature = "mldsa"))]
#[doc = include_str!("../docs/signature-registry.md")]
mod signature_policy_examples {}

pub mod ct;
pub mod hex;

// Run-time CPU feature detection for the hardware backends (`no_std`-capable).
mod cpu;

pub mod zeroize;

#[cfg(feature = "bignum")]
pub mod bignum;

#[cfg(feature = "cipher")]
pub mod cipher;

#[cfg(feature = "der")]
pub mod der;

#[cfg(feature = "dh")]
pub mod dh;

#[cfg(feature = "ec")]
pub mod ec;

#[cfg(feature = "ffi")]
pub mod ffi;

#[cfg(feature = "hash")]
pub mod hash;

#[cfg(feature = "hpke")]
pub mod hpke;

#[cfg(feature = "kdf")]
pub mod kdf;

#[cfg(feature = "key")]
pub mod key;

#[cfg(feature = "mac")]
pub mod mac;

#[cfg(feature = "falcon")]
pub mod falcon;

#[cfg(feature = "faest")]
pub mod faest;
#[cfg(feature = "frodokem")]
pub mod frodokem;
#[cfg(feature = "mayo")]
pub mod mayo;
#[cfg(feature = "mceliece")]
pub mod mceliece;
#[cfg(feature = "mqom")]
pub mod mqom;

#[cfg(feature = "mldsa")]
pub mod mldsa;

#[cfg(feature = "hqc")]
pub mod hqc;

#[cfg(feature = "mlkem")]
pub mod mlkem;

#[cfg(feature = "bike")]
pub mod bike;
#[cfg(feature = "ntru")]
pub mod ntru;
#[cfg(feature = "ntruprime")]
pub mod ntruprime;

#[cfg(feature = "qruov")]
pub mod qruov;
#[cfg(feature = "quic")]
pub mod quic;

#[cfg(feature = "slhdsa")]
pub mod slhdsa;
#[cfg(feature = "snova")]
pub mod snova;

#[cfg(feature = "cross")]
pub mod cross;
#[cfg(feature = "csidh")]
pub mod csidh;
#[cfg(feature = "sdith")]
pub mod sdith;
#[cfg(feature = "sqisign")]
pub mod sqisign;
#[cfg(feature = "uov")]
pub mod uov;

#[cfg(feature = "ascon")]
pub mod ascon;

#[cfg(feature = "dsa")]
pub mod dsa;

#[cfg(feature = "bls")]
pub mod bls;

#[cfg(feature = "bn254")]
pub mod bn254;

#[cfg(feature = "bls12-377")]
pub mod bls12_377;

#[cfg(any(feature = "bls", feature = "bn254", feature = "bls12-377"))]
mod pairing_common;

#[cfg(feature = "fpe")]
pub mod fpe;

#[cfg(feature = "jose")]
pub mod jose;

#[cfg(feature = "chunked")]
pub mod chunked;

#[cfg(feature = "lms")]
pub mod lms;

#[cfg(feature = "xmss")]
pub mod xmss;

#[cfg(feature = "rng")]
pub mod rng;

#[cfg(feature = "rsa")]
pub mod rsa;

/// Re-exported at the crate root: the signature-algorithm registry that
/// X.509 chain validation and TLS 1.3 `CertificateVerify` both dispatch
/// through. Gated on the `x509` feature (which pulls in the SPKI parsers and
/// the underlying primitives).
#[cfg(feature = "x509")]
pub mod signature_registry;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "dtls")]
pub mod dtls;

#[cfg(feature = "x509")]
pub mod x509;

#[cfg(feature = "pkcs12")]
pub mod pkcs12;

#[cfg(any(
    feature = "zkp-adaptor",
    feature = "zkp-halfagg",
    feature = "zkp-pedersen",
    feature = "zkp-rangeproof",
    feature = "zkp-sign-to-contract",
    feature = "zkp-surjection",
    feature = "zkp-whitelist"
))]
pub mod zkp;

/// Shared test-only helpers.
///
/// The two hex decoders are used by the tests of almost every module, but
/// *which* modules is a function of the enabled feature set — a lean
/// `--no-default-features --features der` build compiles no caller of
/// `from_hex` at all. Rather than mirror a `#[cfg(any(...))]` list of every
/// feature with such a test (which would silently go stale), those two opt out
/// of `dead_code`. The feature-specific fixtures below stay gated to exactly
/// their callers.
#[cfg(test)]
pub(crate) mod test_util {
    /// Decodes a hex string into a fixed-size byte array.
    #[allow(dead_code)]
    pub(crate) fn from_hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), 2 * N, "hex string has wrong length");
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let hi = (bytes[2 * i] as char).to_digit(16).expect("invalid hex") as u8;
            let lo = (bytes[2 * i + 1] as char)
                .to_digit(16)
                .expect("invalid hex") as u8;
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    /// Decodes a hex string (ignoring ASCII whitespace) into a byte vector,
    /// for variable-length fixtures such as the RFC 8448 record traces.
    #[cfg(feature = "alloc")]
    #[allow(dead_code)]
    pub(crate) fn from_hex_vec(s: &str) -> alloc::vec::Vec<u8> {
        let digits: alloc::vec::Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(digits.len() % 2, 0, "hex string has odd length");
        digits
            .chunks(2)
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).expect("invalid hex") as u8;
                let lo = (pair[1] as char).to_digit(16).expect("invalid hex") as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    /// A fixed 2048-bit RSA test key (32 limbs), parsed from an embedded
    /// PKCS#1 PEM fixture. Avoids per-test key generation while keeping tests
    /// at a realistic key size.
    #[cfg(all(feature = "rsa", feature = "der", feature = "alloc"))]
    pub(crate) fn rsa_test_key_a() -> crate::rsa::RsaPrivateKey<32> {
        crate::rsa::RsaPrivateKey::from_pkcs1_pem(include_str!("../testdata/rsa2048_test_a.pem"))
            .expect("parse RSA-2048 test key A")
    }

    /// A second, distinct 2048-bit RSA test key.
    #[cfg(all(feature = "rsa", feature = "der", feature = "alloc"))]
    pub(crate) fn rsa_test_key_b() -> crate::rsa::RsaPrivateKey<32> {
        crate::rsa::RsaPrivateKey::from_pkcs1_pem(include_str!("../testdata/rsa2048_test_b.pem"))
            .expect("parse RSA-2048 test key B")
    }
}
