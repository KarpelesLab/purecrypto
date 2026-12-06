//! Elliptic-curve cryptography.
//!
//! Two ECDSA/ECDH paths, both built on the constant-time
//! [`bignum`](crate::bignum) layer with the Renes–Costello–Batina complete
//! addition formulas (branch-free, correct for all inputs including the
//! identity):
//!
//! - fast **fixed-curve** paths for callers who know the curve at compile
//!   time: const-generic P-256 ([`ecdsa`], [`ecdh`]) and secp256k1 ECDSA on a
//!   native pseudo-Mersenne field ([`secp256k1_ecdsa`], with Bitcoin /
//!   Ethereum public-key recovery); and
//! - a **runtime multi-curve** path ([`boxed`]) with `BoxedUint` at the API
//!   boundary, selecting P-256/P-384/P-521/secp256k1 at runtime via
//!   [`CurveId`] — used by the TLS and X.509 layers, where the peer's curve is
//!   known only at parse time. Each curve's arithmetic is a stack-only
//!   instance monomorphised over its limb width with the parameters as
//!   compile-time constants.
//!
//! Also exposes X25519 ([`x25519`]) / X448 ([`x448`]) Diffie-Hellman and
//! Ed25519 ([`ed25519`]) / Ed448 ([`ed448`]) signatures.
//!
//! # Choosing a curve
//!
//! Treat the 256-bit curves (P-256, secp256k1, brainpoolP256r1, Ed25519,
//! X25519, SM2) as compatibility-only: use them to talk to systems that
//! already depend on them, not for new keys. Quantum resource estimates
//! published in 2026 put a break of a 256-bit curve within reach of a far
//! smaller fault-tolerant machine than previously thought. For new designs,
//! sign with ML-DSA (`mldsa`) and agree keys with an ML-KEM (`mlkem`)
//! hybrid. Where a classical key is unavoidable, use
//! P-384, P-521, Ed448 or X448: that adds margin, but it is not
//! quantum-safe. `docs/recommended-usage.md` in the repository gives the
//! details.
//!
//! # Without `alloc`
//!
//! This module does **not** require the `alloc` feature. An allocator-free build
//! (`--no-default-features --features ec`) provides the fixed-curve primitives —
//! key generation, ECDH, and sign/verify for P-256 ([`ecdsa`], [`ecdh`]) and
//! secp256k1 ([`secp256k1_ecdsa`], including recoverable signing), X25519,
//! X448, Ed25519 and Ed448 — together with their fixed-size byte encodings
//! (`to_bytes` / `from_bytes`, and SEC1 for P-256 and secp256k1). Everything
//! there works on bare-metal targets with no global allocator.
//!
//! Enabling `alloc` additionally provides:
//!
//! - the runtime multi-curve [`boxed`] path and [`CurveId`], i.e. P-384, P-521,
//!   secp256k1 and the Brainpool curves, whose keys and signatures are
//!   heap-backed `BoxedUint`s;
//! - [`sm2`], which is built on the same runtime-curve engine; and
//! - every DER/PEM codec (`to_pkcs8_der`, `to_pkcs8_pem`, `Signature::to_der`,
//!   …). These are gated on `alloc` in *both* directions: the `der` encoders and
//!   its OID parser allocate, so `from_pkcs8_der` needs `alloc` as much as
//!   `to_pkcs8_der` does.
//!
//! # With `legacy-ec`
//!
//! The opt-in `legacy-ec` feature (which implies `alloc`) adds the curves
//! below the 112-bit security level or deprecated by SP 800-186: the SEC 2
//! curves secp160k1/r1/r2, secp192k1, P-192 and secp224k1 as further
//! [`CurveId`] variants, and ECDSA / ECDH on every binary-field curve
//! OpenSSL names (SEC 2 `sect113r1` … `sect571r1`, X9.62 `c2pnb*` /
//! `c2tnb*`, WTLS 1/3/4/5/10/11) in [`binary`]. They exist for interop with
//! old certificates and test corpora; never pick them for new designs.
//!
//! # With `ec-custom`
//!
//! The opt-in `ec-custom` feature adds `BoxedCurve::from_params`: any
//! prime-field short-Weierstrass curve up to 576 bits, cofactor included,
//! validated per SEC 1 and run on the same constant-time engine as the
//! named curves (built at run time). [`BoxedCurve`] is what every boxed key
//! holds and every boxed constructor accepts (`impl Into<BoxedCurve>`, so a
//! [`CurveId`] still works), and SEC1 / PKCS#8 private keys with explicit
//! `specifiedCurve` parameters load through it. Explicit parameters that
//! match a named curve map to its [`CurveId`] even without the feature.
//!
//! # With `gost`
//!
//! The opt-in `gost` feature adds [`gost`]: GOST R 34.10-2012 signatures
//! (256- and 512-bit, every TC26 / CryptoPro parameter set) and VKO
//! GOST R 34.10-2012 key agreement (RFC 7836), on the same stack-only
//! engine as the runtime curves — no `alloc` needed.
#![cfg_attr(
    not(feature = "alloc"),
    doc = "",
    doc = "[`boxed`]: crate::ec#without-alloc",
    doc = "[`CurveId`]: crate::ec#without-alloc",
    doc = "[`BoxedCurve`]: crate::ec#without-alloc",
    doc = "[`sm2`]: crate::ec#without-alloc"
)]
#![cfg_attr(not(feature = "gost"), doc = "", doc = "[`gost`]: crate::ec#with-gost")]
#![cfg_attr(
    not(feature = "legacy-ec"),
    doc = "",
    doc = "[`binary`]: crate::ec#with-legacy-ec"
)]

#[cfg(feature = "legacy-ec")]
pub mod binary;
#[cfg(feature = "alloc")]
pub mod boxed;
#[cfg(feature = "alloc")]
mod boxed_curve;
mod curve25519;
mod curve448;
#[cfg(feature = "alloc")]
pub mod curves;
pub mod ecdh;
pub mod ecdsa;
pub mod ed25519;
pub mod ed448;
pub mod edwards25519;
pub mod edwards448;
#[cfg(feature = "gost")]
pub mod gost;
mod p256;
mod p256_field;
#[cfg(feature = "p256-table")]
mod p256_gtable;
#[cfg(feature = "x509")]
pub(crate) mod registry;
#[cfg(feature = "ristretto255")]
pub mod ristretto255;
// The secp256k1 arithmetic is always compiled: it backs the allocation-free
// ECDSA in [`secp256k1_ecdsa`] (and BIP340 under `bip340`). Only the *hazmat*
// surface — the raw `Scalar` / point API — is gated on `hazmat-secp256k1`;
// without it the module is crate-private (so its `pub` items are unreachable
// by design) and the group operations that the hazmat surface exposes but the
// in-crate callers do not use are dead.
#[cfg(feature = "hazmat-secp256k1")]
pub mod secp256k1;
#[cfg(not(feature = "hazmat-secp256k1"))]
#[allow(dead_code, unreachable_pub)]
pub(crate) mod secp256k1;
#[cfg(feature = "alloc")]
pub mod sm2;
// The stack-only engine is all `gost` needs; without `alloc` only its
// `BoxedUint` boundary is compiled out, leaving engine methods no caller uses.
#[cfg(any(feature = "alloc", feature = "gost"))]
#[cfg_attr(not(feature = "alloc"), allow(dead_code))]
mod weierstrass;
pub mod x25519;
pub mod x448;

#[cfg(feature = "alloc")]
pub use boxed::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, BoxedEcdsaSignature,
};
#[cfg(feature = "alloc")]
pub use boxed_curve::BoxedCurve;
#[cfg(feature = "alloc")]
pub use curves::CurveId;
pub use ed448::{Ed448PrivateKey, Ed448PublicKey, Ed448Signature};
pub use ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};
/// ECDSA over secp256k1 on the stack-only native arithmetic (no `alloc`);
/// see [`secp256k1_ecdsa`] for the full API.
pub use secp256k1::ecdsa as secp256k1_ecdsa;
pub use secp256k1_ecdsa::{
    Secp256k1EcdsaPrivateKey, Secp256k1EcdsaPublicKey, Secp256k1EcdsaSignature,
};
#[cfg(feature = "alloc")]
pub use sm2::{Sm2PrivateKey, Sm2PublicKey, Sm2Signature};
pub use x448::{X448PrivateKey, X448PublicKey};
pub use x25519::{X25519PrivateKey, X25519PublicKey};

#[cfg(feature = "key")]
mod key_impl;

/// Decodes a big-endian hex string of fixed-width curve constants into a
/// [`Uint`](crate::bignum::Uint).
///
/// The per-curve field modules each used to carry an identical nibble decoder
/// and byte loop; this is the one shared copy. The input is always a hardcoded,
/// even-length, valid-hex curve constant of at most `LIMBS * 8` bytes, so a
/// malformed digit decodes as a zero nibble rather than erroring.
pub(crate) const fn uint_from_be_hex<const LIMBS: usize>(hex: &str) -> crate::bignum::Uint<LIMBS> {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    }
    let h = hex.as_bytes();
    debug_assert!(h.len().is_multiple_of(2), "hex must have even length");
    let n = h.len() / 2;
    // Decode into a stack buffer wide enough for every curve here (P-521 is the
    // widest at 66 bytes); `from_be_bytes` left-pads into the `Uint<LIMBS>`.
    let mut bytes = [0u8; 72];
    let mut i = 0;
    while i < n {
        bytes[i] = (nibble(h[2 * i]) << 4) | nibble(h[2 * i + 1]);
        i += 1;
    }
    crate::bignum::Uint::from_be_bytes(bytes.split_at(n).0)
}

/// Reduces any 256-bit `v` modulo a 256-bit modulus `n > 2²⁵⁵` (constant
/// time).
///
/// Every curve order and prime this is used with (P-256 and secp256k1 `n`)
/// has its top bit set, so `v < 2²⁵⁶ < 2n` and one masked conditional
/// subtraction is the whole reduction. That replaces the 256-step bit-serial
/// [`Uint::reduce`](crate::bignum::Uint::reduce) on hashes, nonces and
/// x-coordinates.
#[inline]
pub(crate) fn reduce_256(
    v: &crate::bignum::Uint<4>,
    n: &crate::bignum::Uint<4>,
) -> crate::bignum::Uint<4> {
    use crate::ct::{Choice, ConditionallySelectable};
    debug_assert!(
        n.as_limbs()[3] >> 63 == 1,
        "reduce_256: n must exceed 2^255"
    );
    let (d, borrow) = v.sbb(n, 0);
    crate::bignum::Uint::conditional_select(&d, v, Choice::from((borrow ^ 1) as u8))
}

/// Errors from elliptic-curve operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A scalar or coordinate was out of range, or a point was invalid / the
    /// identity where it must not be.
    InvalidInput,
    /// A signature failed verification.
    Verification,
    /// An encoded point or signature was malformed.
    Malformed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidInput => f.write_str("invalid elliptic-curve input"),
            Error::Verification => f.write_str("ECDSA signature verification failed"),
            Error::Malformed => f.write_str("malformed elliptic-curve encoding"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::reduce_256;
    use crate::bignum::Uint;

    /// `reduce_256` must agree with the bit-serial long division for both
    /// orders it serves, on edge values and a deterministic random sweep.
    #[test]
    fn reduce_256_matches_long_division() {
        let orders: [Uint<4>; 2] = [
            // P-256 n
            super::uint_from_be_hex(
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            ),
            // secp256k1 n
            super::uint_from_be_hex(
                "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            ),
        ];
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for n in &orders {
            let one = Uint::<4>::ONE;
            let edges = [
                Uint::ZERO,
                one,
                n.wrapping_sub(&one),
                *n,
                n.wrapping_add(&one),
                Uint::from_limbs([u64::MAX; 4]),
            ];
            for v in &edges {
                assert_eq!(reduce_256(v, n), v.reduce(n), "edge {v:?}");
            }
            for _ in 0..10_000 {
                let v = Uint::from_limbs([next(), next(), next(), next()]);
                assert_eq!(reduce_256(&v, n), v.reduce(n), "input {v:?}");
            }
        }
    }
}
