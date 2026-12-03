//! CSIDH — Commutative Supersingular Isogeny Diffie–Hellman, the
//! non-interactive post-quantum key exchange of Castryck, Lange, Martindale,
//! Panny and Renes ("CSIDH: An Efficient Post-Quantum Commutative Group
//! Action", Asiacrypt 2018, <https://ia.cr/2018/383>), with a
//! **constant-time** group action.
//!
//! | set | prime `p` | primes `ℓi` | exponents | private key | public key / shared secret |
//! | --- | --- | --- | --- | --- | --- |
//! | [`Csidh512PrivateKey`]  | 511 bits  | 74 (3 … 373, 587)  | `[−5, 5]` | 74 bytes  | 64 bytes  |
//! | [`Csidh1024PrivateKey`] | 1020 bits | 130 (3 … 733, 983) | `[−2, 2]` | 130 bytes | 128 bytes |
//!
//! In both sets `p = 4·ℓ1···ℓn − 1`. A public key is the Montgomery
//! coefficient `A` of a supersingular curve `y² = x³ + Ax² + x` over `F_p`,
//! encoded as the canonical little-endian integer `0 ≤ A < p`; the shared
//! secret is the coefficient of the curve both parties reach, in the same
//! encoding. Keys are reusable, and either side can compute the shared secret
//! from the other's public key alone (no message flow is imposed).
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::csidh::Csidh512PrivateKey;
//! use purecrypto::rng::OsRng;
//!
//! let alice = Csidh512PrivateKey::generate(&mut OsRng);
//! let bob = Csidh512PrivateKey::generate(&mut OsRng);
//! let (pk_a, pk_b) = (alice.public_key(), bob.public_key());
//! assert_eq!(
//!     alice.agree(&pk_b).unwrap().as_bytes(),
//!     bob.agree(&pk_a).unwrap().as_bytes(),
//! );
//! # }
//! ```
//!
//! # Security status — read before use
//!
//! CSIDH is **not** a NIST candidate and has no standard. It is unaffected by
//! the 2022 Castryck–Decru / Maino–Martindale / Robert attacks that broke SIDH
//! (CSIDH publishes no torsion-point images), but **its quantum security is
//! contested**: the group action is a hidden-shift instance, open to Kuperberg-
//! style subexponential quantum attacks. Peikert ("He Gives C-Sieves on the
//! CSIDH", Eurocrypt 2020, <https://ia.cr/2019/725>) and Bonnetain–Schrottenloher
//! ("Quantum Security Analysis of CSIDH", Eurocrypt 2020,
//! <https://ia.cr/2018/537>) estimate that **CSIDH-512 falls below NIST level 1**
//! (the exact cost depends heavily on the quantum cost model and is still
//! debated), and Chávez-Saab–Chi-Domínguez–Jaques–Rodríguez-Henríquez ("The
//! SQALE of CSIDH", J. Cryptogr. Eng. 2022, <https://ia.cr/2021/1520>) put the
//! NIST level-1 prime at 2048 bits or more. CSIDH-1024 is therefore also
//! below level 1 under those estimates. Classically CSIDH-512 offers about 128
//! bits (meet-in-the-middle on the `11^74 ≈ 2^256` key space). Use CSIDH for research,
//! interoperability with other CSIDH implementations, or hybridised with a
//! conventional key exchange — not as the sole protection of long-lived
//! secrets.
//!
//! # Specification and reference
//!
//! * The CSIDH-512 prime, exponent box `[−5, 5]^74` and public-key format are
//!   those of the paper and of the authors' reference software, csidh-20180427
//!   (<https://csidh.isogeny.org/software.html>). The CSIDH-1024 prime (130
//!   primes, `ℓ130 = 983`) and its box `[−2, 2]^130` are those of the authors'
//!   current reference package, csidh-20261201
//!   (`https://yx7.cc/code/csidh/csidh-latest.tar.xz`, directories `p512/` and
//!   `p1024/`), which is also the prime used by Bernstein–Lange–Martindale–Panny
//!   ("Quantum Circuits for the CSIDH", Eurocrypt 2019, <https://ia.cr/2018/1059>).
//! * Private keys use csidh-20261201's `private_key` layout: one signed byte
//!   per prime (`ei` as two's-complement `i8`), with every byte in `[−B, B]`.
//!   (csidh-20180427 packed two exponents per byte; its `action()` reads them
//!   high nibble first while its sampler writes low nibble first, a harmless
//!   permutation of the random vector. Exponent vector `e` here means the value
//!   the action consumes for prime `ℓi`.)
//! * [`generate`](Csidh512PrivateKey::generate) consumes randomness exactly as
//!   csidh-20261201's `csidh_private`: 64-byte draws, each byte read as two
//!   signed 4-bit values low nibble first, out-of-range values rejected — a
//!   uniform vector in `[−B, B]^n`.
//! * Public keys and shared secrets are bit-for-bit those of both reference
//!   packages for the same exponent vector (cross-checked; see the tests).
//! * There is no other CSIDH parameter set with an authoritative reference in
//!   this key format: the CSIDH-2048+ primes of SQALE, CTIDH and dCSIDH use
//!   different exponent spaces or prime shapes, and are not provided.
//!
//! # Constant time
//!
//! The reference `csidh()` is variable time ("totally not constant-time").
//! Here the action on the private exponents follows the two-point
//! dummy-isogeny method (Onuki–Aikawa–Yamazaki–Takagi, IWSEC 2019,
//! <https://ia.cr/2019/353>; Meyer–Campos–Reith, PQCrypto 2019,
//! <https://ia.cr/2018/1198>), which keeps the original key space and so
//! produces the reference's public keys and shared secrets: every prime is
//! visited exactly `B` times with a full isogeny computation, real or dummy
//! by mask, and exponent signs only steer masked point swaps. The field
//! arithmetic is branch-free 64-bit-limb Montgomery arithmetic; inversions
//! and Legendre symbols are exponentiations by public exponents. The single
//! declassified bit per visit is whether the round's random point had an
//! `ℓi`-component (probability `≈ 1 − 1/ℓi`), which is independent of the
//! private key; the round randomness is derived deterministically with
//! SHAKE256 from the private key and the input curve, so deriving a public
//! key or a shared secret needs no RNG. Dummy isogenies are a timing
//! countermeasure only; they do not protect against fault injection (see
//! Cervantes-Vázquez et al., "Stronger and Faster Side-Channel Protections for
//! CSIDH", Latincrypt 2019, <https://ia.cr/2019/837>).
//!
//! Public-key validation ([`Csidh512PublicKey::from_bytes`]) — the reference's
//! `A < p`, `A ≠ ±2` checks and the supersingularity proof of the paper's
//! Algorithm 3 (a point of order `> 4√p` dividing `p + 1`) — runs on public
//! data in variable time. It is mandatory: a [`Csidh512PublicKey`] can only
//! be constructed validated, and agreement only accepts that type.
//!
//! The crate is `no_std` and allocation-free here; private exponents and
//! shared secrets are zeroized on drop.
//!
//! # Test-vector coverage
//!
//! CSIDH has no official KAT files. `testdata/csidh/` holds vectors
//! generated with both reference packages compiled locally (csidh-20180427
//! and csidh-20261201, the 1024-bit build with a one-word fix to
//! `p1024/constants.c` (`static` removed from `primes`, which otherwise does
//! not link)): fixed private keys → public keys, key pairs → shared secrets,
//! invalid public keys, and the `csidh_private` sampler on a fixed byte
//! stream.

mod action;
mod fp;
mod mont;
mod params;

#[cfg(feature = "key")]
mod key_impl;

// The vector tests parse text files and so need `alloc`.
#[cfg(all(test, feature = "alloc"))]
mod tests;

use crate::rng::RngCore;
use crate::zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors from parsing CSIDH keys or deriving a shared secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input has the wrong length for this parameter set.
    InvalidLength,
    /// A private exponent lies outside `[−B, B]`.
    InvalidPrivateKey,
    /// The public key is not the coefficient of a supersingular curve (or is
    /// not reduced modulo `p`, or describes a singular curve).
    InvalidPublicKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "CSIDH: input has the wrong length",
            Error::InvalidPrivateKey => "CSIDH: private exponent out of range",
            Error::InvalidPublicKey => "CSIDH: public key is not a supersingular curve",
        })
    }
}

impl core::error::Error for Error {}

macro_rules! csidh_set {
    (
        $name:literal, $params:path, $n:literal, $l:literal, $bytes:literal,
        $sk:ident, $pk:ident, $ss:ident
    ) => {
        #[doc = concat!("A ", $name, " private key: the exponent vector `e`, one signed byte per prime.")]
        ///
        /// Zeroized on drop. `Debug` does not print the exponents.
        #[derive(Clone)]
        pub struct $sk {
            e: [i8; $l],
        }

        impl Drop for $sk {
            fn drop(&mut self) {
                self.e.zeroize();
            }
        }

        impl ZeroizeOnDrop for $sk {}

        impl core::fmt::Debug for $sk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($sk)).finish_non_exhaustive()
            }
        }

        impl $sk {
            /// Length of the private-key encoding in bytes.
            pub const BYTES: usize = $l;

            /// Draws a uniformly random exponent vector, consuming `rng`
            /// exactly as the reference `csidh_private` consumes
            /// `randombytes`.
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> Self {
                $sk {
                    e: action::sample_exponents::<$l>(rng, $params.max_exponent),
                }
            }

            /// Parses a private key: one two's-complement byte per prime,
            /// each in `[−B, B]`.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != $l {
                    return Err(Error::InvalidLength);
                }
                let b = $params.max_exponent as i16;
                let mut bad = 0i16;
                let mut e = [0i8; $l];
                for (d, &s) in e.iter_mut().zip(bytes) {
                    let v = s as i8;
                    bad |= (v as i16 + b) | (b - v as i16);
                    *d = v;
                }
                // Only the overall validity is revealed.
                if crate::ct::declassify_value(bad) < 0 {
                    e.zeroize();
                    return Err(Error::InvalidPrivateKey);
                }
                Ok($sk { e })
            }

            /// Builds a private key from an exponent vector, each entry in
            /// `[−B, B]`.
            pub fn from_exponents(e: &[i8; $l]) -> Result<Self, Error> {
                let mut bytes = [0u8; $l];
                for (d, &s) in bytes.iter_mut().zip(e.iter()) {
                    *d = s as u8;
                }
                let r = Self::from_bytes(&bytes);
                bytes.zeroize();
                r
            }

            /// The private-key encoding (one two's-complement byte per
            /// prime).
            pub fn to_bytes(&self) -> [u8; $l] {
                let mut out = [0u8; $l];
                for (d, &s) in out.iter_mut().zip(self.e.iter()) {
                    *d = s as u8;
                }
                out
            }

            /// The exponent vector.
            pub fn exponents(&self) -> [i8; $l] {
                self.e
            }

            /// The public key: the action of this key on the base curve
            /// `y² = x³ + x` (`A = 0`).
            pub fn public_key(&self) -> $pk {
                let zero = [0u8; $bytes];
                $pk {
                    a: self.act(&[0u64; $n], &zero),
                }
            }

            /// The shared secret with `peer` (validated when it was parsed):
            /// the action of this key on the peer's curve.
            ///
            /// Never fails for a validated peer key; the `Result` is kept
            /// for API symmetry with the other key agreements.
            pub fn agree(&self, peer: &$pk) -> Result<$ss, Error> {
                let a = $params
                    .decode_a(&peer.a)
                    .ok_or(Error::InvalidPublicKey)?;
                Ok($ss(self.act(&a, &peer.a)))
            }

            fn act(&self, a: &[u64; $n], a_bytes: &[u8; $bytes]) -> [u8; $bytes] {
                let a_mont = $params.to_mont(a);
                let mut out = $params.action(&a_mont, a_bytes, &self.e, $name.as_bytes());
                let mut bytes = [0u8; $bytes];
                $params.encode(&out, &mut bytes);
                // `out` is the shared secret (or public key) in Montgomery
                // form; only its encoding leaves this function.
                out.zeroize();
                bytes
            }
        }

        #[doc = concat!("A validated ", $name, " public key: the canonical little-endian Montgomery coefficient `A` of a supersingular curve.")]
        #[derive(Clone, PartialEq, Eq, Debug)]
        pub struct $pk {
            a: [u8; $bytes],
        }

        impl $pk {
            /// Length of the public-key encoding in bytes.
            pub const BYTES: usize = $bytes;

            /// Parses and validates a public key: `A < p`, `A ≠ ±2`, and the
            /// curve is supersingular. Variable time (public data).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != $bytes {
                    return Err(Error::InvalidLength);
                }
                let a = $params.decode_a(bytes).ok_or(Error::InvalidPublicKey)?;
                if !$params.is_supersingular(&$params.to_mont(&a)) {
                    return Err(Error::InvalidPublicKey);
                }
                let mut out = [0u8; $bytes];
                out.copy_from_slice(bytes);
                Ok($pk { a: out })
            }

            /// The base curve `y² = x³ + x` (`A = 0`), the public key of the
            /// all-zero exponent vector.
            pub fn base() -> Self {
                $pk { a: [0u8; $bytes] }
            }

            /// The encoding.
            pub fn to_bytes(&self) -> [u8; $bytes] {
                self.a
            }

            /// The encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8; $bytes] {
                &self.a
            }
        }

        #[doc = concat!("A ", $name, " shared secret: the canonical little-endian coefficient of the common curve. Zeroized on drop.")]
        ///
        /// Like any Diffie–Hellman output it is not uniformly random; derive
        /// keys from it with a KDF.
        #[derive(Clone)]
        pub struct $ss([u8; $bytes]);

        impl $ss {
            /// The shared-secret bytes.
            pub fn as_bytes(&self) -> &[u8; $bytes] {
                &self.0
            }
        }

        impl Drop for $ss {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl ZeroizeOnDrop for $ss {}

        impl core::fmt::Debug for $ss {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($ss)).finish_non_exhaustive()
            }
        }

        impl crate::ct::ConstantTimeEq for $ss {
            fn ct_eq(&self, other: &Self) -> crate::ct::Choice {
                self.0[..].ct_eq(&other.0[..])
            }
        }
    };
}

csidh_set!(
    "CSIDH-512",
    params::P512,
    8,
    74,
    64,
    Csidh512PrivateKey,
    Csidh512PublicKey,
    Csidh512SharedSecret
);
csidh_set!(
    "CSIDH-1024",
    params::P1024,
    16,
    130,
    128,
    Csidh1024PrivateKey,
    Csidh1024PublicKey,
    Csidh1024SharedSecret
);
