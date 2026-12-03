//! GOST R 34.10-2012 digital signatures and VKO GOST R 34.10-2012 key
//! agreement — the Russian national elliptic-curve standards.
//!
//! * **Signatures** (GOST R 34.10-2012, English translation RFC 7091):
//!   [`Gost256PrivateKey`] / [`Gost256PublicKey`] / [`Gost256Signature`] on a
//!   256-bit curve with Streebog-256, and the `Gost512*` types on a 512-bit
//!   curve with Streebog-512 ([`crate::hash::Streebog256`] /
//!   [`crate::hash::Streebog512`]). GOST R 34.10-2001 is the same signature
//!   equation on the 256-bit curves with GOST R 34.11-94 as the hash: sign or
//!   verify its 32-byte digest through [`Gost256PrivateKey::sign_digest`] /
//!   [`Gost256PublicKey::verify_digest`].
//! * **Key agreement**: `VKO_GOSTR3410_2012_256` and `VKO_GOSTR3410_2012_512`
//!   (RFC 7836 §4.3) — [`Gost256PrivateKey::vko_256`],
//!   [`Gost512PrivateKey::vko_256`], [`Gost512PrivateKey::vko_512`] — plus
//!   the raw VKO point ([`Gost256PrivateKey::vko_point`], from which e.g. the
//!   GOST R 34.11-94-hashed VKO of RFC 4357 §5.2 follows) and the TLS 1.3
//!   ECDHE shared secret of RFC 9367 §6.1.1 ([`Gost256PrivateKey::ecdhe`]).
//!
//! # Parameter sets
//!
//! [`ParamSet256`] and [`ParamSet512`] cover every parameter set of
//! RFC 4357 §11.4, RFC 7836 Appendix A and RFC 9215 Appendix C, plus the
//! test curves of the standard's Annex A (which the official examples use;
//! RFC 9215 §4.2 says they MUST NOT be used outside testing). Several OIDs
//! name the same curve (CryptoPro-A = XchA = TC26 256 paramSetB, CryptoPro-C
//! = XchB = TC26 256 paramSetD); `from_oid` accepts all of them. The TC26
//! 256-bit paramSetA and 512-bit paramSetC curves are twisted Edwards curves
//! with cofactor 4; like every GOST implementation this one computes on
//! their short-Weierstrass form (also the form public keys travel in), and
//! [`ParamSet256::twisted_edwards`] / [`ParamSet512::twisted_edwards`] give
//! the RFC 7836 §5.2 Edwards coefficients and base point for reference.
//!
//! # Conventions and encodings
//!
//! * **Hash to integer.** The hash code `H` (the Streebog output bytes) is
//!   read as a **little-endian** integer `α`, and `e = α mod q`, with `e = 0`
//!   replaced by `1` (GOST R 34.10-2012 §6.1 step 2). This is the convention
//!   of every deployed implementation and of the RFC 9215 / RFC 4491 test
//!   certificates.
//! * **Signature.** [`Gost256Signature::to_bytes`] / `from_bytes` use the
//!   wire format of RFC 4491 §2.2.2 and RFC 9215 §2 (X.509, CMS, TLS):
//!   `s ‖ r`, each **big-endian** and `N` bytes (`N` = 32 or 64). The
//!   standard's own binary vector `ζ = R ‖ S` is `r ‖ s` big-endian: build
//!   it from [`Gost256Signature::r`] and [`Gost256Signature::s`] (and parse
//!   it with [`Gost256Signature::from_components`]).
//! * **Public key.** `x ‖ y`, each **little-endian** and `N` bytes — the
//!   contents of the `GostR3410-2012-256/512-PublicKey` OCTET STRING of
//!   RFC 9215 §4.3. Import checks the point is on the curve and, on the
//!   cofactor-4 curves, in the order-`q` subgroup.
//! * **Private key.** The scalar `d ∈ [1, q − 1]`, `N` bytes
//!   **little-endian** ([`Gost256PrivateKey::to_bytes`], the form GOST
//!   PKCS#8 implementations store); [`Gost256PrivateKey::from_be_bytes`]
//!   takes the big-endian integer form test vectors print.
//! * **UKM.** VKO's user keying material is a **little-endian** byte string
//!   of 1 to `N` bytes, as in RFC 7836 Appendix B (where it reads
//!   `1d 80 60 3c 85 44 c7 27`) and the CMS `ukm` field. The default
//!   `UKM = 1` is `&[1]`. A UKM `≡ 0 (mod q)` is rejected.
//! * **VKO.** `K = (h·UKM·d mod q)·Q` where `h = m/q` is the cofactor;
//!   `KEK = Streebog(x_K ‖ y_K)` with both coordinates little-endian.
//!
//! # Nonces
//!
//! GOST signatures take a fresh uniformly random nonce `k ∈ [1, q − 1]`
//! from the caller's RNG; the standard defines no deterministic variant. A
//! repeated or biased `k` leaks the private key, exactly as for ECDSA.
//!
//! # Constant time and memory
//!
//! Scalar multiplication by a secret (key generation, signing, VKO) runs the
//! engine's fixed-window ladder with complete addition formulas; the scalar
//! arithmetic modulo `q` is Montgomery-based and branch-free. Verification
//! and public-key validation are variable time (public inputs only). Private
//! keys are wiped on drop. Nothing here allocates.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::ec::gost::{Gost256PrivateKey, ParamSet256};
//! use purecrypto::rng::OsRng;
//!
//! let alice = Gost256PrivateKey::generate(ParamSet256::A, &mut OsRng);
//! let sig = alice.sign(b"message", &mut OsRng).unwrap();
//! alice.public_key().verify(b"message", &sig).unwrap();
//!
//! let bob = Gost256PrivateKey::generate(ParamSet256::A, &mut OsRng);
//! let ukm = [0x1d, 0x80, 0x60, 0x3c, 0x85, 0x44, 0xc7, 0x27];
//! let k1 = alice.vko_256(&bob.public_key(), &ukm).unwrap();
//! let k2 = bob.vko_256(&alice.public_key(), &ukm).unwrap();
//! assert_eq!(*k1, *k2);
//! # }
//! ```

mod arith;
#[cfg(feature = "key")]
mod key_impl;
mod params;
#[cfg(test)]
mod tests;

use self::params::GostCurve;
use super::Error;
use crate::bignum::Uint;
use crate::hash::{streebog256, streebog512};
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Object identifiers of the GOST R 34.10-2012 algorithms and parameter
/// sets (RFC 4357 §10, RFC 7836 §5, RFC 9215 §§2–4 and Appendix C), as arc
/// lists.
pub mod oid {
    /// `id-tc26-gost3410-12-256` (1.2.643.7.1.1.1.1): 256-bit public key.
    pub const GOST3410_12_256: &[u64] = &[1, 2, 643, 7, 1, 1, 1, 1];
    /// `id-tc26-gost3410-12-512` (1.2.643.7.1.1.1.2): 512-bit public key.
    pub const GOST3410_12_512: &[u64] = &[1, 2, 643, 7, 1, 1, 1, 2];
    /// `id-tc26-signwithdigest-gost3410-12-256` (1.2.643.7.1.1.3.2).
    pub const SIGNWITHDIGEST_GOST3410_12_256: &[u64] = &[1, 2, 643, 7, 1, 1, 3, 2];
    /// `id-tc26-signwithdigest-gost3410-12-512` (1.2.643.7.1.1.3.3).
    pub const SIGNWITHDIGEST_GOST3410_12_512: &[u64] = &[1, 2, 643, 7, 1, 1, 3, 3];
    /// `id-tc26-agreement-gost-3410-12-256` (1.2.643.7.1.1.6.1): VKO 256.
    pub const AGREEMENT_GOST3410_12_256: &[u64] = &[1, 2, 643, 7, 1, 1, 6, 1];
    /// `id-tc26-agreement-gost-3410-12-512` (1.2.643.7.1.1.6.2): VKO 512.
    pub const AGREEMENT_GOST3410_12_512: &[u64] = &[1, 2, 643, 7, 1, 1, 6, 2];
    /// `id-tc26-digest-gost3411-12-256` (1.2.643.7.1.1.2.2): Streebog-256.
    pub const DIGEST_GOST3411_12_256: &[u64] = &[1, 2, 643, 7, 1, 1, 2, 2];
    /// `id-tc26-digest-gost3411-12-512` (1.2.643.7.1.1.2.3): Streebog-512.
    pub const DIGEST_GOST3411_12_512: &[u64] = &[1, 2, 643, 7, 1, 1, 2, 3];

    /// `id-tc26-gost-3410-2012-256-paramSetA` (1.2.643.7.1.2.1.1.1).
    pub const TC26_256_PARAMSET_A: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 1, 1];
    /// `id-tc26-gost-3410-2012-256-paramSetB` (1.2.643.7.1.2.1.1.2).
    pub const TC26_256_PARAMSET_B: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 1, 2];
    /// `id-tc26-gost-3410-2012-256-paramSetC` (1.2.643.7.1.2.1.1.3).
    pub const TC26_256_PARAMSET_C: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 1, 3];
    /// `id-tc26-gost-3410-2012-256-paramSetD` (1.2.643.7.1.2.1.1.4).
    pub const TC26_256_PARAMSET_D: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 1, 4];
    /// `id-tc26-gost-3410-2012-512-paramSetTest` (1.2.643.7.1.2.1.2.0).
    pub const TC26_512_PARAMSET_TEST: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 2, 0];
    /// `id-tc26-gost-3410-12-512-paramSetA` (1.2.643.7.1.2.1.2.1).
    pub const TC26_512_PARAMSET_A: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 2, 1];
    /// `id-tc26-gost-3410-12-512-paramSetB` (1.2.643.7.1.2.1.2.2).
    pub const TC26_512_PARAMSET_B: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 2, 2];
    /// `id-tc26-gost-3410-2012-512-paramSetC` (1.2.643.7.1.2.1.2.3).
    pub const TC26_512_PARAMSET_C: &[u64] = &[1, 2, 643, 7, 1, 2, 1, 2, 3];

    /// `id-GostR3410-2001-TestParamSet` (1.2.643.2.2.35.0).
    pub const CRYPTOPRO_2001_TEST: &[u64] = &[1, 2, 643, 2, 2, 35, 0];
    /// `id-GostR3410-2001-CryptoPro-A-ParamSet` (1.2.643.2.2.35.1).
    pub const CRYPTOPRO_2001_A: &[u64] = &[1, 2, 643, 2, 2, 35, 1];
    /// `id-GostR3410-2001-CryptoPro-B-ParamSet` (1.2.643.2.2.35.2).
    pub const CRYPTOPRO_2001_B: &[u64] = &[1, 2, 643, 2, 2, 35, 2];
    /// `id-GostR3410-2001-CryptoPro-C-ParamSet` (1.2.643.2.2.35.3).
    pub const CRYPTOPRO_2001_C: &[u64] = &[1, 2, 643, 2, 2, 35, 3];
    /// `id-GostR3410-2001-CryptoPro-XchA-ParamSet` (1.2.643.2.2.36.0).
    pub const CRYPTOPRO_2001_XCHA: &[u64] = &[1, 2, 643, 2, 2, 36, 0];
    /// `id-GostR3410-2001-CryptoPro-XchB-ParamSet` (1.2.643.2.2.36.1).
    pub const CRYPTOPRO_2001_XCHB: &[u64] = &[1, 2, 643, 2, 2, 36, 1];
    /// `id-GostR3410-2001` (1.2.643.2.2.19): GOST R 34.10-2001 public key.
    pub const GOST_R3410_2001: &[u64] = &[1, 2, 643, 2, 2, 19];
    /// `id-GostR3411-94-with-GostR3410-2001` (1.2.643.2.2.3).
    pub const GOST_R3411_94_WITH_GOST_R3410_2001: &[u64] = &[1, 2, 643, 2, 2, 3];
}

/// The twisted Edwards form `e·u² + v² = 1 + d·u²·v² (mod p)` of a
/// parameter set (RFC 7836 §5.2), all values big-endian and `N` bytes:
/// the coefficients `e`, `d` and the base point `(u, v)`. Informational —
/// all arithmetic and every encoding use the short-Weierstrass form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwistedEdwardsForm<const N: usize> {
    /// The coefficient `e`.
    pub e: [u8; N],
    /// The coefficient `d`.
    pub d: [u8; N],
    /// The base point's `u` coordinate.
    pub u: [u8; N],
    /// The base point's `v` coordinate.
    pub v: [u8; N],
}

/// A GOST R 34.10-2012 parameter set with a 256-bit prime field (signatures
/// with Streebog-256). Variants carry the TC26 names; the CryptoPro
/// equivalents are noted on each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParamSet256 {
    /// `id-tc26-gost-3410-2012-256-paramSetA` (RFC 7836 Annex A.2): twisted
    /// Edwards curve, cofactor 4, 255-bit subgroup order.
    A,
    /// `id-tc26-gost-3410-2012-256-paramSetB` = CryptoPro-A = CryptoPro-XchA
    /// (RFC 4357 §11.4, RFC 9215 Appendix C).
    B,
    /// `id-tc26-gost-3410-2012-256-paramSetC` = CryptoPro-B.
    C,
    /// `id-tc26-gost-3410-2012-256-paramSetD` = CryptoPro-C = CryptoPro-XchB.
    D,
    /// `id-GostR3410-2001-TestParamSet`: the test curve of GOST R 34.10-2012
    /// Annex A.1 (RFC 7091 §7.1). Testing only.
    Test,
}

/// A GOST R 34.10-2012 parameter set with a 512-bit prime field (signatures
/// with Streebog-512).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParamSet512 {
    /// `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836 Annex A.1).
    A,
    /// `id-tc26-gost-3410-12-512-paramSetB` (RFC 7836 Annex A.1).
    B,
    /// `id-tc26-gost-3410-2012-512-paramSetC` (RFC 7836 Annex A.2): twisted
    /// Edwards curve, cofactor 4, 510-bit subgroup order.
    C,
    /// `id-tc26-gost-3410-2012-512-paramSetTest`: the test curve of
    /// GOST R 34.10-2012 Annex A.2 (RFC 9215 Appendix E). Testing only.
    Test,
}

impl ParamSet256 {
    /// Every 256-bit parameter set.
    pub const ALL: &'static [ParamSet256] = &[
        ParamSet256::A,
        ParamSet256::B,
        ParamSet256::C,
        ParamSet256::D,
        ParamSet256::Test,
    ];

    /// The parameter set's OID: the TC26 one (RFC 7836, RFC 9215
    /// Appendix C), or `id-GostR3410-2001-TestParamSet` for
    /// [`ParamSet256::Test`], which has no TC26 OID.
    pub fn oid(self) -> &'static [u64] {
        match self {
            ParamSet256::A => oid::TC26_256_PARAMSET_A,
            ParamSet256::B => oid::TC26_256_PARAMSET_B,
            ParamSet256::C => oid::TC26_256_PARAMSET_C,
            ParamSet256::D => oid::TC26_256_PARAMSET_D,
            ParamSet256::Test => oid::CRYPTOPRO_2001_TEST,
        }
    }

    /// Looks a parameter set up by any of its OIDs: TC26, CryptoPro (2001)
    /// or CryptoPro key-exchange (XchA / XchB).
    pub fn from_oid(arcs: &[u64]) -> Option<Self> {
        Some(match arcs {
            a if a == oid::TC26_256_PARAMSET_A => ParamSet256::A,
            a if a == oid::TC26_256_PARAMSET_B
                || a == oid::CRYPTOPRO_2001_A
                || a == oid::CRYPTOPRO_2001_XCHA =>
            {
                ParamSet256::B
            }
            a if a == oid::TC26_256_PARAMSET_C || a == oid::CRYPTOPRO_2001_B => ParamSet256::C,
            a if a == oid::TC26_256_PARAMSET_D
                || a == oid::CRYPTOPRO_2001_C
                || a == oid::CRYPTOPRO_2001_XCHB =>
            {
                ParamSet256::D
            }
            a if a == oid::CRYPTOPRO_2001_TEST => ParamSet256::Test,
            _ => return None,
        })
    }

    /// The cofactor `h = m / q` (4 for [`ParamSet256::A`], else 1).
    pub fn cofactor(self) -> u32 {
        self.curve().cofactor as u32
    }

    /// The RFC 7836 §5.2 twisted Edwards form, for [`ParamSet256::A`].
    pub fn twisted_edwards(self) -> Option<TwistedEdwardsForm<32>> {
        match self {
            ParamSet256::A => Some(params::TC26_256_A_EDWARDS),
            _ => None,
        }
    }

    fn curve(self) -> &'static GostCurve<4> {
        match self {
            ParamSet256::A => &params::TC26_256_A,
            ParamSet256::B => &params::CRYPTOPRO_A,
            ParamSet256::C => &params::CRYPTOPRO_B,
            ParamSet256::D => &params::CRYPTOPRO_C,
            ParamSet256::Test => &params::TEST_256,
        }
    }
}

impl ParamSet512 {
    /// Every 512-bit parameter set.
    pub const ALL: &'static [ParamSet512] = &[
        ParamSet512::A,
        ParamSet512::B,
        ParamSet512::C,
        ParamSet512::Test,
    ];

    /// The parameter set's TC26 OID (RFC 7836 §5, RFC 9215 §4.2).
    pub fn oid(self) -> &'static [u64] {
        match self {
            ParamSet512::A => oid::TC26_512_PARAMSET_A,
            ParamSet512::B => oid::TC26_512_PARAMSET_B,
            ParamSet512::C => oid::TC26_512_PARAMSET_C,
            ParamSet512::Test => oid::TC26_512_PARAMSET_TEST,
        }
    }

    /// Looks a parameter set up by its OID.
    pub fn from_oid(arcs: &[u64]) -> Option<Self> {
        ParamSet512::ALL.iter().copied().find(|p| p.oid() == arcs)
    }

    /// The cofactor `h = m / q` (4 for [`ParamSet512::C`], else 1).
    pub fn cofactor(self) -> u32 {
        self.curve().cofactor as u32
    }

    /// The RFC 7836 §5.2 twisted Edwards form, for [`ParamSet512::C`].
    pub fn twisted_edwards(self) -> Option<TwistedEdwardsForm<64>> {
        match self {
            ParamSet512::C => Some(params::TC26_512_C_EDWARDS),
            _ => None,
        }
    }

    fn curve(self) -> &'static GostCurve<8> {
        match self {
            ParamSet512::A => &params::TC26_512_A,
            ParamSet512::B => &params::TC26_512_B,
            ParamSet512::C => &params::TC26_512_C,
            ParamSet512::Test => &params::TEST_512,
        }
    }
}

/// Reads an `N`-byte big-endian integer into a little-endian copy.
fn reversed<const N: usize>(bytes: &[u8; N]) -> [u8; N] {
    let mut out = *bytes;
    out.reverse();
    out
}

/// Declares the private key, public key and signature types of one size.
macro_rules! gost_types {
    (
        bits = $bits:literal,
        params = $ps:ident,
        private = $priv:ident,
        public = $pubk:ident,
        signature = $sig:ident,
        limbs = $l:literal,
        n = $n:literal,
        n2 = $n2:literal,
        hash = $hash:path,
        hash_name = $hash_name:literal $(,)?
    ) => {
        #[doc = concat!("A GOST R 34.10-2012 private key on a ", $bits, "-bit curve: the scalar `d ∈ [1, q − 1]` and its parameter set.")]
        ///
        /// Wiped on drop. See the [module documentation](self) for the byte
        /// encodings.
        #[derive(Clone)]
        pub struct $priv {
            params: $ps,
            d: Uint<$l>,
        }

        #[doc = concat!("A GOST R 34.10-2012 public key on a ", $bits, "-bit curve: a validated point `Q = [d]P`.")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $pubk {
            params: $ps,
            x: Uint<$l>,
            y: Uint<$l>,
        }

        #[doc = concat!("A GOST R 34.10-2012 signature `(r, s)` on a ", $bits, "-bit curve, each component ", stringify!($n), " bytes big-endian.")]
        ///
        /// Not range-checked on construction: verification rejects
        /// components outside `[1, q − 1]`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $sig {
            r: [u8; $n],
            s: [u8; $n],
        }

        impl ::core::fmt::Debug for $priv {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.debug_struct(stringify!($priv))
                    .field("params", &self.params)
                    .finish_non_exhaustive()
            }
        }

        impl Zeroize for $priv {
            fn zeroize(&mut self) {
                self.d.zeroize();
            }
        }

        impl Drop for $priv {
            fn drop(&mut self) {
                self.zeroize();
            }
        }

        impl ZeroizeOnDrop for $priv {}

        impl $priv {
            /// Generates a fresh key: `d` uniform in `[1, q − 1]`.
            ///
            /// This constructor is infallible, so it keeps drawing until a
            /// scalar is accepted: an RNG that never yields an in-range value
            /// (e.g. one stuck at all zeros) makes it loop forever. Signing,
            /// which returns a `Result`, fails after a bounded number of draws
            /// instead.
            pub fn generate<R: RngCore + CryptoRng + ?Sized>(params: $ps, rng: &mut R) -> Self {
                loop {
                    if let Some(d) = arith::random_scalar(params.curve(), rng) {
                        return Self { params, d };
                    }
                }
            }

            #[doc = concat!("Imports `d` from its ", stringify!($n), "-byte **little-endian** encoding.")]
            ///
            /// # Errors
            ///
            /// [`Error::InvalidInput`] unless `0 < d < q`.
            pub fn from_bytes(params: $ps, bytes: &[u8; $n]) -> Result<Self, Error> {
                let d = Uint::<$l>::from_le_bytes(bytes);
                if !arith::in_scalar_range(&d, params.curve().engine.subgroup_order()) {
                    return Err(Error::InvalidInput);
                }
                Ok(Self { params, d })
            }

            #[doc = concat!("Imports `d` from its ", stringify!($n), "-byte **big-endian** encoding (the integer form test vectors print).")]
            ///
            /// # Errors
            ///
            /// [`Error::InvalidInput`] unless `0 < d < q`.
            pub fn from_be_bytes(params: $ps, bytes: &[u8; $n]) -> Result<Self, Error> {
                let le = Zeroizing::new(reversed(bytes));
                Self::from_bytes(params, &le)
            }

            /// The `d` scalar, little-endian.
            pub fn to_bytes(&self) -> Zeroizing<[u8; $n]> {
                let mut out = Zeroizing::new([0u8; $n]);
                self.d.write_le_bytes(&mut out[..]);
                out
            }

            /// The parameter set.
            pub fn params(&self) -> $ps {
                self.params
            }

            /// The public key `Q = [d]P`.
            pub fn public_key(&self) -> $pubk {
                let (x, y) = arith::public_point(self.params.curve(), &self.d);
                $pubk {
                    params: self.params,
                    x,
                    y,
                }
            }

            #[doc = concat!("Signs `msg`: hashes it with ", $hash_name, ", then [`sign_digest`](Self::sign_digest).")]
            ///
            /// # Errors
            ///
            /// [`Error::InvalidInput`] only if the RNG is broken (no
            /// in-range nonce within a bounded number of draws, or 64
            /// consecutive degenerate nonces).
            pub fn sign<R: RngCore + CryptoRng + ?Sized>(
                &self,
                msg: &[u8],
                rng: &mut R,
            ) -> Result<$sig, Error> {
                self.sign_digest(&$hash(msg), rng)
            }

            /// Signs a precomputed hash code `digest` (the hash function's
            /// output bytes, read little-endian) with a fresh random nonce
            /// (GOST R 34.10-2012 §6.1).
            ///
            /// # Errors
            ///
            /// [`Error::InvalidInput`] only if the RNG is broken.
            pub fn sign_digest<R: RngCore + CryptoRng + ?Sized>(
                &self,
                digest: &[u8; $n],
                rng: &mut R,
            ) -> Result<$sig, Error> {
                let (r, s) = arith::sign(self.params.curve(), &self.d, digest, rng)?;
                Ok($sig::from_uints(&r, &s))
            }

            /// Signs `digest` with the fixed nonce `k` (big-endian), to
            /// reproduce the official examples. Test only.
            #[cfg(test)]
            fn sign_digest_with_k(&self, digest: &[u8; $n], k: &[u8; $n]) -> Option<$sig> {
                let curve = self.params.curve();
                let e = arith::digest_to_e(curve, digest);
                let k = Uint::<$l>::from_be_bytes(k);
                let (r, s) = arith::sign_with_nonce(curve, &self.d, &e, &k)?;
                Some($sig::from_uints(&r, &s))
            }

            fn check_peer(&self, peer: &$pubk) -> Result<(), Error> {
                if peer.params != self.params {
                    return Err(Error::InvalidInput);
                }
                Ok(())
            }

            #[doc = concat!("The raw VKO point `K = (h·UKM·d mod q)·Q` (RFC 7836 §4.3), encoded `x ‖ y` little-endian, ", stringify!($n), " bytes each.")]
            ///
            /// `ukm` is little-endian, 1 to
            #[doc = concat!(stringify!($n), " bytes. Hashing this with Streebog gives `vko_256` / `vko_512`; with GOST R 34.11-94 it gives the VKO GOST R 34.10-2001 of RFC 4357 §5.2.")]
            ///
            /// # Errors
            ///
            /// [`Error::InvalidInput`] if `peer` is on another parameter
            /// set, `ukm` is empty or too long, or `K` is the identity
            /// (`UKM ≡ 0 mod q`).
            pub fn vko_point(&self, peer: &$pubk, ukm: &[u8]) -> Result<Zeroizing<[u8; $n2]>, Error> {
                self.check_peer(peer)?;
                let (mut x, mut y) =
                    arith::vko_point(self.params.curve(), &self.d, &peer.x, &peer.y, ukm)?;
                let mut out = Zeroizing::new([0u8; $n2]);
                x.write_le_bytes(&mut out[..$n]);
                y.write_le_bytes(&mut out[$n..]);
                x.zeroize();
                y.zeroize();
                Ok(out)
            }

            /// `VKO_GOSTR3410_2012_256` (RFC 7836 §4.3.1): the 32-byte key
            /// `Streebog-256(x_K ‖ y_K)` agreed with `peer` under `ukm`
            /// (little-endian, see [`vko_point`](Self::vko_point)).
            ///
            /// # Errors
            ///
            /// As [`vko_point`](Self::vko_point).
            pub fn vko_256(&self, peer: &$pubk, ukm: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
                let k = self.vko_point(peer, ukm)?;
                Ok(Zeroizing::new(streebog256(&k[..])))
            }

            /// The TLS 1.3 ECDHE shared secret of RFC 9367 §6.1.1: the
            /// x-coordinate of `[h·d]Q`, little-endian (the
            /// [`vko_point`](Self::vko_point) x with `UKM = 1`).
            ///
            /// # Errors
            ///
            /// [`Error::InvalidInput`] if `peer` is on another parameter set.
            pub fn ecdhe(&self, peer: &$pubk) -> Result<Zeroizing<[u8; $n]>, Error> {
                let k = self.vko_point(peer, &[1])?;
                let mut out = Zeroizing::new([0u8; $n]);
                out.copy_from_slice(&k[..$n]);
                Ok(out)
            }
        }

        impl $pubk {
            #[doc = concat!("Imports a public key from `x ‖ y`, each ", stringify!($n), " bytes **little-endian** (RFC 9215 §4.3).")]
            ///
            /// # Errors
            ///
            /// [`Error::InvalidInput`] unless both coordinates are below
            /// `p`, the point is on the curve and (cofactor-4 curves) in the
            /// order-`q` subgroup.
            pub fn from_bytes(params: $ps, bytes: &[u8; $n2]) -> Result<Self, Error> {
                let x = Uint::<$l>::from_le_bytes(&bytes[..$n]);
                let y = Uint::<$l>::from_le_bytes(&bytes[$n..]);
                if !arith::validate_point(params.curve(), &x, &y) {
                    return Err(Error::InvalidInput);
                }
                Ok(Self { params, x, y })
            }

            /// The `x ‖ y` encoding, each coordinate little-endian.
            pub fn to_bytes(&self) -> [u8; $n2] {
                let mut out = [0u8; $n2];
                self.x.write_le_bytes(&mut out[..$n]);
                self.y.write_le_bytes(&mut out[$n..]);
                out
            }

            /// The parameter set.
            pub fn params(&self) -> $ps {
                self.params
            }

            #[doc = concat!("Verifies `sig` over `msg`, hashed with ", $hash_name, ".")]
            ///
            /// # Errors
            ///
            /// [`Error::Verification`] if the signature is invalid.
            pub fn verify(&self, msg: &[u8], sig: &$sig) -> Result<(), Error> {
                self.verify_digest(&$hash(msg), sig)
            }

            /// Verifies `sig` over a precomputed hash code `digest` (read
            /// little-endian; GOST R 34.10-2012 §6.2).
            ///
            /// # Errors
            ///
            /// [`Error::Verification`] if the signature is invalid.
            pub fn verify_digest(&self, digest: &[u8; $n], sig: &$sig) -> Result<(), Error> {
                let r = Uint::<$l>::from_be_bytes(&sig.r);
                let s = Uint::<$l>::from_be_bytes(&sig.s);
                if arith::verify(self.params.curve(), &self.x, &self.y, digest, &r, &s) {
                    Ok(())
                } else {
                    Err(Error::Verification)
                }
            }
        }

        impl $sig {
            /// Parses the RFC 4491 / RFC 9215 wire format: `s ‖ r`, each
            /// big-endian.
            pub fn from_bytes(bytes: &[u8; $n2]) -> Self {
                let mut s = [0u8; $n];
                let mut r = [0u8; $n];
                s.copy_from_slice(&bytes[..$n]);
                r.copy_from_slice(&bytes[$n..]);
                Self { r, s }
            }

            /// The RFC 4491 / RFC 9215 wire format: `s ‖ r`, each
            /// big-endian.
            pub fn to_bytes(&self) -> [u8; $n2] {
                let mut out = [0u8; $n2];
                out[..$n].copy_from_slice(&self.s);
                out[$n..].copy_from_slice(&self.r);
                out
            }

            /// Builds a signature from big-endian `r` and `s` (e.g. the two
            /// halves of the standard's `ζ = R ‖ S`).
            pub fn from_components(r: &[u8; $n], s: &[u8; $n]) -> Self {
                Self { r: *r, s: *s }
            }

            /// `r`, big-endian.
            pub fn r(&self) -> &[u8; $n] {
                &self.r
            }

            /// `s`, big-endian.
            pub fn s(&self) -> &[u8; $n] {
                &self.s
            }

            fn from_uints(r: &Uint<$l>, s: &Uint<$l>) -> Self {
                let mut out = Self {
                    r: [0u8; $n],
                    s: [0u8; $n],
                };
                r.write_be_bytes(&mut out.r);
                s.write_be_bytes(&mut out.s);
                out
            }
        }
    };
}

gost_types!(
    bits = "256",
    params = ParamSet256,
    private = Gost256PrivateKey,
    public = Gost256PublicKey,
    signature = Gost256Signature,
    limbs = 4,
    n = 32,
    n2 = 64,
    hash = streebog256,
    hash_name = "Streebog-256",
);

gost_types!(
    bits = "512",
    params = ParamSet512,
    private = Gost512PrivateKey,
    public = Gost512PublicKey,
    signature = Gost512Signature,
    limbs = 8,
    n = 64,
    n2 = 128,
    hash = streebog512,
    hash_name = "Streebog-512",
);

impl Gost512PrivateKey {
    /// `VKO_GOSTR3410_2012_512` (RFC 7836 §4.3.2): the 64-byte key
    /// `Streebog-512(x_K ‖ y_K)` agreed with `peer` under `ukm`
    /// (little-endian, see [`vko_point`](Self::vko_point)).
    ///
    /// # Errors
    ///
    /// As [`vko_point`](Self::vko_point).
    pub fn vko_512(
        &self,
        peer: &Gost512PublicKey,
        ukm: &[u8],
    ) -> Result<Zeroizing<[u8; 64]>, Error> {
        let k = self.vko_point(peer, ukm)?;
        Ok(Zeroizing::new(streebog512(&k[..])))
    }
}
