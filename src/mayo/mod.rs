//! MAYO — the multivariate "Oil and Vinegar with whipping" signature scheme,
//! a candidate in NIST's additional post-quantum signature process.
//!
//! All four parameter sets of the **MAYO Round 3 specification** ("MAYO —
//! Round 3 Version", W. Beullens, F. Campos, S. Celi, B. Hess,
//! M. J. Kannwischer; submission package of 2026-09-01, published at
//! <https://pqmayo.org/assets/specs/mayo-round3.pdf> and in NIST's Round 3
//! additional-signatures package) are implemented:
//!
//! | set | NIST level | (n, m, o, k) | secret key | public key | signature |
//! |---|---|---|---|---|---|
//! | [`Mayo1PrivateKey`] | 1 | (88, 80, 8, 10) | 24 B | 1 456 B | 464 B |
//! | [`Mayo2PrivateKey`] | 1 | (86, 64, 13, 5) | 24 B | 2 928 B | 239 B |
//! | [`Mayo3PrivateKey`] | 3 | (118, 108, 10, 11) | 32 B | 2 986 B | 681 B |
//! | [`Mayo5PrivateKey`] | 5 | (154, 142, 12, 12) | 40 B | 5 554 B | 964 B |
//!
//! Round 3 is **not** wire-compatible with Round 2 (v2.0): it changes the
//! parameters of MAYO_1, reorders the whipping schedule into an MDS matrix
//! `Z`, and adds the hash-derived linear term `L(Λ, s)` to the verification
//! equation `P*(s) + L(s) = t`.
//!
//! Keys use the specification's compact encodings (`csk = seed_sk`,
//! `cpk = seed_pk ‖ Encode(P⁽³⁾)`) and signatures its `Encode_vec(s) ‖ salt`,
//! byte for byte; [`Mayo1PrivateKey::sign`] is `MAYO.API.sign` (ExpandSK +
//! Sign) with the optional randomiser `R` drawn from the caller's RNG, and
//! [`Mayo1PrivateKey::sign_deterministic`] the `R = 0` variant. The output is
//! checked against the official PQCgenKAT `.rsp` files of the submission (all
//! 100 counts of all four sets, reproduced from their DRBG seeds).
//!
//! # Memory
//!
//! The module is **allocation-free**, and so is everything it returns
//! (fixed-size arrays). The expanded public map — `P⁽¹⁾` and `P⁽²⁾`, up to
//! 828 KB for MAYO_5 — is never stored: it is a public AES-128-CTR stream,
//! so each pass regenerates the rows it consumes and folds them into small
//! accumulators (see `scheme`). The cost is AES work: signing reads `P⁽¹⁾`
//! twice per attempt (once by rows, once by columns), which is cheap with
//! hardware AES and dominates without it. Signing has the deepest stack: a
//! MAYO_5 key generation + signature + verification runs in a 112 KiB thread
//! stack (x86_64 release build; 96 KiB is not enough), the smaller sets in
//! less.
//!
//! # Constant time
//!
//! All arithmetic on secrets — the oil matrix `O`, the vinegar vectors, the
//! linear system and its solution — is nibble-sliced GF(16) arithmetic with
//! bit masks: no secret-indexed table and no secret-dependent branch. The
//! echelon-form and back-substitution steps follow the reference
//! implementation's constant-time formulation. What is not hidden is what the
//! design makes public: whether a signing attempt is restarted (the rank of
//! the random system), and the salt. Secret intermediates are wiped with
//! [`crate::zeroize`] before returning.

mod gf16;
#[cfg(feature = "key")]
mod key_impl;
mod prf;
mod scheme;
#[cfg(test)]
mod tests;

use crate::rng::{CryptoRng, RngCore};
use scheme::{K_MAX, M_MAX, N_MAX, O_MAX, SALT_MAX, V_MAX};

/// Errors from MAYO operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature had the wrong length.
    InvalidLength,
    /// All 256 signing attempts of `MAYO.Sign` drew a rank-deficient linear
    /// system. Each attempt fails with probability at most about 1/15 (for
    /// MAYO_1, whose system is square; far less for the others), so this
    /// never happens in practice.
    SigningFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "MAYO: invalid key or signature length",
            Error::SigningFailed => "MAYO: no signing attempt succeeded",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// One MAYO parameter set (specification §2.1.1 and Table 2.1).
pub(crate) struct Params {
    /// Number of variables.
    pub(crate) n: usize,
    /// Number of equations (even).
    pub(crate) m: usize,
    /// Oil-space dimension.
    pub(crate) o: usize,
    /// Whipping parameter.
    pub(crate) k: usize,
    pub(crate) salt: usize,
    pub(crate) digest: usize,
    pub(crate) sk_seed: usize,
    /// `f(z) - zᵐ`, coefficients of `z⁰ … z³` (EncodeF16 nibbles).
    pub(crate) f_tail: [u8; 4],
    /// The whipping matrix `Z` (`k × k`, row-major): the exponent of `z` in
    /// each entry.
    pub(crate) z: &'static [u8],
}

impl Params {
    const fn v(&self) -> usize {
        self.n - self.o
    }
    const fn m_bytes(&self) -> usize {
        self.m / 2
    }
    const fn o_bytes(&self) -> usize {
        (self.v() * self.o).div_ceil(2)
    }
    const fn v_bytes(&self) -> usize {
        self.v().div_ceil(2)
    }
    const fn r_bytes(&self) -> usize {
        (self.k * self.o).div_ceil(2)
    }
    const fn p1_bytes(&self) -> usize {
        self.v() * (self.v() + 1) / 2 * self.m_bytes()
    }
    const fn p3_bytes(&self) -> usize {
        self.o * (self.o + 1) / 2 * self.m_bytes()
    }
    /// Compact secret key length.
    const fn csk_bytes(&self) -> usize {
        self.sk_seed
    }
    /// Compact public key length.
    const fn cpk_bytes(&self) -> usize {
        16 + self.p3_bytes()
    }
    /// Signature length.
    const fn sig_bytes(&self) -> usize {
        (self.n * self.k).div_ceil(2) + self.salt
    }
    /// Checks that the set fits the scratch buffers of `scheme`.
    const fn check(self) -> Self {
        assert!(self.n <= N_MAX && self.m <= M_MAX && self.o <= O_MAX && self.k <= K_MAX);
        assert!(self.v() <= V_MAX && self.salt <= SALT_MAX && self.m.is_multiple_of(2));
        assert!(self.z.len() == self.k * self.k);
        assert!(self.sk_seed == self.salt);
        self
    }
}

/// `f₆₄(z) = z⁶⁴ + x³z³ + xz² + x³`.
const F_TAIL_64: [u8; 4] = [8, 0, 2, 8];
/// `f₈₀(z) = z⁸⁰ + xz³ + x²z² + x`.
const F_TAIL_80: [u8; 4] = [2, 0, 4, 2];
/// `f₁₀₈(z) = z¹⁰⁸ + (x² + x + 1)z³ + z² + x³`.
const F_TAIL_108: [u8; 4] = [8, 0, 1, 7];
/// `f₁₄₂(z) = z¹⁴² + z³ + x³z² + x²`.
const F_TAIL_142: [u8; 4] = [4, 0, 8, 1];

/// The MDS whipping schedules of the Round 3 specification (§2.1.7): entry
/// `(i, j)` is the exponent `l` of `E_ij ↔ zˡ`.
#[rustfmt::skip]
const Z5: [u8; 25] = [
    11, 13, 3, 4, 6,
    13, 0, 14, 10, 2,
    3, 14, 8, 1, 5,
    4, 10, 1, 12, 9,
    6, 2, 5, 9, 7,
];
#[rustfmt::skip]
const Z10: [u8; 100] = [
    10, 25, 7, 44, 40, 24, 12, 32, 5, 27,
    25, 6, 45, 50, 19, 0, 11, 14, 37, 52,
    7, 45, 51, 16, 42, 30, 53, 8, 21, 4,
    44, 50, 16, 15, 39, 26, 48, 54, 23, 34,
    40, 19, 42, 39, 22, 33, 1, 35, 41, 18,
    24, 0, 30, 26, 33, 13, 46, 17, 2, 47,
    12, 11, 53, 48, 1, 46, 36, 20, 49, 43,
    32, 14, 8, 54, 35, 17, 20, 38, 29, 9,
    5, 37, 21, 23, 41, 2, 49, 29, 3, 31,
    27, 52, 4, 34, 18, 47, 43, 9, 31, 28,
];
#[rustfmt::skip]
const Z11: [u8; 121] = [
    35, 13, 39, 32, 4, 7, 40, 14, 43, 62, 64,
    13, 55, 42, 11, 63, 19, 58, 49, 36, 12, 20,
    39, 42, 6, 15, 57, 47, 16, 34, 44, 46, 50,
    32, 11, 15, 18, 5, 21, 28, 10, 51, 24, 31,
    4, 63, 57, 5, 38, 0, 56, 29, 54, 60, 23,
    7, 19, 47, 21, 0, 22, 27, 61, 3, 48, 8,
    40, 58, 16, 28, 56, 27, 37, 45, 30, 1, 17,
    14, 49, 34, 10, 29, 61, 45, 26, 52, 59, 41,
    43, 36, 44, 51, 54, 3, 30, 52, 25, 9, 2,
    62, 12, 46, 24, 60, 48, 1, 59, 9, 53, 65,
    64, 20, 50, 31, 23, 8, 17, 41, 2, 65, 33,
];
#[rustfmt::skip]
const Z12: [u8; 144] = [
    62, 30, 52, 53, 24, 0, 25, 12, 71, 20, 57, 32,
    30, 7, 37, 55, 43, 70, 31, 47, 35, 9, 69, 15,
    52, 37, 64, 26, 76, 45, 54, 10, 40, 34, 11, 19,
    53, 55, 26, 61, 16, 60, 5, 18, 42, 17, 8, 75,
    24, 43, 76, 16, 41, 27, 6, 2, 4, 51, 68, 38,
    0, 70, 45, 60, 27, 63, 22, 49, 23, 1, 21, 48,
    25, 31, 54, 5, 6, 22, 14, 29, 44, 65, 77, 72,
    12, 47, 10, 18, 2, 49, 29, 58, 67, 59, 39, 56,
    71, 35, 40, 42, 4, 23, 44, 67, 33, 73, 36, 74,
    20, 9, 34, 17, 51, 1, 65, 59, 73, 28, 46, 3,
    57, 69, 11, 8, 68, 21, 77, 39, 36, 46, 50, 13,
    32, 15, 19, 75, 38, 48, 72, 56, 74, 3, 13, 66,
];

/// MAYO_1 (NIST level 1, small public key).
pub(crate) const MAYO_1: Params = Params {
    n: 88,
    m: 80,
    o: 8,
    k: 10,
    salt: 24,
    digest: 32,
    sk_seed: 24,
    f_tail: F_TAIL_80,
    z: &Z10,
}
.check();

/// MAYO_2 (NIST level 1, small signature).
pub(crate) const MAYO_2: Params = Params {
    n: 86,
    m: 64,
    o: 13,
    k: 5,
    salt: 24,
    digest: 32,
    sk_seed: 24,
    f_tail: F_TAIL_64,
    z: &Z5,
}
.check();

/// MAYO_3 (NIST level 3).
pub(crate) const MAYO_3: Params = Params {
    n: 118,
    m: 108,
    o: 10,
    k: 11,
    salt: 32,
    digest: 48,
    sk_seed: 32,
    f_tail: F_TAIL_108,
    z: &Z11,
}
.check();

/// MAYO_5 (NIST level 5).
pub(crate) const MAYO_5: Params = Params {
    n: 154,
    m: 142,
    o: 12,
    k: 12,
    salt: 40,
    digest: 64,
    sk_seed: 40,
    f_tail: F_TAIL_142,
    z: &Z12,
}
.check();

macro_rules! mayo_level {
    ($name:literal, $sk:ident, $pk:ident, $params:ident, $nl:literal) => {
        // The m-vector limb count the core is instantiated with.
        const _: () = assert!($params.m.div_ceil(16) == $nl);

        #[doc = concat!(
                    "A ", $name, " private (signing) key: the compact secret key `csk = seed_sk`, ",
                    "wiped on drop."
                )]
        #[derive(Clone)]
        pub struct $sk([u8; $params.csk_bytes()]);

        #[doc = concat!(
                    "A ", $name, " public (verification) key: the compact public key ",
                    "`cpk = seed_pk ‖ Encode(P⁽³⁾)`."
                )]
        #[derive(Clone, PartialEq, Eq, Debug)]
        pub struct $pk([u8; $params.cpk_bytes()]);

        impl $sk {
            /// Encoded private key (and key-generation seed) length in bytes.
            pub const SIZE: usize = $params.csk_bytes();
            /// Signature length in bytes.
            pub const SIGNATURE_SIZE: usize = $params.sig_bytes();

            /// `MAYO.CompactKeyGen` with the given `seed_sk`: deterministically
            /// derives the key pair. The private key *is* the seed.
            pub fn from_seed(seed: &[u8; $params.csk_bytes()]) -> ($sk, $pk) {
                let mut pk = [0u8; $params.cpk_bytes()];
                scheme::keygen::<$nl>(&$params, seed, &mut pk);
                ($sk(*seed), $pk(pk))
            }

            /// Generates a fresh key pair, drawing `seed_sk` from `rng` (one
            /// `fill_bytes` call, as the reference's `randombytes`).
            pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> ($sk, $pk) {
                let mut seed = [0u8; $params.csk_bytes()];
                rng.fill_bytes(&mut seed);
                let pair = Self::from_seed(&seed);
                crate::zeroize::Zeroize::zeroize(&mut seed);
                pair
            }

            /// Signs `msg`, with the randomiser `R` drawn from `rng` (one
            /// `fill_bytes` call of `salt_bytes`).
            ///
            /// The salt is `SHAKE256(H(msg) ‖ R ‖ seed_sk)`, so a weak or
            /// predictable `rng` only degrades signing to its deterministic
            /// form ([`Self::sign_deterministic`]), which is still secure.
            pub fn sign<R: RngCore>(
                &self,
                rng: &mut R,
                msg: &[u8],
            ) -> Result<[u8; $params.sig_bytes()], Error> {
                let mut r = [0u8; $params.salt];
                rng.fill_bytes(&mut r);
                let res = self.sign_with_randomizer(msg, &r);
                crate::zeroize::Zeroize::zeroize(&mut r);
                res
            }

            /// Signs `msg` deterministically (`R = 0`).
            pub fn sign_deterministic(
                &self,
                msg: &[u8],
            ) -> Result<[u8; $params.sig_bytes()], Error> {
                self.sign_with_randomizer(msg, &[0u8; $params.salt])
            }

            /// `MAYO.API.sign` with an explicit randomiser `R`.
            fn sign_with_randomizer(
                &self,
                msg: &[u8],
                r: &[u8; $params.salt],
            ) -> Result<[u8; $params.sig_bytes()], Error> {
                let mut sig = [0u8; $params.sig_bytes()];
                scheme::sign::<$nl>(&$params, &self.0, msg, r, &mut sig)?;
                Ok(sig)
            }

            /// Derives the matching public key (runs key generation again).
            pub fn public_key(&self) -> $pk {
                let mut pk = [0u8; $params.cpk_bytes()];
                scheme::keygen::<$nl>(&$params, &self.0, &mut pk);
                $pk(pk)
            }

            /// The encoded (compact) private key.
            pub fn to_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Restores a private key from its compact encoding. Every byte
            /// string of the right length is a valid key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let b: [u8; $params.csk_bytes()] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                Ok($sk(b))
            }
        }

        impl Drop for $sk {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
            }
        }

        impl crate::zeroize::ZeroizeOnDrop for $sk {}

        impl core::fmt::Debug for $sk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($sk), "(..)"))
            }
        }

        impl $pk {
            /// Encoded public key length in bytes.
            pub const SIZE: usize = $params.cpk_bytes();
            /// Signature length in bytes.
            pub const SIGNATURE_SIZE: usize = $params.sig_bytes();

            /// `MAYO.API.verify`: checks `sig` over `msg`. Any signature of the
            /// wrong length is rejected.
            pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
                sig.len() == $params.sig_bytes()
                    && scheme::verify::<$nl>(&$params, &self.0, msg, sig)
            }

            /// The encoded (compact) public key.
            pub fn to_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Restores a public key from its compact encoding. Every byte
            /// string of the right length is a valid key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let b: [u8; $params.cpk_bytes()] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                Ok($pk(b))
            }
        }
    };
}

mayo_level!("MAYO_1", Mayo1PrivateKey, Mayo1PublicKey, MAYO_1, 5);
mayo_level!("MAYO_2", Mayo2PrivateKey, Mayo2PublicKey, MAYO_2, 4);
mayo_level!("MAYO_3", Mayo3PrivateKey, Mayo3PublicKey, MAYO_3, 7);
mayo_level!("MAYO_5", Mayo5PrivateKey, Mayo5PublicKey, MAYO_5, 9);
