//! SNOVA — an unbalanced-Oil-and-Vinegar multivariate signature scheme over
//! a noncommutative ring of matrices, a third-round candidate in NIST's
//! additional post-quantum signature process.
//!
//! Implements **SNOVA v3.1**, the Round 3 specification (`SNOVA_v3.1.pdf`,
//! v3.1 update of 2026-09-26) and reference code of the SNOVA team
//! (`PQCLAB-SNOVA/SNOVA`, commit `ebdd7e2`, 2026-10-08;
//! <https://snova.pqclab.org/>); v3.1 leaves the Round 3 KATs of 2026-08
//! unchanged. All 18 recommended
//! Round 3 parameter sets are supported through a runtime [`ParamSet`]:
//! NIST categories {I, III, V} × {small public **K**ey, **B**alanced, small
//! **S**ignature} × public-key expansion by {SHAKE128, AES-128-CTR}. Every
//! set works over `GF(16)` with the Round 3 rectangular (`l × r`)
//! signature blocks and fixed `(A, B, Q₁, Q₂)`.
//!
//! | set | (v, o, l, r, m₁) | public key | signature |
//! |-----|------------------|-----------:|----------:|
//! | `SNOVA_I_K`   | (29, 3, 4, 8, 5) | 376  | 528 |
//! | `SNOVA_I_B`   | (27, 4, 4, 6, 5) | 656  | 388 |
//! | `SNOVA_I_S`   | (27, 5, 4, 4, 5) | 1016 | 272 |
//! | `SNOVA_III_K` | (38, 4, 4, 8, 7) | 912  | 688 |
//! | `SNOVA_III_B` | (38, 5, 4, 6, 7) | 1416 | 532 |
//! | `SNOVA_III_S` | (38, 6, 4, 5, 7) | 2032 | 456 |
//! | `SNOVA_V_K`   | (40, 4, 5, 8, 6) | 1216 | 896 |
//! | `SNOVA_V_B`   | (40, 5, 5, 6, 6) | 1891 | 691 |
//! | `SNOVA_V_S`   | (40, 6, 5, 5, 6) | 2716 | 591 |
//!
//! The `_AES` variant of each set has the same sizes. The private key is the
//! reference's 96-byte `seed_pk ‖ seed_sk ‖ SHAKE256(pk)[..48]`; public keys
//! (`seed_pk ‖ P₂₂`) and signatures (`pack(s) ‖ salt`) are the reference
//! encodings byte for byte, checked against the official Round 3 KAT files
//! (`PQCLAB-SNOVA/SNOVA_KAT`, all 100 counts of all 18 sets).
//!
//! Earlier SNOVA parameters (Round 1 and Round 2) were broken by published
//! attacks; Round 3 changed the parameters, made the signature blocks
//! rectangular and fixed `A, B, Q`. Those older sets are not provided. The
//! 2026 vinegar-bias key-recovery attack (Beullens–Hess, ePrint 2026/2154)
//! applies only to odd-characteristic alternative sets, not to these
//! `GF(16)` recommended ones (sampling a nibble from a byte is uniform).
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::rng::OsRng;
//! use purecrypto::snova::{ParamSet, PrivateKey};
//!
//! let (sk, pk) = PrivateKey::generate(ParamSet::IS, &mut OsRng);
//! let sig = sk.sign(&mut OsRng, b"hello").unwrap();
//! assert!(pk.verify(sig.as_bytes(), b"hello"));
//! assert!(!pk.verify(sig.as_bytes(), b"hullo"));
//! # }
//! ```
//!
//! # Memory
//!
//! The module is **allocation-free**. The expanded public map (up to 144 KB
//! of field elements) is never stored: SHAKE128-CTR and AES-128-CTR are both
//! random access, so every pass regenerates the rows of `P` it consumes and
//! folds them into small accumulators; `F₁₂` and `F₂₁` are never formed
//! either (see `scheme`). Signing has the deepest stack: key generation,
//! signing and verification of every set run in a 104 KiB thread stack
//! (x86_64 release build; 96 KiB is not enough).
//!
//! # Constant time
//!
//! All arithmetic on secrets — `T₁₂`, the vinegar values, the linear system
//! and its solution — is table-free `GF(16)` arithmetic: scalar products are
//! integer multiplications of bit-spread operands, vector products XOR
//! multiples under opaque masks, and the Gaussian elimination is the
//! reference's constant-time formulation (a zero pivot adds every later row
//! under a mask instead of searching for a swap). Products of the public map
//! with secret vectors accumulate secret vectors in buckets selected by the
//! *public* entries of `P`. What is not hidden is what the design makes
//! public: whether a signing attempt is restarted (the rank of the random
//! system), the salt, `seed_pk` and the public-key hash. Secret
//! intermediates are wiped with [`crate::zeroize`] before returning.

mod gf16;
#[cfg(feature = "key")]
mod key_impl;
mod params;
mod scheme;
mod stream;
#[cfg(test)]
mod tests;

use crate::rng::{CryptoRng, RngCore};
use params::{PK_MAX, Params, SALT, SETS, SIG_MAX, SK_LEN};

/// Errors from SNOVA operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key, signature or output buffer had the wrong length.
    InvalidLength,
    /// A private key whose embedded public-key hash does not match the key
    /// its seeds generate.
    InvalidKey,
    /// All 254 signing attempts drew a singular linear system. Each attempt
    /// fails with probability about 1/16, so this never happens in practice.
    SigningFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "SNOVA: invalid key, signature or buffer length",
            Error::InvalidKey => "SNOVA: inconsistent private key",
            Error::SigningFailed => "SNOVA: no signing attempt succeeded",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// A SNOVA Round 3 parameter set; [`name`](Self::name) gives the official
/// name (e.g. `SNOVA_III_B_AES`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(usize)]
pub enum ParamSet {
    /// `SNOVA_I_K`: category I, smallest public key, SHAKE128 expansion.
    IK = 0,
    /// `SNOVA_I_K_AES`: category I, smallest public key, AES-128-CTR expansion.
    IKAes = 1,
    /// `SNOVA_I_B`: category I, balanced, SHAKE128 expansion.
    IB = 2,
    /// `SNOVA_I_B_AES`: category I, balanced, AES-128-CTR expansion.
    IBAes = 3,
    /// `SNOVA_I_S`: category I, smallest signature, SHAKE128 expansion.
    IS = 4,
    /// `SNOVA_I_S_AES`: category I, smallest signature, AES-128-CTR expansion.
    ISAes = 5,
    /// `SNOVA_III_K`: category III, smallest public key, SHAKE128 expansion.
    IIIK = 6,
    /// `SNOVA_III_K_AES`: category III, smallest public key, AES-128-CTR
    /// expansion.
    IIIKAes = 7,
    /// `SNOVA_III_B`: category III, balanced, SHAKE128 expansion.
    IIIB = 8,
    /// `SNOVA_III_B_AES`: category III, balanced, AES-128-CTR expansion.
    IIIBAes = 9,
    /// `SNOVA_III_S`: category III, smallest signature, SHAKE128 expansion.
    IIIS = 10,
    /// `SNOVA_III_S_AES`: category III, smallest signature, AES-128-CTR
    /// expansion.
    IIISAes = 11,
    /// `SNOVA_V_K`: category V, smallest public key, SHAKE128 expansion.
    VK = 12,
    /// `SNOVA_V_K_AES`: category V, smallest public key, AES-128-CTR expansion.
    VKAes = 13,
    /// `SNOVA_V_B`: category V, balanced, SHAKE128 expansion.
    VB = 14,
    /// `SNOVA_V_B_AES`: category V, balanced, AES-128-CTR expansion.
    VBAes = 15,
    /// `SNOVA_V_S`: category V, smallest signature, SHAKE128 expansion.
    VS = 16,
    /// `SNOVA_V_S_AES`: category V, smallest signature, AES-128-CTR expansion.
    VSAes = 17,
}

impl ParamSet {
    /// Every parameter set, in declaration order.
    pub const ALL: [ParamSet; 18] = [
        ParamSet::IK,
        ParamSet::IKAes,
        ParamSet::IB,
        ParamSet::IBAes,
        ParamSet::IS,
        ParamSet::ISAes,
        ParamSet::IIIK,
        ParamSet::IIIKAes,
        ParamSet::IIIB,
        ParamSet::IIIBAes,
        ParamSet::IIIS,
        ParamSet::IIISAes,
        ParamSet::VK,
        ParamSet::VKAes,
        ParamSet::VB,
        ParamSet::VBAes,
        ParamSet::VS,
        ParamSet::VSAes,
    ];

    fn params(self) -> &'static Params {
        &SETS[self as usize]
    }

    /// The official name, e.g. `SNOVA_I_K` or `SNOVA_V_S_AES`.
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// The NIST security category (1, 3 or 5).
    pub fn category(self) -> u8 {
        self.params().category
    }

    /// Public key length in bytes.
    pub fn public_key_size(self) -> usize {
        self.params().pk_len()
    }

    /// Private key length in bytes (96 for every set).
    pub fn private_key_size(self) -> usize {
        SK_LEN
    }

    /// Signature length in bytes.
    pub fn signature_size(self) -> usize {
        self.params().sig_len()
    }

    /// Length of the key-generation seed `seed_pk ‖ seed_sk` (48 bytes).
    pub const SEED_SIZE: usize = params::SEED_PK + params::SEED_SK;
}

/// A SNOVA private (signing) key: `seed_pk ‖ seed_sk ‖ SHAKE256(pk)[..48]`,
/// together with the public key it generates. Wiped on drop.
#[derive(Clone)]
pub struct PrivateKey {
    set: ParamSet,
    bytes: [u8; SK_LEN],
    pk: PublicKey,
}

/// A SNOVA public (verification) key: `seed_pk ‖ pack(P₂₂)`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    set: ParamSet,
    bytes: [u8; PK_MAX],
}

/// A SNOVA signature, `pack(s) ‖ salt`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Signature {
    len: usize,
    bytes: [u8; SIG_MAX],
}

impl Signature {
    /// The encoded signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("set", &self.set)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// The parameter set of this key.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Generates a key pair, drawing `seed_pk ‖ seed_sk` (48 bytes) from
    /// `rng` in a single call, as the reference's `randombytes`.
    pub fn generate<R: RngCore + CryptoRng>(set: ParamSet, rng: &mut R) -> (PrivateKey, PublicKey) {
        let mut seed = [0u8; ParamSet::SEED_SIZE];
        rng.fill_bytes(&mut seed);
        let keys = Self::from_seed(set, &seed);
        crate::zeroize::Zeroize::zeroize(&mut seed);
        keys
    }

    /// Deterministically derives the key pair from the 48-byte seed
    /// `seed_pk ‖ seed_sk`.
    pub fn from_seed(set: ParamSet, seed: &[u8; ParamSet::SEED_SIZE]) -> (PrivateKey, PublicKey) {
        let mut pk = [0u8; PK_MAX];
        let mut sk = [0u8; SK_LEN];
        scheme::keygen(set.params(), seed, &mut pk, &mut sk);
        let pk = PublicKey { set, bytes: pk };
        let key = PrivateKey {
            set,
            bytes: sk,
            pk: pk.clone(),
        };
        crate::zeroize::Zeroize::zeroize(&mut sk);
        (key, pk)
    }

    /// Parses an encoded private key. Its embedded public-key hash must
    /// match the key its seeds generate (this runs key generation).
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        let sk: &[u8; SK_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        let mut seed = [0u8; ParamSet::SEED_SIZE];
        seed.copy_from_slice(&sk[..ParamSet::SEED_SIZE]);
        let (key, _) = Self::from_seed(set, &seed);
        crate::zeroize::Zeroize::zeroize(&mut seed);
        // The hash is a public value: a plain comparison is fine.
        if key.bytes[ParamSet::SEED_SIZE..] != sk[ParamSet::SEED_SIZE..] {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    /// The encoded private key.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        self.pk.clone()
    }

    /// Byte length of the signatures this key produces.
    pub fn signature_len(&self) -> usize {
        self.set.signature_size()
    }

    /// Signs `msg`, drawing the 16-byte salt from `rng` in one call (the
    /// reference's `randombytes`). The vinegar values are derived from
    /// `seed_sk`, the message digest and the salt, so a repeated salt only
    /// repeats the signature of a repeated message.
    pub fn sign<R: RngCore>(&self, rng: &mut R, msg: &[u8]) -> Result<Signature, Error> {
        let mut sig = Signature {
            len: self.signature_len(),
            bytes: [0; SIG_MAX],
        };
        let len = sig.len;
        self.sign_into(rng, msg, &mut sig.bytes[..len])?;
        Ok(sig)
    }

    /// Signs `msg` into `out`, which must be exactly
    /// [`signature_len`](Self::signature_len) bytes; returns that length.
    pub fn sign_into<R: RngCore>(
        &self,
        rng: &mut R,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if out.len() != self.signature_len() {
            return Err(Error::InvalidLength);
        }
        let mut salt = [0u8; SALT];
        rng.fill_bytes(&mut salt);
        scheme::sign(self.set.params(), &self.bytes, msg, &salt, out)?;
        Ok(out.len())
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

impl crate::zeroize::ZeroizeOnDrop for PrivateKey {}

impl PublicKey {
    /// The parameter set of this key.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Parses an encoded public key (every byte string of the right length
    /// is a valid key).
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_size() {
            return Err(Error::InvalidLength);
        }
        let mut b = [0u8; PK_MAX];
        b[..bytes.len()].copy_from_slice(bytes);
        Ok(PublicKey { set, bytes: b })
    }

    /// The encoded public key.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.public_key_size()]
    }

    /// Verifies `sig` over `msg`; a signature of the wrong length is
    /// rejected.
    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        scheme::verify(self.set.params(), self.to_bytes(), msg, sig)
    }
}
