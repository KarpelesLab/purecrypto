//! UOV — the Unbalanced Oil and Vinegar multivariate signature scheme, a
//! candidate in NIST's additional post-quantum signature process (advanced
//! to round 3 in May 2026).
//!
//! Implements the **UOV Round 3 specification** ("UOV: Unbalanced Oil and
//! Vinegar — Algorithm Specifications and Supporting Documentation",
//! version 3.0, August 30, 2026, W. Beullens, M.-S. Chen, J. Ding, B. Gong,
//! M. J. Kannwischer, J. Patarin, B.-Y. Peng, D. Schmidt, C.-J. Shih,
//! C. Tao, B.-Y. Yang; NIST round-3 package `UOV-R3.zip`, reference code
//! dated 2026-09-01, <https://www.uovsig.org/>). All twelve instances — the
//! four parameter sets × the three key variants — are supported through a
//! run-time [`ParamSet`]:
//!
//! | set | NIST level | (n, m, q) | epk | esk | cpk | csk | signature |
//! |---|---|---|---:|---:|---:|---:|---:|
//! | uov-Is | 1 | (160, 64, 16) | 412 160 | 348 704 | 66 576 | 32 | 96 |
//! | uov-Ip | 1 | (119, 45, 256) | 321 300 | 278 087 | 46 591 | 32 | 135 |
//! | uov-III | 3 | (193, 72, 256) | 1 347 912 | 1 167 440 | 189 232 | 32 | 209 |
//! | uov-V | 5 | (259, 96, 256) | 3 232 320 | 2 801 024 | 446 992 | 32 | 275 |
//!
//! * **classic**: expanded public key `epk = P⁽¹⁾ ‖ P⁽²⁾ ‖ P⁽³⁾` and expanded
//!   secret key `esk = seed_sk ‖ O ‖ P⁽¹⁾ ‖ S`;
//! * **pkc**: compressed public key `cpk = seed_pk ‖ P⁽³⁾`, expanded `esk`;
//! * **pkc+skc**: `cpk`, and the compressed secret key `csk = seed_sk`.
//!
//! Round 3 is **not** wire-compatible with round 2 for uov-Ip, uov-III and
//! uov-V, whose `(n, m)` were raised. `ExpandP` is the default full-round
//! AES-128-CTR; the specification's optional 4-round AES variant (a
//! compile-time option of the reference code, off in the official KATs) is
//! not implemented. Keys and signatures are the reference encodings byte for
//! byte, and the module reproduces the official round-3 PQCgenKAT `.rsp`
//! files (all 100 counts of all twelve instances).
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::rng::OsRng;
//! use purecrypto::uov::{ParamSet, PrivateKey};
//!
//! let (sk, pk) = PrivateKey::generate(ParamSet::IpPkcSkc, &mut OsRng);
//! let sig = sk.sign(&mut OsRng, b"hello").unwrap();
//! assert!(pk.verify(&sig, b"hello"));
//! assert!(!pk.verify(&sig, b"hullo"));
//! # }
//! ```
//!
//! # Memory
//!
//! The keys themselves are up to 3.2 MB, so the module requires `alloc`:
//! keys are heap buffers, and key generation and compressed-key signing
//! expand `P⁽¹⁾ ‖ P⁽²⁾` (up to 2.8 MB for uov-V) on the heap, as the
//! reference does. Verification against a compressed public key does *not*
//! expand it: it streams `P⁽¹⁾` and `P⁽²⁾` row by row from `seed_pk`.
//!
//! # Constant time
//!
//! All arithmetic on secrets — `O`, `S`, the vinegar vector, the linear
//! system and its solution — is table-free SWAR arithmetic over GF(16) /
//! GF(256) with bit masks (see `field`): no secret-indexed memory access
//! and no secret-dependent branch. The Gaussian elimination is the
//! reference's constant-time formulation (a pivot row is conditionally
//! replaced by masked additions of every later row). What is not hidden is
//! what the design makes public: whether a signing attempt is restarted
//! (the rank of the random linear system), the salt, and `seed_pk`.
//! Verification touches public data only and indexes buckets by signature
//! values, like the reference. Secret intermediates are wiped with
//! [`crate::zeroize`]; the secret-key buffers on drop.

mod field;
#[cfg(feature = "key")]
mod key_impl;
mod scheme;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use crate::rng::{CryptoRng, RngCore};
use field::{Gf16, Gf256};
use scheme::{PK_SEED, SALT, SK_SEED, tri};

/// Errors from UOV operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature had the wrong length.
    InvalidLength,
    /// All 256 signing attempts drew a singular linear system. Each attempt
    /// fails with probability about 1/q (q = 16 or 256), so this never
    /// happens in practice.
    SigningFailed,
    /// An expanded private key was not the one its embedded `seed_sk`
    /// derives.
    InvalidKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "UOV: invalid key or signature length",
            Error::SigningFailed => "UOV: no signing attempt succeeded",
            Error::InvalidKey => "UOV: inconsistent expanded private key",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// The key-encoding variant of a UOV instance (specification §3.2.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Variant {
    /// Expanded public and secret keys.
    Classic,
    /// Compressed public key, expanded secret key.
    Pkc,
    /// Compressed public and secret keys.
    PkcSkc,
}

/// One UOV parameter set (specification Table 4).
pub(crate) struct Params {
    /// Number of variables.
    n: usize,
    /// Number of equations, equal to the oil-space dimension.
    m: usize,
    /// GF(16) (`true`) or GF(256).
    gf16: bool,
    /// NIST security level.
    level: u8,
}

impl Params {
    const fn v(&self) -> usize {
        self.n - self.m
    }
    const fn o(&self) -> usize {
        self.m
    }
    const fn bytes(&self, elems: usize) -> usize {
        if self.gf16 { elems / 2 } else { elems }
    }
    const fn m_bytes(&self) -> usize {
        self.bytes(self.m)
    }
    const fn v_bytes(&self) -> usize {
        self.bytes(self.v())
    }
    const fn n_bytes(&self) -> usize {
        self.bytes(self.n)
    }
    /// `O` (`o` packed columns of `v` elements).
    const fn o_mat_bytes(&self) -> usize {
        self.v_bytes() * self.o()
    }
    const fn p1_bytes(&self) -> usize {
        self.m_bytes() * tri(self.v())
    }
    const fn p2_bytes(&self) -> usize {
        self.m_bytes() * self.v() * self.o()
    }
    const fn p3_bytes(&self) -> usize {
        self.m_bytes() * tri(self.o())
    }
    const fn epk_bytes(&self) -> usize {
        self.p1_bytes() + self.p2_bytes() + self.p3_bytes()
    }
    const fn esk_bytes(&self) -> usize {
        SK_SEED + self.o_mat_bytes() + self.p1_bytes() + self.p2_bytes()
    }
    const fn cpk_bytes(&self) -> usize {
        PK_SEED + self.p3_bytes()
    }
    const fn sig_bytes(&self) -> usize {
        self.n_bytes() + SALT
    }
}

const UOV_IS: Params = Params {
    n: 160,
    m: 64,
    gf16: true,
    level: 1,
};
const UOV_IP: Params = Params {
    n: 119,
    m: 45,
    gf16: false,
    level: 1,
};
const UOV_III: Params = Params {
    n: 193,
    m: 72,
    gf16: false,
    level: 3,
};
const UOV_V: Params = Params {
    n: 259,
    m: 96,
    gf16: false,
    level: 5,
};

// The published sizes (specification Table 4).
const _: () = {
    assert!(UOV_IS.epk_bytes() == 412_160 && UOV_IS.esk_bytes() == 348_704);
    assert!(UOV_IS.cpk_bytes() == 66_576 && UOV_IS.sig_bytes() == 96);
    assert!(UOV_IP.epk_bytes() == 321_300 && UOV_IP.esk_bytes() == 278_087);
    assert!(UOV_IP.cpk_bytes() == 46_591 && UOV_IP.sig_bytes() == 135);
    assert!(UOV_III.epk_bytes() == 1_347_912 && UOV_III.esk_bytes() == 1_167_440);
    assert!(UOV_III.cpk_bytes() == 189_232 && UOV_III.sig_bytes() == 209);
    assert!(UOV_V.epk_bytes() == 3_232_320 && UOV_V.esk_bytes() == 2_801_024);
    assert!(UOV_V.cpk_bytes() == 446_992 && UOV_V.sig_bytes() == 275);
};

/// A UOV instance: parameter set × key variant (specification §3.4).
/// [`name`](Self::name) gives the specification's label, e.g.
/// `uov-Ip-pkc+skc`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum ParamSet {
    /// uov-Is-classic (GF(16), NIST level 1).
    IsClassic,
    /// uov-Is-pkc.
    IsPkc,
    /// uov-Is-pkc+skc.
    IsPkcSkc,
    /// uov-Ip-classic (GF(256), NIST level 1).
    IpClassic,
    /// uov-Ip-pkc.
    IpPkc,
    /// uov-Ip-pkc+skc.
    IpPkcSkc,
    /// uov-III-classic (NIST level 3).
    IIIClassic,
    /// uov-III-pkc.
    IIIPkc,
    /// uov-III-pkc+skc.
    IIIPkcSkc,
    /// uov-V-classic (NIST level 5).
    VClassic,
    /// uov-V-pkc.
    VPkc,
    /// uov-V-pkc+skc.
    VPkcSkc,
}

/// Runs `$f::<Field, W, RW>` (or `$f::<Field, W>` with `verify`) for the
/// parameter set's field and word counts.
macro_rules! dispatch {
    ($set:expr, $f:ident :: <_, _, _>($($arg:expr),*)) => {
        match $set.level_index() {
            0 => scheme::$f::<Gf16, 4, 5>($($arg),*),
            1 => scheme::$f::<Gf256, 6, 6>($($arg),*),
            2 => scheme::$f::<Gf256, 9, 10>($($arg),*),
            _ => scheme::$f::<Gf256, 12, 13>($($arg),*),
        }
    };
    ($set:expr, $f:ident :: <_, _>($($arg:expr),*)) => {
        match $set.level_index() {
            0 => scheme::$f::<Gf16, 4>($($arg),*),
            1 => scheme::$f::<Gf256, 6>($($arg),*),
            2 => scheme::$f::<Gf256, 9>($($arg),*),
            _ => scheme::$f::<Gf256, 12>($($arg),*),
        }
    };
}

impl ParamSet {
    /// Every instance, in declaration order.
    pub const ALL: [ParamSet; 12] = [
        ParamSet::IsClassic,
        ParamSet::IsPkc,
        ParamSet::IsPkcSkc,
        ParamSet::IpClassic,
        ParamSet::IpPkc,
        ParamSet::IpPkcSkc,
        ParamSet::IIIClassic,
        ParamSet::IIIPkc,
        ParamSet::IIIPkcSkc,
        ParamSet::VClassic,
        ParamSet::VPkc,
        ParamSet::VPkcSkc,
    ];

    /// 0 = uov-Is, 1 = uov-Ip, 2 = uov-III, 3 = uov-V.
    const fn level_index(self) -> usize {
        self as usize / 3
    }

    fn params(self) -> &'static Params {
        const SETS: [&Params; 4] = [&UOV_IS, &UOV_IP, &UOV_III, &UOV_V];
        SETS[self.level_index()]
    }

    /// The key variant.
    pub const fn variant(self) -> Variant {
        match self as usize % 3 {
            0 => Variant::Classic,
            1 => Variant::Pkc,
            _ => Variant::PkcSkc,
        }
    }

    /// The specification's label, e.g. `uov-III-pkc`.
    pub const fn name(self) -> &'static str {
        match self {
            ParamSet::IsClassic => "uov-Is-classic",
            ParamSet::IsPkc => "uov-Is-pkc",
            ParamSet::IsPkcSkc => "uov-Is-pkc+skc",
            ParamSet::IpClassic => "uov-Ip-classic",
            ParamSet::IpPkc => "uov-Ip-pkc",
            ParamSet::IpPkcSkc => "uov-Ip-pkc+skc",
            ParamSet::IIIClassic => "uov-III-classic",
            ParamSet::IIIPkc => "uov-III-pkc",
            ParamSet::IIIPkcSkc => "uov-III-pkc+skc",
            ParamSet::VClassic => "uov-V-classic",
            ParamSet::VPkc => "uov-V-pkc",
            ParamSet::VPkcSkc => "uov-V-pkc+skc",
        }
    }

    /// The NIST security level (1, 3 or 5).
    pub fn security_level(self) -> u8 {
        self.params().level
    }

    /// Public key length in bytes (`epk` or `cpk`).
    pub fn public_key_size(self) -> usize {
        let p = self.params();
        match self.variant() {
            Variant::Classic => p.epk_bytes(),
            Variant::Pkc | Variant::PkcSkc => p.cpk_bytes(),
        }
    }

    /// Private key length in bytes (`esk` or `csk`).
    pub fn private_key_size(self) -> usize {
        match self.variant() {
            Variant::Classic | Variant::Pkc => self.params().esk_bytes(),
            Variant::PkcSkc => SK_SEED,
        }
    }

    /// Signature length in bytes (`w ‖ salt`).
    pub fn signature_size(self) -> usize {
        self.params().sig_bytes()
    }
}

/// A UOV private (signing) key: `esk` or `csk` in the reference encoding,
/// wiped on drop.
#[derive(Clone)]
pub struct PrivateKey {
    set: ParamSet,
    bytes: Vec<u8>,
}

/// A UOV public (verification) key: `epk` or `cpk` in the reference
/// encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    set: ParamSet,
    bytes: Vec<u8>,
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("set", &self.set)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("set", &self.set)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

impl crate::zeroize::ZeroizeOnDrop for PrivateKey {}

impl PrivateKey {
    /// The instance of this key.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Generates a key pair, drawing the 32-byte `seed_sk` from `rng` in a
    /// single call (the reference `randombytes` pattern).
    pub fn generate<R: RngCore + CryptoRng>(set: ParamSet, rng: &mut R) -> (PrivateKey, PublicKey) {
        let mut seed = [0u8; SK_SEED];
        rng.fill_bytes(&mut seed);
        let keys = Self::from_seed(set, &seed);
        crate::zeroize::Zeroize::zeroize(&mut seed);
        keys
    }

    /// `UOV.KeyGen` / `UOV.CompactKeyGen` from a given `seed_sk`:
    /// deterministically derives the key pair.
    pub fn from_seed(set: ParamSet, seed: &[u8; SK_SEED]) -> (PrivateKey, PublicKey) {
        let (sk, pk) = dispatch!(set, keygen::<_, _>(set.params(), set.variant(), seed));
        (PrivateKey { set, bytes: sk }, PublicKey { set, bytes: pk })
    }

    /// Restores a private key from its encoding (`esk` or `csk`). A `csk`
    /// (pkc+skc) is any 32-byte seed. An expanded `esk` (classic, pkc) must
    /// be the one its embedded `seed_sk` derives: `O`, `P⁽¹⁾` and `S` are
    /// recomputed (as costly as key generation) and compared in constant
    /// time, and a mismatch is rejected with [`Error::InvalidKey`] — a
    /// corrupted or tampered `esk` would otherwise sign with secrets that
    /// do not match the public key.
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.private_key_size() {
            return Err(Error::InvalidLength);
        }
        if set.variant() != Variant::PkcSkc {
            let seed: &[u8; SK_SEED] = bytes[..SK_SEED].try_into().expect("key holds a seed");
            let (sk, _) = Self::from_seed(set, seed);
            let same = crate::ct::ConstantTimeEq::ct_eq(&sk.bytes[..], bytes);
            if !crate::ct::declassify_value(bool::from(same)) {
                return Err(Error::InvalidKey);
            }
            return Ok(sk);
        }
        Ok(PrivateKey {
            set,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoded private key.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `seed_sk`, from which the whole key pair derives (the first 32 bytes
    /// of every encoding).
    pub fn seed(&self) -> &[u8; SK_SEED] {
        self.bytes[..SK_SEED].try_into().expect("key holds a seed")
    }

    /// Derives the matching public key by running key generation again from
    /// [`seed`](Self::seed) (as costly as key generation).
    pub fn public_key(&self) -> PublicKey {
        Self::from_seed(self.set, self.seed()).1
    }

    /// Byte length of the signatures this key produces.
    pub fn signature_len(&self) -> usize {
        self.set.signature_size()
    }

    /// Signs `msg`, drawing the 16-byte salt from `rng` (one `fill_bytes`
    /// call). The salt is published in the signature, and the vinegar values
    /// are derived from `seed_sk`, the message and the salt, so the quality
    /// of `rng` only affects signature uniqueness, not key security.
    pub fn sign<R: RngCore>(&self, rng: &mut R, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut salt = [0u8; SALT];
        rng.fill_bytes(&mut salt);
        self.sign_with_salt(msg, &salt)
    }

    /// Signs `msg` with an explicit salt (deterministic).
    pub fn sign_with_salt(&self, msg: &[u8], salt: &[u8; SALT]) -> Result<Vec<u8>, Error> {
        let mut sig = alloc::vec![0u8; self.signature_len()];
        let set = self.set;
        dispatch!(
            set,
            sign::<_, _, _>(
                set.params(),
                set.variant(),
                &self.bytes,
                msg,
                salt,
                &mut sig
            )
        )?;
        Ok(sig)
    }
}

impl PublicKey {
    /// The instance of this key.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Restores a public key from its encoding (`epk` or `cpk`). Every byte
    /// string of the right length is a valid key.
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_size() {
            return Err(Error::InvalidLength);
        }
        Ok(PublicKey {
            set,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoded public key.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `UOV.Verify`: checks `sig` over `msg`. A signature of the wrong length
    /// is rejected.
    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        let set = self.set;
        sig.len() == set.signature_size()
            && dispatch!(
                set,
                verify::<_, _>(set.params(), set.variant(), &self.bytes, msg, sig)
            )
    }
}
