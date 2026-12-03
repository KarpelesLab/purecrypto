//! MQOM ("MQ on my Mind") — post-quantum signatures from the hardness of
//! solving random multivariate quadratic (MQ) systems.
//!
//! MQOM is a candidate in NIST's additional post-quantum signature process
//! (round 3). A key pair is an MQ instance: the private key is a solution
//! `x ∈ Fⁿ` (F = GF(2) or GF(16)) of `m = n` quadratic equations whose
//! coefficients are expanded from a public seed, the public key that seed
//! plus the equations' values `y`. A signature is a non-interactive proof
//! of knowledge of `x`: a VOLE-in-the-head–style polynomial IOP over an
//! extension field K, whose degree-1 "lines" are committed to with GGM seed
//! trees (the batched line commitment), made non-interactive by Fiat–Shamir
//! with proof-of-work grinding on the challenge. Security rests on MQ and
//! on AES/Rijndael and SHAKE.
//!
//! All eighteen parameter sets of the specification are supported through a
//! runtime [`ParamSet`]: NIST levels 1, 3 and 5; base field GF(2) with the
//! `shorter` trade-off, or GF(16) with `short` or `fast`; and the
//! correlated-trees (`-ct`) or one-tree (`-ot`) commitment variant.
//!
//! | set | pk | sk | signature |
//! |---|---|---|---|
//! | L1-gf2-shorter-ct / -ot | 52 | 72 | 2 492 / 2 492 |
//! | L1-gf16-short-ct / -ot | 64 | 96 | 2 932 / 2 932 |
//! | L1-gf16-fast-ct / -ot | 64 | 96 | 3 316 / 3 316 |
//! | L3-gf2-shorter-ct / -ot | 78 | 108 | 5 932 / 5 890 |
//! | L3-gf16-short-ct / -ot | 96 | 144 | 6 556 / 6 556 |
//! | L3-gf16-fast-ct / -ot | 96 | 144 | 7 564 / 7 660 |
//! | L5-gf2-shorter-ct / -ot | 104 | 144 | 10 836 / 10 804 |
//! | L5-gf16-short-ct / -ot | 128 | 192 | 12 100 / 11 716 |
//! | L5-gf16-fast-ct / -ot | 128 | 192 | 13 540 / 13 380 |
//!
//! # Specification
//!
//! Implemented against **MQOM: MQ on my Mind — Algorithm Specifications and
//! Supporting Documentation, Version 3.0 (August 31, 2026)**, the NIST
//! round-3 submission (<https://mqom.org/docs/mqom-v3.zip>; reference code
//! <https://github.com/mqom/mqom-v3>, tag `v3.0.0`, commit `920eea5`), and
//! validated byte-for-byte against that submission's `PQCsignKAT_*.rsp`
//! known-answer files for all eighteen sets (key generation, signing and
//! verification). Version 3 is **not** wire-compatible with MQOM v1/v2.
//!
//! Encodings are the specification's: a public key is `mseed_eq ‖ ŷ`, a
//! private key `pk ‖ x`, and a signature `sig_id ‖ salt ‖ nonce ‖ opening`
//! (§2.3). Signing draws a λ-bit master seed and a λ-bit salt from the
//! caller's RNG, in that order, exactly as the reference does, but then
//! *hedges* them: the values used are a SHAKE256 hash of that output
//! together with the private key and the message (see
//! [`PrivateKey::sign`]), so a repeated RNG output across two messages does
//! not reveal the witness. The KAT tests drive the unhedged specification
//! core directly and still match byte for byte; there is no deterministic
//! mode in the specification.
//!
//! # Constant time and memory
//!
//! Everything that touches the witness, the master seed or the GGM seeds is
//! data-independent: seeds only ever enter the cipher as plaintext (AES-128
//! on the crate's constant-time AES; Rijndael-256 built on the bare AES
//! round, hardware or bitsliced), the MQ evaluations run on a bitsliced
//! representation where only the public equation coefficients select table
//! entries (precomputed multiples of the secret vectors), and field
//! products are branch-free. The cipher keys are all
//! public (tweaked salts, equation seeds derived from the public key, and
//! challenge keys derived from the published `sig_id`), so the
//! Rijndael-256 key schedule uses a compile-time S-box table. The grinding
//! loop and the tree-opening index logic depend only on `sig_id` and the
//! challenge, which are part of the signature. Secret intermediates are
//! wiped with [`zeroize`](crate::zeroize).
//!
//! Signing keeps the GGM trees (τ·2N seeds) and verification one tree at a
//! time (`-ct`) or the whole one-tree (`-ot`): from about 0.1 MB (L1 fast)
//! up to about 6 MB (L5 `shorter`). The bitsliced MQ evaluation adds 4-bit
//! window tables of the evaluated vectors (0.1–2.6 MB) and one expanded
//! equation at a time (up to 100 KB). The module therefore requires
//! `alloc`.
//!
//! On x86-64 with AES-NI, Rijndael-256 runs on a dedicated interleaved
//! kernel; elsewhere on the crate's AES round (ARMv8 AES or the bitsliced
//! software round). Indicative single-core timings on a Zen 5 desktop
//! (release build): L1 gf16-fast-ct signs in about 0.8 ms and verifies in
//! 0.7 ms, L5 gf2-shorter-ct in about 34 / 32 ms; key generation takes
//! 0.15–8.5 ms.
//!
//! # Example
//!
//! ```
//! use purecrypto::mqom::{ParamSet, PrivateKey};
//! use purecrypto::hash::Sha256;
//! use purecrypto::rng::HmacDrbg;
//!
//! // A fixed-seed DRBG keeps the example deterministic; real code should
//! // draw keys from `purecrypto::rng::OsRng`.
//! let mut rng = HmacDrbg::<Sha256>::new(&[7u8; 32], b"nonce", b"mqom example");
//! let set = ParamSet::L1Gf16FastCt;
//! let (sk, pk) = PrivateKey::generate(set, &mut rng);
//! let sig = sk.sign(&mut rng, b"hello");
//! assert_eq!(sig.len(), set.signature_size());
//! assert!(pk.verify(b"hello", &sig));
//! assert!(!pk.verify(b"hellO", &sig));
//! ```

// The building blocks are close ports of the specification's index-based
// pseudocode; keeping its loop shapes makes them auditable line by line.
#![allow(clippy::needless_range_loop)]

mod blc;
mod field;
mod ggm;
#[cfg(feature = "key")]
mod key_impl;
mod params;
mod piop;
mod sign;
mod sym;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use crate::rng::{CryptoRng, RngCore};
use params::{MAX_LDA, MAX_N, Params, SETS};

/// Largest private key in bytes (L5 gf16: `2λ + m̂·|K| + n/2`).
const MAX_SK: usize = 2 * MAX_LDA + 64 + MAX_N / 8 * 2;

/// Errors from MQOM key handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key had the wrong length, or a private key's embedded public key
    /// does not match its witness.
    InvalidKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidKey => f.write_str("invalid MQOM key"),
        }
    }
}

impl core::error::Error for Error {}

/// An MQOM v3 parameter set (spec §3.3).
///
/// Named `L{level}{base field}{trade-off}{variant}` after the
/// specification's labels, e.g. [`ParamSet::L1Gf2ShorterCt`] is
/// `MQOM3-L1-gf2-shorter-ct`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(usize)]
pub enum ParamSet {
    /// MQOM3-L1-gf2-shorter-ct.
    L1Gf2ShorterCt = 0,
    /// MQOM3-L1-gf2-shorter-ot.
    L1Gf2ShorterOt = 1,
    /// MQOM3-L1-gf16-short-ct.
    L1Gf16ShortCt = 2,
    /// MQOM3-L1-gf16-short-ot.
    L1Gf16ShortOt = 3,
    /// MQOM3-L1-gf16-fast-ct.
    L1Gf16FastCt = 4,
    /// MQOM3-L1-gf16-fast-ot.
    L1Gf16FastOt = 5,
    /// MQOM3-L3-gf2-shorter-ct.
    L3Gf2ShorterCt = 6,
    /// MQOM3-L3-gf2-shorter-ot.
    L3Gf2ShorterOt = 7,
    /// MQOM3-L3-gf16-short-ct.
    L3Gf16ShortCt = 8,
    /// MQOM3-L3-gf16-short-ot.
    L3Gf16ShortOt = 9,
    /// MQOM3-L3-gf16-fast-ct.
    L3Gf16FastCt = 10,
    /// MQOM3-L3-gf16-fast-ot.
    L3Gf16FastOt = 11,
    /// MQOM3-L5-gf2-shorter-ct.
    L5Gf2ShorterCt = 12,
    /// MQOM3-L5-gf2-shorter-ot.
    L5Gf2ShorterOt = 13,
    /// MQOM3-L5-gf16-short-ct.
    L5Gf16ShortCt = 14,
    /// MQOM3-L5-gf16-short-ot.
    L5Gf16ShortOt = 15,
    /// MQOM3-L5-gf16-fast-ct.
    L5Gf16FastCt = 16,
    /// MQOM3-L5-gf16-fast-ot.
    L5Gf16FastOt = 17,
}

impl ParamSet {
    /// All eighteen parameter sets, in specification order.
    pub const ALL: [ParamSet; 18] = [
        ParamSet::L1Gf2ShorterCt,
        ParamSet::L1Gf2ShorterOt,
        ParamSet::L1Gf16ShortCt,
        ParamSet::L1Gf16ShortOt,
        ParamSet::L1Gf16FastCt,
        ParamSet::L1Gf16FastOt,
        ParamSet::L3Gf2ShorterCt,
        ParamSet::L3Gf2ShorterOt,
        ParamSet::L3Gf16ShortCt,
        ParamSet::L3Gf16ShortOt,
        ParamSet::L3Gf16FastCt,
        ParamSet::L3Gf16FastOt,
        ParamSet::L5Gf2ShorterCt,
        ParamSet::L5Gf2ShorterOt,
        ParamSet::L5Gf16ShortCt,
        ParamSet::L5Gf16ShortOt,
        ParamSet::L5Gf16FastCt,
        ParamSet::L5Gf16FastOt,
    ];

    fn params(self) -> &'static Params {
        &SETS[self as usize]
    }

    /// The specification's label, e.g. `"MQOM3-L1-gf16-fast-ct"`.
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// The security parameter λ in bits (128, 192 or 256).
    pub fn security_bits(self) -> usize {
        8 * self.params().lda
    }

    /// Signature size in bytes.
    pub fn signature_size(self) -> usize {
        self.params().sig_size()
    }

    /// Public-key size in bytes (`mseed_eq ‖ ŷ`).
    pub fn public_key_size(self) -> usize {
        self.params().pk_size()
    }

    /// Private-key size in bytes (`pk ‖ x`).
    pub fn private_key_size(self) -> usize {
        self.params().sk_size()
    }
}

/// An MQOM private (signing) key: `pk ‖ x`.
#[derive(Clone)]
pub struct PrivateKey {
    set: ParamSet,
    bytes: [u8; MAX_SK],
}

/// An MQOM public (verification) key: `mseed_eq ‖ ŷ`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    set: ParamSet,
    bytes: [u8; MAX_SK],
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

impl crate::zeroize::ZeroizeOnDrop for PrivateKey {}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("set", &self.set)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// The parameter set this key belongs to.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Generates a key pair (spec Algorithm 2): a uniformly random witness
    /// `x` then a random `2λ`-bit equation seed `mseed_eq`, drawn from `rng`
    /// in that order.
    pub fn generate<R: RngCore + CryptoRng>(set: ParamSet, rng: &mut R) -> (PrivateKey, PublicKey) {
        let p = set.params();
        let mut x = [0u8; MAX_N / 2];
        let mut mseed_eq = [0u8; 2 * MAX_LDA];
        rng.fill_bytes(&mut x[..p.x_bytes()]);
        rng.fill_bytes(&mut mseed_eq[..2 * p.lda]);
        // The equation seed is part of the public key.
        crate::ct::declassify(&mseed_eq[..2 * p.lda]);
        let sk = Self::from_seeds(set, &x, &mseed_eq);
        crate::zeroize::Zeroize::zeroize(&mut x);
        let pk = sk.public_key();
        (sk, pk)
    }

    /// Deterministic key generation from the two inputs of the
    /// specification's `KeyGen`: the serialized witness `x` (`n·log2|F|/8`
    /// bytes) and `mseed_eq` (`2λ/8` bytes).
    fn from_seeds(set: ParamSet, x: &[u8], mseed_eq: &[u8]) -> Self {
        let p = set.params();
        let mut bytes = [0u8; MAX_SK];
        sign::keygen(p, x, mseed_eq, &mut bytes);
        // ŷ is the public key.
        crate::ct::declassify(&bytes[2 * p.lda..p.pk_size()]);
        PrivateKey { set, bytes }
    }

    /// Parses an encoded private key `pk ‖ x` (exactly
    /// [`ParamSet::private_key_size`] bytes). The embedded public key must
    /// match the witness (`ŷ = F̂(x)`), which is recomputed.
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        let p = set.params();
        if bytes.len() != p.sk_size() {
            return Err(Error::InvalidKey);
        }
        let sk = Self::from_seeds(set, &bytes[p.pk_size()..], &bytes[..2 * p.lda]);
        let same =
            crate::ct::ConstantTimeEq::ct_eq(&sk.bytes[..p.pk_size()], &bytes[..p.pk_size()]);
        if !crate::ct::declassify_value(bool::from(same)) {
            return Err(Error::InvalidKey);
        }
        Ok(sk)
    }

    /// The encoded private key `pk ‖ x`.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.private_key_size()]
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        let n = self.set.public_key_size();
        let mut bytes = [0u8; MAX_SK];
        bytes[..n].copy_from_slice(&self.bytes[..n]);
        PublicKey {
            set: self.set,
            bytes,
        }
    }

    /// Byte length of the signatures this key produces.
    pub fn signature_len(&self) -> usize {
        self.set.signature_size()
    }

    /// Signs `msg` (spec Algorithm 3).
    ///
    /// Signing is *hedged*: `rng` supplies `2λ/8` fresh bytes (λ-bit master
    /// seed then λ-bit salt sized, as the reference draws them), and the
    /// master seed and salt actually used are derived as
    /// `SHAKE256("purecrypto/MQOM/hedge/v1" ‖ set ‖ sk ‖ rnd ‖ msg)`. A
    /// repeated or predictable RNG output (a forked process, a restored VM
    /// snapshot) therefore no longer reuses the secret master seed across
    /// two different messages, which would reveal the witness. With a
    /// healthy RNG the output distribution is that of the specification,
    /// and the signatures verify under any MQOM verifier.
    pub fn sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8]) -> Vec<u8> {
        let lda = self.set.params().lda;
        loop {
            let mut rnd = [0u8; 2 * MAX_LDA];
            rng.fill_bytes(&mut rnd[..lda]);
            rng.fill_bytes(&mut rnd[lda..2 * lda]);
            let mut mseed = [0u8; MAX_LDA];
            let mut salt = [0u8; MAX_LDA];
            {
                use crate::hash::{ExtendableOutput, Shake256, XofReader};
                let mut x = Shake256::new();
                x.update(b"purecrypto/MQOM/hedge/v1");
                x.update(&[self.set as u8]);
                x.update(self.to_bytes());
                x.update(&rnd[..2 * lda]);
                x.update(msg);
                let mut r = x.finalize_xof();
                r.read(&mut mseed[..lda]);
                r.read(&mut salt[..lda]);
            }
            let sig = self.sign_with(msg, &mseed[..lda], &salt[..lda]);
            crate::zeroize::Zeroize::zeroize(&mut rnd);
            crate::zeroize::Zeroize::zeroize(&mut mseed);
            if let Some(sig) = sig {
                return sig;
            }
            // No nonce in [0, 2³²) gave a valid challenge (probability
            // far below 2⁻¹⁰⁰⁰): start over with fresh randomness.
        }
    }

    /// The specification's deterministic signing core, with explicit
    /// randomness used verbatim (the KAT tests drive it with the reference
    /// `randombytes` output). `None` is the specification's `⊥`.
    fn sign_with(&self, msg: &[u8], mseed: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
        let p = self.set.params();
        let mut sig = alloc::vec![0u8; p.sig_size()];
        if sign::sign(p, &self.bytes[..p.sk_size()], msg, mseed, salt, &mut sig) {
            Some(sig)
        } else {
            None
        }
    }
}

impl PublicKey {
    /// The parameter set this key belongs to.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Parses an encoded public key `mseed_eq ‖ ŷ` (exactly
    /// [`ParamSet::public_key_size`] bytes).
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_size() {
            return Err(Error::InvalidKey);
        }
        let mut b = [0u8; MAX_SK];
        b[..bytes.len()].copy_from_slice(bytes);
        Ok(PublicKey { set, bytes: b })
    }

    /// The encoded public key `mseed_eq ‖ ŷ`.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.public_key_size()]
    }

    /// Verifies `sig` on `msg` (spec Algorithm 4). Never panics on
    /// malformed input; any length or decoding error yields `false`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let p = self.set.params();
        sign::verify(p, &self.bytes[..p.pk_size()], msg, sig)
    }
}
