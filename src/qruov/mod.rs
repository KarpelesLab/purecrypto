//! QR-UOV — the quotient-ring Unbalanced Oil and Vinegar multivariate
//! signature scheme, a round-3 candidate of NIST's additional post-quantum
//! signature process.
//!
//! Implements the **QR-UOV Round 3 specification, version 3.0** (H. Furue,
//! Y. Ikematsu, F. Hoshino, T. Takagi, et al.; `qruov_Spec-v3.0.pdf` dated
//! 2026-08-26, announced on <https://info.isl.ntt.co.jp/crypt/qruov/> on
//! 2026-10-08) and its reference code, from NIST's round-3
//! additional-signatures package `QR_UOV - Round3.zip` (implementation files
//! dated 2026-07-17; SHA-256 `268a3990…bfc3423`) with the KAT archive
//! `QR_UOV-Round3-KAT.zip` (SHA-256 `7b3cfff0…ddba9958`). All fifteen
//! parameter sets — the six main ones over `F_127` (Table 1) and the nine
//! additional ones over `F_7` and `F_31` (Table 16) — with both public-seed
//! expansions of the official KAT set (AES-128-CTR and SHAKE128), as a
//! runtime [`ParamSet`]:
//!
//! | NIST level | `(q, v, m, ℓ)` | public key | signature |
//! |---|---|---:|---:|
//! | I | (127, 156, 54, 3) | 24 256 B | 200 B |
//! | I | (127, 540, 60, 10) | 11 041 B | 541 B |
//! | I | (31, 165, 60, 3) | 23 641 B | 157 B |
//! | I | (31, 600, 70, 10) | 12 266 B | 435 B |
//! | I | (7, 740, 100, 10) | 20 641 B | 331 B |
//! | III | (127, 228, 78, 3) | 71 884 B | 292 B |
//! | III | (127, 820, 90, 10) | 35 454 B | 821 B |
//! | III | (31, 246, 87, 3) | 70 976 B | 233 B |
//! | III | (31, 890, 100, 10) | 34 391 B | 643 B |
//! | III | (7, 1100, 140, 10) | 55 141 B | 489 B |
//! | V | (127, 306, 105, 3) | 173 660 B | 392 B |
//! | V | (127, 1040, 110, 10) | 63 541 B | 1 039 B |
//! | V | (31, 324, 114, 3) | 158 405 B | 306 B |
//! | V | (31, 1120, 120, 10) | 58 516 B | 807 B |
//! | V | (7, 1490, 190, 10) | 135 391 B | 662 B |
//!
//! The private key is the 32-byte `seed_sk` for every set. Keys and
//! signatures use the specification's encodings (`pk = seed_pk ‖ Encode(P3)`,
//! `sig = salt ‖ Encode(s)`) byte for byte; the module reproduces the
//! official round-3 PQCgenKAT `.rsp` files of all thirty variants.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::qruov::{ParamSet, PrivateKey};
//! use purecrypto::rng::OsRng;
//!
//! let (sk, pk) = PrivateKey::generate(ParamSet::Cat1Q127L3Aes, &mut OsRng);
//! let sig = sk.sign(&mut OsRng, b"hello").unwrap();
//! assert!(pk.verify(&sig, b"hello"));
//! assert!(!pk.verify(&sig, b"hullo"));
//! # }
//! ```
//!
//! # Implementation notes
//!
//! * **Constant time.** Arithmetic on secrets (the secret matrix `S`, the
//!   vinegar values, the linear system and its solution, the sign
//!   normalisation of the signature) uses Barrett reductions by multiply and
//!   shift and masks kept opaque to the optimizer: no secret-dependent
//!   branch, index or `%`. The rejection sampling of the secret vectors
//!   (`S`, the vinegar values, the free variables) uses oblivious
//!   compaction/expansion networks instead of the reference's data-dependent
//!   loop (the submission's own implementations leave out the timing
//!   countermeasures). As in Appendix A of the specification, two things are
//!   public by design: the *rank* of the signing system, and so whether a
//!   vinegar assignment is abandoned and how many salts are tried, and each
//!   salt's consistency verdict. Public-key expansion and verification touch
//!   only public data.
//! * **Signing failure.** A vinegar assignment whose system has rank below
//!   `m - Δ` makes the reference signer fail outright (probability about
//!   `q^-((Δ+1)^2)`, never observed). [`PrivateKey::sign`] instead draws
//!   fresh seeds and tries again, up to 16 times.
//! * **Hedged signing.** The vinegar, salt and solution seeds are derived
//!   from the RNG output together with `seed_sk` and the message (see
//!   [`PrivateKey::sign`]), so a repeated RNG output across two messages
//!   does not reveal the key. The KAT tests drive the unhedged
//!   specification core directly and still match byte for byte.
//! * **Memory.** Public keys reach 173 KB and key generation works on up to
//!   about 0.6 MB of evaluation-domain matrices, so the module requires
//!   `alloc`; secret buffers are wiped with [`crate::zeroize`].
//! * **Performance.** Key generation multiplies in the evaluation
//!   representation of the submission's optimized implementation (see
//!   `ring`); signing and verification are schoolbook over the ring, with
//!   verification reduced to plain `F_q` dot products per equation.

mod emi_tables;
#[cfg(feature = "key")]
mod key_impl;
mod linsys;
mod params;
mod prg;
mod ring;
mod sample;
mod scheme;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use params::{Params, SEED_SK_LEN, SETS};
use scheme::SignSeeds;

use crate::rng::{CryptoRng, RngCore};

/// Errors from QR-UOV operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature had the wrong length.
    InvalidLength,
    /// A public key's packed coefficients were not canonical (a coefficient
    /// equal to `q`, or nonzero padding bits).
    InvalidKey,
    /// Sixteen signing attempts in a row drew a linear system of rank below
    /// `m - Δ`. Each does so with probability around `q^-9` or less, so this
    /// does not happen with a working RNG.
    SigningFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "QR-UOV: invalid key or signature length",
            Error::InvalidKey => "QR-UOV: non-canonical public key encoding",
            Error::SigningFailed => "QR-UOV: no signing attempt succeeded",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

macro_rules! param_sets {
    ($($var:ident = $name:literal, $doc:literal;)*) => {
        /// A QR-UOV parameter set and public-seed PRG: `Cat{level}Q{q}L{ℓ}`
        /// followed by `Aes` (AES-128-CTR) or `Shake` (SHAKE128). The
        /// [`name`](Self::name) is the reference implementation's
        /// `CRYPTO_ALGNAME`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum ParamSet {
            $(#[doc = $doc] $var,)*
        }

        impl ParamSet {
            /// Every parameter set.
            pub const ALL: [ParamSet; 30] = [$(ParamSet::$var),*];

            /// The reference implementation's algorithm name, e.g.
            /// `qruov1q127l3v156m54aes`.
            pub fn name(self) -> &'static str {
                match self {
                    $(ParamSet::$var => $name,)*
                }
            }
        }
    };
}

param_sets! {
    Cat1Q127L3Aes = "qruov1q127l3v156m54aes", "Level I, (127, 156, 54, 3), AES-128-CTR.";
    Cat1Q127L3Shake = "qruov1q127l3v156m54shake", "Level I, (127, 156, 54, 3), SHAKE128.";
    Cat1Q127L10Aes = "qruov1q127l10v540m60aes", "Level I, (127, 540, 60, 10), AES-128-CTR.";
    Cat1Q127L10Shake = "qruov1q127l10v540m60shake", "Level I, (127, 540, 60, 10), SHAKE128.";
    Cat1Q31L3Aes = "qruov1q31l3v165m60aes", "Level I, (31, 165, 60, 3), AES-128-CTR.";
    Cat1Q31L3Shake = "qruov1q31l3v165m60shake", "Level I, (31, 165, 60, 3), SHAKE128.";
    Cat1Q31L10Aes = "qruov1q31l10v600m70aes", "Level I, (31, 600, 70, 10), AES-128-CTR.";
    Cat1Q31L10Shake = "qruov1q31l10v600m70shake", "Level I, (31, 600, 70, 10), SHAKE128.";
    Cat1Q7L10Aes = "qruov1q7l10v740m100aes", "Level I, (7, 740, 100, 10), AES-128-CTR.";
    Cat1Q7L10Shake = "qruov1q7l10v740m100shake", "Level I, (7, 740, 100, 10), SHAKE128.";
    Cat3Q127L3Aes = "qruov3q127l3v228m78aes", "Level III, (127, 228, 78, 3), AES-128-CTR.";
    Cat3Q127L3Shake = "qruov3q127l3v228m78shake", "Level III, (127, 228, 78, 3), SHAKE128.";
    Cat3Q127L10Aes = "qruov3q127l10v820m90aes", "Level III, (127, 820, 90, 10), AES-128-CTR.";
    Cat3Q127L10Shake = "qruov3q127l10v820m90shake", "Level III, (127, 820, 90, 10), SHAKE128.";
    Cat3Q31L3Aes = "qruov3q31l3v246m87aes", "Level III, (31, 246, 87, 3), AES-128-CTR.";
    Cat3Q31L3Shake = "qruov3q31l3v246m87shake", "Level III, (31, 246, 87, 3), SHAKE128.";
    Cat3Q31L10Aes = "qruov3q31l10v890m100aes", "Level III, (31, 890, 100, 10), AES-128-CTR.";
    Cat3Q31L10Shake = "qruov3q31l10v890m100shake", "Level III, (31, 890, 100, 10), SHAKE128.";
    Cat3Q7L10Aes = "qruov3q7l10v1100m140aes", "Level III, (7, 1100, 140, 10), AES-128-CTR.";
    Cat3Q7L10Shake = "qruov3q7l10v1100m140shake", "Level III, (7, 1100, 140, 10), SHAKE128.";
    Cat5Q127L3Aes = "qruov5q127l3v306m105aes", "Level V, (127, 306, 105, 3), AES-128-CTR.";
    Cat5Q127L3Shake = "qruov5q127l3v306m105shake", "Level V, (127, 306, 105, 3), SHAKE128.";
    Cat5Q127L10Aes = "qruov5q127l10v1040m110aes", "Level V, (127, 1040, 110, 10), AES-128-CTR.";
    Cat5Q127L10Shake = "qruov5q127l10v1040m110shake", "Level V, (127, 1040, 110, 10), SHAKE128.";
    Cat5Q31L3Aes = "qruov5q31l3v324m114aes", "Level V, (31, 324, 114, 3), AES-128-CTR.";
    Cat5Q31L3Shake = "qruov5q31l3v324m114shake", "Level V, (31, 324, 114, 3), SHAKE128.";
    Cat5Q31L10Aes = "qruov5q31l10v1120m120aes", "Level V, (31, 1120, 120, 10), AES-128-CTR.";
    Cat5Q31L10Shake = "qruov5q31l10v1120m120shake", "Level V, (31, 1120, 120, 10), SHAKE128.";
    Cat5Q7L10Aes = "qruov5q7l10v1490m190aes", "Level V, (7, 1490, 190, 10), AES-128-CTR.";
    Cat5Q7L10Shake = "qruov5q7l10v1490m190shake", "Level V, (7, 1490, 190, 10), SHAKE128.";
}

impl ParamSet {
    pub(crate) fn params(self) -> &'static Params {
        &SETS[self as usize / 2]
    }

    /// Whether `PRG_pk` is AES-128-CTR (else SHAKE128).
    fn aes(self) -> bool {
        (self as usize).is_multiple_of(2)
    }

    /// NIST security category (1, 3 or 5).
    pub fn security_level(self) -> u8 {
        self.params().cat
    }

    /// Encoded public key length in bytes.
    pub fn public_key_size(self) -> usize {
        self.params().pk_bytes()
    }

    /// Encoded private key length in bytes (always 32).
    pub fn private_key_size(self) -> usize {
        SEED_SK_LEN
    }

    /// Signature length in bytes.
    pub fn signature_size(self) -> usize {
        self.params().sig_bytes()
    }
}

fn keygen(set: ParamSet, seed: &[u8; SEED_SK_LEN]) -> Vec<u8> {
    let p = set.params();
    let mut pk = alloc::vec![0u8; p.pk_bytes()];
    match p.l {
        3 => scheme::keygen::<3>(p, set.aes(), seed, &mut pk),
        _ => scheme::keygen::<10>(p, set.aes(), seed, &mut pk),
    }
    pk
}

/// A QR-UOV private (signing) key: the 32-byte `seed_sk`, wiped on drop.
#[derive(Clone)]
pub struct PrivateKey {
    set: ParamSet,
    seed: [u8; SEED_SK_LEN],
}

/// A QR-UOV public (verification) key: `seed_pk ‖ Encode(P3)`.
#[derive(Clone, PartialEq, Eq, Debug)]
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

impl PrivateKey {
    /// The parameter set of this key.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Generates a key pair, drawing `seed_sk` from `rng` in one
    /// `fill_bytes` call (the reference's `randombytes`).
    pub fn generate<R: RngCore + CryptoRng>(set: ParamSet, rng: &mut R) -> (PrivateKey, PublicKey) {
        let mut seed = [0u8; SEED_SK_LEN];
        rng.fill_bytes(&mut seed);
        let keys = Self::from_seed(set, &seed);
        crate::zeroize::Zeroize::zeroize(&mut seed);
        keys
    }

    /// `KeyGen` from `seed_sk`, which is also the encoded private key.
    pub fn from_seed(set: ParamSet, seed: &[u8; SEED_SK_LEN]) -> (PrivateKey, PublicKey) {
        let sk = PrivateKey { set, seed: *seed };
        let pk = sk.public_key();
        (sk, pk)
    }

    /// Parses an encoded private key. Every 32-byte string is a valid key.
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        let seed: [u8; SEED_SK_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(PrivateKey { set, seed })
    }

    /// The encoded private key (`seed_sk`).
    pub fn to_bytes(&self) -> &[u8] {
        &self.seed
    }

    /// The matching public key. This re-runs key generation, which costs
    /// from a few to a few hundred milliseconds depending on the set.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            set: self.set,
            bytes: keygen(self.set, &self.seed),
        }
    }

    /// Byte length of the signatures this key produces.
    pub fn signature_len(&self) -> usize {
        self.set.signature_size()
    }

    /// Signs `msg`.
    ///
    /// Signing is *hedged*: each attempt draws 96 fresh bytes from `rng`
    /// (three 32-byte `fill_bytes` calls, sized like the reference's
    /// `seed_y`, `seed_r` and `seed_sol`), and the three seeds actually
    /// used are derived as
    /// `SHAKE256("purecrypto/QR-UOV/hedge/v1" ‖ set ‖ seed_sk ‖ attempt ‖ rnd ‖ msg)`.
    /// A repeated or predictable RNG output (a forked process, a restored
    /// VM snapshot) therefore no longer reuses the vinegar seed across two
    /// different messages, which would reveal the key. With a healthy RNG
    /// the output distribution is that of the specification, and the
    /// signatures verify under any QR-UOV verifier.
    pub fn sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = alloc::vec![0u8; self.signature_len()];
        self.sign_into(rng, msg, &mut sig)?;
        Ok(sig)
    }

    /// [`sign`](Self::sign) into `out`, which must be exactly
    /// [`signature_len`](Self::signature_len) bytes.
    pub fn sign_into<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        if out.len() != self.signature_len() {
            return Err(Error::InvalidLength);
        }
        for attempt in 0..16u8 {
            let mut rnd = [0u8; 3 * SEED_SK_LEN];
            for chunk in rnd.chunks_exact_mut(SEED_SK_LEN) {
                rng.fill_bytes(chunk);
            }
            let mut seeds = SignSeeds {
                y: [0; SEED_SK_LEN],
                r: [0; SEED_SK_LEN],
                sol: [0; SEED_SK_LEN],
            };
            {
                use crate::hash::{ExtendableOutput, Shake256, XofReader};
                let mut x = Shake256::new();
                x.update(b"purecrypto/QR-UOV/hedge/v1");
                x.update(&[self.set as u8, attempt]);
                x.update(&self.seed);
                x.update(&rnd);
                x.update(msg);
                let mut r = x.finalize_xof();
                r.read(&mut seeds.y);
                r.read(&mut seeds.r);
                r.read(&mut seeds.sol);
            }
            crate::zeroize::Zeroize::zeroize(&mut rnd);
            if self.sign_with_seeds(&seeds, msg, out) {
                return Ok(());
            }
        }
        Err(Error::SigningFailed)
    }

    /// The specification's deterministic signing core, with `seed_y`,
    /// `seed_r` and `seed_sol` used verbatim (the KAT tests drive it with
    /// the reference `randombytes` output); `false` when the attempt fails.
    fn sign_with_seeds(&self, seeds: &SignSeeds, msg: &[u8], out: &mut [u8]) -> bool {
        let p = self.set.params();
        match p.l {
            3 => scheme::sign::<3>(p, self.set.aes(), &self.seed, seeds, msg, out),
            _ => scheme::sign::<10>(p, self.set.aes(), &self.seed, seeds, msg, out),
        }
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.seed);
    }
}

impl crate::zeroize::ZeroizeOnDrop for PrivateKey {}

impl PublicKey {
    /// The parameter set of this key.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Parses an encoded public key, checking its length and that every
    /// packed coefficient is canonical.
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        let p = set.params();
        if bytes.len() != p.pk_bytes() {
            return Err(Error::InvalidLength);
        }
        let mut coeffs = alloc::vec![0u8; p.m * p.p3_eq()];
        if !sample::load_checked(p, &bytes[params::SEED_PK_LEN..], &mut coeffs) {
            return Err(Error::InvalidKey);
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

    /// `Verify`: checks `sig` over `msg`. Signatures of the wrong length or
    /// with a non-canonical encoding are rejected.
    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        let p = self.set.params();
        if sig.len() != p.sig_bytes() {
            return false;
        }
        match p.l {
            3 => scheme::verify::<3>(p, self.set.aes(), &self.bytes, msg, sig),
            _ => scheme::verify::<10>(p, self.set.aes(), &self.bytes, msg, sig),
        }
    }
}
