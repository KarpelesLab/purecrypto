//! SDitH — the Syndrome-Decoding-in-the-Head signature scheme (version 3,
//! VOLE-in-the-head over GF(2)).
//!
//! SDitH is a candidate in NIST's additional post-quantum signature
//! process (round 3). A key pair is an instance of the *regular* binary
//! syndrome decoding problem: the public key is a seed for a random
//! parity-check matrix `H = [I | H']` plus a syndrome `y`, the private key
//! a regular-weight vector `x` (one nonzero coordinate in each of `w`
//! blocks of `n/w`) with `H x = y`. A signature is a non-interactive
//! zero-knowledge proof of knowledge of `x`: the signer commits to its
//! witness through VOLE correlations generated "in the head" from a GGM
//! seed tree, proves with a degree-4 polynomial IOP (one q-ary MUX tree per
//! block) that the witness is a regular-weight solution, and makes the
//! protocol non-interactive with Fiat–Shamir plus a small proof of work.
//! Security rests on syndrome decoding and on the symmetric primitives
//! (SHAKE, AES-128 / Rijndael-256).
//!
//! All twelve parameter sets of the round-3 submission are supported
//! through a runtime [`ParamSet`]: NIST categories I / III / V, "short"
//! (smaller signatures) or "fast" (faster signing), each with the
//! SHAKE-based proof of work or the `-cipherpow` block-cipher one (same
//! keys, different signatures).
//!
//! | set | pk | sk | signature |
//! |---|---|---|---|
//! | SDitH3-L1-gf2-short / -fast | 70 | 147 | 3 721 / 4 914 |
//! | SDitH3-L3-gf2-short / -fast | 98 | 208 | 8 484 / 10 852 |
//! | SDitH3-L5-gf2-short / -fast | 132 | 275 | 15 147 / 19 144 |
//! | SDitH3-L1-gf2-short-cipherpow / -fast-cipherpow | 70 | 147 | 3 721 / 4 643 |
//! | SDitH3-L3-gf2-short-cipherpow / -fast-cipherpow | 98 | 208 | 8 484 / 10 452 |
//! | SDitH3-L5-gf2-short-cipherpow / -fast-cipherpow | 132 | 275 | 15 147 / 19 144 |
//!
//! # Specification
//!
//! Implemented against **"The Syndrome Decoding in the Head (SD-in-the-Head)
//! Signature Scheme — Algorithm Specifications and Supporting Documentation,
//! Version 3.0" (August 31, 2026)**, the NIST round-3 submission
//! (<https://sdith.org/>, `sdith-package-v3.zip`), and its reference code
//! (`github.com/sdith/sdith`, commit `ce7adf0`). It reproduces the
//! submission's `PQCsignKAT_*.rsp` known-answer files byte for byte for all
//! twelve sets (key generation, signing and verification). Version 3 is
//! not compatible with the round-1/2 (MPC-in-the-head over GF(256) /
//! GF(251)) SDitH.
//!
//! Encodings are the reference's: `pk = seed_pk ‖ y`,
//! `sk = seed_pk ‖ y ‖ wit` (the encoded witness), and the fixed-length
//! signature of §3.1.2. Signing draws `2λ/8` random bytes (the salt and the
//! root seed); there is no deterministic variant.
//!
//! # Constant time and memory
//!
//! Everything that touches the witness, the root seed, the GGM seeds or the
//! VOLE values is data-independent: AES-128 is the crate's constant-time
//! AES, Rijndael-256 runs on AES-NI or the crate's bitsliced S-box,
//! GF(2^λ) products are carry-less multiplications (PCLMULQDQ / PMULL or
//! the integer `bmul64` construction), the MUX gates select with masks, and
//! key generation reduces the secret positions without hardware division
//! and builds the syndrome by masked scans. Values that are public by
//! design and on which the signer branches — `h_aux` (it fixes the
//! consistency-check matrix) and `h_piop` (the proof-of-work
//! input) — are explicitly declassified for the constant-time harness, as
//! is the key-generation sampler's accept / reject bit for a discarded
//! out-of-range draw. Secret intermediates are wiped on drop.
//!
//! Signing is hedged: the salt and root seed are derived from the RNG
//! output together with the private key and the message (see
//! [`PrivateKey::sign`]), so a repeated RNG output across two messages does
//! not reveal the witness. The KAT tests drive the unhedged specification
//! core directly and still match byte for byte.
//!
//! Signing keeps the whole seed tree (`2 τ 2^κ` seeds: ~0.7 MB for
//! category I short, ~3 MB for category V short) plus the λ × L VOLE
//! matrix and its transpose, so the module requires `alloc`.
//!
//! # Example
//!
//! ```
//! use purecrypto::hash::Sha256;
//! use purecrypto::rng::HmacDrbg;
//! use purecrypto::sdith::{ParamSet, PrivateKey};
//!
//! // A fixed-seed DRBG keeps the example deterministic; real code should
//! // draw keys from `purecrypto::rng::OsRng`.
//! let mut rng = HmacDrbg::<Sha256>::new(&[7u8; 32], b"nonce", b"sdith example");
//! let (sk, pk) = PrivateKey::generate(ParamSet::L1Fast, &mut rng);
//! let sig = sk.sign(&mut rng, b"hello");
//! assert_eq!(sig.len(), ParamSet::L1Fast.signature_size());
//! assert!(pk.verify(&sig, b"hello"));
//! assert!(!pk.verify(&sig, b"hellO"));
//! ```

// The building blocks are close ports of the reference's index-based
// loops; keeping their shapes makes them auditable line by line.
#![allow(clippy::needless_range_loop)]

mod field;
mod ggm;
#[cfg(feature = "key")]
mod key_impl;
mod params;
mod piop;
mod prg;
mod rsd;
mod scheme;
mod vole;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use crate::rng::{CryptoRng, RngCore};
use params::{Params, SETS};

/// Errors from SDitH key handling and signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key had the wrong length or a malformed witness encoding.
    InvalidKey,
    /// An output buffer had the wrong length.
    InvalidLength,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidKey => f.write_str("invalid SDitH key"),
            Error::InvalidLength => f.write_str("invalid SDitH buffer length"),
        }
    }
}

impl core::error::Error for Error {}

/// An SDitH v3 parameter set (spec §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(usize)]
pub enum ParamSet {
    /// SDitH3-L1-gf2-short (NIST category I, short signatures).
    L1Short = 0,
    /// SDitH3-L1-gf2-fast (category I, fast signing).
    L1Fast = 1,
    /// SDitH3-L3-gf2-short (category III).
    L3Short = 2,
    /// SDitH3-L3-gf2-fast (category III).
    L3Fast = 3,
    /// SDitH3-L5-gf2-short (category V).
    L5Short = 4,
    /// SDitH3-L5-gf2-fast (category V).
    L5Fast = 5,
    /// SDitH3-L1-gf2-short-cipherpow (AES-128 proof of work).
    L1ShortCipherPow = 6,
    /// SDitH3-L1-gf2-fast-cipherpow (AES-128 proof of work).
    L1FastCipherPow = 7,
    /// SDitH3-L3-gf2-short-cipherpow (Rijndael-256 proof of work).
    L3ShortCipherPow = 8,
    /// SDitH3-L3-gf2-fast-cipherpow (Rijndael-256 proof of work).
    L3FastCipherPow = 9,
    /// SDitH3-L5-gf2-short-cipherpow (Rijndael-256 proof of work).
    L5ShortCipherPow = 10,
    /// SDitH3-L5-gf2-fast-cipherpow (Rijndael-256 proof of work).
    L5FastCipherPow = 11,
}

impl ParamSet {
    /// All twelve parameter sets.
    pub const ALL: [ParamSet; 12] = [
        ParamSet::L1Short,
        ParamSet::L1Fast,
        ParamSet::L3Short,
        ParamSet::L3Fast,
        ParamSet::L5Short,
        ParamSet::L5Fast,
        ParamSet::L1ShortCipherPow,
        ParamSet::L1FastCipherPow,
        ParamSet::L3ShortCipherPow,
        ParamSet::L3FastCipherPow,
        ParamSet::L5ShortCipherPow,
        ParamSet::L5FastCipherPow,
    ];

    fn params(self) -> &'static Params {
        &SETS[self as usize]
    }

    /// The specification's name of the set, e.g. `"SDitH3-L1-gf2-short"`.
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// The security parameter λ in bits (128, 192 or 256).
    pub fn security_bits(self) -> usize {
        self.params().lambda
    }

    /// Signature size in bytes.
    pub fn signature_size(self) -> usize {
        self.params().sig_bytes
    }

    /// Public-key size in bytes.
    pub fn public_key_size(self) -> usize {
        self.params().pk_bytes
    }

    /// Private-key size in bytes.
    pub fn private_key_size(self) -> usize {
        self.params().sk_bytes
    }
}

/// Largest private / public key over the sets.
const MAX_SK: usize = 275;
const MAX_PK: usize = 132;

/// An SDitH private (signing) key: `seed_pk ‖ y ‖ wit`.
#[derive(Clone)]
pub struct PrivateKey {
    set: ParamSet,
    bytes: [u8; MAX_SK],
}

/// An SDitH public (verification) key: `seed_pk ‖ y`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    set: ParamSet,
    bytes: [u8; MAX_PK],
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

    /// Generates a key pair (spec §3.1.1) from `2λ/8` bytes of `rng`
    /// (`seed_pk ‖ seed_sk`).
    pub fn generate<R: RngCore + CryptoRng>(set: ParamSet, rng: &mut R) -> (PrivateKey, PublicKey) {
        let p = set.params();
        let mut entropy = [0u8; 64];
        rng.fill_bytes(&mut entropy[..2 * p.lb()]);
        let mut sk = PrivateKey {
            set,
            bytes: [0; MAX_SK],
        };
        let mut pk = PublicKey {
            set,
            bytes: [0; MAX_PK],
        };
        scheme::keygen(p, &entropy, &mut sk.bytes, &mut pk.bytes);
        crate::zeroize::Zeroize::zeroize(&mut entropy);
        (sk, pk)
    }

    /// Parses an encoded private key (exactly
    /// [`ParamSet::private_key_size`] bytes). The witness's unused padding
    /// bits must be zero, the witness must be the canonical encoding of a
    /// regular-weight error, and the embedded syndrome must equal `H·x` for
    /// the matrix expanded from the embedded `seed_pk` (recomputed in
    /// constant time, about the cost of key generation); otherwise
    /// [`Error::InvalidKey`].
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        let p = set.params();
        if bytes.len() != p.sk_bytes {
            return Err(Error::InvalidKey);
        }
        if !p.n_inputs.is_multiple_of(8) && bytes[p.sk_bytes - 1] >> (p.n_inputs % 8) != 0 {
            return Err(Error::InvalidKey);
        }
        let (lb, cb) = (p.lb(), p.codim_bytes());
        let (seed_pk, rest) = bytes.split_at(lb);
        let (y, wit) = rest.split_at(cb);
        if !rsd::check_private_key(p, seed_pk, wit, y) {
            return Err(Error::InvalidKey);
        }
        let mut b = crate::zeroize::Zeroizing::new([0u8; MAX_SK]);
        b[..bytes.len()].copy_from_slice(bytes);
        Ok(PrivateKey { set, bytes: *b })
    }

    /// The encoded private key.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.private_key_size()]
    }

    /// The matching public key (the private key's prefix).
    pub fn public_key(&self) -> PublicKey {
        let n = self.set.public_key_size();
        let mut bytes = [0u8; MAX_PK];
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

    /// Signs `msg` (spec §3.1.2).
    ///
    /// Signing is *hedged*: `rng` supplies `2λ/8` fresh bytes, and the salt
    /// and root seed are derived as
    /// `SHAKE256("purecrypto/SDitH/hedge/v1" ‖ set ‖ sk ‖ rnd ‖ msg)`. A
    /// repeated or predictable RNG output (a forked process, a restored VM
    /// snapshot) therefore no longer reuses the secret root seed across two
    /// different messages, which would reveal the witness. With a healthy
    /// RNG the output distribution is that of the specification, and the
    /// signatures verify under any SDitH verifier.
    pub fn sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8]) -> Vec<u8> {
        let mut sig = alloc::vec![0u8; self.signature_len()];
        self.sign_into(rng, msg, &mut sig)
            .expect("buffer has the signature length");
        sig
    }

    /// Signs `msg` into `out`, which must be exactly
    /// [`signature_len`](Self::signature_len) bytes. Hedged as described on
    /// [`sign`](Self::sign).
    pub fn sign_into<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        if out.len() != self.signature_len() {
            return Err(Error::InvalidLength);
        }
        let p = self.set.params();
        let n = 2 * p.lb();
        let mut rnd = [0u8; 64];
        rng.fill_bytes(&mut rnd[..n]);
        let mut entropy = [0u8; 64];
        {
            use crate::hash::{ExtendableOutput, Shake256, XofReader};
            let mut x = Shake256::new();
            x.update(b"purecrypto/SDitH/hedge/v1");
            x.update(&[self.set as u8]);
            x.update(self.to_bytes());
            x.update(&rnd[..n]);
            x.update(msg);
            x.finalize_xof().read(&mut entropy[..n]);
        }
        self.sign_with_entropy(msg, &entropy[..n], out);
        crate::zeroize::Zeroize::zeroize(&mut rnd);
        crate::zeroize::Zeroize::zeroize(&mut entropy);
        Ok(())
    }

    /// The specification's deterministic signing core, with
    /// `entropy = salt ‖ root_seed` used verbatim (the KAT tests drive it
    /// with the reference `randombytes` output).
    fn sign_with_entropy(&self, msg: &[u8], entropy: &[u8], out: &mut [u8]) {
        let p = self.set.params();
        let sk = self.to_bytes();
        match p.lambda {
            128 => scheme::sign::<2>(p, sk, msg, entropy, out),
            192 => scheme::sign::<3>(p, sk, msg, entropy, out),
            _ => scheme::sign::<4>(p, sk, msg, entropy, out),
        }
    }
}

impl PublicKey {
    /// The parameter set this key belongs to.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Parses an encoded public key (exactly
    /// [`ParamSet::public_key_size`] bytes).
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_size() {
            return Err(Error::InvalidKey);
        }
        let mut b = [0u8; MAX_PK];
        b[..bytes.len()].copy_from_slice(bytes);
        Ok(PublicKey { set, bytes: b })
    }

    /// The encoded public key.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.public_key_size()]
    }

    /// Verifies `sig` on `msg` (spec §3.1.3). Never panics on malformed
    /// input; any length or decoding error yields `false`.
    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        let p = self.set.params();
        let pk = self.to_bytes();
        match p.lambda {
            128 => scheme::verify::<2>(p, pk, msg, sig),
            192 => scheme::verify::<3>(p, pk, msg, sig),
            _ => scheme::verify::<4>(p, pk, msg, sig),
        }
    }
}
