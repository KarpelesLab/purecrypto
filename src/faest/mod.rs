//! FAEST — post-quantum signatures from VOLE-in-the-head proofs of knowledge
//! of an AES key.
//!
//! FAEST is a candidate in NIST's additional post-quantum signature process.
//! A key pair is an AES (or Even–Mansour Rijndael) instance: the private key
//! is a cipher key `k`, the public key a plaintext/ciphertext pair
//! `(x, E_k(x))`, and a signature is a non-interactive zero-knowledge proof
//! of knowledge of `k` — QuickSilver constraints over VOLE correlations that
//! the signer commits to "in the head" with GGM-tree vector commitments, made
//! non-interactive with the Fiat–Shamir transform. Security rests only on
//! AES/Rijndael as a one-way function and on SHAKE.
//!
//! All twelve parameter sets of the specification are supported through a
//! runtime [`ParamSet`]: FAEST-128s/f, -192s/f, -256s/f (AES-128/192/256)
//! and FAEST-EM-128s/f, -192s/f, -256s/f (Even–Mansour over AES-128 /
//! Rijndael-192 / Rijndael-256, i.e. Rijndael with 192- and 256-bit blocks).
//! `s` ("short") sets have smaller signatures, `f` ("fast") sets faster
//! signing.
//!
//! | set | pk | sk | signature |
//! |---|---|---|---|
//! | FAEST-128s / -128f | 32 | 32 | 4 066 / 5 170 |
//! | FAEST-192s / -192f | 48 | 40 | 9 410 / 11 738 |
//! | FAEST-256s / -256f | 48 | 48 | 16 626 / 20 856 |
//! | FAEST-EM-128s / -128f | 32 | 32 | 3 466 / 4 170 |
//! | FAEST-EM-192s / -192f | 48 | 48 | 7 874 / 9 818 |
//! | FAEST-EM-256s / -256f | 64 | 64 | 14 554 / 18 084 |
//!
//! # Specification
//!
//! Implemented against **FAEST v3: Algorithm Specifications, Version 3.0
//! (September 1, 2026)** — the document of the NIST round-3 submission
//! (<https://faest.info/faest-spec-v3.0.pdf>) — and validated byte-for-byte
//! against that submission's `PQCsignKAT_faest_*.rsp` known-answer files for
//! all twelve sets (key generation, signing and verification). Version 3
//! replaced v2's bit-by-bit VOLE masks with CRT-generated field masks
//! (§6), proves AES with degree-7 S-box constraints and a meet-in-the-middle
//! split (§7), and uses the KOS-style `VOLEHash` consistency check (§4.2);
//! it is **not** wire-compatible with FAEST v1/v2 signatures.
//!
//! The encodings are the specification's: a public key is `x ‖ y` (OWF input
//! then output), a private key `x ‖ k` (OWF input then the secret key), and
//! a signature the fixed-length byte string of §8.2. As in the reference
//! implementation, a private key whose two lowest key bits are both set is
//! rejected (the proof constrains `k₀ · k₁ = 0`); key generation resamples.
//!
//! Signing is hedged: `λ/8` bytes from the caller's RNG are mixed into the
//! seed derivation (`rho` of the specification);
//! [`PrivateKey::sign_deterministic`] omits them.
//!
//! # Tables
//!
//! The CRT construction of §6 is driven by per-set multiplication tables
//! (`F`, `G`, `W_tree`, `W_gate`, `W_crt` and the tree moduli, Appendix B),
//! embedded here as ~380 KiB of little-endian words copied from the
//! round-3 reference package. They are part of the algorithm's definition rather
//! than a speed-up, so — unlike the crate's other precomputed tables — there
//! is no table-free fallback; the test suite re-checks them against the
//! bilinear identity of Appendix B.6.
//!
//! # Constant time and memory
//!
//! Everything that touches the key, the witness, the GGM seeds or the VOLE
//! values is data-independent: AES and the PRG run on the crate's
//! constant-time AES (hardware or bitsliced), Rijndael-192/256 and the
//! witness extension use a branch-free `x^254` S-box, GF(2^λ) products are
//! carry-less multiplications (PCLMULQDQ/PMULL or BearSSL's integer
//! `bmul64`), and all table walks and bit gathers are indexed by public
//! values only. Secret intermediates are wiped with
//! [`zeroize`](crate::zeroize) when dropped.
//!
//! Signing holds the whole GGM forest with its leaf seeds and commitments
//! plus the VOLE matrices: about 0.3 MB for FAEST-128f and up to ~13 MB for
//! FAEST-256s (61 440 leaves); verification needs somewhat less. The module
//! therefore requires `alloc`.
//!
//! # Example
//!
//! ```
//! use purecrypto::faest::{ParamSet, PrivateKey};
//! use purecrypto::hash::Sha256;
//! use purecrypto::rng::HmacDrbg;
//!
//! // A fixed-seed DRBG keeps the example deterministic; real code should
//! // draw keys from `purecrypto::rng::OsRng`.
//! let mut rng = HmacDrbg::<Sha256>::new(&[7u8; 32], b"nonce", b"faest example");
//! let (sk, pk) = PrivateKey::generate(ParamSet::FaestEm128f, &mut rng);
//! let sig = sk.sign(&mut rng, b"hello");
//! assert_eq!(sig.len(), ParamSet::FaestEm128f.signature_size());
//! assert!(pk.verify(b"hello", &sig));
//! assert!(!pk.verify(b"hellO", &sig));
//! ```

// The building blocks are close ports of the specification's index-based
// pseudocode; keeping its loop shapes makes them auditable line by line.
#![allow(clippy::needless_range_loop)]

mod bavc;
mod bits;
mod field;
#[cfg(feature = "key")]
mod key_impl;
mod params;
mod prims;
mod sign;
mod uhash;
mod vole;
mod zk;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use crate::rng::{CryptoRng, RngCore};
use params::{MAX_OWF_BYTES, Params, SETS};

/// Errors from FAEST key handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key had the wrong length, or a private key had both of its two
    /// lowest key bits set (such keys are never generated and are rejected).
    InvalidKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidKey => f.write_str("invalid FAEST key"),
        }
    }
}

impl core::error::Error for Error {}

/// A FAEST parameter set (spec §3.1, Table 3.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(usize)]
pub enum ParamSet {
    /// FAEST-128s (AES-128, short signatures).
    Faest128s = 0,
    /// FAEST-128f (AES-128, fast signing).
    Faest128f = 1,
    /// FAEST-192s (AES-192).
    Faest192s = 2,
    /// FAEST-192f (AES-192).
    Faest192f = 3,
    /// FAEST-256s (AES-256).
    Faest256s = 4,
    /// FAEST-256f (AES-256).
    Faest256f = 5,
    /// FAEST-EM-128s (Even–Mansour over AES-128).
    FaestEm128s = 6,
    /// FAEST-EM-128f (Even–Mansour over AES-128).
    FaestEm128f = 7,
    /// FAEST-EM-192s (Even–Mansour over Rijndael with 192-bit blocks).
    FaestEm192s = 8,
    /// FAEST-EM-192f (Even–Mansour over Rijndael with 192-bit blocks).
    FaestEm192f = 9,
    /// FAEST-EM-256s (Even–Mansour over Rijndael with 256-bit blocks).
    FaestEm256s = 10,
    /// FAEST-EM-256f (Even–Mansour over Rijndael with 256-bit blocks).
    FaestEm256f = 11,
}

impl ParamSet {
    /// All twelve parameter sets, in specification order.
    pub const ALL: [ParamSet; 12] = [
        ParamSet::Faest128s,
        ParamSet::Faest128f,
        ParamSet::Faest192s,
        ParamSet::Faest192f,
        ParamSet::Faest256s,
        ParamSet::Faest256f,
        ParamSet::FaestEm128s,
        ParamSet::FaestEm128f,
        ParamSet::FaestEm192s,
        ParamSet::FaestEm192f,
        ParamSet::FaestEm256s,
        ParamSet::FaestEm256f,
    ];

    fn params(self) -> &'static Params {
        &SETS[self as usize]
    }

    /// The specification's name of the set, e.g. `"FAEST-EM-128f"`.
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// The security parameter λ in bits (128, 192 or 256).
    pub fn security_bits(self) -> usize {
        self.params().lambda
    }

    /// Signature size in bytes.
    pub fn signature_size(self) -> usize {
        self.params().sig_size
    }

    /// Public-key size in bytes (`OWF input ‖ OWF output`).
    pub fn public_key_size(self) -> usize {
        let p = self.params();
        p.owf_input_size + p.owf_output_size
    }

    /// Private-key size in bytes (`OWF input ‖ key`).
    pub fn private_key_size(self) -> usize {
        let p = self.params();
        p.owf_input_size + p.lambda_bytes()
    }
}

/// A FAEST private (signing) key: `x ‖ k`.
#[derive(Clone)]
pub struct PrivateKey {
    set: ParamSet,
    /// `x ‖ k` (the used prefix is `private_key_size()` bytes).
    bytes: [u8; 2 * MAX_OWF_BYTES],
    /// `F(k, x)`, cached.
    owf_out: [u8; MAX_OWF_BYTES],
}

/// A FAEST public (verification) key: `x ‖ F(k, x)`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    set: ParamSet,
    bytes: [u8; 2 * MAX_OWF_BYTES],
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

/// Whether the two lowest key bits are not both set (`k₀ · k₁ = 0`).
///
/// The verdict is public (declassified): key generation resamples on it,
/// revealing only that a discarded candidate was rejected, and key import
/// returns it as `Ok` / `Err`.
#[inline]
fn key_bits_ok(key: &[u8]) -> bool {
    crate::ct::declassify_value(key[0] & 3 != 3)
}

impl PrivateKey {
    /// The parameter set this key belongs to.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Generates a key pair (spec §8.1): a uniformly random key `k` with
    /// `k₀ · k₁ = 0` (resampled otherwise) and a uniformly random OWF input
    /// `x`.
    pub fn generate<R: RngCore + CryptoRng>(set: ParamSet, rng: &mut R) -> (PrivateKey, PublicKey) {
        let p = set.params();
        let lb = p.lambda_bytes();
        let inp = p.owf_input_size;
        let mut key = [0u8; MAX_OWF_BYTES];
        loop {
            rng.fill_bytes(&mut key[..lb]);
            if key_bits_ok(&key) {
                break;
            }
        }
        let mut bytes = [0u8; 2 * MAX_OWF_BYTES];
        rng.fill_bytes(&mut bytes[..inp]);
        bytes[inp..inp + lb].copy_from_slice(&key[..lb]);
        crate::zeroize::Zeroize::zeroize(&mut key);
        let sk = Self::from_parts(set, bytes);
        crate::zeroize::Zeroize::zeroize(&mut bytes);
        let pk = sk.public_key();
        (sk, pk)
    }

    fn from_parts(set: ParamSet, bytes: [u8; 2 * MAX_OWF_BYTES]) -> Self {
        let p = set.params();
        let inp = p.owf_input_size;
        let mut owf_out = [0u8; MAX_OWF_BYTES];
        prims::owf(p, &bytes[inp..], &bytes[..inp], &mut owf_out);
        PrivateKey {
            set,
            bytes,
            owf_out,
        }
    }

    /// Parses an encoded private key `x ‖ k` (exactly
    /// [`ParamSet::private_key_size`] bytes).
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        let p = set.params();
        if bytes.len() != set.private_key_size() || !key_bits_ok(&bytes[p.owf_input_size..]) {
            return Err(Error::InvalidKey);
        }
        let mut b = [0u8; 2 * MAX_OWF_BYTES];
        b[..bytes.len()].copy_from_slice(bytes);
        let sk = Self::from_parts(set, b);
        crate::zeroize::Zeroize::zeroize(&mut b);
        Ok(sk)
    }

    /// The encoded private key `x ‖ k`.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.private_key_size()]
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        let p = self.set.params();
        let inp = p.owf_input_size;
        let mut bytes = [0u8; 2 * MAX_OWF_BYTES];
        bytes[..inp].copy_from_slice(&self.bytes[..inp]);
        bytes[inp..inp + p.owf_output_size].copy_from_slice(&self.owf_out[..p.owf_output_size]);
        PublicKey {
            set: self.set,
            bytes,
        }
    }

    /// Byte length of the signatures this key produces.
    pub fn signature_len(&self) -> usize {
        self.set.signature_size()
    }

    /// Signs `msg`, hedging the seed derivation with `λ/8` bytes from `rng`.
    pub fn sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8]) -> Vec<u8> {
        let lb = self.set.params().lambda_bytes();
        let mut rho = [0u8; 32];
        rng.fill_bytes(&mut rho[..lb]);
        let sig = self.sign_with_rho(msg, &rho[..lb]);
        crate::zeroize::Zeroize::zeroize(&mut rho);
        sig
    }

    /// Signs `msg` deterministically (no `rho`): the same key and message
    /// always give the same signature.
    pub fn sign_deterministic(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_with_rho(msg, &[])
    }

    fn sign_with_rho(&self, msg: &[u8], rho: &[u8]) -> Vec<u8> {
        let p = self.set.params();
        let inp = p.owf_input_size;
        let input = &self.bytes[..inp];
        let key = &self.bytes[inp..inp + p.lambda_bytes()];
        let mut witness = alloc::vec![0u8; p.ell / 8];
        prims::extend_witness(p, key, input, &mut witness);
        let mut sig = alloc::vec![0u8; p.sig_size];
        sign::sign(p, &mut sig, msg, key, input, &self.owf_out, &witness, rho);
        crate::zeroize::Zeroize::zeroize(&mut witness);
        sig
    }
}

impl PublicKey {
    /// The parameter set this key belongs to.
    pub fn parameter_set(&self) -> ParamSet {
        self.set
    }

    /// Parses an encoded public key `x ‖ y` (exactly
    /// [`ParamSet::public_key_size`] bytes).
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_size() {
            return Err(Error::InvalidKey);
        }
        let mut b = [0u8; 2 * MAX_OWF_BYTES];
        b[..bytes.len()].copy_from_slice(bytes);
        Ok(PublicKey { set, bytes: b })
    }

    /// The encoded public key `x ‖ y`.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.public_key_size()]
    }

    /// Verifies `sig` on `msg`. Never panics on malformed input; any
    /// length or decoding error yields `false`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let p = self.set.params();
        let inp = p.owf_input_size;
        sign::verify(p, msg, sig, &self.bytes[..inp], &self.bytes[inp..])
    }
}
