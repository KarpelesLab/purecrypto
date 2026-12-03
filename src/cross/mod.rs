//! CROSS — Codes and Restricted Objects Signature Scheme, a NIST
//! additional-signature round-2 candidate built on the restricted syndrome
//! decoding problem (R-SDP) and its subgroup variant R-SDP(G).
//!
//! Implements **CROSS specification version 2.2 (July 31, 2025)**, the
//! current round-2 release published at <https://www.cross-crypto.com/>
//! (reference code: `CROSS-signature/CROSS-implementation`, tag `v2.2`).
//! All 18 parameter sets are supported through a runtime [`ParamSet`]:
//! {R-SDP, R-SDP(G)} × NIST categories {1, 3, 5} × {fast, balanced, small}.
//!
//! | set | public key | signature |
//! |-----|-----------:|----------:|
//! | R-SDP 128 fast / balanced / small | 77 | 18432 / 13152 / 12432 |
//! | R-SDP 192 fast / balanced / small | 115 | 41406 / 29853 / 28391 |
//! | R-SDP 256 fast / balanced / small | 153 | 74590 / 53527 / 50818 |
//! | R-SDP(G) 128 fast / balanced / small | 54 | 11980 / 9120 / 8960 |
//! | R-SDP(G) 192 fast / balanced / small | 83 | 26772 / 22464 / 20452 |
//! | R-SDP(G) 256 fast / balanced / small | 106 | 48102 / 40100 / 36454 |
//!
//! The private key is the `2λ/8`-byte key-pair seed (32 / 48 / 64 bytes); the
//! encodings of keys and signatures are exactly those of the reference
//! implementation (`pk_t`, `sk_t`, `CROSS_sig_t`), and the module reproduces
//! the official v2.2 NIST KAT files byte for byte.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::cross::{ParamSet, PrivateKey};
//! use purecrypto::rng::OsRng;
//!
//! let (sk, pk) = PrivateKey::generate(ParamSet::RsdpG128Small, &mut OsRng);
//! let sig = sk.sign(&mut OsRng, b"hello");
//! assert!(pk.verify(&sig, b"hello"));
//! assert!(!pk.verify(&sig, b"hullo"));
//! # }
//! ```
//!
//! # Implementation notes
//!
//! * Arithmetic on secrets (the error vectors, the restricted-group
//!   exponentials, the syndrome products) is branch-free and table-free;
//!   reductions are Barrett reductions by compile-time moduli. The
//!   rejection samplers branch on whether a candidate draw is rejected,
//!   which reveals nothing about accepted values. Everything whose control
//!   flow depends on the challenges (tree paths, which rounds are opened)
//!   only touches public data.
//! * Secret intermediates (expanded secret vectors, the seed tree, per-round
//!   randomness, the packed `v` responses) are wiped on drop.
//! * Unpacking enforces §5.4's zero padding and canonical (`< p` / `< z`)
//!   coefficients for every packed vector, including the syndrome in public
//!   keys. The reference code's padding check for 3-bit vectors is
//!   ineffective (an operator-precedence slip); this implementation applies
//!   the check as specified. No honestly generated key or signature is
//!   affected.
//! * The working memory of signing and verification (trees, commitments,
//!   matrices — up to a few hundred KiB for the category-5 small sets) is
//!   heap-allocated, so the module requires `alloc`.

mod arith;
#[cfg(feature = "key")]
mod key_impl;
mod params;
mod sampling;
mod scheme;
#[cfg(test)]
mod tests;
mod trees;

use alloc::vec::Vec;

use arith::{Rsdp, RsdpG};
use params::{MAX_HASH, MAX_PK, MAX_SEED, Params, Problem, SETS};

use crate::rng::{CryptoRng, RngCore};

/// Errors from CROSS operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key had the wrong length or a malformed encoding.
    InvalidKey,
    /// A caller-supplied buffer had the wrong length.
    InvalidLength,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidKey => "invalid CROSS key",
            Error::InvalidLength => "invalid buffer length",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// A CROSS parameter set (specification v2.2, Table 4). Names follow
/// `{problem}{λ}{corner}`; [`name`](Self::name) gives the conventional
/// string form (e.g. `CROSS-RSDPG-128-small`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(usize)]
pub enum ParamSet {
    /// CROSS-R-SDP, category 1, fast.
    Rsdp128Fast = 0,
    /// CROSS-R-SDP, category 1, balanced.
    Rsdp128Balanced = 1,
    /// CROSS-R-SDP, category 1, small.
    Rsdp128Small = 2,
    /// CROSS-R-SDP, category 3, fast.
    Rsdp192Fast = 3,
    /// CROSS-R-SDP, category 3, balanced.
    Rsdp192Balanced = 4,
    /// CROSS-R-SDP, category 3, small.
    Rsdp192Small = 5,
    /// CROSS-R-SDP, category 5, fast.
    Rsdp256Fast = 6,
    /// CROSS-R-SDP, category 5, balanced.
    Rsdp256Balanced = 7,
    /// CROSS-R-SDP, category 5, small.
    Rsdp256Small = 8,
    /// CROSS-R-SDP(G), category 1, fast.
    RsdpG128Fast = 9,
    /// CROSS-R-SDP(G), category 1, balanced.
    RsdpG128Balanced = 10,
    /// CROSS-R-SDP(G), category 1, small.
    RsdpG128Small = 11,
    /// CROSS-R-SDP(G), category 3, fast.
    RsdpG192Fast = 12,
    /// CROSS-R-SDP(G), category 3, balanced.
    RsdpG192Balanced = 13,
    /// CROSS-R-SDP(G), category 3, small.
    RsdpG192Small = 14,
    /// CROSS-R-SDP(G), category 5, fast.
    RsdpG256Fast = 15,
    /// CROSS-R-SDP(G), category 5, balanced.
    RsdpG256Balanced = 16,
    /// CROSS-R-SDP(G), category 5, small.
    RsdpG256Small = 17,
}

impl ParamSet {
    /// Every parameter set, in declaration order.
    pub const ALL: [ParamSet; 18] = [
        ParamSet::Rsdp128Fast,
        ParamSet::Rsdp128Balanced,
        ParamSet::Rsdp128Small,
        ParamSet::Rsdp192Fast,
        ParamSet::Rsdp192Balanced,
        ParamSet::Rsdp192Small,
        ParamSet::Rsdp256Fast,
        ParamSet::Rsdp256Balanced,
        ParamSet::Rsdp256Small,
        ParamSet::RsdpG128Fast,
        ParamSet::RsdpG128Balanced,
        ParamSet::RsdpG128Small,
        ParamSet::RsdpG192Fast,
        ParamSet::RsdpG192Balanced,
        ParamSet::RsdpG192Small,
        ParamSet::RsdpG256Fast,
        ParamSet::RsdpG256Balanced,
        ParamSet::RsdpG256Small,
    ];

    fn params(self) -> &'static Params {
        &SETS[self as usize]
    }

    /// The set's name, e.g. `CROSS-RSDP-192-balanced`.
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// The security parameter λ in bits (128, 192 or 256 for NIST
    /// categories 1, 3 and 5).
    pub fn security_bits(self) -> usize {
        self.params().lambda
    }

    /// Public key length in bytes.
    pub fn public_key_size(self) -> usize {
        self.params().pk_len()
    }

    /// Private key (seed) length in bytes.
    pub fn private_key_size(self) -> usize {
        self.params().sk_len()
    }

    /// Signature length in bytes.
    pub fn signature_size(self) -> usize {
        self.params().sig_len()
    }
}

fn keygen_dispatch(p: &Params, seed: &[u8], pk: &mut [u8]) {
    match p.problem {
        Problem::Rsdp => scheme::keygen::<Rsdp>(p, seed, pk),
        Problem::RsdpG => scheme::keygen::<RsdpG>(p, seed, pk),
    }
}

/// A CROSS private (signing) key: the key-pair seed plus the derived public
/// key.
#[derive(Clone)]
pub struct PrivateKey {
    set: ParamSet,
    seed: [u8; MAX_HASH],
    pk: PublicKey,
}

/// A CROSS public (verification) key: `seed_pk ‖ pack(s)`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    set: ParamSet,
    bytes: [u8; MAX_PK],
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

    /// Generates a key pair, drawing the `2λ/8`-byte seed from `rng` in a
    /// single call (the reference `randombytes` pattern).
    pub fn generate<R: RngCore + CryptoRng>(set: ParamSet, rng: &mut R) -> (PrivateKey, PublicKey) {
        let mut seed = [0u8; MAX_HASH];
        let len = set.private_key_size();
        rng.fill_bytes(&mut seed[..len]);
        let keys = Self::from_seed_unchecked(set, &seed[..len]);
        crate::zeroize::Zeroize::zeroize(&mut seed);
        keys
    }

    /// Deterministically derives the key pair from a `2λ/8`-byte seed — the
    /// encoded private key.
    pub fn from_seed(set: ParamSet, seed: &[u8]) -> Result<(PrivateKey, PublicKey), Error> {
        if seed.len() != set.private_key_size() {
            return Err(Error::InvalidLength);
        }
        Ok(Self::from_seed_unchecked(set, seed))
    }

    fn from_seed_unchecked(set: ParamSet, seed: &[u8]) -> (PrivateKey, PublicKey) {
        let p = set.params();
        let mut pk = [0u8; MAX_PK];
        keygen_dispatch(p, seed, &mut pk);
        let mut s = [0u8; MAX_HASH];
        s[..seed.len()].copy_from_slice(seed);
        let pk = PublicKey { set, bytes: pk };
        (
            PrivateKey {
                set,
                seed: s,
                pk: pk.clone(),
            },
            pk,
        )
    }

    /// Parses an encoded private key (the key-pair seed).
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.private_key_size() {
            return Err(Error::InvalidKey);
        }
        Ok(Self::from_seed_unchecked(set, bytes).0)
    }

    /// The encoded private key (the `2λ/8`-byte key-pair seed).
    pub fn to_bytes(&self) -> &[u8] {
        &self.seed[..self.set.private_key_size()]
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        self.pk.clone()
    }

    /// Byte length of the signatures this key produces.
    pub fn signature_len(&self) -> usize {
        self.set.signature_size()
    }

    /// Signs `msg`. `rng` supplies the root seed (`λ/8` bytes) and the salt
    /// (`2λ/8` bytes), in two calls, as in the reference implementation; it
    /// should be a CSPRNG — a repeated (root seed, salt) pair across two
    /// different messages reveals the secret key.
    pub fn sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0u8; self.signature_len()];
        self.sign_into(rng, msg, &mut out)
            .expect("buffer has the signature length");
        out
    }

    /// Signs `msg` into `out`, which must be exactly
    /// [`signature_len`](Self::signature_len) bytes; returns that length.
    pub fn sign_into<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let p = self.set.params();
        if out.len() != p.sig_len() {
            return Err(Error::InvalidLength);
        }
        let mut root_seed = [0u8; MAX_SEED];
        let mut salt = [0u8; MAX_HASH];
        rng.fill_bytes(&mut root_seed[..p.seed_len()]);
        rng.fill_bytes(&mut salt[..p.hash_len()]);
        let seed = self.to_bytes();
        let (rs, sa) = (&root_seed[..p.seed_len()], &salt[..p.hash_len()]);
        match p.problem {
            Problem::Rsdp => scheme::sign::<Rsdp>(p, seed, msg, rs, sa, out),
            Problem::RsdpG => scheme::sign::<RsdpG>(p, seed, msg, rs, sa, out),
        }
        crate::zeroize::Zeroize::zeroize(&mut root_seed);
        Ok(out.len())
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

    /// Parses an encoded public key, rejecting non-canonical syndromes and
    /// nonzero padding.
    pub fn from_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        let p = set.params();
        if bytes.len() != p.pk_len() {
            return Err(Error::InvalidKey);
        }
        let mut s = [0u16; params::MAX_NK];
        let (bound, bits) = match p.problem {
            Problem::Rsdp => (127, p.bits_p()),
            Problem::RsdpG => (509, p.bits_p()),
        };
        if !arith::unpack(&mut s[..p.n - p.k], &bytes[p.hash_len()..], bits, bound) {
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

    /// Verifies `sig` over `msg`.
    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        let p = self.set.params();
        let pk = self.to_bytes();
        match p.problem {
            Problem::Rsdp => scheme::verify::<Rsdp>(p, pk, msg, sig),
            Problem::RsdpG => scheme::verify::<RsdpG>(p, pk, msg, sig),
        }
    }
}
