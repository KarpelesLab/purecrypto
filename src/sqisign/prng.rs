//! Domain-separated SHAKE-256 streams (reference `common/generic/prng.c`).
//!
//! Every randomised step of key generation and signing draws from a stream
//! `SHAKE256(seed ‖ d)` derived from one 48-byte root seed (the single
//! `randombytes(48)` call of `prng_seed()`) and a 3-byte domain separator.

#![allow(dead_code)]

use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::zeroize::Zeroize;

/// Size of the root seed every domain stream is derived from.
pub(crate) const PRNG_SEED_BYTES: usize = 48;

pub(crate) const DS_DEFAULT_DOMAIN: &[u8; 3] = b"def";
pub(crate) const DS_RESPONSE_DOMAIN: &[u8; 3] = b"res";
pub(crate) const DS_COMMITMENT_DOMAIN: &[u8; 3] = b"com";
pub(crate) const DS_KEYGEN_DOMAIN: &[u8; 3] = b"key";

/// One SHAKE-256 stream; consecutive reads concatenate.
pub(crate) struct PrngDomain {
    reader: <Shake256 as ExtendableOutput>::Reader,
}

impl PrngDomain {
    /// `prng_domain_seed`: `SHAKE256(seed ‖ domain)`.
    pub(crate) fn new(seed: &[u8; PRNG_SEED_BYTES], domain: &[u8; 3]) -> Self {
        let mut x = Shake256::new();
        x.update(seed);
        x.update(domain);
        PrngDomain {
            reader: x.finalize_xof(),
        }
    }

    /// `prng_random_bytes`.
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }
}

/// The per-operation root: the retained seed plus the default stream.
pub(crate) struct Prng {
    seed: [u8; PRNG_SEED_BYTES],
    /// `PRNG_default_domain`.
    pub(crate) default: PrngDomain,
}

impl Prng {
    /// `prng_seed()` with the 48 bytes of `randombytes` already drawn.
    pub(crate) fn new(seed: &[u8; PRNG_SEED_BYTES]) -> Self {
        Prng {
            seed: *seed,
            default: PrngDomain::new(seed, DS_DEFAULT_DOMAIN),
        }
    }

    /// `prng_domain_seed` for a named domain.
    pub(crate) fn domain(&self, d: &[u8; 3]) -> PrngDomain {
        PrngDomain::new(&self.seed, d)
    }
}

impl Drop for Prng {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}
