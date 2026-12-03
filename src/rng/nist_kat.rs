//! The AES-256 CTR_DRBG behind NIST's `PQCgenKAT` harness (`rng.c`'s
//! `randombytes_init` / `randombytes`), so post-quantum KATs can be
//! reproduced byte-for-byte from the `count`/`seed` lines of the official
//! `.rsp` files.
//!
//! Test-only: it is a deterministic generator with no prediction
//! resistance and must never back real key generation.

use super::{CryptoRng, RngCore};
use crate::cipher::{Aes256, BlockCipher};

/// NIST PQC KAT deterministic generator (AES-256 CTR_DRBG, no derivation
/// function, no reseeding), as in the reference `rng.c`.
pub(crate) struct NistKatDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistKatDrbg {
    /// `randombytes_init(entropy_input, NULL, 256)`.
    pub(crate) fn new(entropy_input: &[u8; 48]) -> Self {
        let mut d = NistKatDrbg {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(entropy_input));
        d
    }

    fn increment_v(&mut self) {
        for b in self.v.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let aes = Aes256::new(&self.key);
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_exact_mut(16) {
            self.increment_v();
            let mut block = self.v;
            aes.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
        }
        if let Some(p) = provided {
            for (t, x) in temp.iter_mut().zip(p.iter()) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }
}

impl RngCore for NistKatDrbg {
    /// `randombytes(x, xlen)`: one call = one generate + update, so callers
    /// must request bytes in exactly the same call pattern as the reference
    /// implementation to reproduce its outputs.
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let aes = Aes256::new(&self.key);
        for chunk in dest.chunks_mut(16) {
            self.increment_v();
            let mut block = self.v;
            aes.encrypt_block(&mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
    }
}

impl CryptoRng for NistKatDrbg {}

#[cfg(test)]
mod tests {
    use super::*;

    /// `PQCgenKAT_sign.c` / `PQCgenKAT_kem.c`: entropy 0..47, then the
    /// first `seed` line of every round-3+ `.rsp` file.
    #[test]
    fn matches_pqcgenkat_seed_stream() {
        let mut entropy = [0u8; 48];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut drbg = NistKatDrbg::new(&entropy);
        let mut seed0 = [0u8; 48];
        drbg.fill_bytes(&mut seed0);
        let expected: [u8; 48] = [
            0x06, 0x15, 0x50, 0x23, 0x4D, 0x15, 0x8C, 0x5E, 0xC9, 0x55, 0x95, 0xFE, 0x04, 0xEF,
            0x7A, 0x25, 0x76, 0x7F, 0x2E, 0x24, 0xCC, 0x2B, 0xC4, 0x79, 0xD0, 0x9D, 0x86, 0xDC,
            0x9A, 0xBC, 0xFD, 0xE7, 0x05, 0x6A, 0x8C, 0x26, 0x6F, 0x9E, 0xF9, 0x7E, 0xD0, 0x85,
            0x41, 0xDB, 0xD2, 0xE1, 0xFF, 0xA1,
        ];
        assert_eq!(seed0, expected);
        let mut seed1 = [0u8; 48];
        drbg.fill_bytes(&mut seed1);
        assert_eq!(
            &seed1[..4],
            &[0xD8, 0x1C, 0x4D, 0x8D],
            "second seed line of the .rsp files"
        );
    }
}
