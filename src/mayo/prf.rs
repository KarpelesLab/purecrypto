//! The specification's `AES-128-CTR(seed, iv, l)` (§2.1.3), with random
//! access.
//!
//! Block `j` of the stream is `AES-128(seed, iv ⊕ j)`, `j` as a 16-byte
//! big-endian integer. Because any block can be computed on its own, the
//! expanded public map (`P⁽¹⁾`, `P⁽²⁾`, up to 720 KB for MAYO_5) and `Λ` are
//! never materialised: each pass regenerates exactly the rows it consumes,
//! which is what keeps the whole scheme allocation-free with small stack
//! frames. Key, IV and output are all public, so nothing here needs to be
//! constant time.

use crate::cipher::{Aes128, BlockCipher};

/// Blocks generated per `encrypt_blocks` batch.
const BATCH: usize = 32;

pub(super) struct AesPrf {
    aes: Aes128,
    iv: [u8; 16],
}

impl AesPrf {
    pub(super) fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        AesPrf {
            aes: Aes128::new(key),
            iv: *iv,
        }
    }

    /// Writes keystream bytes `off .. off + out.len()` into `out`.
    pub(super) fn read(&self, off: usize, out: &mut [u8]) {
        let mut buf = [0u8; 16 * BATCH];
        let mut block = (off / 16) as u128;
        let mut skip = off % 16;
        let mut pos = 0;
        while pos < out.len() {
            let blocks = (skip + out.len() - pos).div_ceil(16).min(BATCH);
            for (b, chunk) in buf[..16 * blocks].chunks_exact_mut(16).enumerate() {
                let ctr = (block + b as u128).to_be_bytes();
                for ((c, &i), &k) in chunk.iter_mut().zip(&self.iv).zip(&ctr) {
                    *c = i ^ k;
                }
            }
            self.aes.encrypt_blocks(&mut buf[..16 * blocks]);
            let take = (16 * blocks - skip).min(out.len() - pos);
            out[pos..pos + take].copy_from_slice(&buf[skip..skip + take]);
            pos += take;
            skip = 0;
            block += blocks as u128;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random access agrees with one sequential read, at every alignment.
    #[test]
    fn random_access_matches_stream() {
        let prf = AesPrf::new(&[7u8; 16], &[0xa5; 16]);
        let mut all = [0u8; 2000];
        prf.read(0, &mut all);
        for off in [0usize, 1, 15, 16, 17, 511, 512, 513, 1000] {
            for len in [0usize, 1, 16, 33, 600, 1000] {
                let mut part = [0u8; 1000];
                prf.read(off, &mut part[..len]);
                assert_eq!(&part[..len], &all[off..off + len]);
            }
        }
    }

    /// Zero IV: the plain big-endian counter mode of `cipher::Ctr`.
    #[test]
    fn zero_iv_is_standard_ctr() {
        let key = [0x2bu8; 16];
        let prf = AesPrf::new(&key, &[0; 16]);
        let mut a = [0u8; 300];
        prf.read(0, &mut a);
        let mut b = [0u8; 300];
        crate::cipher::Ctr::new(Aes128::new(&key), &[0; 16]).apply_keystream(&mut b);
        assert_eq!(a, b);
    }
}
