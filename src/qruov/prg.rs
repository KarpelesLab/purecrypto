//! The public-seed expansion `PRG_pk(seed_pk, index)` (specification §3)
//! and the SHAKE256 derivations of the scheme.
//!
//! `PRG_pk` comes in the two flavours of the official KAT set: AES-128-CTR
//! keyed with `seed_pk`, IV `0^48 ‖ index (16-bit big-endian) ‖ 0^64`, or
//! `SHAKE128(seed_pk ‖ index)`. Index `2·i` yields equation `i`'s `P1`
//! coefficients, `2·i + 1` its `P2`. Everything here is public.

use crate::cipher::{Aes128, BlockCipher};
use crate::hash::{ExtendableOutput, Shake128, Shake256, XofReader};

/// `PRG_pk` for one public seed.
pub(super) enum Prg {
    Aes(Aes128),
    Shake([u8; 16]),
}

/// AES blocks generated per batch.
const BATCH: usize = 32;

impl Prg {
    pub(super) fn new(aes: bool, seed_pk: &[u8; 16]) -> Prg {
        if aes {
            Prg::Aes(Aes128::new(seed_pk))
        } else {
            Prg::Shake(*seed_pk)
        }
    }

    /// Fills `out` with the stream for `index`.
    pub(super) fn fill(&self, index: u16, out: &mut [u8]) {
        match self {
            Prg::Aes(aes) => {
                let mut buf = [0u8; 16 * BATCH];
                let mut ctr = 0u64;
                for chunk in out.chunks_mut(16 * BATCH) {
                    let blocks = chunk.len().div_ceil(16);
                    for b in buf[..16 * blocks].chunks_exact_mut(16) {
                        b[..6].fill(0);
                        b[6..8].copy_from_slice(&index.to_be_bytes());
                        b[8..].copy_from_slice(&ctr.to_be_bytes());
                        ctr += 1;
                    }
                    aes.encrypt_blocks(&mut buf[..16 * blocks]);
                    chunk.copy_from_slice(&buf[..chunk.len()]);
                }
            }
            Prg::Shake(seed) => {
                let mut h = Shake128::new();
                h.update(seed);
                h.update(&index.to_be_bytes());
                h.finalize_xof().read(out);
            }
        }
    }
}

/// `SHAKE256(parts…)` squeezed into `out`.
pub(super) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof().read(out);
}
