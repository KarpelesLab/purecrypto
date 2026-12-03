//! The public-key expander (`snova_pk_expand`), with random access.
//!
//! The SHAKE sets expand `seed_pk` with SHAKE128 in counter mode: block `b`
//! of the stream is the first 168 bytes (one rate) of
//! `SHAKE128(seed_pk ‖ LE64(b))`. The AES sets use AES-128-CTR keyed with
//! `seed_pk`, zero IV, big-endian block counter. Both are random access, so
//! the expanded public map (`P₁₁`, `P₁₂`, `P₂₁`, up to 144 KB of nibbles for
//! SNOVA_V) is never stored: every pass regenerates the rows it consumes.
//! Seed and output are public, so nothing here needs to be constant time.

use crate::cipher::{Aes128, BlockCipher};
use crate::hash::{ExtendableOutput, Shake128, XofReader};

/// SHAKE128 rate.
const RATE: usize = 168;
/// AES blocks generated per batch.
const AES_BATCH: usize = 16;
/// Cache size: one SHAKE block or one AES batch.
const BUF: usize = if RATE > 16 * AES_BATCH {
    RATE
} else {
    16 * AES_BATCH
};

// One expander lives per operation, on the stack: boxing the larger
// variant would need an allocator.
#[allow(clippy::large_enum_variant)]
enum Kind {
    Shake(Shake128),
    Aes(Aes128),
}

pub(super) struct Expander {
    kind: Kind,
    /// Index of the cached block (`usize::MAX` when none).
    cached: usize,
    /// The cached stream block (`RATE` bytes for SHAKE, `16·AES_BATCH` for
    /// AES).
    buf: [u8; BUF],
}

impl Expander {
    pub(super) fn new(seed_pk: &[u8; 16], aes: bool) -> Self {
        let kind = if aes {
            Kind::Aes(Aes128::new(seed_pk))
        } else {
            let mut s = Shake128::new();
            s.update(seed_pk);
            Kind::Shake(s)
        };
        Expander {
            kind,
            cached: usize::MAX,
            buf: [0; BUF],
        }
    }

    fn block_len(&self) -> usize {
        match self.kind {
            Kind::Shake(_) => RATE,
            Kind::Aes(_) => 16 * AES_BATCH,
        }
    }

    fn load(&mut self, block: usize) {
        if self.cached == block {
            return;
        }
        match &self.kind {
            Kind::Shake(base) => {
                let mut s = base.clone();
                s.update(&(block as u64).to_le_bytes());
                s.finalize_xof().read(&mut self.buf[..RATE]);
            }
            Kind::Aes(aes) => {
                let first = (block * AES_BATCH) as u128;
                for (b, chunk) in self.buf.chunks_exact_mut(16).enumerate() {
                    chunk.copy_from_slice(&(first + b as u128).to_be_bytes());
                }
                aes.encrypt_blocks(&mut self.buf);
            }
        }
        self.cached = block;
    }

    /// Writes stream bytes `off .. off + out.len()` into `out`.
    fn read(&mut self, off: usize, out: &mut [u8]) {
        let bl = self.block_len();
        let mut pos = 0;
        while pos < out.len() {
            let at = off + pos;
            self.load(at / bl);
            let skip = at % bl;
            let take = (bl - skip).min(out.len() - pos);
            out[pos..pos + take].copy_from_slice(&self.buf[skip..skip + take]);
            pos += take;
        }
    }

    /// Writes field elements `gf_off .. gf_off + out.len()` of the expanded
    /// stream (two per byte, low nibble first) into `out`, one per byte.
    pub(super) fn read_gf(&mut self, gf_off: usize, out: &mut [u8]) {
        let mut tmp = [0u8; 128];
        let mut done = 0;
        if gf_off % 2 == 1 && !out.is_empty() {
            self.read(gf_off / 2, &mut tmp[..1]);
            out[0] = tmp[0] >> 4;
            done = 1;
        }
        // Now at an even element: whole bytes, then a possible half byte.
        while done < out.len() {
            let left = out.len() - done;
            let nb = left.div_ceil(2).min(tmp.len());
            self.read((gf_off + done) / 2, &mut tmp[..nb]);
            for (pair, &b) in out[done..].chunks_mut(2).zip(&tmp[..nb]) {
                pair[0] = b & 0xf;
                if let Some(hi) = pair.get_mut(1) {
                    *hi = b >> 4;
                }
            }
            done += (2 * nb).min(left);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random access agrees with one sequential read at every alignment, for
    /// both expanders; the SHAKE one is the reference's CTR-XOF.
    #[test]
    fn random_access_matches_stream() {
        for aes in [false, true] {
            let mut e = Expander::new(&[9u8; 16], aes);
            let mut all = [0u8; 1200];
            e.read_gf(0, &mut all);
            for off in [0usize, 1, 2, 3, 255, 256, 257, 335, 336, 337, 600] {
                for len in [0usize, 1, 2, 7, 300, 599] {
                    let mut part = [0u8; 600];
                    e.read_gf(off, &mut part[..len]);
                    assert_eq!(&part[..len], &all[off..off + len], "aes={aes} {off}+{len}");
                }
            }
        }
        // SHAKE block 1 is SHAKE128(seed ‖ 01 00…00).
        let mut e = Expander::new(&[9u8; 16], false);
        let mut got = [0u8; RATE];
        e.read(RATE, &mut got);
        let mut s = Shake128::new();
        s.update(&[9u8; 16]);
        s.update(&[1, 0, 0, 0, 0, 0, 0, 0]);
        let mut want = [0u8; RATE];
        s.finalize_xof().read(&mut want);
        assert_eq!(got, want);
    }
}
