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

/// Stream bytes kept ahead of the true position once a read of secret length
/// has happened (see [`PrngDomain::fill_secret_len`]).
const WIN: usize = 4096;
/// Granularity of the window regeneration (a power of two).
const CHUNK: usize = 256;
const CHUNK_BITS: u32 = CHUNK.trailing_zeros();
/// Output chunks per window.
const NOUT: usize = WIN / CHUNK;
/// Longest read served from the window in one piece.
pub(crate) const MAX_SECRET_READ: usize = WIN / 2;

/// All-ones byte iff bit `b` of `x` is set (`black_box` keeps LLVM from
/// turning the mask into a branch).
#[inline]
fn bit_mask8(x: usize, b: u32) -> u8 {
    core::hint::black_box((((x >> b) & 1) as u8).wrapping_neg())
}

/// One SHAKE-256 stream; consecutive reads concatenate.
///
/// The reference draws some byte strings whose *length* depends on secret
/// values (the bit length of a secret bound, see `Ibz::rand_interval`), so
/// after such a draw the position in the stream is secret. To produce the
/// same bytes without branching on, or indexing memory with, that position,
/// a domain switches on its first secret-length read to a windowed mode:
///
/// * `reader` stays at a public position `q` (after skipping `pending`
///   bytes), the smallest position the secret draws can have reached;
/// * the true position is `q + off`, with `off` secret and bounded by the
///   public `spread` (the sum of the length ranges of the secret draws);
/// * `win[..lo]` holds the stream bytes at the true position (`lo` public).
///
/// A public read takes bytes from the front of the window; a secret-length
/// read takes the longest possible draw and then shifts the window by the
/// secret length with masked log-steps. When the window runs low it is
/// regenerated from a copy of `reader`: every chunk of the possible range
/// `[q, q + spread + WIN)` is squeezed and folded in with masks, so the cost
/// grows with `spread` but never depends on `off`.
pub(crate) struct PrngDomain {
    reader: <Shake256 as ExtendableOutput>::Reader,
    windowed: bool,
    pending: usize,
    off: usize,
    spread: usize,
    lo: usize,
    win: [u8; WIN],
}

impl PrngDomain {
    /// `prng_domain_seed`: `SHAKE256(seed ‖ domain)`.
    pub(crate) fn new(seed: &[u8; PRNG_SEED_BYTES], domain: &[u8; 3]) -> Self {
        let mut x = Shake256::new();
        x.update(seed);
        x.update(domain);
        PrngDomain {
            reader: x.finalize_xof(),
            windowed: false,
            pending: 0,
            off: 0,
            spread: 0,
            lo: 0,
            win: [0u8; WIN],
        }
    }

    /// `prng_random_bytes`.
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        if !self.windowed {
            self.reader.read(out);
            return;
        }
        for part in out.chunks_mut(MAX_SECRET_READ) {
            let k = part.len();
            if self.lo < k {
                self.refill();
            }
            part.copy_from_slice(&self.win[..k]);
            self.consume(k);
        }
    }

    /// `prng_random_bytes` for a secret length `len`, known to lie in
    /// `[min_len, out.len()]` (both public, `out.len() <=
    /// MAX_SECRET_READ`): fills `out` with the next `out.len()` stream
    /// bytes (the caller masks off everything past `len`) and advances the
    /// stream by `len` only, exactly as a `fill` of `len` bytes would, in
    /// constant time in `len`.
    pub(crate) fn fill_secret_len(&mut self, out: &mut [u8], len: usize, min_len: usize) {
        let max_len = out.len();
        debug_assert!(min_len <= max_len && max_len <= MAX_SECRET_READ);
        if min_len == max_len {
            self.fill(out);
            return;
        }
        self.windowed = true;
        if self.lo < max_len {
            self.refill();
        }
        out.copy_from_slice(&self.win[..max_len]);
        self.consume(min_len);
        let range = max_len - min_len;
        let d = len.wrapping_sub(min_len);
        // Shift the valid prefix of the window left by the secret `d`.
        let lo = self.lo;
        let mut src = [0u8; WIN];
        let mut b = 0;
        while (1usize << b) <= range {
            let step = 1usize << b;
            let m = bit_mask8(d, b);
            src[..lo].copy_from_slice(&self.win[..lo]);
            for i in 0..lo {
                let next = if i + step < lo { src[i + step] } else { 0 };
                self.win[i] = src[i] ^ (m & (src[i] ^ next));
            }
            b += 1;
        }
        src[..lo].zeroize();
        self.lo = lo - range;
        self.off += d;
        self.spread += range;
    }

    /// Drops `k <= lo` bytes from the front of the window.
    fn consume(&mut self, k: usize) {
        self.win.copy_within(k..self.lo, 0);
        self.lo -= k;
        self.pending += k;
    }

    /// Rebuilds the window: `win = stream[q + off .. q + off + WIN]`.
    fn refill(&mut self) {
        let mut sink = [0u8; CHUNK];
        while self.pending > 0 {
            let k = self.pending.min(CHUNK);
            self.reader.read(&mut sink[..k]);
            self.pending -= k;
        }
        let mut ahead = self.reader.clone();
        let q = self.off >> CHUNK_BITS;
        let r = self.off & (CHUNK - 1);
        let mut win = [0u8; WIN];
        // `pair` = chunks b−1 and b of the stream from `q`; `comb` its
        // bytes `[r, r + CHUNK)`, i.e. output chunk `b − 1 − q`.
        let mut pair = [0u8; 2 * CHUNK];
        let mut comb = [0u8; 2 * CHUNK];
        let mut src = [0u8; 2 * CHUNK];
        ahead.read(&mut pair[CHUNK..]);
        for blk in 1..=(self.spread >> CHUNK_BITS) + NOUT {
            pair.copy_within(CHUNK.., 0);
            ahead.read(&mut pair[CHUNK..]);
            comb.copy_from_slice(&pair);
            for b in 0..CHUNK_BITS {
                let step = 1usize << b;
                let m = bit_mask8(r, b);
                src = comb;
                for i in 0..2 * CHUNK - step {
                    comb[i] = src[i] ^ (m & (src[i] ^ src[i + step]));
                }
            }
            for c in 0..NOUT {
                let diff = ((blk - 1) ^ (q + c)) as u64;
                let hit = core::hint::black_box(
                    ((((diff | diff.wrapping_neg()) >> 63) as u8) ^ 1).wrapping_neg(),
                );
                for (w, &x) in win[c * CHUNK..(c + 1) * CHUNK].iter_mut().zip(&comb) {
                    *w |= x & hit;
                }
            }
        }
        self.win = win;
        self.lo = WIN;
        win.zeroize();
        pair.zeroize();
        comb.zeroize();
        src.zeroize();
        sink.zeroize();
    }
}

impl Drop for PrngDomain {
    fn drop(&mut self) {
        self.win.zeroize();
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Secret-length reads interleaved with public reads give the same bytes
    /// and the same continuation as plain reads of the actual lengths.
    #[test]
    fn secret_length_reads_match_plain_reads() {
        let seed = [7u8; PRNG_SEED_BYTES];
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as usize
        };
        for round in 0..40 {
            let mut plain = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
            let mut ct = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
            for _ in 0..200 + 10 * round {
                if next() % 3 == 0 {
                    let k = next() % 700;
                    let mut a = [0u8; 700];
                    let mut b = [0u8; 700];
                    plain.fill(&mut a[..k]);
                    ct.fill(&mut b[..k]);
                    assert_eq!(a[..k], b[..k]);
                } else {
                    let max = 1 + next() % 300;
                    let min = next() % (max + 1);
                    let len = min + next() % (max - min + 1);
                    let mut a = [0u8; 300];
                    let mut b = [0u8; 300];
                    plain.fill(&mut a[..len]);
                    ct.fill_secret_len(&mut b[..max], len, min);
                    assert_eq!(a[..len], b[..len]);
                }
            }
            let mut a = [0u8; 5000];
            let mut b = [0u8; 5000];
            plain.fill(&mut a);
            ct.fill(&mut b);
            assert_eq!(a, b);
        }
    }
}
