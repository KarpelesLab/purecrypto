//! The regular syndrome decoding instance (spec §3.2.5): the parity-check
//! matrix `H = [I | H']` expanded from `seed_pk`, the secret regular-weight
//! error `x` (one nonzero position per block of `n/w`) sampled from
//! `seed_sk`, its MUX-tree (unary mixed-radix) encoding, and the batched
//! products `γᵀ H` / `γᵀ y` the PIOP consumes.
//!
//! Key generation is constant time: the solution positions are reduced
//! with a multiply-based division, the syndrome is accumulated by scanning
//! every column of each block under an equality mask, and the encoding
//! sets bits under masks. The sampler's rejection decision is declassified
//! — it only reveals that a discarded 32-bit draw was out of range.

use alloc::vec::Vec;

use super::field::Gf;
use super::params::Params;
use super::prg::Stream;

/// Bytes of one `H'` row as read from the matrix PRG (block-aligned).
fn row_stride(p: &Params, block: usize) -> usize {
    p.codim.div_ceil(8 * block) * block
}

/// `(x / d, x % d)` for a public `d`, without a hardware division.
#[inline]
pub(crate) fn ct_divmod(x: u32, d: u32) -> (u32, u32) {
    let m = u64::MAX / d as u64;
    let mut q = ((x as u128 * m as u128) >> 64) as u64;
    let mut r = x as u64 - q * d as u64;
    // One correction step: the estimate is at most one too small.
    let t = r.wrapping_sub(d as u64);
    let mask = core::hint::black_box((t >> 63).wrapping_sub(1));
    r ^= (r ^ t) & mask;
    q += mask & 1;
    (q as u32, r as u32)
}

/// All-ones if `a == b`, else zero.
#[inline(always)]
fn eq_mask(a: u32, b: u32) -> u64 {
    let d = (a ^ b) as u64;
    core::hint::black_box(((d | d.wrapping_neg()) >> 63).wrapping_sub(1))
}

/// Key generation core: from `seed_sk` and `seed_pk`, writes the encoded
/// witness to `wit` and the syndrome `y = H x` to `y`.
pub(crate) fn keygen(p: &Params, seed_sk: &[u8], seed_pk: &[u8], wit: &mut [u8], y: &mut [u8]) {
    let lb = p.lb();
    let npw = p.npw as u32;
    debug_assert_eq!(p.n, p.w * p.npw);
    let max_unbiased = u32::MAX - (u32::MAX % npw);
    let mut sol = [0u32; 104];
    {
        let mut prg = Stream::new(lb, seed_sk);
        for s in sol[..p.w].iter_mut() {
            loop {
                let mut c = [0u8; 4];
                prg.read(&mut c);
                let cand = u32::from_le_bytes(c);
                c.fill(0);
                if crate::ct::declassify_value(cand < max_unbiased) {
                    *s = ct_divmod(cand, npw).1;
                    break;
                }
            }
        }
    }

    // y = H x: scan every position of every block under an equality mask.
    let cb = p.codim_bytes();
    y[..cb].fill(0);
    let mut hprg = Stream::new(lb, seed_pk);
    let stride = row_stride(p, hprg.block());
    let mut row = [0u8; 128];
    for (b, &s) in sol[..p.w].iter().enumerate() {
        for j in 0..p.npw {
            let pos = b * p.npw + j;
            let m = eq_mask(j as u32, s);
            if pos < p.codim {
                y[pos / 8] ^= ((m & 1) as u8) << (pos % 8);
            } else {
                hprg.read(&mut row[..stride]);
                for (yi, ri) in y[..cb].iter_mut().zip(row.iter()) {
                    *yi ^= ri & (m as u8);
                }
            }
        }
    }

    // Encoding: each position as mixed-radix digits, digit `t > 0` of a
    // level of arity `a` setting bit `t − 1` of that level's `a − 1` bits.
    wit[..p.wit_bytes()].fill(0);
    let mut bit = 0;
    for &s in &sol[..p.w] {
        let mut rem = s;
        for &a in &p.arities {
            let (q, digit) = ct_divmod(rem, a as u32);
            rem = q;
            for t in 1..a {
                let m = eq_mask(digit, t as u32) as u8 & 1;
                let pos = bit + t - 1;
                wit[pos / 8] |= m << (pos % 8);
            }
            bit += a - 1;
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut sol);
}

/// Streams `γᵀ Φ(h_j)` for the columns `h_j` of `H`, one RSD block at a
/// time, from the batching challenge `γ` (`codim_limbs` field elements).
pub(crate) struct ChallH<'a, const N: usize> {
    p: &'a Params,
    chall: &'a [Gf<N>],
    prg: Stream,
    stride: usize,
    /// Next column index.
    col: usize,
}

impl<'a, const N: usize> ChallH<'a, N> {
    pub(crate) fn new(p: &'a Params, chall: &'a [Gf<N>], seed_pk: &[u8]) -> Self {
        let prg = Stream::new(p.lb(), seed_pk);
        let stride = row_stride(p, prg.block());
        ChallH {
            p,
            chall,
            prg,
            stride,
            col: 0,
        }
    }

    /// Writes the next `out.len()` column values.
    pub(crate) fn next_block(&mut self, out: &mut [Gf<N>]) {
        let p = self.p;
        let lb = p.lb();
        let mut row = [0u8; 128];
        let mut limbs = [Gf::<N>::zero(); 8];
        for o in out.iter_mut() {
            let c = self.col;
            self.col += 1;
            if c < p.codim {
                // Identity block: γ_limb · x^(c mod λ).
                *o = self.chall[c / p.lambda].mul(&Gf::monomial(c % p.lambda));
            } else {
                self.prg.read(&mut row[..self.stride]);
                row[p.codim_bytes()..].fill(0);
                for (j, l) in limbs[..p.codim_limbs].iter_mut().enumerate() {
                    *l = Gf::load(&row[j * lb..]);
                }
                *o = Gf::dot(&limbs[..p.codim_limbs], self.chall);
            }
        }
    }
}

/// `γᵀ Φ(y)`.
pub(crate) fn chall_y<const N: usize>(p: &Params, chall: &[Gf<N>], y: &[u8]) -> Gf<N> {
    let lb = p.lb();
    let mut buf = [0u8; 128];
    buf[..p.codim_bytes()].copy_from_slice(&y[..p.codim_bytes()]);
    let limbs: Vec<Gf<N>> = (0..p.codim_limbs)
        .map(|j| Gf::load(&buf[j * lb..]))
        .collect();
    Gf::dot(&limbs, chall)
}
