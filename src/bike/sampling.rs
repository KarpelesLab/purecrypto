//! Constant-weight word sampling (BIKE v5.2 §2.4, Algorithm 2 "FY-CWW";
//! its fixed-time form is v5.1's Algorithm 3 "WSHAKE256-PRF").
//!
//! A Fisher–Yates variant over a SHAKE256 stream: for `i = wt − 1` down to
//! `0`, `pos ← i + randint(len − i)`, and `pos` is replaced by `i` if it
//! was already chosen. `randint` is either
//!
//! - *uniform* (v5.2 key generation): 32-bit rejection sampling. Its running
//!   time varies, which the specification accepts because the seed is
//!   fresh randomness unrelated to anything else; the reduction itself is
//!   still computed without a division instruction; or
//! - *fixed-time* (the error pattern of `H`, and v5.1 key generation):
//!   `⌊n·x / 2^32⌋`, no rejection.
//!
//! The membership test scans the whole list built so far with constant-time
//! comparisons, and the list is turned into a bit vector without indexing
//! memory by a secret position.

use super::gf2x::Poly;
use super::{MAX_QW, MAX_T, Params};
use crate::hash::{ExtendableOutput, Shake256, XofReader};

/// `0xFFFF_FFFF` when `a == b`, else `0`, without branching.
#[inline(always)]
fn eq_mask(a: u32, b: u32) -> u32 {
    let x = a ^ b;
    // x == 0 ⇔ (x | −x) has its top bit clear.
    (((x | x.wrapping_neg()) >> 31) ^ 1).wrapping_neg()
}

/// A SHAKE256 bit stream; `randbits(32)` is the next four output bytes read
/// as a little-endian integer, as in the reference implementation.
pub(crate) struct Prng(<Shake256 as ExtendableOutput>::Reader);

impl Prng {
    /// `prng_init(seed)`: SHAKE256 absorbing the concatenation of `parts`.
    pub(crate) fn new(parts: &[&[u8]]) -> Self {
        let mut h = Shake256::new();
        for part in parts {
            h.update(part);
        }
        Prng(h.finalize_xof())
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.read(&mut b);
        u32::from_le_bytes(b)
    }
}

/// `randint-uniform(n)`: rejection-sampled uniform value in `[0, n)`.
fn randint_uniform(prng: &mut Prng, n: u32) -> u32 {
    // ⌊2^64 / n⌋ for a division-free (and so data-independent) x mod n.
    let m = (u64::MAX / n as u64) as u128;
    loop {
        let x = prng.next_u32();
        // q ∈ {⌊x/n⌋ − 1, ⌊x/n⌋}; one conditional subtraction fixes y.
        let q = ((x as u128 * m) >> 64) as u32;
        let mut y = x - q * n;
        let ge = ((y.wrapping_sub(n) >> 31) ^ 1).wrapping_neg();
        y = y.wrapping_sub(n & ge);
        // Accept iff x − y ≤ 2^32 − n. The verdict is public by design:
        // the specification allows this rejection loop at key generation.
        let accept = (x - y) <= n.wrapping_neg();
        if crate::ct::declassify_value(accept) {
            return y;
        }
    }
}

/// `randint-fixed-time(n)`: `⌊n·x / 2^32⌋`.
#[inline]
fn randint_fixed(prng: &mut Prng, n: u32) -> u32 {
    let x = prng.next_u32();
    ((n as u64 * x as u64) >> 32) as u32
}

/// FY-CWW: `wt` distinct positions in `[0, len)`, written to `out[..wt]`.
pub(crate) fn fy_cww(prng: &mut Prng, len: u32, wt: usize, uniform: bool, out: &mut [u32]) {
    debug_assert!(wt <= out.len() && wt as u32 <= len);
    for (filled, i) in (0..wt as u32).rev().enumerate() {
        let n = len - i;
        let r = if uniform {
            randint_uniform(prng, n)
        } else {
            randint_fixed(prng, n)
        };
        let pos = i + r;
        // Constant-time membership test over every position chosen so far.
        let mut found = 0u32;
        for &q in &out[..filled] {
            found |= eq_mask(q, pos);
        }
        let found = core::hint::black_box(found);
        out[filled] = (i & found) | (pos & !found);
    }
}

/// Writes the indicator vector of `pos` (positions below `p.r`) into `out`.
pub(crate) fn positions_to_poly(p: &Params, pos: &[u32]) -> Poly {
    let mut out = [0u64; MAX_QW];
    for &q in pos {
        let word = q >> 6;
        let bit = 1u64 << (q & 63);
        for (w, o) in out[..p.qw].iter_mut().enumerate() {
            let m = eq_mask(word, w as u32) as u64;
            *o |= (m | (m << 32)) & bit;
        }
    }
    out
}

/// The error pattern `H(m, μ) = (e0, e1)`: FY-CWW over `n = 2r` positions
/// with weight `t` and the fixed-time `randint`, seeded by `m ‖ μ` (`μ`
/// empty under v5.1, whose `H` takes `m` alone); a
/// position `j < r` is bit `j` of `e0`, a position `j ≥ r` bit `j − r` of
/// `e1`.
pub(crate) fn function_h(p: &Params, m: &[u8; 32], mu: &[u8]) -> (Poly, Poly) {
    let mut prng = Prng::new(&[m, mu]);
    let mut list = [0u32; MAX_T];
    fy_cww(&mut prng, 2 * p.r as u32, p.t, false, &mut list);
    let r = p.r as u32;
    let mut e0 = [0u64; MAX_QW];
    let mut e1 = [0u64; MAX_QW];
    for &q in &list[..p.t] {
        // in1 = all-ones when q ≥ r.
        let in1 = ((q.wrapping_sub(r) >> 31) ^ 1).wrapping_neg();
        let local = q.wrapping_sub(r & in1);
        let word = local >> 6;
        let bit = 1u64 << (local & 63);
        let m1 = (in1 as u64) | ((in1 as u64) << 32);
        for w in 0..p.qw {
            let m = eq_mask(word, w as u32) as u64;
            let sel = (m | (m << 32)) & bit;
            e0[w] |= sel & !m1;
            e1[w] |= sel & m1;
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut list);
    (e0, e1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_mask_works() {
        assert_eq!(eq_mask(5, 5), u32::MAX);
        assert_eq!(eq_mask(5, 6), 0);
        assert_eq!(eq_mask(0, 0x8000_0000), 0);
        assert_eq!(eq_mask(0, 0), u32::MAX);
    }

    #[test]
    fn uniform_reduction_matches_modulo() {
        // Exercise the division-free x mod n against `%` on raw words.
        for n in [1u32, 2, 3, 71, 12323, 40973, 81946] {
            let m = (u64::MAX / n as u64) as u128;
            for x in [0u32, 1, n - 1, n, n.wrapping_add(1), 12345678, u32::MAX] {
                let q = ((x as u128 * m) >> 64) as u32;
                let mut y = x - q * n;
                let ge = ((y.wrapping_sub(n) >> 31) ^ 1).wrapping_neg();
                y = y.wrapping_sub(n & ge);
                assert_eq!(y, x % n, "x={x} n={n}");
            }
        }
    }

    #[test]
    fn fy_cww_gives_distinct_positions() {
        let mut prng = Prng::new(&[b"bike sampler"]);
        let mut out = [0u32; MAX_T];
        fy_cww(&mut prng, 300, 264, false, &mut out);
        let mut seen = [false; 300];
        for &q in &out[..264] {
            assert!(q < 300 && !seen[q as usize]);
            seen[q as usize] = true;
        }
    }
}
