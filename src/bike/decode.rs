//! The BIKE-Flip decoder (BIKE v5.2 §2.3, Algorithm 1), in constant time.
//!
//! Each of the `NbIter = 7` iterations computes, for every one of the
//! `n = 2r` positions `j`, the counter `ctr(H, s, j)` — the number of
//! unsatisfied parity checks the position takes part in — and flips the
//! positions whose counter reaches the threshold. Following the
//! constant-time techniques of the BIKE additional implementation (Drucker,
//! Gueron, Kostic; Chou's QcBits):
//!
//! - all `r` counters of one block are computed at once by adding the
//!   syndrome rotated by each of the `d` secret-key positions into a
//!   bit-sliced counter array;
//! - each rotation is a barrel shift whose stages are selected with masks,
//!   so the memory access pattern does not depend on the (secret) amount;
//! - the comparison with the threshold is a bit-sliced subtraction;
//! - the threshold `max(f_t(S), T_i(S0))` is evaluated exactly in integer
//!   fixed point (the specification's coefficients are IEEE doubles, which
//!   become exact integers once scaled by `2^64`), with masks instead of
//!   branches;
//! - the residual syndrome `s + e·Hᵀ` is recomputed by dense ring
//!   multiplications after every iteration.
//!
//! The iteration count is fixed. A decoding failure (non-zero residual
//! syndrome after the last iteration) yields `(0, 0)`, the specification's
//! convention for `⊥`.

use super::gf2x::{self, Poly};
use super::{MAX_QW, MAX_SLICES, Params};

/// `NbIter`, the same for all three parameter sets.
pub(crate) const NB_ITER: usize = 7;

/// Words of a syndrome stored three times in a row (see [`dup`]).
const EXT_QW: usize = 3 * MAX_QW + 2;

/// `2^64`, the fixed-point unit of the threshold computation.
const UNIT: u128 = 1 << 64;

/// Hamming weight of a ring element.
fn weight(p: &Params, a: &Poly) -> u32 {
    a[..p.qw].iter().map(|w| w.count_ones()).sum()
}

/// ORs the first `p.qw` words of `src` into `dst` at bit offset `off`
/// (public).
fn or_shifted(p: &Params, dst: &mut [u64; EXT_QW], src: &Poly, off: usize) {
    let (ws, bs) = (off / 64, off % 64);
    for (i, &w) in src[..p.qw].iter().enumerate() {
        dst[ws + i] |= w << bs;
        if bs != 0 {
            dst[ws + i + 1] |= w >> (64 - bs);
        }
    }
}

/// The syndrome repeated three times, bits `[0, 3r)`, so that any rotation
/// is a plain (shifted) window of it.
fn dup(p: &Params, s: &Poly, ext: &mut [u64; EXT_QW]) {
    ext.fill(0);
    or_shifted(p, ext, s, 0);
    or_shifted(p, ext, s, p.r);
    or_shifted(p, ext, s, 2 * p.r);
}

/// `out` (first `p.qw` words) ← the window of `ext` starting at bit `k`:
/// bit `j < r` of `out` is bit `(j + k) mod r` of the syndrome. `k < r` is
/// secret; every stage touches the same words whatever its value.
fn rotr(p: &Params, ext: &[u64; EXT_QW], k: u32, tmp: &mut [u64; EXT_QW], out: &mut Poly) {
    let qw = p.qw;
    let qn = k >> 6;
    let bits = k & 63;
    // Largest word shift is (r − 1) / 64 = qw − 1.
    let stages = usize::BITS - (qw - 1).leading_zeros();
    // The six bit stages below consume one word each past `qw`.
    let len = qw + (1 << stages) + 6;
    tmp[..len].copy_from_slice(&ext[..len]);
    for b in (0..stages).rev() {
        let s = 1usize << b;
        let mask = core::hint::black_box(((qn >> b) & 1) as u64).wrapping_neg();
        // Later (smaller) stages still need qw + 6 + (s − 1) words.
        for i in 0..qw + s + 5 {
            tmp[i] ^= mask & (tmp[i] ^ tmp[i + s]);
        }
    }
    // The sub-word part, as six more masked stages of fixed shifts rather
    // than one shift by the secret `bits`: a secret shift count (which
    // LLVM vectorizes into a SIMD shift by a register count) is avoided.
    for b in (0..6u32).rev() {
        let s = 1u32 << b;
        let mask = core::hint::black_box(((bits >> b) & 1) as u64).wrapping_neg();
        for i in 0..qw + b as usize {
            let shifted = (tmp[i] >> s) | (tmp[i + 1] << (64 - s));
            tmp[i] ^= mask & (tmp[i] ^ shifted);
        }
    }
    out[..qw].copy_from_slice(&tmp[..qw]);
}

/// Number of bits of `x`.
#[inline]
const fn bit_len(x: usize) -> usize {
    (usize::BITS - x.leading_zeros()) as usize
}

/// The bit-sliced counters of one block: `upc[b]` holds bit `b` of every
/// counter `ctr(j) = Σ_k s[(j + pos_k) mod r]`.
fn counters(
    p: &Params,
    ext: &[u64; EXT_QW],
    pos: &[u32],
    upc: &mut [Poly; MAX_SLICES],
    rot: &mut Poly,
    tmp: &mut [u64; EXT_QW],
) {
    let qw = p.qw;
    for slice in upc[..p.slices].iter_mut() {
        slice[..qw].fill(0);
    }
    for (k, &h) in pos.iter().enumerate() {
        rotr(p, ext, h, tmp, rot);
        // After k + 1 additions a counter needs bit_len(k + 1) bits, so the
        // carry never goes further.
        for slice in upc[..bit_len(k + 1)].iter_mut() {
            for i in 0..qw {
                let carry = slice[i] & rot[i];
                slice[i] ^= rot[i];
                rot[i] = carry;
            }
        }
    }
}

/// `upc ← upc − t` over all `p.slices` slices (two's complement). With the
/// spare top slice the difference never wraps, so the top slice is the
/// sign: clear exactly where `ctr ≥ t`.
fn subtract(p: &Params, upc: &mut [Poly; MAX_SLICES], t: u32) {
    let qw = p.qw;
    let mut borrow = [0u64; MAX_QW];
    for (b, slice) in upc[..p.slices].iter_mut().enumerate() {
        let tb = (((t >> b) & 1) as u64).wrapping_neg();
        for i in 0..qw {
            let a = slice[i];
            let br = borrow[i];
            slice[i] = a ^ tb ^ br;
            borrow[i] = (!a & tb) | (!(a ^ tb) & br);
        }
    }
    // The final borrow says which counters are below `t`, i.e. which bits of
    // the error estimate are left alone.
    crate::zeroize::Zeroize::zeroize(&mut borrow);
}

/// `(a < b)` as an all-ones mask, for `a, b < 2^127`.
#[inline]
fn lt_mask(a: u128, b: u128) -> u128 {
    core::hint::black_box(a.wrapping_sub(b) >> 127).wrapping_neg()
}

/// `threshold(S, i, S0) = ⌈max(f_t(S), T_i(S0))⌉`, capped at `d + 1`
/// (a counter never exceeds `d`, so larger thresholds are all equivalent).
/// Everything is scaled by `3·2^64` so the thirds in `T_2`, `T_3` stay exact.
fn threshold(p: &Params, s: u32, it: usize, s0: u32) -> u32 {
    let f = |x: u32| p.fa * x as u128 + p.fb;
    let hd = p.d.div_ceil(2) as u128;
    let dl = 3 * p.delta as u128;
    let lb = match it {
        0 => 3 * f(s0) + dl * UNIT,
        1 => 2 * f(s0) + (hd + dl) * UNIT,
        2 => f(s0) + (2 * hd + dl) * UNIT,
        _ => (3 * hd + dl) * UNIT,
    };
    let fs = 3 * f(s);
    let lt = lt_mask(lb, fs);
    let m = (fs & lt) | (lb & !lt);
    // ⌈m / 3U⌉ = #{k ≥ 0 : 3U·k < m}, counted up to d.
    let mut count = 0u32;
    for k in 0..=p.d as u128 {
        count += ((3 * UNIT * k).wrapping_sub(m) >> 127) as u32;
    }
    count
}

/// Scratch buffers of the decoder, wiped on drop.
struct Scratch {
    ext: [u64; EXT_QW],
    tmp: [u64; EXT_QW],
    upc: [Poly; MAX_SLICES],
    rot: Poly,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        use crate::zeroize::Zeroize;
        self.ext.zeroize();
        self.tmp.zeroize();
        self.upc.zeroize();
        self.rot.zeroize();
    }
}

/// Decodes the ciphertext component `c0` with the secret key `(h0, h1)`
/// (dense) and its support lists `pos0`, `pos1`. Writes `(e0, e1)` to `e`,
/// or `(0, 0)` if decoding failed. (The error vector gives the shared
/// secret, so it goes straight to the caller's buffer, which the caller
/// wipes: returning it by value left copies on the stack.)
pub(crate) fn decode(p: &Params, c0: &Poly, h: [&Poly; 2], pos: [&[u32]; 2], e: &mut [Poly; 2]) {
    use crate::zeroize::Zeroize;
    let mut sc = Scratch {
        ext: [0; EXT_QW],
        tmp: [0; EXT_QW],
        upc: [[0; MAX_QW]; MAX_SLICES],
        rot: [0; MAX_QW],
    };
    let mut s0 = gf2x::mul(p, c0, h[0]);
    let w0 = weight(p, &s0);
    let mut s = s0;
    for eb in e.iter_mut() {
        eb.fill(0);
    }
    let last = p.last_mask();

    for it in 0..NB_ITER {
        let t = threshold(p, weight(p, &s), it, w0);
        dup(p, &s, &mut sc.ext);
        for (blk, eb) in e.iter_mut().enumerate() {
            counters(p, &sc.ext, pos[blk], &mut sc.upc, &mut sc.rot, &mut sc.tmp);
            subtract(p, &mut sc.upc, t);
            let sign = &sc.upc[p.slices - 1];
            for i in 0..p.qw {
                eb[i] ^= !sign[i];
            }
            eb[p.qw - 1] &= last;
        }
        // Residual syndrome s0 + e0·h0 + e1·h1.
        let mut t0 = gf2x::mul(p, &e[0], h[0]);
        let mut t1 = gf2x::mul(p, &e[1], h[1]);
        for i in 0..p.qw {
            s[i] = s0[i] ^ t0[i] ^ t1[i];
        }
        t0.zeroize();
        t1.zeroize();
    }

    // Success iff the residual syndrome is zero; otherwise e ← (0, 0).
    let acc = s[..p.qw].iter().fold(0u64, |a, &w| a | w);
    let ok = core::hint::black_box(((acc | acc.wrapping_neg()) >> 63) ^ 1).wrapping_neg();
    for eb in e.iter_mut() {
        for w in eb[..p.qw].iter_mut() {
            *w &= ok;
        }
    }
    s.zeroize();
    s0.zeroize();
}

#[cfg(test)]
mod tests {
    use super::super::{L1, L3, L5};
    use super::*;

    #[test]
    fn rotation_matches_definition() {
        let p = &L1;
        let mut s = [0u64; MAX_QW];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for w in s[..p.qw].iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *w = x;
        }
        s[p.qw - 1] &= p.last_mask();
        let mut ext = [0u64; EXT_QW];
        let mut tmp = [0u64; EXT_QW];
        let mut out = [0u64; MAX_QW];
        dup(p, &s, &mut ext);
        for k in [0u32, 1, 63, 64, 65, 127, 128, 4097, 12000, 12322] {
            rotr(p, &ext, k, &mut tmp, &mut out);
            for j in 0..p.r {
                let src = (j + k as usize) % p.r;
                assert_eq!(
                    (out[j / 64] >> (j % 64)) & 1,
                    (s[src / 64] >> (src % 64)) & 1,
                    "k={k} j={j}"
                );
            }
        }
    }

    /// The thresholds against a direct floating-point evaluation of the
    /// specification's formula.
    #[test]
    fn threshold_matches_float_formula() {
        for (p, a, b) in [
            (&L1, 0.006254868353074983f64, 11.101432337243956f64),
            (&L3, 0.004533882596007288, 13.282669604666431),
            (&L5, 0.0036083738659016262, 15.430866686308178),
        ] {
            let hd = p.d.div_ceil(2) as f64;
            let delta = p.delta as f64;
            for s0 in [0u32, 1, 100, 2000, 4000, 6000, p.r as u32 / 2, p.r as u32] {
                let f0 = a * s0 as f64 + b;
                let x = (f0 - hd) / 3.0;
                let lbs = [f0 + delta, f0 + delta - x, f0 + delta - 2.0 * x, hd + delta];
                for it in 0..NB_ITER {
                    for s in [0u32, 17, 999, 3001, s0, p.r as u32] {
                        let fs = a * s as f64 + b;
                        let want = lbs[it.min(3)].max(fs).ceil().min((p.d + 1) as f64) as u32;
                        assert_eq!(threshold(p, s, it, s0), want, "it={it} s={s} s0={s0}");
                    }
                }
            }
        }
    }

    #[test]
    fn subtract_sign_is_ge() {
        let p = &L1;
        let mut upc = [[0u64; MAX_QW]; MAX_SLICES];
        // Counter value v at bit position v (v = 0..=71).
        for v in 0..=p.d {
            for (b, slice) in upc[..p.slices].iter_mut().enumerate() {
                if (v >> b) & 1 == 1 {
                    slice[v / 64] |= 1 << (v % 64);
                }
            }
        }
        for t in [0u32, 1, 36, 39, 71, 72] {
            let mut u = upc;
            subtract(p, &mut u, t);
            for v in 0..=p.d {
                let sign = (u[p.slices - 1][v / 64] >> (v % 64)) & 1;
                assert_eq!(sign == 0, v as u32 >= t, "v={v} t={t}");
            }
        }
    }
}
