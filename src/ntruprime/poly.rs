//! Polynomial arithmetic in `R/3 = Z/3[x]/(x^p - x - 1)` and
//! `R/q = Z/q[x]/(x^p - x - 1)`: products, the constant-time divstep-style
//! reciprocals, rounding and `Short_fromlist`.
//!
//! Small polynomials (`{-1, 0, 1}` coefficients) are `[i8; P]`; elements of
//! `Z/q` are `i16` in `-(q-1)/2 ..= (q-1)/2`, exactly as in the reference.
//! The products accumulate unreduced in `i32` / `i16` and reduce once at the
//! end — the same canonical result as the reference's reduce-every-step
//! loop, without its per-term division, and in a shape the compiler
//! vectorizes. Nothing here branches on, or indexes by, secret data.

use super::arith::{MAX_P, f3_freeze, fq_freeze, negative_mask, nonzero_mask, sort_u32};
use crate::zeroize::Zeroize;

/// `h = f * g` in `R/q`, `g` small (`Rq_mult_small`).
pub(crate) fn rq_mult_small<const P: usize, const Q: i32>(
    h: &mut [i16; P],
    f: &[i16; P],
    g: &[i8; P],
) {
    // lo[k]: coefficient of x^k; hi[k]: coefficient of x^(P+k).
    let mut lo = [0i32; P];
    let mut hi = [0i32; P];
    for i in 0..P {
        let gi = g[i] as i32;
        let (a, b) = f.split_at(P - i);
        for (d, &fj) in lo[i..].iter_mut().zip(a) {
            *d += fj as i32 * gi;
        }
        for (d, &fj) in hi[..i].iter_mut().zip(b) {
            *d += fj as i32 * gi;
        }
    }
    // x^(P+k) = x^(k+1) + x^k.
    for k in 0..P - 1 {
        lo[k] += hi[k];
        lo[k + 1] += hi[k];
    }
    for (o, &v) in h.iter_mut().zip(lo.iter()) {
        *o = fq_freeze::<Q>(v);
    }
    lo.zeroize();
    hi.zeroize();
}

/// `h = f * g` in `R/3` (`R3_mult`).
pub(crate) fn r3_mult<const P: usize>(h: &mut [i8; P], f: &[i8; P], g: &[i8; P]) {
    let mut lo = [0i16; P];
    let mut hi = [0i16; P];
    for i in 0..P {
        let gi = g[i] as i16;
        let (a, b) = f.split_at(P - i);
        for (d, &fj) in lo[i..].iter_mut().zip(a) {
            *d += fj as i16 * gi;
        }
        for (d, &fj) in hi[..i].iter_mut().zip(b) {
            *d += fj as i16 * gi;
        }
    }
    for k in 0..P - 1 {
        lo[k] += hi[k];
        lo[k + 1] += hi[k];
    }
    for (o, &v) in h.iter_mut().zip(lo.iter()) {
        *o = f3_freeze(v as i32);
    }
    lo.zeroize();
    hi.zeroize();
}

/// `h = 3 f` in `R/q` (`Rq_mult3`).
pub(crate) fn rq_mult3<const P: usize, const Q: i32>(h: &mut [i16; P], f: &[i16; P]) {
    for (o, &v) in h.iter_mut().zip(f.iter()) {
        *o = fq_freeze::<Q>(3 * v as i32);
    }
}

/// `R3_fromRq`: reduce each `Z/q` coefficient mod 3.
pub(crate) fn r3_from_rq<const P: usize>(out: &mut [i8; P], r: &[i16; P]) {
    for (o, &v) in out.iter_mut().zip(r.iter()) {
        *o = f3_freeze(v as i32);
    }
}

/// `Round`: each coefficient to the nearest multiple of 3.
pub(crate) fn round<const P: usize>(out: &mut [i16; P], a: &[i16; P]) {
    for (o, &v) in out.iter_mut().zip(a.iter()) {
        *o = v - f3_freeze(v as i32) as i16;
    }
}

/// `0` if `r` has Hamming weight `W`, else `-1` (`Weightw_mask`).
pub(crate) fn weightw_mask<const P: usize, const W: usize>(r: &[i8; P]) -> i32 {
    let mut weight: i32 = 0;
    for &c in r.iter() {
        weight += (c & 1) as i32;
    }
    nonzero_mask((weight - W as i32) as i16)
}

/// `1/a` in `Z/q` by `a^(q-2)` with a fixed number of multiplications
/// (`Fq_recip`).
pub(crate) fn fq_recip<const Q: i32>(a1: i16) -> i16 {
    let mut ai = a1;
    for _ in 1..Q - 2 {
        ai = fq_freeze::<Q>(a1 as i32 * ai as i32);
    }
    ai
}

/// Pins a mask behind an optimization barrier so the select it drives
/// stays branch-free.
#[inline(always)]
fn barrier(m: i32) -> i32 {
    core::hint::black_box(m)
}

/// `out = 1/in` in `R/3` (`R3_recip`): `0` on success, `-1` if `in` is not
/// invertible. Constant time: `2p - 1` divsteps regardless of the input.
pub(crate) fn r3_recip<const P: usize>(out: &mut [i8; P], input: &[i8; P]) -> i32 {
    let n = P + 1;
    let mut f = [0i8; MAX_P + 1];
    let mut g = [0i8; MAX_P + 1];
    let mut v = [0i8; MAX_P + 1];
    let mut r = [0i8; MAX_P + 1];
    let (f, g, v, r) = (&mut f[..n], &mut g[..n], &mut v[..n], &mut r[..n]);

    r[0] = 1;
    f[0] = 1;
    f[P - 1] = -1;
    f[P] = -1;
    for i in 0..P {
        g[P - 1 - i] = input[i];
    }
    g[P] = 0;

    let mut delta: i32 = 1;
    for _ in 0..2 * P - 1 {
        v.copy_within(0..P, 1);
        v[0] = 0;

        let sign = (-(g[0] as i32) * f[0] as i32) as i8;
        let swap = barrier(negative_mask((-delta) as i16) & nonzero_mask(g[0] as i16));
        delta ^= swap & (delta ^ -delta);
        delta += 1;

        let s8 = swap as i8;
        for i in 0..n {
            let t = s8 & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let t = s8 & (v[i] ^ r[i]);
            v[i] ^= t;
            r[i] ^= t;
        }

        for i in 0..n {
            g[i] = f3_freeze(g[i] as i32 + sign as i32 * f[i] as i32);
        }
        for i in 0..n {
            r[i] = f3_freeze(r[i] as i32 + sign as i32 * v[i] as i32);
        }

        g.copy_within(1..n, 0);
        g[P] = 0;
    }

    let sign = f[0];
    for i in 0..P {
        out[i] = sign * v[P - 1 - i];
    }
    let ret = nonzero_mask(delta as i16);
    f.zeroize();
    g.zeroize();
    v.zeroize();
    r.zeroize();
    ret
}

/// `out = 1/(3 in)` in `R/q` (`Rq_recip3`): `0` on success, `-1` on failure
/// (cannot happen for the short `in` used by key generation). Constant
/// time: `2p - 1` divsteps regardless of the input.
pub(crate) fn rq_recip3<const P: usize, const Q: i32>(out: &mut [i16; P], input: &[i8; P]) -> i32 {
    let n = P + 1;
    let mut f = [0i16; MAX_P + 1];
    let mut g = [0i16; MAX_P + 1];
    let mut v = [0i16; MAX_P + 1];
    let mut r = [0i16; MAX_P + 1];
    let (f, g, v, r) = (&mut f[..n], &mut g[..n], &mut v[..n], &mut r[..n]);

    r[0] = fq_recip::<Q>(3);
    f[0] = 1;
    f[P - 1] = -1;
    f[P] = -1;
    for i in 0..P {
        g[P - 1 - i] = input[i] as i16;
    }
    g[P] = 0;

    let mut delta: i32 = 1;
    for _ in 0..2 * P - 1 {
        v.copy_within(0..P, 1);
        v[0] = 0;

        let swap = barrier(negative_mask((-delta) as i16) & nonzero_mask(g[0]));
        delta ^= swap & (delta ^ -delta);
        delta += 1;

        let s16 = swap as i16;
        for i in 0..n {
            let t = s16 & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let t = s16 & (v[i] ^ r[i]);
            v[i] ^= t;
            r[i] ^= t;
        }

        let f0 = f[0] as i32;
        let g0 = g[0] as i32;
        for i in 0..n {
            g[i] = fq_freeze::<Q>(f0 * g[i] as i32 - g0 * f[i] as i32);
        }
        for i in 0..n {
            r[i] = fq_freeze::<Q>(f0 * r[i] as i32 - g0 * v[i] as i32);
        }

        g.copy_within(1..n, 0);
        g[P] = 0;
    }

    let scale = fq_recip::<Q>(f[0]) as i32;
    for i in 0..P {
        out[i] = fq_freeze::<Q>(scale * v[P - 1 - i] as i32);
    }
    let ret = nonzero_mask(delta as i16);
    f.zeroize();
    g.zeroize();
    v.zeroize();
    r.zeroize();
    ret
}

/// `Short_fromlist`: a weight-`W` small polynomial from `P` random words,
/// by a constant-time sort (`W` entries tagged `±1`, the rest `0`, shuffled
/// by the random high bits).
pub(crate) fn short_fromlist<const P: usize, const W: usize>(out: &mut [i8; P], input: &[u32; P]) {
    let mut l = [0u32; P];
    for i in 0..W {
        l[i] = input[i] & !1u32;
    }
    for i in W..P {
        l[i] = (input[i] & !3u32) | 1;
    }
    sort_u32(&mut l);
    for i in 0..P {
        out[i] = (l[i] & 3) as i8 - 1;
    }
    l.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference's reduce-every-step schoolbook product.
    fn rq_mult_ref<const P: usize, const Q: i32>(f: &[i16; P], g: &[i8; P]) -> [i16; P] {
        let mut fg = [0i32; 2 * MAX_P];
        for i in 0..P {
            for j in 0..P {
                fg[i + j] = fq_freeze::<Q>(fg[i + j] + f[i] as i32 * g[j] as i32) as i32;
            }
        }
        for i in (P..2 * P - 1).rev() {
            fg[i - P] = fq_freeze::<Q>(fg[i - P] + fg[i]) as i32;
            fg[i - P + 1] = fq_freeze::<Q>(fg[i - P + 1] + fg[i]) as i32;
        }
        let mut h = [0i16; P];
        for i in 0..P {
            h[i] = fg[i] as i16;
        }
        h
    }

    #[test]
    fn mult_and_recip() {
        const P: usize = 761;
        const Q: i32 = 4591;
        let mut s = 99u32;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            s
        };
        let mut f = [0i16; P];
        let mut g = [0i8; P];
        for i in 0..P {
            f[i] = fq_freeze::<Q>((next() % Q as u32) as i32);
            g[i] = (next() % 3) as i8 - 1;
        }
        let mut h = [0i16; P];
        rq_mult_small::<P, Q>(&mut h, &f, &g);
        assert_eq!(h, rq_mult_ref::<P, Q>(&f, &g));

        // R/3 inverse.
        let mut gi = [0i8; P];
        assert_eq!(r3_recip::<P>(&mut gi, &g), 0);
        let mut one = [0i8; P];
        r3_mult::<P>(&mut one, &g, &gi);
        let mut want = [0i8; P];
        want[0] = 1;
        assert_eq!(one, want);

        // R/q: (1/(3g)) * g * 3 = 1.
        let mut inv = [0i16; P];
        assert_eq!(rq_recip3::<P, Q>(&mut inv, &g), 0);
        let mut prod = [0i16; P];
        rq_mult_small::<P, Q>(&mut prod, &inv, &g);
        let mut prod3 = [0i16; P];
        rq_mult3::<P, Q>(&mut prod3, &prod);
        let mut want = [0i16; P];
        want[0] = 1;
        assert_eq!(prod3, want);

        // Zero is not invertible.
        assert_eq!(r3_recip::<P>(&mut gi, &[0i8; P]), -1);
    }
}
