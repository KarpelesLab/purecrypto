//! Arithmetic in `F_q` and in the quotient ring `F_q[x] / (f)`,
//! `f = x^ℓ - fc·x^fe - fc0` (`ℓ` = 3 or 10).
//!
//! Field elements are `u8` in `[0, q)`. Products are accumulated lazily in
//! `u32` lanes and reduced once with [`Params::red`], a multiply-and-shift
//! Barrett reduction with no data-dependent branch, valid below `2^32 / q`
//! (every accumulation here stays under `2^25`; the bounds are noted where
//! the sums are formed).
//!
//! Key generation multiplies the same matrices many times, so it works in an
//! *evaluation* representation instead (the submission's optimized
//! implementation calls it EMI: evaluate, multiply, interpolate): a ring
//! element is mapped by a fixed `LL × ℓ` matrix to `LL` lanes such that the
//! pointwise product of two images, mapped back by a fixed `ℓ × LL` matrix,
//! is the ring product, already reduced mod `f`. For `q` = 31 and 127 the
//! lanes are evaluations at `2ℓ - 1` points (infinity included); for `q = 7`,
//! which has too few points, a 23-multiplication bilinear algorithm. The
//! matrices are in `emi_tables`.

use super::emi_tables::*;
use super::params::Params;

/// Accumulator lanes of one unreduced product (`2ℓ - 1 ≤ 19`).
pub(super) const ACC: usize = 19;
/// Largest lane count of the evaluation representation.
pub(super) const LL_MAX: usize = 23;

/// `acc += a · b` (unreduced polynomial product of two `L`-coefficient
/// elements). One call adds at most `L·(q-1)^2` to a lane.
#[inline(always)]
pub(super) fn mul_acc<const L: usize>(acc: &mut [u32; ACC], a: &[u8], b: &[u8]) {
    let a: &[u8; L] = a[..L].try_into().unwrap();
    let b: &[u8; L] = b[..L].try_into().unwrap();
    for i in 0..L {
        let ai = a[i] as u32;
        for j in 0..L {
            acc[i + j] += ai * b[j] as u32;
        }
    }
}

/// Reduces an accumulated product (lanes `< 2^32 / q`) modulo `q` and `f`
/// into `out[..L]`. Works in place, so that a caller with a secret product
/// has only `acc` to wipe.
#[inline(always)]
pub(super) fn finish<const L: usize>(p: &Params, acc: &mut [u32; ACC], out: &mut [u8]) {
    let c = acc;
    for lane in c[..2 * L - 1].iter_mut() {
        *lane = p.red(*lane);
    }
    // x^L = fc0 + fc·x^fe; lanes stay below q·(1 + fc)^2.
    for t in (L..2 * L - 1).rev() {
        c[t - L] += p.fc0 * c[t];
        c[t - L + p.fe] += p.fc * c[t];
    }
    for t in 0..L {
        out[t] = p.red(c[t]) as u8;
    }
}

/// `out = a · b mod f`.
#[inline(always)]
pub(super) fn mul<const L: usize>(p: &Params, a: &[u8], b: &[u8], out: &mut [u8]) {
    let mut acc = [0u32; ACC];
    mul_acc::<L>(&mut acc, a, b);
    finish::<L>(p, &mut acc, out);
}

/// The evaluation representation for one `(q, ℓ)`.
pub(super) struct Emi {
    /// Lanes.
    pub(super) ll: usize,
    /// `ll × ℓ`, row-major.
    eval: &'static [u8],
    /// `ℓ × ll`, row-major (interpolation followed by reduction mod `f`).
    interp: &'static [u8],
}

impl Emi {
    pub(super) fn for_params(p: &Params) -> Emi {
        let (ll, eval, interp): (usize, &'static [u8], &'static [u8]) = match (p.q, p.l) {
            (31, 3) => (5, &EVAL_Q31L3, &INTERP_Q31L3),
            (127, 3) => (5, &EVAL_Q127L3, &INTERP_Q127L3),
            (31, 10) => (19, &EVAL_Q31L10, &INTERP_Q31L10),
            (127, 10) => (19, &EVAL_Q127L10, &INTERP_Q127L10),
            (7, 10) => (23, &EVAL_Q7L10, &INTERP_Q7L10),
            _ => unreachable!("no such QR-UOV (q, l)"),
        };
        debug_assert_eq!(eval.len(), ll * p.l);
        debug_assert_eq!(interp.len(), ll * p.l);
        Emi { ll, eval, interp }
    }

    /// The `ll` lanes of the ring element `a` (`L` coefficients).
    #[inline(always)]
    pub(super) fn eval<const L: usize>(&self, p: &Params, a: &[u8], out: &mut [u8; LL_MAX]) {
        let a: &[u8; L] = a[..L].try_into().unwrap();
        for (k, row) in self.eval.chunks_exact(L).enumerate() {
            let mut s = 0u32;
            for l in 0..L {
                s += row[l] as u32 * a[l] as u32;
            }
            out[k] = p.red(s) as u8;
        }
    }

    /// The ring element (`L` reduced coefficients) whose lanes are
    /// `lanes[..ll]` (each `< q`).
    #[inline(always)]
    pub(super) fn interp<const L: usize>(&self, p: &Params, lanes: &[u8], out: &mut [u8]) {
        for (l, row) in self.interp.chunks_exact(self.ll).take(L).enumerate() {
            let mut s = 0u32;
            for (&c, &x) in row.iter().zip(&lanes[..self.ll]) {
                s += c as u32 * x as u32;
            }
            out[l] = p.red(s) as u8;
        }
    }
}

/// `a^(q-2)`: the inverse of a nonzero `a`, and `0` for `0`, by a fixed
/// square-and-multiply chain (the exponent is public).
pub(super) fn inv(p: &Params, a: u8) -> u8 {
    let e = p.q - 2;
    let mut r = 1u32;
    let mut b = a as u32;
    for i in 0..p.qlog {
        if (e >> i) & 1 == 1 {
            r = p.red(r * b);
        }
        b = p.red(b * b);
    }
    r as u8
}

#[cfg(test)]
mod tests {
    use super::super::params::SETS;
    use super::*;

    /// Schoolbook `a · b mod f`, reduced with `%` after every step.
    fn slow_mul(p: &Params, a: &[u8], b: &[u8]) -> [u8; 10] {
        let l = p.l;
        let mut c = [0u32; 19];
        for i in 0..l {
            for j in 0..l {
                c[i + j] = (c[i + j] + a[i] as u32 * b[j] as u32) % p.q;
            }
        }
        for t in (l..2 * l - 1).rev() {
            c[t - l] = (c[t - l] + p.fc0 * c[t]) % p.q;
            c[t - l + p.fe] = (c[t - l + p.fe] + p.fc * c[t]) % p.q;
        }
        core::array::from_fn(|t| if t < l { c[t] as u8 } else { 0 })
    }

    fn check<const L: usize>(p: &Params) {
        let emi = Emi::for_params(p);
        let mut s = 0x1234_5678u32 ^ p.q ^ ((p.l as u32) << 8);
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            (s % p.q) as u8
        };
        for _ in 0..200 {
            let a: [u8; L] = core::array::from_fn(|_| next());
            let b: [u8; L] = core::array::from_fn(|_| next());
            let want = slow_mul(p, &a, &b);
            let mut got = [0u8; L];
            mul::<L>(p, &a, &b, &mut got);
            assert_eq!(&got[..], &want[..L]);
            // Evaluate, multiply pointwise, interpolate.
            let (mut ea, mut eb) = ([0u8; LL_MAX], [0u8; LL_MAX]);
            emi.eval::<L>(p, &a, &mut ea);
            emi.eval::<L>(p, &b, &mut eb);
            let lanes: [u8; LL_MAX] =
                core::array::from_fn(|k| p.red(ea[k] as u32 * eb[k] as u32) as u8);
            emi.interp::<L>(p, &lanes, &mut got);
            assert_eq!(&got[..], &want[..L], "q={} l={}", p.q, p.l);
            // perm: coefficient fe - 1 of a·b is Σ a[t]·b[perm(t)].
            let dot = (0..L)
                .map(|t| a[t] as u32 * b[p.perm(t)] as u32)
                .sum::<u32>()
                % p.q;
            assert_eq!(dot, want[p.perm0()] as u32);
        }
    }

    #[test]
    fn ring_mul_emi_perm() {
        for p in &SETS {
            match p.l {
                3 => check::<3>(p),
                _ => check::<10>(p),
            }
        }
    }

    #[test]
    fn barrett_and_inverse() {
        for p in &SETS {
            let top = ((1u64 << 32) / p.q as u64) as u32;
            for x in (0..top).step_by(9973).chain([top - 1]) {
                assert_eq!(p.red(x), x % p.q);
            }
            assert_eq!(inv(p, 0), 0);
            for a in 1..p.q {
                assert_eq!(p.red(inv(p, a as u8) as u32 * a), 1);
            }
        }
    }
}
