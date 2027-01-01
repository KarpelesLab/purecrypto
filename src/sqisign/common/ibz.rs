//! Fixed-width signed big integers (reference `mp/ref/lvlx/mp.c`).
//!
//! Faithful port of the reference `ibz_t`: two's-complement limbs plus a
//! tracked bit-length bound `bitlen` (`−2^(bitlen−1) < value < 2^(bitlen−1)`).
//! The bound is part of the observable behaviour — e.g. the number of bytes
//! `ibz_rand_interval` draws depends on it — so every function updates it
//! as the reference does, with three exceptions where the reference's bound
//! depends on a secret predicate and a public one that holds the same value
//! is used instead (`modulo`, `gcd(0, 0)`, `sqrt_mod_p` of a non-residue;
//! see each). Algorithms whose result is mathematically determined
//! (division, gcd and the extended Euclidean coefficients, square roots,
//! modular exponentiation, Jacobi symbols, primality) use local
//! implementations that produce the same values, bounds and randomness
//! draws; the reference's own routines are kept in a test-only module and
//! the unit tests compare the two.
//!
//! Constant time in the values, with public bit-length bounds: the `ct_*`
//! family and the `*_ct` helpers, add/sub/neg/mul and the shifts,
//! comparisons, `bitsize`, `two_adic`, the zero/one tests and `to_digits`,
//! division and `modulo` (Knuth's algorithm over the bounds' widths),
//! gcd/xgcd/`invmod` (Bernstein–Yang divsteps), Jacobi and Legendre
//! symbols, the Montgomery context and modular exponentiation, the Newton
//! square root, Tonelli–Shanks for a public prime, the primality test's
//! stages, `Ibz::rand_interval_secret_bound`, and the masks and selects
//! the quaternion layer builds on (`one_mask`, `odd_mask`,
//! `Ibz::ct_select`, [`ct_mask`]). The primality test and
//! the square-root routine declassify per-stage and per-draw verdicts
//! where the reference returns early or retries (see `bpsw` and
//! `Ibz::sqrt_mod_p`). The plan is in `docs/sqisign-constant-time.md`.

#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]

use super::params::IBZ_NLIMBS;
use crate::sqisign::prng::{MAX_SECRET_READ, PrngDomain};
use crate::zeroize::Zeroize;

const NB: i32 = 64;
const MAXB: i32 = IBZ_NLIMBS as i32 * NB;

#[inline]
const fn nlimbs(bits: i32) -> usize {
    ((bits + (NB - 1)) / NB) as usize
}

/// A reference `ibz_t`.
#[derive(Clone, Copy)]
pub(crate) struct Ibz {
    pub(crate) bitlen: i32,
    pub(crate) limbs: [u64; IBZ_NLIMBS],
}

/// Wipes the value to zero; the (public) bound stays.
impl Zeroize for Ibz {
    fn zeroize(&mut self) {
        self.limbs.zeroize();
    }
}

impl core::fmt::Debug for Ibz {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let neg = !self.is_positive();
        let a = self.abs();
        let n = nlimbs(a.bitlen);
        if neg {
            f.write_str("-")?;
        }
        f.write_str("0x")?;
        let mut started = false;
        for i in (0..n).rev() {
            if started {
                write!(f, "{:016x}", a.limbs[i])?;
            } else if a.limbs[i] != 0 || i == 0 {
                write!(f, "{:x}", a.limbs[i])?;
                started = true;
            }
        }
        Ok(())
    }
}

impl PartialEq for Ibz {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == 0
    }
}

#[inline]
fn propagate_bit(a: &mut u64, i: i32) {
    let v = 1u64 << i;
    *a = (*a & (v - 1)).wrapping_sub(*a & v);
}

#[inline]
fn digit_bitlen(x: u64) -> i32 {
    64 - x.leading_zeros() as i32
}

#[inline]
fn ct_limb_bit_length(x: u64) -> i32 {
    (64 - (x | 1).leading_zeros() as i32) & (ct_nz(x) as i32)
}

/// All-ones iff `x != 0`, without a branch (`black_box` keeps LLVM from
/// turning the mask back into a compare-and-jump).
#[inline]
fn ct_nz(x: u64) -> u64 {
    core::hint::black_box(((x | x.wrapping_neg()) >> 63).wrapping_neg())
}

/// `if m { a } else { b }` for an all-ones/all-zeros mask `m`.
#[inline]
fn ct_sel(m: u64, a: u64, b: u64) -> u64 {
    b ^ (m & (a ^ b))
}

/// [`ct_sel`] on `i32`.
#[inline]
fn ct_sel_i32(m: u64, a: i32, b: i32) -> i32 {
    b ^ ((m as i32) & (a ^ b))
}

/// Trailing-zero count of a nonzero limb, branch-free (the result is
/// meaningless for `x == 0`).
#[inline]
fn ct_trailing_zeros(x: u64) -> i32 {
    ct_limb_bit_length(x & x.wrapping_neg()) - 1
}

/// Folds a full-width difference into the `+1 / 0 / −1` of a comparison:
/// `nz` is the OR of every difference word, `lt` the sign (or borrow) bit.
#[inline]
fn ct_cmp_result(nz: u64, lt: u64) -> i32 {
    let nz_bit = (ct_nz(nz) & 1) as i32;
    nz_bit - 2 * ((lt & 1) as i32)
}

// ---------------------------------------------------------------------------
// Unsigned limb helpers.
// ---------------------------------------------------------------------------

/// Scratch width for the unsigned helpers.
const WS: usize = 2 * IBZ_NLIMBS + 4;

/// Logical right shift by `1..=63` over `nwords` limbs (reference `mp_shiftr`).
fn mp_shiftr(x: &mut [u64], shift: u32, nwords: usize) -> u64 {
    let bit_out = x[0] & 1;
    for i in 0..nwords - 1 {
        x[i] = (x[i] >> shift) ^ (x[i + 1] << (64 - shift));
    }
    x[nwords - 1] >>= shift;
    bit_out
}

fn multiple_mp_shiftr(x: &mut [u64], shift: u32, nwords: usize) {
    let mut t = shift;
    while t > 63 {
        mp_shiftr(x, 63, nwords);
        t -= 63;
    }
    if t > 0 {
        mp_shiftr(x, t, nwords);
    }
}

fn multiple_mp_shiftl(x: &mut [u64], shift: u32, nwords: usize) {
    let word_shift = (shift / 64) as isize;
    let bit_shift = shift % 64;
    for i in (0..nwords as isize).rev() {
        let src = i - word_shift;
        let lo = if src >= 0 { x[src as usize] } else { 0 };
        let hi = if src > 0 { x[(src - 1) as usize] } else { 0 };
        x[i as usize] = if bit_shift == 0 {
            lo
        } else {
            (lo << bit_shift) | (hi >> (64 - bit_shift))
        };
    }
}

/// Unsigned comparison, `+1 / 0 / −1`: a full borrow chain over both
/// lengths (public), no early exit on the first differing limb.
fn mp_compare(a: &[u64], b: &[u64]) -> i32 {
    let n = a.len().max(b.len());
    let mut borrow = 0u64;
    let mut nz = 0u64;
    for i in 0..n {
        let x = if i < a.len() { a[i] } else { 0 };
        let y = if i < b.len() { b[i] } else { 0 };
        let d = (x as u128).wrapping_sub(y as u128 + borrow as u128);
        nz |= d as u64;
        borrow = ((d >> 64) as u64) & 1;
    }
    ct_cmp_result(nz, borrow)
}

fn mp_add_raw(r: &mut [u64], rlen: usize, a: &[u64], alen: usize, b: &[u64], blen: usize) -> u64 {
    let mut carry = 0u64;
    for i in 0..rlen {
        let x = if i < alen { a[i] } else { 0 };
        let y = if i < blen { b[i] } else { 0 };
        let s = x as u128 + y as u128 + carry as u128;
        r[i] = s as u64;
        carry = (s >> 64) as u64;
    }
    carry
}

fn mp_sub_raw(r: &mut [u64], rlen: usize, a: &[u64], alen: usize, b: &[u64], blen: usize) -> u64 {
    let mut borrow = 0u64;
    for i in 0..rlen {
        let x = if i < alen { a[i] } else { 0 };
        let y = if i < blen { b[i] } else { 0 };
        let d = (x as u128).wrapping_sub(y as u128 + borrow as u128);
        r[i] = d as u64;
        borrow = ((d >> 64) as u64) & 1;
    }
    borrow
}

/// `prod[0..alen+blen] = a * b` (unsigned).
fn mp_mul_raw(prod: &mut [u64], a: &[u64], alen: usize, b: &[u64], blen: usize) {
    for x in prod.iter_mut().take(alen + blen) {
        *x = 0;
    }
    for i in 0..alen {
        let mut carry: u128 = 0;
        for j in 0..blen {
            let s = prod[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
            prod[i + j] = s as u64;
            carry = s >> 64;
        }
        prod[i + blen] = carry as u64;
    }
}

// ---------------------------------------------------------------------------
// Constant-time division over public widths.
// ---------------------------------------------------------------------------

/// Scratch width of the constant-time division: a dividend of up to twice
/// the integer width over a divisor of up to the integer width.
const DS: usize = 3 * IBZ_NLIMBS + 2;

/// Bit length of the unsigned `x[..n]` (`0` for zero), by a masked scan.
fn ct_bitlen_raw(x: &[u64], n: usize) -> i32 {
    let mut b = 0i32;
    for (i, &w) in x[..n].iter().enumerate() {
        b = ct_sel_i32(ct_nz(w), i as i32 * NB + ct_limb_bit_length(w), b);
    }
    b
}

/// `⌊(2^128 − 1)/d⌋ − 2^64` for a normalised `d` (top bit set), the
/// reciprocal of Möller–Granlund's 2-by-1 division, computed with the
/// constant-time bit-serial division.
fn ct_reciprocal(d: u64) -> u64 {
    ct_div128_by64(!d, u64::MAX, d)
}

/// `⌊(u1·2^64 + u0)/d⌋` for a normalised `d` and `u1 < d`, with `recip`
/// from [`ct_reciprocal`] (Möller–Granlund, "Improved division by invariant
/// integers", Algorithm 4), its two adjustments masked.
fn ct_div2by1(u1: u64, u0: u64, d: u64, recip: u64) -> u64 {
    let p = recip as u128 * u1 as u128 + ((u1 as u128) << 64 | u0 as u128);
    let mut q1 = ((p >> 64) as u64).wrapping_add(1);
    let q0 = p as u64;
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    // r > q0 (as unsigned): q1 − 1, r + d.
    let m = core::hint::black_box(
        (((q0 as u128).wrapping_sub(r as u128) >> 64) as u64 & 1).wrapping_neg(),
    );
    q1 = q1.wrapping_add(m);
    r = r.wrapping_add(d & m);
    // r ≥ d: q1 + 1.
    let ge = core::hint::black_box((((r as u128).wrapping_sub(d as u128) >> 64) as u64 & 1) ^ 1);
    q1.wrapping_add(ge)
}

/// Unsigned `u[..ul] / v[..vl]`, constant time in the values: the widths
/// `ul`, `vl` are public and may include leading zero limbs. Writes the
/// quotient to `q[..ul]` and the remainder to `r[..vl]`. A zero divisor
/// is treated as `1` (quotient `u`, remainder `0`) rather than trapping.
///
/// Knuth's algorithm D on a divisor normalised by a constant-time shift of
/// its secret bit size up to the top of `vl` limbs: every quotient digit
/// costs one constant-time 128/64 division (the estimate from the top two
/// digits, clamped to `2^64 − 1`), a multiply-subtract and two masked
/// add-backs (the estimate is at most two too large, Knuth's theorem B).
fn ct_divmod_raw(q: &mut [u64], r: &mut [u64], u: &[u64], ul: usize, v: &[u64], vl: usize) {
    debug_assert!(ul >= 1 && vl >= 1 && ul + vl <= DS && vl < WIDE);
    let mut vn = [0u64; DS];
    vn[..vl].copy_from_slice(&v[..vl]);
    let vb = ct_bitlen_raw(&vn, vl);
    let vz = !ct_nz(vb as u64);
    vn[0] |= vz & 1;
    let s = 64 * vl as i32 - (vb | (vz & 1) as i32);
    let max_shift = 64 * vl as i32;
    mp_shl_ct(&mut vn, vl, s, max_shift);
    let mut un = [0u64; DS];
    un[..ul].copy_from_slice(&u[..ul]);
    mp_shl_ct(&mut un, ul + vl, s, max_shift);
    // `u·2^s < 2^(64·ul) · 2^s ≤ vn · 2^(64·ul)`, so the quotient has `ul`
    // digits and the window above digit `ul − 1` starts below `vn`.
    let d = vn[vl - 1];
    let recip = ct_reciprocal(d);
    for j in (0..ul).rev() {
        let top = un[j + vl];
        let next = un[j + vl - 1];
        let eq = !ct_nz(top ^ d);
        let mut qhat = ct_sel(eq, u64::MAX, ct_div2by1(top & !eq, next, d, recip));
        let mut carry = 0u64;
        let mut borrow = 0u64;
        for i in 0..vl {
            let p = qhat as u128 * vn[i] as u128 + carry as u128;
            carry = (p >> 64) as u64;
            let t = (un[i + j] as u128).wrapping_sub(p as u64 as u128 + borrow as u128);
            un[i + j] = t as u64;
            borrow = ((t >> 64) as u64) & 1;
        }
        let t = (un[j + vl] as u128).wrapping_sub(carry as u128 + borrow as u128);
        un[j + vl] = t as u64;
        // The window is `un[j..=j+vl] − neg·2^(64·(vl+1))`.
        let mut neg = ((t >> 64) as u64) & 1;
        for _ in 0..2 {
            let m = core::hint::black_box(neg.wrapping_neg());
            let mut c = 0u64;
            for i in 0..vl {
                let s = un[i + j] as u128 + (vn[i] & m) as u128 + c as u128;
                un[i + j] = s as u64;
                c = (s >> 64) as u64;
            }
            let s = un[j + vl] as u128 + c as u128;
            un[j + vl] = s as u64;
            qhat = qhat.wrapping_sub(neg);
            neg ^= ((s >> 64) as u64) & 1;
        }
        q[j] = qhat;
    }
    let mut rem = [0u64; WIDE];
    rem[..vl].copy_from_slice(&un[..vl]);
    mp_shift_ct(&mut rem, vl + 1, -s, max_shift);
    r[..vl].copy_from_slice(&rem[..vl]);
}

// ---------------------------------------------------------------------------
// Constant-time gcd and inversion: Bernstein–Yang divsteps over a public
// width, in the signed-62 form of `crate::bignum::safegcd` (libsecp256k1's
// `modinv64`), generalised to a runtime limb count and a secret modulus.
// ---------------------------------------------------------------------------

/// The low-62-bit mask.
const M62: u64 = u64::MAX >> 2;

/// Signed-62 limbs for the widest operand (`64·IBZ_NLIMBS` bits) plus
/// headroom for the sign and the `(−2m, m)` range of the coefficients.
const S62: usize = 64 * IBZ_NLIMBS / 62 + 3;

/// Divsteps per round (the matrix is collected over 59 steps so that its
/// entries fit `2⁶²`-scaled `i64`s).
const DIVSTEPS_PER_ROUND: usize = 59;

/// Signed-62 limbs for `n64` 64-bit limbs, with two limbs of headroom.
const fn n62_for(n64: usize) -> usize {
    64 * n64 / 62 + 2
}

/// Rounds of 59 divsteps that bring `g` to zero for every odd `f` and
/// every `g` with `|f|, |g| < 2^bits`: Bernstein–Yang, Theorem 11.2, for
/// the original divstep (`δ` starting at 1): `f² + 4g² ≤ 5·2^(2d)` (here
/// `d = bits`) needs at most `⌊(49d + 80)/17⌋` divsteps for `d < 46` and
/// `⌊(49d + 57)/17⌋` otherwise. One round of margin on top.
fn divstep_rounds(bits: i32) -> usize {
    let d = bits.max(1) as usize;
    let steps = if d < 46 {
        (49 * d + 80) / 17
    } else {
        (49 * d + 57) / 17
    };
    steps.div_ceil(DIVSTEPS_PER_ROUND) + 1
}

/// `a[..n64]` (non-negative) as `n62` signed-62 limbs.
fn to_s62(a: &[u64], n64: usize, n62: usize) -> [i64; S62] {
    let mut out = [0i64; S62];
    for (i, o) in out.iter_mut().enumerate().take(n62) {
        let bit = 62 * i;
        let (w, sh) = (bit / 64, bit % 64);
        let mut v = if w < n64 { a[w] >> sh } else { 0 };
        if sh > 2 && w + 1 < n64 {
            v |= a[w + 1] << (64 - sh);
        }
        *o = (v & M62) as i64;
    }
    out
}

/// Normalised non-negative signed-62 limbs back to `out[..n64]`.
fn from_s62(v: &[i64; S62], n62: usize, out: &mut [u64], n64: usize) {
    for o in out[..n64].iter_mut() {
        *o = 0;
    }
    for (i, &x) in v.iter().enumerate().take(n62) {
        let x = x as u64;
        let bit = 62 * i;
        let (w, sh) = (bit / 64, bit % 64);
        if w < n64 {
            out[w] |= x << sh;
        }
        if sh > 2 && w + 1 < n64 {
            out[w + 1] |= x >> (64 - sh);
        }
    }
}

/// Propagates carries so limbs `0..n−1` lie in `[0, 2⁶²)`.
fn carry62(d: &mut [i64; S62], n: usize) {
    for i in 0..n - 1 {
        d[i + 1] += d[i] >> 62;
        d[i] &= M62 as i64;
    }
}

/// `−x` if `neg` (all-ones), else `x`, limb-wise (then [`carry62`]).
fn cneg62(x: &mut [i64; S62], n: usize, neg: i64) {
    for v in x.iter_mut().take(n) {
        *v = (*v ^ neg).wrapping_sub(neg);
    }
    carry62(x, n);
}

/// A 2×2 divstep transition matrix `[[u, v], [q, r]]`, scaled by 2⁶².
struct Trans62 {
    u: i64,
    v: i64,
    q: i64,
    r: i64,
}

/// 59 original divsteps (Bernstein–Yang, `δ` an integer) on the low 64
/// bits of `f` (odd) and `g`, with `η = −2δ` (so `δ > 0` is the sign of
/// `η`): returns the new `η` and the transition matrix scaled by 2⁶². The
/// two conditions are masks behind `black_box`; no branch, no index.
fn divsteps_59(mut eta: i64, f0: u64, g0: u64) -> (i64, Trans62) {
    let (mut u, mut v, mut q, mut r) = (8u64, 0u64, 0u64, 8u64);
    let (mut f, mut g) = (f0, g0);
    for _ in 3..62 {
        let c1 = core::hint::black_box((eta >> 63) as u64);
        let c2 = core::hint::black_box((g & 1).wrapping_neg());
        let x = (f ^ c1).wrapping_sub(c1);
        let y = (u ^ c1).wrapping_sub(c1);
        let z = (v ^ c1).wrapping_sub(c1);
        g = g.wrapping_add(x & c2);
        q = q.wrapping_add(y & c2);
        r = r.wrapping_add(z & c2);
        // Both: f ← g (old), δ ← 1 − δ (η ← −η − 2); else δ ← δ + 1
        // (η ← η − 2).
        let c = c1 & c2;
        eta = (eta ^ c as i64).wrapping_sub(2 - (c & 1) as i64);
        f = f.wrapping_add(g & c);
        u = u.wrapping_add(q & c);
        v = v.wrapping_add(r & c);
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    (
        eta,
        Trans62 {
            u: u as i64,
            v: v as i64,
            q: q as i64,
            r: r as i64,
        },
    )
}

/// `(f, g) ← t·(f, g) / 2⁶²` (exact), over `n` limbs.
fn update_fg(f: &mut [i64; S62], g: &mut [i64; S62], t: &Trans62, n: usize) {
    let (u, v, q, r) = (t.u as i128, t.v as i128, t.q as i128, t.r as i128);
    let mut cf = u * f[0] as i128 + v * g[0] as i128;
    let mut cg = q * f[0] as i128 + r * g[0] as i128;
    cf >>= 62;
    cg >>= 62;
    for i in 1..n {
        cf += u * f[i] as i128 + v * g[i] as i128;
        cg += q * f[i] as i128 + r * g[i] as i128;
        f[i - 1] = (cf as u64 & M62) as i64;
        g[i - 1] = (cg as u64 & M62) as i64;
        cf >>= 62;
        cg >>= 62;
    }
    f[n - 1] = cf as i64;
    g[n - 1] = cg as i64;
}

/// `(d, e) ← (t·(d, e) + m·(md, me)) / 2⁶²`, `md`, `me` chosen to make the
/// division exact and to keep `d`, `e` in `(−2m, m)` (libsecp256k1's
/// `update_de`, with the modulus `m` a value rather than a constant).
fn update_de(
    d: &mut [i64; S62],
    e: &mut [i64; S62],
    t: &Trans62,
    m: &[i64; S62],
    m_inv62: u64,
    n: usize,
) {
    let (u, v, q, r) = (t.u as i128, t.v as i128, t.q as i128, t.r as i128);
    let sd = core::hint::black_box((d[n - 1] >> 63) as u64) as i64;
    let se = core::hint::black_box((e[n - 1] >> 63) as u64) as i64;
    let mut md = (t.u & sd).wrapping_add(t.v & se);
    let mut me = (t.q & sd).wrapping_add(t.r & se);
    let mut cd = u * d[0] as i128 + v * e[0] as i128;
    let mut ce = q * d[0] as i128 + r * e[0] as i128;
    md = md.wrapping_sub((m_inv62.wrapping_mul(cd as u64).wrapping_add(md as u64) & M62) as i64);
    me = me.wrapping_sub((m_inv62.wrapping_mul(ce as u64).wrapping_add(me as u64) & M62) as i64);
    cd += m[0] as i128 * md as i128;
    ce += m[0] as i128 * me as i128;
    cd >>= 62;
    ce >>= 62;
    for i in 1..n {
        cd += u * d[i] as i128 + v * e[i] as i128 + m[i] as i128 * md as i128;
        ce += q * d[i] as i128 + r * e[i] as i128 + m[i] as i128 * me as i128;
        d[i - 1] = (cd as u64 & M62) as i64;
        e[i - 1] = (ce as u64 & M62) as i64;
        cd >>= 62;
        ce >>= 62;
    }
    d[n - 1] = cd as i64;
    e[n - 1] = ce as i64;
}

/// `gcd(f, g)` for an odd `f` (or `f = g = 0`), both non-negative and
/// below `2^bits`, over `n64` limbs: the divsteps run for the public bound
/// of `bits` and `|f|` is the gcd once `g` reaches zero.
fn ct_gcd_odd_raw(out: &mut [u64], f: &[u64], g: &[u64], n64: usize, bits: i32) {
    let n = n62_for(n64);
    let mut f = to_s62(f, n64, n);
    let mut g = to_s62(g, n64, n);
    let mut eta: i64 = -2;
    for _ in 0..divstep_rounds(bits) {
        let (e, t) = divsteps_59(eta, f[0] as u64, g[0] as u64);
        eta = e;
        update_fg(&mut f, &mut g, &t, n);
    }
    debug_assert!(g.iter().all(|&x| x == 0), "divsteps: g did not reach 0");
    let neg = core::hint::black_box((f[n - 1] >> 63) as u64) as i64;
    cneg62(&mut f, n, neg);
    from_s62(&f, n, out, n64);
}

/// `x⁻¹ mod m` in `[0, m)` for an odd `m` and `0 ≤ x < m < 2^bits` with
/// `gcd(x, m) = 1`, over `n64` limbs (the result is unspecified otherwise).
fn ct_invmod_odd_raw(out: &mut [u64], x: &[u64], m: &[u64], n64: usize, bits: i32) {
    let n = n62_for(n64);
    let mm = to_s62(m, n64, n);
    // m⁻¹ mod 2⁶² by Newton (x = m is right mod 8 for odd m).
    let mut mi = m[0];
    for _ in 0..5 {
        mi = mi.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(mi)));
    }
    let m_inv62 = mi & M62;
    let mut d = [0i64; S62];
    let mut e = [0i64; S62];
    e[0] = 1;
    let mut f = mm;
    let mut g = to_s62(x, n64, n);
    let mut eta: i64 = -2;
    for _ in 0..divstep_rounds(bits) {
        let (z, t) = divsteps_59(eta, f[0] as u64, g[0] as u64);
        eta = z;
        update_de(&mut d, &mut e, &t, &mm, m_inv62, n);
        update_fg(&mut f, &mut g, &t, n);
    }
    debug_assert!(g.iter().all(|&x| x == 0), "divsteps: g did not reach 0");
    // d ∈ (−2m, m) and d ≡ ±x⁻¹ with the sign of f: bring it to [0, m).
    let add = core::hint::black_box((d[n - 1] >> 63) as u64) as i64;
    for i in 0..n {
        d[i] += mm[i] & add;
    }
    let neg = core::hint::black_box((f[n - 1] >> 63) as u64) as i64;
    cneg62(&mut d, n, neg);
    let add = core::hint::black_box((d[n - 1] >> 63) as u64) as i64;
    for i in 0..n {
        d[i] += mm[i] & add;
    }
    carry62(&mut d, n);
    from_s62(&d, n, out, n64);
}

/// All-ones iff `x[..n]` is zero.
fn ct_is_zero_raw(x: &[u64], n: usize) -> u64 {
    let mut acc = 0u64;
    for &w in &x[..n] {
        acc |= w;
    }
    !ct_nz(acc)
}

/// All-ones iff `a[..n] ≥ b[..n]` (unsigned).
fn ct_ge_raw(a: &[u64], b: &[u64], n: usize) -> u64 {
    let mut borrow = 0u64;
    for i in 0..n {
        let d = (a[i] as u128).wrapping_sub(b[i] as u128 + borrow as u128);
        borrow = ((d >> 64) as u64) & 1;
    }
    core::hint::black_box(borrow ^ 1).wrapping_neg()
}

/// `out[..n] = m ? a : b`.
fn ct_sel_raw(out: &mut [u64], m: u64, a: &[u64], b: &[u64], n: usize) {
    for i in 0..n {
        out[i] = ct_sel(m, a[i], b[i]);
    }
}

/// `gcd(a, b)` of the non-negative `a[..n]`, `b[..n]`, both below
/// `2^bits`: the common power of two `2^k` (`k` the 2-adic valuation of
/// `a | b`) comes out by constant-time shifts, then divsteps run on the odd
/// one of the two quotients and the other.
fn ct_gcd_raw(out: &mut [u64], a: &[u64], b: &[u64], n: usize, bits: i32) {
    let mut or = [0u64; IBZ_NLIMBS];
    for i in 0..n {
        or[i] = a[i] | b[i];
    }
    let mut k = 0i32;
    let mut found = 0u64;
    for (i, &w) in or[..n].iter().enumerate() {
        let take = ct_nz(w) & !found;
        k = ct_sel_i32(take, i as i32 * 64 + ct_trailing_zeros(w), k);
        found |= take;
    }
    let max_shift = 64 * n as i32;
    let mut x = [0u64; WIDE];
    let mut y = [0u64; WIDE];
    x[..n].copy_from_slice(&a[..n]);
    y[..n].copy_from_slice(&b[..n]);
    mp_shift_ct(&mut x, n + 1, -k, max_shift);
    mp_shift_ct(&mut y, n + 1, -k, max_shift);
    let xodd = (x[0] & 1).wrapping_neg();
    let mut f = [0u64; IBZ_NLIMBS];
    let mut g = [0u64; IBZ_NLIMBS];
    ct_sel_raw(&mut f, xodd, &x, &y, n);
    ct_sel_raw(&mut g, xodd, &y, &x, n);
    let mut r = [0u64; IBZ_NLIMBS];
    ct_gcd_odd_raw(&mut r, &f, &g, n, bits);
    mp_shl_ct(&mut r, n, k, max_shift);
    out[..n].copy_from_slice(&r[..n]);
}

/// The extended Euclidean algorithm's result on `X ≥ Y ≥ 0` (`n` limbs,
/// below `2^bits`), in constant time: `(g, s, t)` with `s·X + t·Y = g`,
/// `s` and `t` returned as magnitudes plus sign masks.
///
/// The reference runs Euclid (Lehmer-accelerated, with the same quotient
/// sequence); its last nontrivial row is pinned down by: `Y = 0` gives
/// `(X, 1, 0)`; otherwise, with `X' = X/g`, `Y' = Y/g` (coprime), `s` is
/// the representative of `X'⁻¹ mod Y'` in `(−Y'/2, Y'/2]` and
/// `t = (1 − s·X')/Y'` (so `Y | X` gives `(Y, 0, 1)`). Equivalently, with
/// whichever of `Y'`, `X'` is odd as the modulus `M` (`Y'` when both are),
/// the coefficient of the other one, `V`, is the symmetric representative
/// of `V⁻¹ mod M` (for an even `Y'` the window of `s` maps to exactly that
/// window for `t`), and the cofactor is `(1 − c·V)/M`. So one constant-time
/// inversion modulo an odd number, one product and one exact division
/// give the reference's coefficients; the unit tests compare them with the
/// Lehmer implementation.
fn ct_eea_raw(
    g_out: &mut [u64],
    s_out: &mut [u64],
    t_out: &mut [u64],
    x: &[u64],
    y: &[u64],
    n: usize,
    bits: i32,
) -> (u64, u64) {
    let mut g = [0u64; IBZ_NLIMBS];
    ct_gcd_raw(&mut g, x, y, n, bits);
    g_out[..n].copy_from_slice(&g[..n]);
    // g = 0 only for X = Y = 0; divide by 1 then (the result is masked).
    let mut g1 = g;
    g1[0] |= ct_is_zero_raw(&g, n) & 1;
    let mut xp = [0u64; DS];
    let mut yp = [0u64; DS];
    let mut rem = [0u64; DS];
    ct_divmod_raw(&mut xp, &mut rem, x, n, &g1, n);
    ct_divmod_raw(&mut yp, &mut rem, y, n, &g1, n);
    let yz = ct_is_zero_raw(&yp, n);
    yp[0] |= yz & 1;
    let yodd = (yp[0] & 1).wrapping_neg();
    let mut m = [0u64; IBZ_NLIMBS];
    let mut v = [0u64; IBZ_NLIMBS];
    ct_sel_raw(&mut m, yodd, &yp, &xp, n);
    ct_sel_raw(&mut v, yodd, &xp, &yp, n);
    let mut q = [0u64; DS];
    let mut vr = [0u64; DS];
    ct_divmod_raw(&mut q, &mut vr, &v, n, &m, n);
    let mut c0 = [0u64; IBZ_NLIMBS];
    ct_invmod_odd_raw(&mut c0, &vr, &m, n, bits);
    // c = c0 or c0 − M, whichever lies in (−M/2, M/2): negative iff 2·c0 > M.
    let mut twice = [0u64; IBZ_NLIMBS + 1];
    let mut carry = 0u64;
    for i in 0..n {
        twice[i] = (c0[i] << 1) | carry;
        carry = c0[i] >> 63;
    }
    twice[n] = carry;
    let mut mext = [0u64; IBZ_NLIMBS + 1];
    mext[..n].copy_from_slice(&m[..n]);
    let c_neg = !ct_ge_raw(&mext, &twice, n + 1);
    let mut cmag = [0u64; IBZ_NLIMBS];
    let mut mc = [0u64; IBZ_NLIMBS];
    mp_sub_raw(&mut mc, n, &m, n, &c0, n);
    ct_sel_raw(&mut cmag, c_neg, &mc, &c0, n);
    // num = 1 − c·V = 1 ± |c|·V; its magnitude is |c|·V + 1 when c < 0 or
    // c·V = 0, else |c|·V − 1 (then num ≤ 0).
    let mut p = [0u64; DS];
    mp_mul_raw(&mut p, &cmag, n, &v, n);
    let pz = ct_is_zero_raw(&p, 2 * n);
    let mut pp1 = [0u64; DS];
    let mut pm1 = [0u64; DS];
    mp_add_raw(&mut pp1, 2 * n, &p, 2 * n, &[1], 1);
    mp_sub_raw(&mut pm1, 2 * n, &p, 2 * n, &[1], 1);
    let plus = c_neg | pz;
    let mut num = [0u64; DS];
    ct_sel_raw(&mut num, plus, &pp1, &pm1, 2 * n);
    let mut other = [0u64; DS];
    ct_divmod_raw(&mut other, &mut rem, &num, 2 * n, &m, n);
    let other_neg = !plus;
    // s is the inverse-side coefficient when Y' is odd, the cofactor
    // otherwise; Y = 0 forces (1, 0).
    let mut one = [0u64; IBZ_NLIMBS];
    one[0] = 1;
    let zero = [0u64; IBZ_NLIMBS];
    let mut s = [0u64; IBZ_NLIMBS];
    let mut t = [0u64; IBZ_NLIMBS];
    ct_sel_raw(&mut s, yodd, &cmag, &other, n);
    ct_sel_raw(&mut t, yodd, &other, &cmag, n);
    let s_neg = ct_sel(yodd, c_neg, other_neg) & !yz;
    let t_neg = ct_sel(yodd, other_neg, c_neg) & !yz;
    ct_sel_raw(s_out, yz, &one, &s, n);
    ct_sel_raw(t_out, yz, &zero, &t, n);
    (s_neg, t_neg)
}

// ---------------------------------------------------------------------------
// Montgomery arithmetic for odd moduli (modexp helpers).
//
// Constant time in the operand and modulus values: the width `nl` comes
// from the modulus's (public) bound, not its bit size; `R mod n` and
// `R² mod n` come from modular doublings instead of a division; the final
// subtractions are masked; the exponentiation is a fixed 4-bit window over
// the exponent's public bound with a masked table scan.
// ---------------------------------------------------------------------------

/// Window width of [`MontCtx::pow`].
const MONT_WINDOW: usize = 4;

struct MontCtx {
    n: [u64; IBZ_NLIMBS],
    nl: usize,
    ninv: u64,
    r2: [u64; IBZ_NLIMBS],
    one: [u64; IBZ_NLIMBS],
}

impl MontCtx {
    /// `m` odd, positive. The Montgomery radix is `R = 2^(64·nl)` with
    /// `nl` the limb count of `m`'s bound; results converted back with
    /// [`MontCtx::to_ibz`] do not depend on it.
    fn new(m: &Ibz) -> MontCtx {
        let nl = nlimbs(m.bitlen).clamp(1, IBZ_NLIMBS);
        let mut n = [0u64; IBZ_NLIMBS];
        n[..nl].copy_from_slice(&m.limbs[..nl]);
        let mut x: u64 = 1;
        for _ in 0..7 {
            x = x.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(x)));
        }
        let mut ctx = MontCtx {
            n,
            nl,
            ninv: x.wrapping_neg(),
            r2: [0u64; IBZ_NLIMBS],
            one: [0u64; IBZ_NLIMBS],
        };
        // 1 mod n (n = 1 gives 0), then R = 2^(64·nl) and R² by doubling.
        let mut acc = [0u64; IBZ_NLIMBS];
        acc[0] = 1;
        acc = ctx.reduce_once(&acc, 0);
        for _ in 0..64 * nl {
            acc = ctx.add(&acc, &acc);
        }
        ctx.one = acc;
        for _ in 0..64 * nl {
            acc = ctx.add(&acc, &acc);
        }
        ctx.r2 = acc;
        ctx
    }

    /// `x − n` if `hi:x ≥ n`, else `x`, for `hi:x < 2n` (`hi` the bit
    /// above the `nl` limbs). Masked, no branch.
    fn reduce_once(&self, x: &[u64; IBZ_NLIMBS], hi: u64) -> [u64; IBZ_NLIMBS] {
        let nl = self.nl;
        let mut d = [0u64; IBZ_NLIMBS];
        let borrow = mp_sub_raw(&mut d, nl, x, nl, &self.n, nl);
        let take = ct_nz(hi | (borrow ^ 1));
        let mut r = [0u64; IBZ_NLIMBS];
        for i in 0..nl {
            r[i] = ct_sel(take, d[i], x[i]);
        }
        r
    }

    fn mul(&self, a: &[u64; IBZ_NLIMBS], b: &[u64; IBZ_NLIMBS]) -> [u64; IBZ_NLIMBS] {
        let nl = self.nl;
        let mut t = [0u64; IBZ_NLIMBS + 2];
        for i in 0..nl {
            let mut carry: u128 = 0;
            for j in 0..nl {
                let s = t[j] as u128 + a[i] as u128 * b[j] as u128 + carry;
                t[j] = s as u64;
                carry = s >> 64;
            }
            let s = t[nl] as u128 + carry;
            t[nl] = s as u64;
            t[nl + 1] = (s >> 64) as u64;
            let m = t[0].wrapping_mul(self.ninv) as u128;
            let s = t[0] as u128 + m * self.n[0] as u128;
            let mut carry = s >> 64;
            for j in 1..nl {
                let s = t[j] as u128 + m * self.n[j] as u128 + carry;
                t[j - 1] = s as u64;
                carry = s >> 64;
            }
            let s = t[nl] as u128 + carry;
            t[nl - 1] = s as u64;
            t[nl] = t[nl + 1] + (s >> 64) as u64;
        }
        let mut r = [0u64; IBZ_NLIMBS];
        r[..nl].copy_from_slice(&t[..nl]);
        self.reduce_once(&r, t[nl])
    }

    /// `x` (reduced, `0 ≤ x < n`) in Montgomery form. Only the limbs of
    /// `x`'s own bound are read; the rest are zero for a reduced value.
    fn to_mont(&self, x: &Ibz) -> [u64; IBZ_NLIMBS] {
        let mut a = [0u64; IBZ_NLIMBS];
        let k = nlimbs(x.bitlen).min(self.nl);
        a[..k].copy_from_slice(&x.limbs[..k]);
        self.mul(&a, &self.r2)
    }

    fn from_mont(&self, a: &[u64; IBZ_NLIMBS]) -> [u64; IBZ_NLIMBS] {
        let mut one = [0u64; IBZ_NLIMBS];
        one[0] = 1;
        self.mul(a, &one)
    }

    /// `a^e` for `e ≥ 0`: a fixed 4-bit window over the public bound of
    /// `e` (leading zero windows multiply by one), with the table entry
    /// selected by a full masked scan.
    fn pow(&self, a: &[u64; IBZ_NLIMBS], e: &Ibz) -> [u64; IBZ_NLIMBS] {
        let nl = self.nl;
        let mut table = [[0u64; IBZ_NLIMBS]; 1 << MONT_WINDOW];
        table[0] = self.one;
        table[1] = *a;
        for i in 2..(1 << MONT_WINDOW) {
            table[i] = self.mul(&table[i - 1], a);
        }
        let elimbs = nlimbs(e.bitlen);
        let nwin = (e.bitlen.max(1) as usize).div_ceil(MONT_WINDOW);
        let mut acc = self.one;
        for w in (0..nwin).rev() {
            if w + 1 != nwin {
                for _ in 0..MONT_WINDOW {
                    acc = self.mul(&acc, &acc);
                }
            }
            let bit = w * MONT_WINDOW;
            let (li, bi) = (bit / 64, bit % 64);
            let mut idx = if li < elimbs { e.limbs[li] >> bi } else { 0 };
            if bi + MONT_WINDOW > 64 && li + 1 < elimbs {
                idx |= e.limbs[li + 1] << (64 - bi);
            }
            let idx = idx & ((1 << MONT_WINDOW) - 1);
            let mut sel = [0u64; IBZ_NLIMBS];
            for (k, entry) in table.iter().enumerate() {
                let hit = !ct_nz(idx ^ k as u64);
                for i in 0..nl {
                    sel[i] |= entry[i] & hit;
                }
            }
            acc = self.mul(&acc, &sel);
        }
        acc
    }

    fn eq(&self, a: &[u64; IBZ_NLIMBS], b: &[u64; IBZ_NLIMBS]) -> bool {
        self.eq_mask(a, b) != 0
    }

    /// All-ones iff `a == b`.
    fn eq_mask(&self, a: &[u64; IBZ_NLIMBS], b: &[u64; IBZ_NLIMBS]) -> u64 {
        let mut acc = 0u64;
        for i in 0..self.nl {
            acc |= a[i] ^ b[i];
        }
        !ct_nz(acc)
    }

    fn sub(&self, a: &[u64; IBZ_NLIMBS], b: &[u64; IBZ_NLIMBS]) -> [u64; IBZ_NLIMBS] {
        let nl = self.nl;
        let mut r = [0u64; IBZ_NLIMBS];
        let borrow = mp_sub_raw(&mut r, nl, a, nl, b, nl);
        // Through `ct_nz`'s optimisation barrier: with a bare
        // `borrow.wrapping_neg()` LLVM split the level-V instance into two
        // paths on `borrow` (adding `n` or not), a branch on the operands.
        let m = ct_nz(borrow);
        let mut nm = [0u64; IBZ_NLIMBS];
        for i in 0..nl {
            nm[i] = self.n[i] & m;
        }
        let mut s = [0u64; IBZ_NLIMBS];
        mp_add_raw(&mut s, nl, &r, nl, &nm, nl);
        s
    }

    fn add(&self, a: &[u64; IBZ_NLIMBS], b: &[u64; IBZ_NLIMBS]) -> [u64; IBZ_NLIMBS] {
        let mut r = [0u64; IBZ_NLIMBS];
        let c = mp_add_raw(&mut r, self.nl, a, self.nl, b, self.nl);
        self.reduce_once(&r, c)
    }

    fn zero(&self) -> [u64; IBZ_NLIMBS] {
        [0u64; IBZ_NLIMBS]
    }

    fn to_ibz(&self, a: &[u64; IBZ_NLIMBS], bitlen: i32) -> Ibz {
        let v = self.from_mont(a);
        let mut r = Ibz::INIT0;
        let k = self.nl.min(nlimbs(bitlen));
        r.limbs[..k].copy_from_slice(&v[..k]);
        r.bitlen = bitlen;
        r
    }
}

// ---------------------------------------------------------------------------
// Constant-time number theory helpers: small moduli and Jacobi symbols.
// ---------------------------------------------------------------------------

/// `x mod d` for `x < 2^64` and a public `2 ≤ d < 2^32`, with the public
/// `recip = ⌊(2^64 − 1)/d⌋`: the quotient estimate from the high product
/// is at most two short, fixed by masked subtractions. No division
/// instruction sees the secret operand.
#[inline]
fn ct_mod_small(x: u64, d: u64, recip: u64) -> u64 {
    let q = ((x as u128 * recip as u128) >> 64) as u64;
    let mut r = x.wrapping_sub(q.wrapping_mul(d));
    for _ in 0..2 {
        let lt = core::hint::black_box(
            ((((r as u128).wrapping_sub(d as u128)) >> 64) as u64 & 1).wrapping_neg(),
        );
        r = r.wrapping_sub(d & !lt);
    }
    r
}

/// `n mod m` for a public `2 ≤ m < 2^32`, reading the `NUM_LIMBS(bitlen)`
/// limbs as unsigned (the reference's `mod_digit`), in constant time:
/// half-limb steps keep every partial value below `2^64`.
fn mod_digit(n: &Ibz, m: u64) -> u64 {
    let recip = u64::MAX / m;
    let mut r = 0u64;
    for i in (0..nlimbs(n.bitlen)).rev() {
        r = ct_mod_small((r << 32) | (n.limbs[i] >> 32), m, recip);
        r = ct_mod_small((r << 32) | (n.limbs[i] & 0xffff_ffff), m, recip);
    }
    r
}

/// The binary (Stein) Jacobi iteration on `(x, y)`, `y` odd, over `l`
/// limbs for a fixed `iters`: when `x` is odd, swap in the larger of the
/// two (flipping the sign by quadratic reciprocity) and subtract; then
/// halve `x` (flipping by `(2/y)`). Each iteration at least halves `x·y`,
/// so `iters ≥ bits(x) + bits(y)` ends with `x = 0` and `y = gcd`.
/// Returns the sign parity and leaves `y` in place.
fn ct_jacobi_steps(x: &mut [u64], y: &mut [u64], l: usize, iters: i32) -> u64 {
    let mut t = 0u64;
    for _ in 0..iters {
        let odd = (x[0] & 1).wrapping_neg();
        let lt = odd & !ct_ge_raw(x, y, l);
        t ^= lt & ((x[0] & y[0]) >> 1) & 1;
        for i in 0..l {
            let d = lt & (x[i] ^ y[i]);
            x[i] ^= d;
            y[i] ^= d;
        }
        let mut borrow = 0u64;
        for i in 0..l {
            let d = (x[i] as u128).wrapping_sub((y[i] & odd) as u128 + borrow as u128);
            x[i] = d as u64;
            borrow = ((d >> 64) as u64) & 1;
        }
        t ^= ((y[0] >> 1) ^ (y[0] >> 2)) & 1;
        for i in 0..l - 1 {
            x[i] = (x[i] >> 1) | (x[i + 1] << 63);
        }
        x[l - 1] >>= 1;
    }
    t
}

/// The Jacobi symbol `(a / n)` of `a ≥ 0` and an odd `n > 0` given as
/// `l`-limb values with `bits(a) + bits(n) ≤ iters`, in constant time:
/// `+1`, `−1`, or `0` when `gcd(a, n) > 1`.
fn ct_jacobi_raw(a: &[u64], n: &[u64], l: usize, iters: i32) -> i32 {
    let mut x = [0u64; IBZ_NLIMBS];
    let mut y = [0u64; IBZ_NLIMBS];
    x[..l].copy_from_slice(&a[..l]);
    y[..l].copy_from_slice(&n[..l]);
    let t = ct_jacobi_steps(&mut x, &mut y, l, iters);
    let mut acc = y[0] ^ 1;
    for &w in &y[1..l] {
        acc |= w;
    }
    let unit = !ct_nz(acc);
    (1 - 2 * (t as i32)) & (unit as i32)
}

const SMALL_PRIMES: [u32; 171] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
    557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659,
    661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797,
    809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929,
    937, 941, 947, 953, 967, 971, 977, 983, 991, 997, 1009, 1013, 1019, 1021,
];

const JACOBI_BASES: [u32; 34] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139,
];

impl Ibz {
    /// A zero-initialised `ibz_t x = { 0 }` (bit length 0).
    pub(crate) const INIT0: Ibz = Ibz {
        bitlen: 0,
        limbs: [0u64; IBZ_NLIMBS],
    };
    pub(crate) const ZERO: Ibz = Ibz::from_raw(1, &[0]);
    pub(crate) const ONE: Ibz = Ibz::from_raw(2, &[1]);
    pub(crate) const TWO: Ibz = Ibz::from_raw(3, &[2]);
    pub(crate) const THREE: Ibz = Ibz::from_raw(3, &[3]);

    pub(crate) const fn from_raw(bitlen: i32, limbs: &[u64]) -> Ibz {
        let mut l = [0u64; IBZ_NLIMBS];
        let mut i = 0;
        while i < limbs.len() {
            l[i] = limbs[i];
            i += 1;
        }
        Ibz { bitlen, limbs: l }
    }

    /// `ibz_init`.
    pub(crate) fn new() -> Ibz {
        Ibz::set(0, 0)
    }

    fn normalise(&mut self) {
        let n = nlimbs(self.bitlen);
        let b = self.bitlen - NB * (n as i32 - 1);
        self.limbs[n - 1] &= u64::MAX >> (NB - b);
        propagate_bit(&mut self.limbs[n - 1], b - 1);
    }

    /// `ibz_set(a, x, bitlen)`.
    pub(crate) fn set(x: i64, bitlen: i32) -> Ibz {
        let mut bitlen = bitlen;
        bitlen += (bitlen == 0) as i32;
        let flag = (bitlen <= 32) as i32;
        let mut a = Ibz::INIT0;
        a.bitlen = flag * bitlen + (1 - flag) * 32;
        a.limbs[0] = x as u64;
        a.normalise();
        a
    }

    #[inline]
    pub(crate) fn get_bound(&self) -> i32 {
        self.bitlen
    }

    /// `ibz_set_bound`.
    pub(crate) fn set_bound(&mut self, bitlen: i32) {
        let bitlen = bitlen.clamp(0, MAXB);
        if bitlen == self.bitlen {
            return;
        }
        if bitlen > self.bitlen {
            let n0 = nlimbs(self.bitlen);
            let n1 = nlimbs(bitlen);
            let bit = if n0 > 0 { self.limbs[n0 - 1] >> 63 } else { 0 };
            for i in n0..n1 {
                self.limbs[i] = bit.wrapping_neg();
            }
            self.bitlen = bitlen;
        } else {
            self.bitlen = bitlen + (bitlen == 0) as i32;
            self.normalise();
        }
    }

    pub(crate) fn with_bound(mut self, bitlen: i32) -> Ibz {
        self.set_bound(bitlen);
        self
    }

    /// `ibz_set_bound_ct`.
    pub(crate) fn set_bound_ct(&mut self, bitlen: i32) {
        let bitlen = bitlen.clamp(0, MAXB);
        if bitlen >= self.bitlen {
            let n0 = nlimbs(self.bitlen);
            let n1 = nlimbs(bitlen);
            let bit = if n0 > 0 { self.limbs[n0 - 1] >> 63 } else { 0 };
            for i in n0..n1 {
                self.limbs[i] = bit.wrapping_neg();
            }
            self.bitlen = bitlen;
        } else {
            self.bitlen = bitlen + (bitlen == 0) as i32;
            let n = nlimbs(self.bitlen);
            let b = self.bitlen - NB * (n as i32 - 1);
            let mask_p = if b >= NB { u64::MAX } else { (1u64 << b) - 1 };
            let signmask = ((self.limbs[n - 1] >> (b - 1)) & 1).wrapping_neg();
            self.limbs[n - 1] = (self.limbs[n - 1] & mask_p) | (signmask & !mask_p);
        }
    }

    /// `ibz_copy_bits`.
    pub(crate) fn copy_bits(source: &[u64], bitlen: i32) -> Ibz {
        let mut t = Ibz::INIT0;
        let n = nlimbs(bitlen);
        t.limbs[..n].copy_from_slice(&source[..n]);
        t.bitlen = bitlen + 1;
        let n1 = nlimbs(t.bitlen);
        if n1 > n {
            t.limbs[n1 - 1] = 0;
        } else {
            let j = bitlen - NB * (n1 as i32 - 1);
            t.limbs[n1 - 1] &= (1u64 << j) - 1;
        }
        t
    }

    /// `ibz_copy_digits`.
    pub(crate) fn copy_digits(source: &[u64], numwords: usize) -> Ibz {
        Ibz::copy_bits(source, numwords as i32 * NB)
    }

    /// `ibz_to_digits`: writes the `NUM_LIMBS(bitsize)` significant limbs of a
    /// non-negative value, leaving the rest of `target` as it is. That
    /// count is secret for a secret value, so every limb the bound allows is
    /// visited and written through a mask.
    pub(crate) fn to_digits(&self, target: &mut [u64]) {
        let n = nlimbs(self.bitsize()) as u64;
        let k = target.len().min((nlimbs(self.bitlen) + 1).min(IBZ_NLIMBS));
        for i in 0..k {
            let keep = (((i as u64).wrapping_sub(n) >> 63) & 1).wrapping_neg();
            target[i] = ct_sel(core::hint::black_box(keep), self.limbs[i], target[i]);
        }
    }

    /// `ibz_to_digit_array`: zero-fills `target` then writes the digits.
    pub(crate) fn to_digit_array(&self, target: &mut [u64]) {
        for x in target.iter_mut() {
            *x = 0;
        }
        self.to_digits(target);
    }

    /// `ibz_get`: the value mod 2^32 as `i32`.
    #[inline]
    pub(crate) fn get(&self) -> i32 {
        self.limbs[0] as u32 as i32
    }

    #[inline]
    pub(crate) fn sign_mask(&self) -> u64 {
        // ~(digit_t)ibz_is_positive
        let n = nlimbs(self.bitlen);
        (self.limbs[n - 1] >> 63).wrapping_neg()
    }

    /// `ibz_add`.
    pub(crate) fn add(&self, b: &Ibz) -> Ibz {
        let a = self;
        let la = nlimbs(a.bitlen);
        let lb = nlimbs(b.bitlen);
        let a_hi = a.sign_mask();
        let b_hi = b.sign_mask();
        let n = (a.bitlen.max(b.bitlen) + 1).min(MAXB);
        let mut sum = Ibz::INIT0;
        sum.bitlen = n;
        let mut carry = 0u64;
        for i in 0..nlimbs(n) {
            let x = if i < la { a.limbs[i] } else { a_hi };
            let y = if i < lb { b.limbs[i] } else { b_hi };
            let s = x as u128 + y as u128 + carry as u128;
            sum.limbs[i] = s as u64;
            carry = (s >> 64) as u64;
        }
        sum
    }

    /// `ibz_sub`.
    pub(crate) fn sub(&self, b: &Ibz) -> Ibz {
        let a = self;
        let la = nlimbs(a.bitlen);
        let lb = nlimbs(b.bitlen);
        let a_hi = a.sign_mask();
        let b_hi = b.sign_mask();
        let n = (a.bitlen.max(b.bitlen) + 1).min(MAXB);
        let mut diff = Ibz::INIT0;
        diff.bitlen = n;
        let mut borrow = 0u64;
        for i in 0..nlimbs(n) {
            let x = if i < la { a.limbs[i] } else { a_hi };
            let y = if i < lb { b.limbs[i] } else { b_hi };
            let d = (x as u128).wrapping_sub(y as u128 + borrow as u128);
            diff.limbs[i] = d as u64;
            borrow = ((d >> 64) as u64) & 1;
        }
        diff
    }

    /// `ibz_mul`.
    pub(crate) fn mul(&self, b: &Ibz) -> Ibz {
        let a = self;
        let m1_is_neg = a.sign_mask();
        let m2_is_neg = b.sign_mask();
        let m1 = a.cneg(m1_is_neg);
        let m2 = b.cneg(m2_is_neg);
        let mut res = Ibz::INIT0;
        res.bitlen = (a.bitlen + b.bitlen - 1).min(MAXB);
        let n1 = nlimbs(m1.bitlen);
        let n2 = nlimbs(m2.bitlen);
        for i in 0..n1 {
            let mut carry: u64 = 0;
            let n3 = n2.min(IBZ_NLIMBS - i);
            // No shortcut for a zero limb (the reference's `x == 0` skip
            // gives the same result but branches on the operand's value,
            // which is secret in the lattice reduction and elsewhere).
            let x = m1.limbs[i] as u128;
            for j in 0..n3 {
                let s = x * m2.limbs[j] as u128 + res.limbs[i + j] as u128 + carry as u128;
                res.limbs[i + j] = s as u64;
                carry = (s >> 64) as u64;
            }
            if i + n2 < IBZ_NLIMBS {
                res.limbs[i + n2] = carry;
            }
        }
        res.cneg(m1_is_neg ^ m2_is_neg)
    }

    /// `ibz_neg`.
    pub(crate) fn neg(&self) -> Ibz {
        let n = nlimbs(self.bitlen);
        let mut out = *self;
        let mut carry = 1u64;
        for i in 0..n {
            let t = (!self.limbs[i]) as u128 + carry as u128;
            out.limbs[i] = t as u64;
            carry = (t >> 64) as u64;
        }
        out
    }

    /// `ibz_cneg`: `−a` if `mask` is all-ones, `a` if zero.
    pub(crate) fn cneg(&self, mask: u64) -> Ibz {
        let n = nlimbs(self.bitlen);
        let mut out = *self;
        let mut carry = (mask & 1) as u128;
        for i in 0..n {
            let t = (self.limbs[i] ^ mask) as u128 + carry;
            out.limbs[i] = t as u64;
            carry = t >> 64;
        }
        out
    }

    /// `ibz_abs`.
    pub(crate) fn abs(&self) -> Ibz {
        self.cneg(self.sign_mask())
    }

    /// `ibz_cswap` with an all-ones/all-zeros condition.
    pub(crate) fn cswap(a: &mut Ibz, b: &mut Ibz, cond: u64) {
        for i in 0..IBZ_NLIMBS {
            let t = cond & (a.limbs[i] ^ b.limbs[i]);
            a.limbs[i] ^= t;
            b.limbs[i] ^= t;
        }
        let t1 = (cond as i32) & (a.bitlen ^ b.bitlen);
        a.bitlen ^= t1;
        b.bitlen ^= t1;
    }

    /// `|a|` over the public width of `a`'s bound (higher limbs zero),
    /// that width, and the sign mask.
    fn abs_raw(&self) -> ([u64; IBZ_NLIMBS], usize, u64) {
        let neg = self.sign_mask();
        let c = self.cneg(neg);
        let n = nlimbs(self.bitlen);
        let mut l = [0u64; IBZ_NLIMBS];
        l[..n].copy_from_slice(&c.limbs[..n]);
        (l, n, neg)
    }

    /// `|a| = q·|b| + r` with `0 ≤ r < |b|`, in constant time over the
    /// public widths of the bounds: `(q, r, sign(a), sign(b))`, `q` under
    /// `a`'s bound and `r` under `b`'s, both non-negative.
    fn divmod_abs(a: &Ibz, b: &Ibz) -> (Ibz, Ibz, u64, u64) {
        let (ua, la, a_neg) = a.abs_raw();
        let (ub, lb, b_neg) = b.abs_raw();
        let mut qb = [0u64; DS];
        let mut rb = [0u64; DS];
        ct_divmod_raw(&mut qb, &mut rb, &ua, la, &ub, lb);
        let mut q = Ibz::INIT0;
        q.limbs[..la].copy_from_slice(&qb[..la]);
        q.bitlen = a.bitlen;
        let mut r = Ibz::INIT0;
        r.limbs[..lb].copy_from_slice(&rb[..lb]);
        r.bitlen = b.bitlen;
        (q, r, a_neg, b_neg)
    }

    /// `ibz_div`: truncating division, returns `(quotient, remainder)`
    /// under the bounds of `a` and `b`. Constant time in the values (the
    /// reference's Knuth division and sign fix-ups branch on them).
    pub(crate) fn div(a: &Ibz, b: &Ibz) -> (Ibz, Ibz) {
        let (q, r, a_neg, b_neg) = Ibz::divmod_abs(a, b);
        (q.cneg(a_neg ^ b_neg), r.cneg(a_neg))
    }

    /// `ibz_div_2exp` (logical shift of the stored limbs, like the reference).
    pub(crate) fn div_2exp(&self, exp: u32) -> Ibz {
        let mut q = *self;
        if exp == 0 {
            return q;
        }
        let iexp = (exp as i32).min(MAXB);
        multiple_mp_shiftr(&mut q.limbs, iexp as u32, nlimbs(self.bitlen));
        q.bitlen = if iexp < self.bitlen {
            self.bitlen - iexp
        } else {
            1
        };
        q
    }

    /// `ibz_mul_2exp`.
    pub(crate) fn mul_2exp(&self, exp: u32) -> Ibz {
        let mut p = *self;
        if exp == 0 {
            return p;
        }
        let iexp = (exp as i32).min(MAXB);
        let bitlen_out = (self.bitlen + iexp).min(MAXB);
        p.set_bound(bitlen_out);
        multiple_mp_shiftl(&mut p.limbs, iexp as u32, nlimbs(bitlen_out));
        p
    }

    /// `ibz_two_adic` (`0` for zero), scanning every limb of the bound.
    pub(crate) fn two_adic(&self) -> i32 {
        let nwords = nlimbs(self.bitlen);
        let mut found = 0u64;
        let mut res = 0i32;
        for i in 0..nwords {
            let w = self.limbs[i];
            let take = ct_nz(w) & !found;
            res = ct_sel_i32(take, i as i32 * 64 + ct_trailing_zeros(w), res);
            found |= take;
        }
        res
    }

    /// `ibz_mod`: the remainder in `[0, |b|)`, constant time in the values.
    ///
    /// The bound is `b`'s. The reference reaches a negative remainder of a
    /// negative `a` and adds `|b|` to it, which leaves the bound one bit
    /// larger exactly when `a < 0` and `b ∤ a`, a secret predicate. The
    /// value is in `[0, |b|)` either way and fits `b`'s bound, so the bound
    /// here is always `b`'s: it sizes the later arithmetic, never a value
    /// (the KATs agree with the reference with this bound and with the
    /// looser `b.bitlen + 1` throughout).
    pub(crate) fn modulo(a: &Ibz, b: &Ibz) -> Ibz {
        let (_, r, a_neg, _) = Ibz::divmod_abs(a, b);
        let (ub, lb, _) = b.abs_raw();
        let flip = a_neg & r.ct_nonzero_mask();
        // |b| − r for a negative a with a nonzero remainder, else r.
        let mut out = r;
        let mut borrow = 0u64;
        for i in 0..lb {
            let d = (ub[i] as u128).wrapping_sub(r.limbs[i] as u128 + borrow as u128);
            borrow = ((d >> 64) as u64) & 1;
            out.limbs[i] = ct_sel(flip, d as u64, r.limbs[i]);
        }
        out
    }

    /// `ibz_mod2exp`.
    pub(crate) fn mod2exp(&self, exp: u32) -> Ibz {
        let mut r = *self;
        r.set_bound(exp as i32 + 1);
        let nwords = nlimbs(exp as i32 + 1);
        let q = (exp >> 6) as usize;
        let rr = exp & 63;
        if q < nwords {
            r.limbs[q] &= (1u64 << rr) - 1;
            for i in q + 1..nwords {
                r.limbs[i] = 0;
            }
        }
        r
    }

    /// `ibz_mod_ui`.
    pub(crate) fn mod_ui(&self, d: u64) -> u64 {
        let d_ibz = Ibz::copy_bits(&[d], 64);
        let r = Ibz::modulo(self, &d_ibz);
        r.limbs[0]
    }

    /// `ibz_divides`: `b | a`.
    pub(crate) fn divides(a: &Ibz, b: &Ibz) -> bool {
        Ibz::modulo(a, b).is_zero()
    }

    /// `ibz_pow`.
    pub(crate) fn pow(&self, e: u32) -> Ibz {
        let mut e = e;
        let mut r0 = Ibz::ONE;
        let mut r1 = *self;
        while e != 0 {
            if e & 1 == 1 {
                r0 = r0.mul(&r1);
            }
            e >>= 1;
            if e != 0 {
                r1 = r1.mul(&r1);
            }
        }
        r0
    }

    /// `ibz_cmp`: `+1`, `0`, `−1`. The signed difference over the wider
    /// bound plus one sign word, with no early exit.
    pub(crate) fn cmp(&self, b: &Ibz) -> i32 {
        let a = self;
        let la = nlimbs(a.bitlen);
        let lb = nlimbs(b.bitlen);
        let a_hi = (a.limbs[la - 1] >> 63).wrapping_neg();
        let b_hi = (b.limbs[lb - 1] >> 63).wrapping_neg();
        let mut borrow = 0u64;
        let mut nz = 0u64;
        for i in 0..la.max(lb) {
            let x = if i < la { a.limbs[i] } else { a_hi };
            let y = if i < lb { b.limbs[i] } else { b_hi };
            let d = (x as u128).wrapping_sub(y as u128 + borrow as u128);
            nz |= d as u64;
            borrow = ((d >> 64) as u64) & 1;
        }
        let top = a_hi.wrapping_sub(b_hi).wrapping_sub(borrow);
        ct_cmp_result(nz | top, top >> 63)
    }

    pub(crate) fn cmp_int32(&self, y: i32) -> i32 {
        self.cmp(&Ibz::set(y as i64, 32))
    }

    /// All-ones iff the value is zero (every limb of the bound is read).
    #[inline]
    pub(crate) fn zero_mask(&self) -> u64 {
        let mut acc = 0u64;
        for &x in &self.limbs[..nlimbs(self.bitlen)] {
            acc |= x;
        }
        !ct_nz(acc)
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.zero_mask() != 0
    }

    pub(crate) fn is_one(&self) -> bool {
        let mut acc = self.limbs[0] ^ 1;
        for &x in &self.limbs[1..nlimbs(self.bitlen)] {
            acc |= x;
        }
        ct_nz(acc) == 0
    }

    /// `ibz_is_positive` (zero counts as positive).
    #[inline]
    pub(crate) fn is_positive(&self) -> bool {
        let n = nlimbs(self.bitlen);
        self.limbs[n - 1] >> 63 == 0
    }

    #[inline]
    pub(crate) fn is_even(&self) -> bool {
        self.limbs[0] & 1 == 0
    }

    #[inline]
    pub(crate) fn is_odd(&self) -> bool {
        self.limbs[0] & 1 == 1
    }

    /// `ibz_rand_interval_with_domain`: uniform in `[a, b]`.
    pub(crate) fn rand_interval(prng: &mut PrngDomain, a: &Ibz, b: &Ibz) -> Ibz {
        let mut bma = b.sub(a);
        bma = bma.add(&Ibz::ONE);
        let numbits = b.bitlen + 64;
        let numbytes = ((numbits + 7) / 8) as usize;
        let numwords = (numbits / NB + 1) as usize;
        let padlen = numbits - (numwords as i32 - 1) * NB;
        let mut t = Ibz::INIT0;
        let mut bytes = [0u8; IBZ_NLIMBS * 8];
        prng.fill(&mut bytes[..numbytes]);
        for i in 0..numwords {
            let mut w = [0u8; 8];
            w.copy_from_slice(&bytes[8 * i..8 * i + 8]);
            t.limbs[i] = u64::from_le_bytes(w);
        }
        bytes[..numbytes].zeroize();
        t.limbs[numwords - 1] &= (1u64 << padlen).wrapping_sub(1);
        t.bitlen = numbits + 1;
        t = t.add(&bma);
        t = Ibz::modulo(&t, &bma);
        let mut r = a.add(&t);
        r.set_bound(b.bitlen);
        r
    }

    /// [`Ibz::rand_interval`] for an upper end `b` whose reference bit
    /// bound `b_bitlen` is secret (it was derived from a secret value's bit
    /// size), `b.bitlen` being a public upper bound on it and `min_bitlen`
    /// a public lower bound.
    ///
    /// The reference draws `⌈(b_bitlen + 64) / 8⌉` bytes, so the stream
    /// position afterwards is secret. This draws exactly the same bytes and
    /// advances the stream by exactly the same amount, in constant time: the
    /// longest possible draw is read with [`PrngDomain::fill_secret_len`]
    /// and masked to `b_bitlen + 64` bits. The result (the same value) has
    /// the public bound `b.bitlen`.
    pub(crate) fn rand_interval_secret_bound(
        prng: &mut PrngDomain,
        a: &Ibz,
        b: &Ibz,
        b_bitlen: i32,
        min_bitlen: i32,
    ) -> Ibz {
        let bma = b.sub(a).add(&Ibz::ONE);
        let numbits = b_bitlen + 64;
        let max_bits = b.bitlen + 64;
        let max_bytes = ((max_bits + 7) / 8) as usize;
        let min_bytes = ((min_bitlen + 64 + 7) / 8) as usize;
        let numwords = (max_bits / NB + 1) as usize;
        debug_assert!(numwords <= IBZ_NLIMBS && max_bytes <= MAX_SECRET_READ);
        let mut bytes = [0u8; (IBZ_NLIMBS + 1) * 8];
        prng.fill_secret_len(
            &mut bytes[..max_bytes],
            ((numbits + 7) / 8) as usize,
            min_bytes,
        );
        let mut t = Ibz::INIT0;
        for i in 0..numwords {
            let mut w = [0u8; 8];
            w.copy_from_slice(&bytes[8 * i..8 * i + 8]);
            // Keep the bits below `numbits`: all of the word when
            // `d >= 64`, none when `d <= 0`, the low `d` bits otherwise.
            let d = numbits - i as i32 * NB;
            let full = ((63 - d) >> 31) as i64 as u64;
            let pos = ((-d) >> 31) as i64 as u64;
            let part = (1u64 << (d & 63)).wrapping_sub(1);
            t.limbs[i] = u64::from_le_bytes(w) & (full | (part & pos));
        }
        // The bytes past the draw's (secret) length are the next draw's.
        bytes[..max_bytes].zeroize();
        t.bitlen = max_bits + 1;
        let t = Ibz::modulo(&t.add(&bma), &bma);
        let mut r = a.add(&t);
        r.set_bound(b.bitlen);
        r
    }

    /// `ibz_rand_interval_minm_m_with_domain`: uniform in `[−m, m]`.
    pub(crate) fn rand_interval_minm_m(prng: &mut PrngDomain, m: i32) -> Ibz {
        let mut mm = Ibz::set(m as i64, 32);
        mm = mm.add(&mm);
        let r = Ibz::rand_interval(prng, &Ibz::ZERO, &mm);
        let mm = Ibz::set(m as i64, 32);
        let mut r = r.sub(&mm);
        r.set_bound(32);
        r
    }

    /// `ibz_bitsize` (reference semantics, including its sign handling):
    /// the highest limb that differs from the sign word decides, and for a
    /// negative value a carry comes in when every limb below it is zero.
    /// Every limb of the bound is scanned; the top limb is selected with
    /// masks.
    pub(crate) fn bitsize(&self) -> i32 {
        let n = nlimbs(self.bitlen);
        let sign = (self.limbs[n - 1] >> 63).wrapping_neg();
        let mut found = 0u64;
        let mut top_i = 0i32;
        let mut top_d = 0u64;
        let mut top_carry = 0u64;
        // All-ones while every limb below the current one is zero.
        let mut lower_zero = u64::MAX;
        for i in 0..n {
            let w = self.limbs[i];
            let ne = ct_nz(w ^ sign);
            top_i = ct_sel_i32(ne, i as i32, top_i);
            top_d = ct_sel(ne, w ^ sign, top_d);
            top_carry = ct_sel(ne, lower_zero, top_carry);
            found |= ne;
            lower_zero &= !ct_nz(w);
        }
        let d = top_d.wrapping_add(top_carry & sign & 1);
        let l = top_i * NB;
        let res = ct_sel_i32(ct_nz(d), l + ct_limb_bit_length(d), l + NB + 1);
        ct_sel_i32(found, res, (sign & 1) as i32)
    }

    /// `ibz_bitsize_ct`.
    pub(crate) fn bitsize_ct(&self) -> i32 {
        let nwords = nlimbs(self.bitlen);
        if nwords == 0 {
            return 0;
        }
        let abs_a = self.cneg(self.sign_mask());
        let mut top_word = 0u64;
        let mut top_idx = 0u64;
        let mut found = 0u64;
        for i in (0..nwords).rev() {
            let w = abs_a.limbs[i];
            let nz = (w | w.wrapping_neg()) >> 63;
            let take = core::hint::black_box((nz & (1 - found)).wrapping_neg());
            top_word = (top_word & !take) | (w & take);
            top_idx = (top_idx & !take) | (i as u64 & take);
            found |= nz;
        }
        top_idx as i32 * NB + ct_limb_bit_length(top_word)
    }

    /// `ibz_size_in_base`.
    pub(crate) fn size_in_base(&self, base: i32) -> i32 {
        if base < 2 {
            return 0;
        }
        let n = self.bitsize();
        if n == 0 {
            return 0;
        }
        if base & (base - 1) == 0 {
            let k = digit_bitlen(base as u64) - 1;
            return (n + k - 1) / k;
        }
        let b = digit_bitlen(base as u64) - 1;
        (n + b - 1) / b + 1
    }

    /// `ibz_mul_by_int_and_set_bound` (constant time in the values).
    pub(crate) fn mul_by_int_and_set_bound(&self, b: i32, result_bound: i32) -> Ibz {
        let xs = ((b < 0) as u64).wrapping_neg();
        let xmag = ((b as i64 as u64) ^ xs).wrapping_sub(xs);
        let la = nlimbs(self.bitlen);
        let as_ = if la > 0 {
            (self.limbs[la - 1] >> 63).wrapping_neg()
        } else {
            0
        };
        let mut prod = self.cneg(as_);
        let n = nlimbs(result_bound);
        let mut carry: u128 = 0;
        for i in 0..n {
            let ai = if i < la { prod.limbs[i] } else { 0 };
            let t = ai as u128 * xmag as u128 + carry;
            prod.limbs[i] = t as u64;
            carry = t >> 64;
        }
        prod.bitlen = n as i32 * NB;
        let mut prod = prod.cneg(as_ ^ xs);
        prod.set_bound_ct(result_bound);
        prod
    }

    pub(crate) fn add_and_set_bound(&self, b: &Ibz, result_bound: i32) -> Ibz {
        let mut s = self.add(b);
        s.set_bound_ct(result_bound);
        s
    }

    pub(crate) fn add_int_and_set_bound(&self, b: i32, result_bound: i32) -> Ibz {
        let bb = Ibz::set(b as i64, 32);
        let mut s = self.add(&bb);
        s.set_bound(result_bound);
        s
    }

    /// `ibz_extract_u64`: bits `[offset, offset+64)` of `|a|`.
    pub(crate) fn extract_u64(&self, offset: i32) -> u64 {
        let abs_a = self.cneg(self.sign_mask());
        let n = nlimbs(abs_a.bitlen);
        let word_off = (offset >> 6) as isize;
        let bit_off = (offset & 63) as u32;
        let mut w = [0u64; 2];
        for (j, wj) in w.iter_mut().enumerate() {
            let mut acc = 0u64;
            for idx in 0..n {
                let hit = core::hint::black_box(
                    (((idx as isize ^ (word_off + j as isize)) == 0) as u64).wrapping_neg(),
                );
                acc |= abs_a.limbs[idx] & hit;
            }
            *wj = acc;
        }
        (w[0] >> bit_off) | ((w[1] << 1) << (63 - bit_off))
    }

    /// `ibz_extract_i64`.
    pub(crate) fn extract_i64(&self, offset: i32) -> i64 {
        let u = self.extract_u64(offset) & ((1u64 << 63) - 1);
        let s: i64 = if self.is_positive() { 1 } else { -1 };
        s * (u as i64)
    }

    // -----------------------------------------------------------------------
    // Number theory.
    // -----------------------------------------------------------------------

    /// `ibz_gcd`, constant time in the values: divsteps over the public
    /// bound of the inputs (the reference runs Lehmer's algorithm). The
    /// result has the larger input bound; for `gcd(0, 0) = 0` the
    /// reference gives the bound 1 (a degenerate input every caller treats
    /// as an error).
    pub(crate) fn gcd(a: &Ibz, b: &Ibz) -> Ibz {
        let n = a.bitlen.max(b.bitlen);
        let l = nlimbs(n);
        let (ua, _, _) = a.abs_raw();
        let (ub, _, _) = b.abs_raw();
        let mut g = Ibz::INIT0;
        ct_gcd_raw(&mut g.limbs, &ua, &ub, l, n);
        g.bitlen = n;
        g
    }

    /// The extended Euclidean coefficients of `|x|` and `|y|` in the
    /// reference's order (`|x| ≥ |y|` decides which one leads), as values
    /// under the bound `n + 1`: `(g, cx, cy)` with `cx·|x| + cy·|y| = g`.
    fn eea_abs(ux: &[u64], uy: &[u64], n: i32, bits: i32) -> (Ibz, Ibz, Ibz) {
        let l = nlimbs(n);
        let ge = ct_ge_raw(ux, uy, l);
        let mut x = [0u64; IBZ_NLIMBS];
        let mut y = [0u64; IBZ_NLIMBS];
        ct_sel_raw(&mut x, ge, ux, uy, l);
        ct_sel_raw(&mut y, ge, uy, ux, l);
        let mut g = Ibz::INIT0;
        let mut s = Ibz::INIT0;
        let mut t = Ibz::INIT0;
        let (s_neg, t_neg) = ct_eea_raw(&mut g.limbs, &mut s.limbs, &mut t.limbs, &x, &y, l, bits);
        g.bitlen = n;
        let bl = (n + 1).min(MAXB);
        s.bitlen = bl;
        t.bitlen = bl;
        let mut cx = s.cneg(s_neg);
        let mut cy = t.cneg(t_neg);
        Ibz::cswap(&mut cx, &mut cy, !ge);
        (g, cx, cy)
    }

    /// `ibz_xgcd`: `(gcd, u, v)` with `gcd = u·a + v·b`, the coefficients
    /// the reference's extended Euclid gives (see [`ct_eea_raw`]), under
    /// the larger input bound; constant time in the values.
    pub(crate) fn xgcd(a: &Ibz, b: &Ibz) -> (Ibz, Ibz, Ibz) {
        let n = a.bitlen.max(b.bitlen);
        let (ua, _, a_neg) = a.abs_raw();
        let (ub, _, b_neg) = b.abs_raw();
        let (g, mut ca, mut cb) = Ibz::eea_abs(&ua, &ub, n, n);
        // The reference truncates the coefficients to the bound `n`; that
        // changes nothing unless `n` is too small for them (`n = 1`).
        ca.set_bound(n);
        cb.set_bound(n);
        (g, ca.cneg(a_neg), cb.cneg(b_neg))
    }

    /// `ibz_crt`.
    pub(crate) fn crt(a1: &Ibz, a2: &Ibz, m1: &Ibz, m2: &Ibz) -> Ibz {
        let (u, _ok) = Ibz::invmod(m1, m2);
        let diff_a = a2.sub(a1);
        let prod = diff_a.mul(&u);
        let r = Ibz::modulo(&prod, m2);
        let prod = m1.mul(&r);
        let x0 = a1.add(&prod);
        let prod = m1.mul(m2);
        Ibz::modulo(&x0, &prod)
    }

    /// `ibz_legendre`: the Jacobi symbol `(a / p)` of `a ≥ 0` for an odd
    /// `p > 0`, constant time in the values (binary steps over the public
    /// bounds; the reference loops until its value reaches 1). `0` for
    /// `a = 0`, like the reference; the reference does not terminate when
    /// `gcd(a, p) > 1` otherwise, where this returns `0`.
    pub(crate) fn legendre(a: &Ibz, p: &Ibz) -> i32 {
        let l = nlimbs(a.bitlen.max(p.bitlen));
        let (ua, _, _) = a.abs_raw();
        let (up, _, _) = p.abs_raw();
        let j = ct_jacobi_raw(&ua, &up, l, a.bitlen + p.bitlen);
        j & !(a.zero_mask() as i32)
    }

    /// `ibz_invmod`: returns `(inverse in [0, mod), exists)`, constant
    /// time in the values. Like the reference, the inverse is the extended
    /// Euclidean coefficient of `|a|` (against `m`'s limbs read as
    /// unsigned), signed like `a` and reduced mod `m`, also when it does
    /// not exist.
    pub(crate) fn invmod(a: &Ibz, m: &Ibz) -> (Ibz, bool) {
        let n = a.bitlen.max(m.bitlen);
        let l = nlimbs(n);
        let (ua, _, a_neg) = a.abs_raw();
        let mut um = [0u64; IBZ_NLIMBS];
        let ml = nlimbs(m.bitlen);
        um[..ml].copy_from_slice(&m.limbs[..ml]);
        let (g, ca, _) = Ibz::eea_abs(&ua, &um, n, 64 * l as i32);
        let inv = Ibz::modulo(&ca.cneg(a_neg), m);
        (inv, g.is_one())
    }

    fn invmod_2e(a: &Ibz, e: i32) -> (Ibz, bool) {
        if e == 0 {
            return (Ibz::set(0, 1), true);
        }
        let exists = a.is_odd();
        let mut x = Ibz::ONE;
        let mut prec = 1;
        while prec < e {
            let next = (2 * prec).min(e);
            let mut t = a.mul(&x);
            t = Ibz::TWO.sub(&t);
            x = x.mul(&t);
            x = x.mod2exp(next as u32);
            prec = next;
        }
        (x.mod2exp(e as u32), exists)
    }

    /// `ibz_invmat`: in-place inverse of `[[r1, r2], [s1, s2]]` mod `2^e`.
    pub(crate) fn invmat(r1: &mut Ibz, r2: &mut Ibz, s1: &mut Ibz, s2: &mut Ibz, e: i32) -> bool {
        let mut a = *r1;
        let mut b = *r2;
        let mut c = *s1;
        let mut d = *s2;
        for x in [&mut a, &mut b, &mut c, &mut d] {
            if x.bitlen > e + 1 {
                x.bitlen = e + 1;
            }
        }
        let det = a.mul(&d).sub(&b.mul(&c));
        let exists = det.is_odd();
        let (det, _) = Ibz::invmod_2e(&det, e);
        *r1 = d.mul(&det).mod2exp(e as u32);
        *r2 = b.neg().mul(&det).mod2exp(e as u32);
        *s1 = c.neg().mul(&det).mod2exp(e as u32);
        *s2 = a.mul(&det).mod2exp(e as u32);
        exists
    }

    /// `ibz_sqrt_floor`, with the reference's bound on the result
    /// (`(b + 1) / 2 + 1` for a `b`-bit input; secret when the input is).
    pub(crate) fn sqrt_floor(&self) -> Ibz {
        let (mut r, bitlen) = self.sqrt_floor_bounded(64 * nlimbs(self.bitlen) as i32);
        r.bitlen = bitlen;
        r
    }

    /// `ibz_sqrt_floor` of `self >= 0` whose bit size is at most the public
    /// `cap`: returns the root with the public bound `(cap + 1) / 2 + 1`,
    /// and the bound the reference gives it (`(b + 1) / 2 + 1` for a
    /// `b`-bit input, `1` for zero), which is secret when `self` is.
    ///
    /// The bit size is found by a masked scan, the Newton start `2^⌈b/2⌉`
    /// by a constant-time shift, and the Newton iteration runs a fixed
    /// number of constant-time steps for the public `cap`, so this is
    /// constant time in the value.
    pub(crate) fn sqrt_floor_bounded(&self, cap: i32) -> (Ibz, i32) {
        let n = nlimbs(self.bitlen);
        let mut b_eff = 0i32;
        for i in 0..n {
            let w = self.limbs[i];
            b_eff = ct_sel_i32(ct_nz(w), i as i32 * NB + ct_limb_bit_length(w), b_eff);
        }
        let zero = !ct_nz(b_eff as u64);
        // Newton on the unsigned magnitude; a zero input runs on 1 and is
        // masked back to 0 (the reference returns early).
        let mut a = Ibz::INIT0;
        a.limbs[..n].copy_from_slice(&self.limbs[..n]);
        a.limbs[0] |= zero & 1;
        a.bitlen = (cap + 1).min(MAXB);
        let b = b_eff | (zero & 1) as i32;
        let half_cap = (cap + 1) / 2;
        let x_bitlen = a.bitlen.max(half_cap + 2);
        let mut x = Ibz::ONE.ct_shl((b + 1) / 2, half_cap, x_bitlen);
        // The reference iterates until the step stops decreasing. From
        // `2^⌈b/2⌉ ≤ 2·√a` the relative error ε obeys ε' ≤ ε²/2, so after
        // `k` steps it is below `2^(1 − 2^k)`, under `1/√a` once
        // `2^k > b/2 + 1`; then at most one step reaches `⌊√a⌋` and one
        // more sees no decrease. `bits(cap) + 4` steps cover that for every
        // `b ≤ cap`; the later ones keep `x` through a mask.
        let iters = (32 - (cap.max(1) as u32).leading_zeros()) as i32 + 4;
        let mut done = 0u64;
        for _ in 0..iters {
            let (q, _) = Ibz::div(&a, &x);
            let y = x.add(&q).div_2exp(1);
            done |= !((y.cmp(&x) >> 31) as i64 as u64);
            let keep = core::hint::black_box(done);
            for i in 0..nlimbs(x.bitlen) {
                x.limbs[i] = ct_sel(keep, x.limbs[i], y.limbs[i]);
            }
        }
        debug_assert!(done != 0, "sqrt_floor: Newton did not converge");
        x.set_bound(half_cap + 1);
        for l in x.limbs.iter_mut() {
            *l &= !zero;
        }
        (x, ct_sel_i32(zero, 1, (b_eff + 1) / 2 + 1))
    }

    /// `ibz_pow_mod`: `x^e mod p` (`p` odd, `0 ≤ x, e < p`).
    pub(crate) fn pow_mod(x: &Ibz, e: &Ibz, p: &Ibz) -> Ibz {
        let ctx = MontCtx::new(p);
        let xx = ctx.to_mont(x);
        let r = ctx.pow(&xx, e);
        ctx.to_ibz(&r, p.bitlen)
    }

    /// `ibz_sqrt_mod_p`: returns `(root, is_square)`, constant time in `a`
    /// for a public prime `p` (the protocol calls it with the fixed prime
    /// norms of the commitment and key ideals, so the case split on
    /// `p mod 4` and the 2-adic valuation `s` of `p − 1` are public).
    ///
    /// For `p ≡ 1 mod 4` the reference draws non-residues `z` from the
    /// default domain until one has `(z / p) = −1`. Each draw is fresh and
    /// uniform and is a non-residue with probability exactly 1/2 whatever
    /// `a` is, so the per-draw verdict is declassified (the Jacobi symbol
    /// itself is constant time). Its Tonelli–Shanks loop returns
    /// `a^((q+1)/2)·c^k` with `c = z^q` and the unique `k` in
    /// `[0, 2^(s−1))` for which that squares to `a` (each pass multiplies
    /// in a distinct `c^(2^j)`, `j ≤ s − 2`). Here `k` is found bit by bit
    /// from the bottom with a fixed `O(s²)` schedule of squarings and
    /// masked multiplications, which gives the same root. For a
    /// non-residue the result is `0` under `p`'s bound with `false` (the
    /// reference returns an uninitialised zero; the only caller passes
    /// residues).
    pub(crate) fn sqrt_mod_p(prng_default: &mut PrngDomain, a: &Ibz, p: &Ibz) -> (Ibz, bool) {
        if p.get() & 3 == 3 {
            let e = p.add(&Ibz::ONE).div_2exp(2);
            let ctx = MontCtx::new(p);
            let aa = ctx.to_mont(a);
            let ss = ctx.pow(&aa, &e);
            let ok = ctx.eq(&ctx.mul(&ss, &ss), &aa);
            (ctx.to_ibz(&ss, p.bitlen), ok)
        } else if p.get() & 3 == 1 {
            let pm1 = p.sub(&Ibz::ONE);
            let s = pm1.two_adic();
            let q = pm1.div_2exp(s as u32);
            let qp1o2 = q.add(&Ibz::ONE).div_2exp(1);
            let mut z;
            loop {
                z = Ibz::rand_interval(prng_default, &Ibz::ONE, &pm1);
                if crate::ct::declassify_value(Ibz::legendre(&z, p)) == -1 {
                    break;
                }
            }
            let ctx = MontCtx::new(p);
            let aa = ctx.to_mont(a);
            let zz = ctx.to_mont(&z);
            let c = ctx.pow(&zz, &q);
            let mut t = ctx.pow(&aa, &q);
            let mut r = ctx.pow(&aa, &qp1o2);
            // Invariant: r² = a·t. Bit j of k: t·c^(2·(k mod 2^j)) has order
            // dividing 2^(s−1−j); its 2^(s−2−j)-th power is −1 iff bit j is
            // set, and setting it multiplies r by c^(2^j), t by c^(2^(j+1)).
            let mut cj = c;
            let mut cj2 = ctx.mul(&c, &c);
            for j in 0..(s - 1).max(0) {
                let mut e = t;
                for _ in 0..(s - 2 - j) {
                    e = ctx.mul(&e, &e);
                }
                let flip = !ctx.eq_mask(&e, &ctx.one);
                let nr = ctx.mul(&r, &cj);
                let nt = ctx.mul(&t, &cj2);
                for i in 0..ctx.nl {
                    r[i] = ct_sel(flip, nr[i], r[i]);
                    t[i] = ct_sel(flip, nt[i], t[i]);
                }
                cj = ctx.mul(&cj, &cj);
                cj2 = ctx.mul(&cj2, &cj2);
            }
            let ok = ctx.eq_mask(&t, &ctx.one);
            let zero = ctx.zero();
            for i in 0..ctx.nl {
                r[i] = ct_sel(ok, r[i], zero[i]);
            }
            (ctx.to_ibz(&r, p.bitlen), ok != 0)
        } else {
            (Ibz::INIT0, false)
        }
    }

    /// `ibz_sqrt_m1_mod_verified`: deterministic `sqrt(−1) mod n` attempt,
    /// constant time in `n`: `(root, ok)`, the root valid only when `ok`
    /// (the reference returns early when no base is a non-residue or the
    /// candidate fails; the caller branches on `ok` instead).
    pub(crate) fn sqrt_m1_mod_verified(n: &Ibz) -> (Ibz, bool) {
        let a = find_jacobi_minus_one(n);
        let ctx = MontCtx::new(n);
        let mut ai = Ibz::INIT0;
        ai.limbs[0] = a as u64;
        ai.bitlen = 34;
        let x = ctx.to_mont(&ai);
        let e = n.div_2exp(2);
        let x = ctx.pow(&x, &e);
        let y = ctx.add(&ctx.mul(&x, &x), &ctx.one);
        let ok = ct_nz(a as u64) & ctx.eq_mask(&y, &ctx.zero());
        (ctx.to_ibz(&x, n.bitlen), ok != 0)
    }

    /// `ibz_probab_prime` (BPSW plus `reps − 24` random Miller-Rabin rounds
    /// drawn from the default domain, as in the reference).
    ///
    /// The reference first tightens a positive `n`'s bound to its bit size
    /// plus one. That bound is secret, and the value is the same either
    /// way; it is observable only through the number of bytes the extra
    /// Miller-Rabin rounds draw. So `n` keeps its public bound and the
    /// tightened bound (computed with masks) is passed on for those draws
    /// alone.
    pub(crate) fn probab_prime(prng_default: &mut PrngDomain, n: &Ibz, reps: i32) -> bool {
        let tight = n.bitsize() + 1;
        let tighten = (n.sign_mask() == 0) as u64;
        let tighten = core::hint::black_box(tighten.wrapping_neg())
            & ((tight - n.bitlen) >> 31) as i64 as u64;
        let arg_bitlen = ct_sel_i32(tighten, tight, n.bitlen);
        bpsw(prng_default, n, arg_bitlen, reps)
    }
}

/// The first base in [`JACOBI_BASES`] that is a quadratic non-residue
/// modulo `n` (Euler's criterion on `n` reduced mod the base; `2` when
/// `n ≡ 5 mod 8`), or `0`; constant time: every base is tested and the
/// first hit is selected with masks.
fn find_jacobi_minus_one(n: &Ibz) -> u32 {
    let mut res = 0u64;
    let mut found = 0u64;
    for &a in JACOBI_BASES.iter() {
        let hit = if a == 2 {
            !ct_nz((n.limbs[0] & 7) ^ 5)
        } else {
            let a = a as u64;
            let recip = u64::MAX / a;
            let r = mod_digit(n, a);
            let mut e = (a - 1) >> 1;
            let mut base = r;
            let mut acc = 1u64;
            while e != 0 {
                let m = (e & 1).wrapping_neg();
                acc = ct_sel(m, ct_mod_small(acc * base, a, recip), acc);
                base = ct_mod_small(base * base, a, recip);
                e >>= 1;
            }
            ct_nz(r) & !ct_nz(acc ^ (a - 1))
        };
        let take = hit & !found;
        res = ct_sel(take, a as u64, res);
        found |= hit;
    }
    res as u32
}

/// Strong probable-prime test to base `x` (Montgomery form) as a mask,
/// constant time: one left-to-right binary ladder over the public bound of
/// `n − 1 = d·2^s`. After the bits from the top down to position `i` the
/// accumulator is `x^⌊(n−1)/2^i⌋`, which is `x^d` at `i = s` and
/// `x^(d·2^(s−i))` below, so the reference's verdict (`x^d = ±1`, or
/// `x^(d·2^r) = −1` for some `0 < r < s`) is read off the positions
/// `1 ≤ i ≤ s` with masks. With `base2` the multiplication by `x = 2` is
/// a modular doubling.
fn mr_round(
    ctx: &MontCtx,
    x: &[u64; IBZ_NLIMBS],
    nm1: &Ibz,
    s: i32,
    minus_one: &[u64; IBZ_NLIMBS],
    base2: bool,
) -> u64 {
    let nl = nlimbs(nm1.bitlen);
    let mut acc = ctx.one;
    let mut pass = 0u64;
    for i in (1..nm1.bitlen.max(1)).rev() {
        acc = ctx.mul(&acc, &acc);
        let prod = if base2 {
            ctx.add(&acc, &acc)
        } else {
            ctx.mul(&acc, x)
        };
        let li = (i / 64) as usize;
        let bit = if li < nl {
            (nm1.limbs[li] >> (i % 64)) & 1
        } else {
            0
        };
        let m = core::hint::black_box(bit.wrapping_neg());
        for j in 0..ctx.nl {
            acc[j] = ct_sel(m, prod[j], acc[j]);
        }
        let at_s = !ct_nz((i ^ s) as u64);
        let upto_s = !(((s - i) >> 31) as i64 as u64);
        pass |= at_s & ctx.eq_mask(&acc, &ctx.one);
        pass |= upto_s & ctx.eq_mask(&acc, minus_one);
    }
    pass
}

/// Selfridge's parameter candidates tried in constant time, `D` in
/// `5, −7, 9, −11, …, ±(5 + 2·(K − 1))`. A candidate that reaches the
/// strong Lucas test has no prime factor up to 509 and is not a square, so
/// every symbol is `±1`; a run of `K` symbols `+1` has probability about
/// `2^-55` (see [`strong_lucas`]).
const SELFRIDGE_CANDIDATES: u64 = 128;

/// The Jacobi symbol `(D / n)` for `D = ±dabs` (`dabs` odd, public, below
/// 2^9) and an odd `n > 0`, in constant time: `(−1 / n)` for the sign,
/// reciprocity, then the symbol of `n mod dabs` over `dabs` on one limb.
fn jacobi_small(n: &Ibz, dabs: u64, d_neg: bool) -> i32 {
    let n3 = (n.limbs[0] >> 1) & 1;
    let mut t = n3 & (d_neg as u64);
    t ^= n3 & ((dabs >> 1) & 1);
    let mut x = [mod_digit(n, dabs)];
    let mut y = [dabs];
    t ^= ct_jacobi_steps(&mut x, &mut y, 1, 20);
    let unit = !ct_nz(y[0] ^ 1);
    (1 - 2 * (t as i32)) & (unit as i32)
}

/// `n > 0`: all-ones iff `n` is a perfect square (constant time).
fn is_perfect_square(n: &Ibz) -> u64 {
    let (r, _) = n.sqrt_floor_bounded(n.bitlen - 1);
    !ct_nz(r.mul(&r).cmp(n) as u64)
}

/// Strong Lucas probable-prime test with Selfridge parameters, for an odd
/// `n` above 509 with no prime factor up to 509 (what [`bpsw`] passes on).
///
/// Constant time except for three declassified verdicts about this
/// candidate: a square is composite (and the candidate discarded), so the
/// square test is declassified. Selfridge's `D` is the first of
/// [`SELFRIDGE_CANDIDATES`] candidates with `(D / n) = −1`, selected with
/// masks after computing every symbol; no symbol is `0` for such an `n`
/// (every candidate's prime factors are below 509), and if none is `−1`
/// (probability about `2^-55`: the symbols are products of about 55
/// independent quadratic characters) that is declassified and the search
/// goes on like the reference's. The Lucas chain runs over the public
/// bound of `n + 1`, and the reference's verdict (`U_d = 0`, or
/// `V_(d·2^r) = 0` for some `0 ≤ r < s`) is read off the positions
/// `1 ≤ i ≤ s` of the chain, as in [`mr_round`]; the verdict is returned
/// declassified (a failure discards the candidate).
fn strong_lucas(n: &Ibz, ctx: &MontCtx) -> bool {
    if crate::ct::declassify_value(is_perfect_square(n)) != 0 {
        return false;
    }
    let mut dsel: i64 = 0;
    let mut found = 0u64;
    for k in 0..SELFRIDGE_CANDIDATES {
        let dabs = 5 + 2 * k;
        let d_neg = k & 1 == 1;
        let hit = !ct_nz((jacobi_small(n, dabs, d_neg) + 1) as u64);
        let take = hit & !found;
        let d = if d_neg { -(dabs as i64) } else { dabs as i64 };
        dsel = ct_sel(take, d as u64, dsel as u64) as i64;
        found |= hit;
    }
    if crate::ct::declassify_value(found) == 0 {
        let mut k = SELFRIDGE_CANDIDATES;
        loop {
            let dabs = 5 + 2 * k;
            let d_neg = k & 1 == 1;
            let j = crate::ct::declassify_value(jacobi_small(n, dabs, d_neg));
            if j == -1 {
                dsel = if d_neg { -(dabs as i64) } else { dabs as i64 };
                break;
            }
            // n shares a factor with |D|: composite unless n == |D|.
            if j == 0 && n.cmp(&Ibz::set(dabs as i64, 32)) != 0 {
                return false;
            }
            k += 1;
        }
    }
    let p: i64 = 1;
    let q: i64 = (1 - dsel) / 4;
    let np1 = n.add(&Ibz::ONE);
    let s = np1.two_adic();
    let to_m = |v: i64| -> [u64; IBZ_NLIMBS] {
        let x = Ibz::modulo(&Ibz::set(v, 33), n);
        ctx.to_mont(&x)
    };
    let pm = to_m(p);
    let qm = to_m(q);
    let dm = to_m(dsel);
    let inv2 = {
        let half = n.add(&Ibz::ONE).div_2exp(1);
        ctx.to_mont(&half)
    };
    // Binary Lucas chain on U, V, Q^k over the public bound of n + 1,
    // from k = 0, (U, V, Q^k) = (0, 2, 1), which doubling leaves unchanged
    // and one step turns into (1, P, Q): every bit costs a doubling plus a
    // step kept or dropped with a mask. After position i, k = ⌊(n+1)/2^i⌋.
    let nl = nlimbs(np1.bitlen);
    let zero = ctx.zero();
    let mut u = ctx.zero();
    let mut v = to_m(2);
    let mut qk = ctx.one;
    let mut pass = 0u64;
    for i in (1..np1.bitlen.max(1)).rev() {
        u = ctx.mul(&u, &v);
        v = ctx.sub(&ctx.mul(&v, &v), &ctx.add(&qk, &qk));
        qk = ctx.mul(&qk, &qk);
        // k -> k+1: U' = (P U + V)/2, V' = (D U + P V)/2
        let nu = ctx.mul(&ctx.add(&ctx.mul(&pm, &u), &v), &inv2);
        let nv = ctx.mul(&ctx.add(&ctx.mul(&dm, &u), &ctx.mul(&pm, &v)), &inv2);
        let nq = ctx.mul(&qk, &qm);
        let li = (i / 64) as usize;
        let bit = if li < nl {
            (np1.limbs[li] >> (i % 64)) & 1
        } else {
            0
        };
        let m = core::hint::black_box(bit.wrapping_neg());
        for j in 0..ctx.nl {
            u[j] = ct_sel(m, nu[j], u[j]);
            v[j] = ct_sel(m, nv[j], v[j]);
            qk[j] = ct_sel(m, nq[j], qk[j]);
        }
        let at_s = !ct_nz((i ^ s) as u64);
        let upto_s = !(((s - i) >> 31) as i64 as u64);
        pass |= at_s & ctx.eq_mask(&u, &zero);
        pass |= upto_s & ctx.eq_mask(&v, &zero);
    }
    crate::ct::declassify_value(pass) != 0
}

/// BPSW on `n` (public bound); `arg_bitlen` is the reference's (secret)
/// bound for `n`, which decides only how many bytes the extra rounds draw.
///
/// Each stage runs in constant time and ends with one declassified
/// verdict, as the reference's early returns do: the small cases and the
/// trial division by the primes up to 509 (decided only for an `n` below
/// 2, even, with a small factor, or itself a prime up to 509: a candidate
/// that is discarded, or one of negligible probability for the callers'
/// candidates of at least a hundred bits), Miller–Rabin to base 2, the
/// strong Lucas test, and each extra Miller–Rabin round. A failed stage
/// discards the candidate (every caller rejects it), so what the early
/// exits show beyond the final verdict concerns discarded candidates only.
fn bpsw(prng_default: &mut PrngDomain, n: &Ibz, arg_bitlen: i32, reps: i32) -> bool {
    let lt2 = ((n.cmp(&Ibz::TWO) >> 31) & 1) as u64;
    let lt2 = lt2.wrapping_neg();
    let is2or3 = !ct_nz(n.cmp(&Ibz::TWO) as u64) | !ct_nz(n.cmp(&Ibz::THREE) as u64);
    let even = (n.limbs[0] & 1).wrapping_sub(1);
    let sieve_bound = 509u32;
    let small = !(((32 - n.bitsize()) >> 31) as i64 as u64);
    let mut factor = 0u64;
    for &q in SMALL_PRIMES.iter() {
        if q > sieve_bound {
            break;
        }
        let hit = !ct_nz(mod_digit(n, q as u64));
        let itself = small & !ct_nz(n.limbs[0] ^ q as u64);
        factor |= hit & !itself;
    }
    let above = ((((sieve_bound as u128).wrapping_sub(n.limbs[0] as u128)) >> 64) as u64 & 1)
        .wrapping_neg();
    let small_prime = small & !above;
    let early = lt2 | is2or3 | even | factor | small_prime;
    let early_val = !lt2 & (is2or3 | (!even & !factor & small_prime));
    if crate::ct::declassify_value(early) != 0 {
        return crate::ct::declassify_value(early_val) != 0;
    }
    let ctx = MontCtx::new(n);
    let nm1 = n.sub(&Ibz::ONE);
    let s = nm1.two_adic();
    let minus_one = ctx.sub(&ctx.zero(), &ctx.one);
    let two = ctx.add(&ctx.one, &ctx.one);
    if crate::ct::declassify_value(mr_round(&ctx, &two, &nm1, s, &minus_one, true)) == 0 {
        return false;
    }
    if !strong_lucas(n, &ctx) {
        return false;
    }
    let extra = if reps > 24 { reps - 24 } else { 0 };
    if extra == 0 {
        return true;
    }
    let n_m2 = n.sub(&Ibz::TWO);
    // The reference's bound for `n − 2` (`ibz_sub`: the larger bound + 1).
    // Masked max/min: `arg_bitlen` is secret.
    let below = ((arg_bitlen - Ibz::TWO.bitlen) >> 31) as i64 as u64;
    let n_m2_bitlen = ct_sel_i32(below, Ibz::TWO.bitlen, arg_bitlen) + 1;
    let over = ((MAXB - n_m2_bitlen) >> 31) as i64 as u64;
    let n_m2_bitlen = ct_sel_i32(over, MAXB, n_m2_bitlen);
    for _ in 0..extra {
        let a = Ibz::rand_interval_secret_bound(
            prng_default,
            &Ibz::TWO,
            &n_m2,
            n_m2_bitlen,
            Ibz::TWO.bitlen + 1,
        );
        let w = ctx.to_mont(&a);
        if crate::ct::declassify_value(mr_round(&ctx, &w, &nm1, s, &minus_one, false)) == 0 {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Constant-time fixed-point and wide-arithmetic layer (reference `ibz_ct_*`).
// Constant time in the limb values; bit lengths, shift bounds and loop counts
// are public.
// ---------------------------------------------------------------------------

/// Width of the double-length scratch buffers.
const WIDE: usize = 2 * IBZ_NLIMBS + 1;

/// Number of word-ladder stages covering any `|shift| <= max_shift`.
fn mp_shift_word_stages(max_shift: i32) -> u32 {
    let max_ws = max_shift >> 6;
    let mut nw = 0;
    while (max_ws >> nw) != 0 {
        nw += 1;
    }
    nw
}

/// `t <<= shift` (secret, `>= 0`) truncated to `nwords` limbs.
fn mp_shl_ct(t: &mut [u64], nwords: usize, shift: i32, max_shift: i32) {
    let nw = mp_shift_word_stages(max_shift);
    let ws = shift >> 6;
    let bs = (shift & 63) as u32;
    for b in 0..nw {
        let off = 1usize << b;
        let m = core::hint::black_box((((ws >> b) & 1) as u64).wrapping_neg());
        for i in (0..nwords).rev() {
            let cand = if i >= off { t[i - off] } else { 0 };
            t[i] ^= (t[i] ^ cand) & m;
        }
    }
    for i in (0..nwords).rev() {
        let lo = t[i];
        let hi = if i >= 1 { t[i - 1] } else { 0 };
        t[i] = (lo << bs) | ((hi >> 1) >> (63 - bs));
    }
}

/// `t = shift >= 0 ? t << shift : t >> -shift` (arithmetic), secret shift.
fn mp_shift_ct(t: &mut [u64], nwords: usize, shift: i32, max_shift: i32) {
    let nw = mp_shift_word_stages(max_shift);
    let sgn = shift >> 31;
    let mag = (shift ^ sgn).wrapping_sub(sgn);
    let dir = sgn as i64 as u64;
    let ws = mag >> 6;
    let bs = (mag & 63) as u32;
    let mut cur = [0u64; WIDE];
    let mut nxt = [0u64; WIDE];
    cur[..nwords].copy_from_slice(&t[..nwords]);
    let sign = (t[nwords - 1] >> 63).wrapping_neg();
    for b in 0..nw {
        let off = 1usize << b;
        let m = core::hint::black_box((((ws >> b) & 1) as u64).wrapping_neg());
        for i in 0..nwords {
            let cl = if i >= off { cur[i - off] } else { 0 };
            let cr = if i + off < nwords { cur[i + off] } else { sign };
            let cand = cl ^ ((cl ^ cr) & dir);
            nxt[i] = cur[i] ^ ((cur[i] ^ cand) & m);
        }
        core::mem::swap(&mut cur, &mut nxt);
    }
    for i in 0..nwords {
        let lo = cur[i];
        let hl = if i >= 1 { cur[i - 1] } else { 0 };
        let hr = if i + 1 < nwords { cur[i + 1] } else { sign };
        let vl = (lo << bs) | ((hl >> 1) >> (63 - bs));
        let vr = (lo >> bs) | ((hr << 1) << (63 - bs));
        nxt[i] = vl ^ ((vl ^ vr) & dir);
    }
    t[..nwords].copy_from_slice(&nxt[..nwords]);
}

/// Arithmetic right shift of an `nwords`-limb two's complement buffer by a
/// public `k`.
fn mp_ashr_bits(out: &mut [u64], x: &[u64], nwords: usize, k: i32) {
    let sign = if nwords > 0 {
        (x[nwords - 1] >> 63).wrapping_neg()
    } else {
        0
    };
    let word_shift = (k / 64) as usize;
    let bit_shift = (k % 64) as u32;
    for i in 0..nwords {
        let src = i + word_shift;
        let lo = if src < nwords { x[src] } else { sign };
        let hi = if src + 1 < nwords { x[src + 1] } else { sign };
        out[i] = if bit_shift == 0 {
            lo
        } else {
            (lo >> bit_shift) | (hi << (64 - bit_shift))
        };
    }
}

/// `|a|·|b|` with the product's sign, into a wide buffer; returns `nwords`.
fn mp_wide_signed_mul(out: &mut [u64; WIDE], a: &Ibz, b: &Ibz) -> usize {
    let sign_a = a.sign_mask();
    let sign_b = b.sign_mask();
    let sign_prod = (sign_a ^ sign_b) & a.ct_nonzero_mask() & b.ct_nonzero_mask();
    let abs_a = a.cneg(sign_a);
    let abs_b = b.cneg(sign_b);
    let na = nlimbs(a.bitlen);
    let nb = nlimbs(b.bitlen);
    let nwords = na + nb + 1;
    let mut prod = [0u64; WIDE];
    for i in 0..na {
        let mut carry: u128 = 0;
        for j in 0..nb {
            let s = prod[i + j] as u128 + abs_a.limbs[i] as u128 * abs_b.limbs[j] as u128 + carry;
            prod[i + j] = s as u64;
            carry = s >> 64;
        }
        prod[i + nb] = carry as u64;
    }
    let mut neg = [0u64; WIDE];
    let mut carry = 1u128;
    for i in 0..nwords {
        let s = (!prod[i]) as u128 + carry;
        neg[i] = s as u64;
        carry = s >> 64;
    }
    for i in 0..nwords {
        out[i] = ((prod[i] ^ neg[i]) & sign_prod) ^ prod[i];
    }
    nwords
}

fn mp_wide_to_ibz_bound(buf: &[u64], out_bitlen: i32) -> Ibz {
    let nout = nlimbs(out_bitlen);
    let mut out = Ibz::INIT0;
    out.limbs[..nout].copy_from_slice(&buf[..nout]);
    out.bitlen = nout as i32 * NB;
    out.set_bound_ct(out_bitlen);
    out
}

/// `floor((xhi:xlo) / y)`, `xhi < y`, constant-time restoring division.
fn ct_div128_by64(xhi: u64, xlo: u64, y: u64) -> u64 {
    let mut rlo = xhi;
    let mut q = 0u64;
    for i in (0..64).rev() {
        let rhi = rlo >> 63;
        rlo = (rlo << 1) | ((xlo >> i) & 1);
        let lt = ((rlo ^ ((rlo ^ y) | (rlo.wrapping_sub(y) ^ y))) >> 63) & 1;
        let ge = core::hint::black_box(rhi | (1 - lt));
        let mask = ge.wrapping_neg();
        rlo = rlo.wrapping_sub(y & mask);
        q = (q << 1) | ge;
    }
    q
}

/// An all-ones mask for `true`, zero for `false`. The barrier keeps LLVM
/// from turning a mask built from a comparison back into a branch on it.
#[inline]
pub(crate) fn ct_mask(b: bool) -> u64 {
    core::hint::black_box(b as u64).wrapping_neg()
}

impl Ibz {
    /// All-ones iff the value is one (every limb of the bound is read).
    pub(crate) fn one_mask(&self) -> u64 {
        let mut acc = self.limbs[0] ^ 1;
        for &x in &self.limbs[1..nlimbs(self.bitlen)] {
            acc |= x;
        }
        !ct_nz(acc)
    }

    /// All-ones iff the value is odd.
    #[inline]
    pub(crate) fn odd_mask(&self) -> u64 {
        core::hint::black_box(self.limbs[0] & 1).wrapping_neg()
    }

    /// `if m { a } else { b }` for an all-ones / all-zeros mask `m`, under
    /// the public bound `max(a.bitlen, b.bitlen)` (both are sign-extended
    /// to it first, so the value is exactly the selected one).
    pub(crate) fn ct_select(m: u64, a: &Ibz, b: &Ibz) -> Ibz {
        let bl = a.bitlen.max(b.bitlen);
        let a = a.with_bound(bl);
        let mut out = b.with_bound(bl);
        for i in 0..nlimbs(bl) {
            out.limbs[i] = ct_sel(m, a.limbs[i], out.limbs[i]);
        }
        out
    }

    /// `ibz_ct_nonzero_mask`: all-ones iff `a != 0`.
    pub(crate) fn ct_nonzero_mask(&self) -> u64 {
        let mut acc = 0u64;
        for i in 0..nlimbs(self.bitlen) {
            acc |= self.limbs[i];
        }
        core::hint::black_box(((acc | acc.wrapping_neg()) >> 63).wrapping_neg())
    }

    /// `ibz_ct_lt_mask`: all-ones iff `a < b`.
    pub(crate) fn ct_lt_mask(a: &Ibz, b: &Ibz) -> u64 {
        let la = nlimbs(a.bitlen);
        let lb = nlimbs(b.bitlen);
        let n = la.max(lb);
        let sa = if la > 0 {
            (a.limbs[la - 1] >> 63).wrapping_neg()
        } else {
            0
        };
        let sb = if lb > 0 {
            (b.limbs[lb - 1] >> 63).wrapping_neg()
        } else {
            0
        };
        let mut borrow = 0u64;
        let mut top = 0u64;
        for i in 0..=n {
            let x = if i < la { a.limbs[i] } else { sa };
            let y = if i < lb { b.limbs[i] } else { sb };
            let d = (x as u128).wrapping_sub(y as u128 + borrow as u128);
            top = d as u64;
            borrow = ((d >> 64) as u64) & 1;
        }
        (top >> 63).wrapping_neg()
    }

    /// `ibz_ct_shift`: `trunc_{out_bitlen}(a·2^shift)`, arithmetic (floor)
    /// right shift for negative `shift`.
    pub(crate) fn ct_shift(&self, shift: i32, max_shift: i32, out_bitlen: i32) -> Ibz {
        let work_bitlen = self.bitlen.max(out_bitlen);
        let nwords = nlimbs(work_bitlen);
        let mut t = *self;
        t.set_bound_ct(work_bitlen);
        mp_shift_ct(&mut t.limbs, nwords, shift, max_shift);
        t.bitlen = nlimbs(out_bitlen) as i32 * NB;
        t.set_bound_ct(out_bitlen);
        t
    }

    /// `ibz_ct_shl`: `trunc_{out_bitlen}(a << shift)`, secret `shift >= 0`.
    pub(crate) fn ct_shl(&self, shift: i32, max_shift: i32, out_bitlen: i32) -> Ibz {
        let work_bitlen = self.bitlen.max(out_bitlen);
        let nwords = nlimbs(work_bitlen);
        let mut res = *self;
        res.set_bound_ct(work_bitlen);
        mp_shl_ct(&mut res.limbs, nwords, shift, max_shift);
        res.bitlen = nlimbs(out_bitlen) as i32 * NB;
        res.set_bound_ct(out_bitlen);
        res
    }

    /// `ibz_ct_highmul_p`: `floor(a·b / 2^P)` for a public `P`.
    pub(crate) fn ct_highmul_p(a: &Ibz, b: &Ibz, p: i32, out_bitlen: i32) -> Ibz {
        let mut buf = [0u64; WIDE];
        let nwords = mp_wide_signed_mul(&mut buf, a, b);
        let mut shifted = [0u64; WIDE];
        mp_ashr_bits(&mut shifted, &buf, nwords, p);
        mp_wide_to_ibz_bound(&shifted, out_bitlen)
    }

    /// `ibz_ct_highmul_s`: `trunc_{out_bitlen}(a·b·2^shift)`, secret shift.
    pub(crate) fn ct_highmul_s(
        a: &Ibz,
        b: &Ibz,
        shift: i32,
        max_shift: i32,
        out_bitlen: i32,
    ) -> Ibz {
        let mut buf = [0u64; WIDE];
        let nwords = mp_wide_signed_mul(&mut buf, a, b);
        mp_shift_ct(&mut buf, nwords, shift, max_shift);
        mp_wide_to_ibz_bound(&buf, out_bitlen)
    }

    /// `ibz_ct_fp_recip`: `W ≈ 2^(P+s)/D` with `s = bitsize(D)`; returns
    /// `(W, s)`.
    pub(crate) fn ct_fp_recip(d: &Ibz, p: i32, nrounds: i32) -> (Ibz, i32) {
        let s = d.bitsize_ct();
        let shift = p - s;
        let max_shift = p.max(d.get_bound());
        let wbits = p + 4;
        let dn = d.ct_shift(shift, max_shift, wbits);
        let top64 = dn.extract_u64(p - 64);
        let q64 = ct_div128_by64(0x7FFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, top64);
        let w = Ibz::copy_digits(&[q64], 1);
        let mut w = w.ct_shl(p - 63, p - 63, wbits);
        let mut two_scaled = Ibz::set(1, 2).mul_2exp((p + 1) as u32);
        two_scaled.set_bound_ct(wbits + 2);
        for _ in 0..nrounds {
            let mut t = Ibz::ct_highmul_p(&dn, &w, p, wbits);
            t.set_bound_ct(wbits + 2);
            let u = two_scaled.sub(&t);
            w = Ibz::ct_highmul_p(&w, &u, p, wbits);
        }
        w.set_bound_ct(wbits);
        (w, s)
    }

    /// `ibz_ct_round_shift_limb`: `round(x / 2^P)`, ties up, `P` a multiple
    /// of 64.
    pub(crate) fn ct_round_shift_limb(&self, p: i32, out_bitlen: i32) -> Ibz {
        let p_limb = (p / NB) as usize;
        let nq = (out_bitlen / NB) as usize;
        let mut xw = *self;
        xw.set_bound_ct(((p_limb + nq) as i32) * NB);
        let round_bit = if p_limb > 0 {
            (xw.limbs[p_limb - 1] >> 63) & 1
        } else {
            0
        };
        let mut res = Ibz::INIT0;
        let mut carry = round_bit as u128;
        for i in 0..nq {
            let s = xw.limbs[p_limb + i] as u128 + carry;
            res.limbs[i] = s as u64;
            carry = s >> 64;
        }
        res.bitlen = out_bitlen;
        res
    }

    /// `ibz_set_from_str(_, _, 16)` for a non-empty hexadecimal string.
    pub(crate) fn set_from_hex(s: &str) -> Ibz {
        let mut i = Ibz::INIT0;
        i.bitlen = 1;
        let (neg, digits) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let base = Ibz::set(16, 6);
        for c in digits.chars() {
            let d = c.to_digit(16).unwrap_or(0) as i64;
            i = i.mul(&base);
            i = i.add(&Ibz::set(d, 6));
        }
        i.bitlen = i.bitsize() + 1;
        if neg {
            i = i.neg();
        }
        i
    }
}

#[cfg(test)]
mod tests {
    //! The constant-time rewrites against the reference's early-exit loops.
    use super::reference::*;
    use super::*;

    /// xorshift64*, deterministic.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }

    /// A random valid value under a random bound, biased towards the edge
    /// cases of the scans (zero limbs, all-ones limbs, ±1, ±2^k).
    fn sample(r: &mut Rng) -> Ibz {
        let bitlen = 1 + (r.next() % (MAXB as u64)) as i32;
        let mut x = Ibz::INIT0;
        x.bitlen = bitlen;
        let n = nlimbs(bitlen);
        let shape = r.next() % 6;
        let pos = r.next() as usize % n;
        for i in 0..n {
            x.limbs[i] = match shape {
                0 => r.next(),
                1 => [0, u64::MAX, 1, 1 << 63][(r.next() % 4) as usize],
                2 => 0,
                3 => u64::MAX,
                4 if i == 0 => r.next() % 3,
                5 if i == pos => 1 << (r.next() % 64),
                _ => [0, u64::MAX][(r.next() % 2) as usize],
            };
        }
        x.normalise();
        x
    }

    fn ref_bitsize(a: &Ibz) -> i32 {
        let n = nlimbs(a.bitlen);
        let sign = (a.limbs[n - 1] >> 63).wrapping_neg();
        let mut i = n as isize - 1;
        while i >= 0 && a.limbs[i as usize] == sign {
            i -= 1;
        }
        if i < 0 {
            return sign.wrapping_neg() as i32;
        }
        let i = i as usize;
        let l = i as i32 * NB;
        let mut d = a.limbs[i] ^ sign;
        if sign != 0 && a.limbs[..i].iter().all(|&w| w == 0) {
            d = d.wrapping_add(1);
        }
        if d == 0 {
            return l + NB + 1;
        }
        l + digit_bitlen(d)
    }

    fn ref_cmp(a: &Ibz, b: &Ibz) -> i32 {
        let la = nlimbs(a.bitlen);
        let lb = nlimbs(b.bitlen);
        let a_hi = (a.limbs[la - 1] >> 63).wrapping_neg();
        let b_hi = (b.limbs[lb - 1] >> 63).wrapping_neg();
        if a_hi == 0 && b_hi != 0 {
            return 1;
        }
        if a_hi != 0 && b_hi == 0 {
            return -1;
        }
        for i in (0..la.max(lb)).rev() {
            let x = if i < la { a.limbs[i] } else { a_hi };
            let y = if i < lb { b.limbs[i] } else { b_hi };
            if x != y {
                return if x > y { 1 } else { -1 };
            }
        }
        0
    }

    fn ref_two_adic(a: &Ibz) -> i32 {
        for i in 0..nlimbs(a.bitlen) {
            if a.limbs[i] != 0 {
                return i as i32 * 64 + a.limbs[i].trailing_zeros() as i32;
            }
        }
        0
    }

    fn ref_mp_compare(a: &[u64], b: &[u64]) -> i32 {
        for i in (0..a.len().max(b.len())).rev() {
            let x = if i < a.len() { a[i] } else { 0 };
            let y = if i < b.len() { b[i] } else { 0 };
            if x != y {
                return if x > y { 1 } else { -1 };
            }
        }
        0
    }

    /// A positive value of `bits` random bits under the bound `bound`.
    fn positive(r: &mut Rng, bits: i32, bound: i32) -> Ibz {
        let mut x = Ibz::INIT0;
        for i in 0..nlimbs(bits) {
            x.limbs[i] = r.next();
        }
        x.bitlen = bits + 1;
        let mut x = Ibz::copy_bits(&x.limbs, bits);
        x.set_bound(bound);
        x
    }

    #[test]
    fn montgomery_pow_matches_schoolbook() {
        let mut r = Rng(0x0123_4567_89ab_cdef);
        for round in 0..300 {
            let mbits = 2 + (r.next() % 700) as i32;
            let slack = (r.next() % 300) as i32;
            let mut m = positive(&mut r, mbits, mbits + 1 + slack);
            m.limbs[0] |= 1;
            let x = Ibz::modulo(&positive(&mut r, mbits + 8, mbits + 9), &m);
            let ebits = 1 + (r.next() % 260) as i32;
            let eslack = (r.next() % 70) as i32;
            let e = if round % 17 == 0 {
                Ibz::ZERO
            } else {
                positive(&mut r, ebits, ebits + 1 + eslack)
            };
            let got = Ibz::pow_mod(&x, &e, &m);
            let mut want = Ibz::modulo(&Ibz::ONE, &m);
            for i in (0..e.bitsize()).rev() {
                want = Ibz::modulo(&want.mul(&want), &m);
                if (e.limbs[(i / 64) as usize] >> (i % 64)) & 1 == 1 {
                    want = Ibz::modulo(&want.mul(&x), &m);
                }
            }
            assert_eq!(got.cmp(&want), 0, "{x:?}^{e:?} mod {m:?}");
        }
    }

    /// The reference `ibz_sqrt_floor`: value and bound.
    fn ref_sqrt_floor(x: &Ibz) -> Ibz {
        let n = nlimbs(x.bitlen);
        let mut b_eff = 0;
        for i in (0..n).rev() {
            if x.limbs[i] != 0 {
                b_eff = i as i32 * 64 + digit_bitlen(x.limbs[i]);
                break;
            }
        }
        if b_eff == 0 {
            return Ibz::set(0, 1);
        }
        let mut a = Ibz::INIT0;
        a.limbs[..n].copy_from_slice(&x.limbs[..n]);
        a.bitlen = b_eff + 1;
        let mut r = Ibz::ONE.mul_2exp(((b_eff + 1) / 2) as u32);
        loop {
            let (q, _) = Ibz::div(&a, &r);
            let y = r.add(&q).div_2exp(1);
            if y.cmp(&r) >= 0 {
                break;
            }
            r = y;
        }
        let mut digits = [0u64; IBZ_NLIMBS];
        let rn = nlimbs(r.bitlen);
        digits[..rn].copy_from_slice(&r.limbs[..rn]);
        Ibz::copy_bits(&digits, (b_eff + 1) / 2)
    }

    #[test]
    fn sqrt_floor_matches_reference() {
        let mut r = Rng(0x5eed_5eed_5eed_5eed);
        for round in 0..400 {
            let bits = (r.next() % 900) as i32;
            let slack = (r.next() % 200) as i32;
            let x = if round % 13 == 0 || bits == 0 {
                Ibz::set(0, 1 + slack)
            } else {
                positive(&mut r, bits, bits + 1 + slack)
            };
            let want = ref_sqrt_floor(&x);
            let got = x.sqrt_floor();
            assert_eq!((got.cmp(&want), got.bitlen), (0, want.bitlen), "{x:?}");
            let (v, bl) = x.sqrt_floor_bounded(x.bitlen - 1);
            assert_eq!((v.cmp(&want), bl), (0, want.bitlen), "{x:?}");
            assert_eq!(v.bitlen, x.bitlen / 2 + 1);
        }
    }

    #[test]
    fn rand_interval_secret_bound_matches_reference() {
        use crate::sqisign::prng::{DS_DEFAULT_DOMAIN, PRNG_SEED_BYTES};
        let mut r = Rng(0xfeed_f00d_dead_beef);
        let seed = [3u8; PRNG_SEED_BYTES];
        let mut plain = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
        let mut ct = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
        for _ in 0..300 {
            let bits = 1 + (r.next() % 600) as i32;
            let b = positive(&mut r, bits, bits + 1);
            let tight = b.bitsize() + 1;
            let b_tight = b.with_bound(tight);
            let b_loose = b_tight.with_bound(tight + (r.next() % 300) as i32);
            let a = Ibz::set((r.next() % 3) as i64, 4);
            if a.cmp(&b_tight) > 0 {
                continue;
            }
            let want = Ibz::rand_interval(&mut plain, &a, &b_tight);
            let got = Ibz::rand_interval_secret_bound(&mut ct, &a, &b_loose, tight, 2);
            assert_eq!(got.cmp(&want), 0);
            assert_eq!(got.bitlen, b_loose.bitlen);
        }
        let mut x = [0u8; 64];
        let mut y = [0u8; 64];
        plain.fill(&mut x);
        ct.fill(&mut y);
        assert_eq!(x, y);
    }

    /// The reference `ibz_div` (Knuth D on the stripped magnitudes, sign
    /// fix-ups by branches).
    fn ref_div(a: &Ibz, b: &Ibz) -> (Ibz, Ibz) {
        let (abs_a, abs_b, _l, ulen, vlen, a_neg, b_neg) = abs_limbs(a, b);
        let mut q = Ibz::INIT0;
        let mut r = Ibz::INIT0;
        let mut qb = [0u64; WS];
        let mut rb = [0u64; WS];
        mp_divmod(&mut qb, &mut rb, &abs_a.limbs, ulen, &abs_b.limbs, vlen);
        let qn = (ulen + 1).min(IBZ_NLIMBS);
        q.limbs[..qn].copy_from_slice(&qb[..qn]);
        r.limbs[..vlen].copy_from_slice(&rb[..vlen]);
        q.bitlen = a.bitlen;
        r.bitlen = b.bitlen;
        if a_neg != b_neg {
            q = q.neg();
        }
        if a_neg != 0 {
            r = r.neg();
        }
        (q, r)
    }

    /// The reference `ibz_mod`.
    pub(super) fn ref_modulo(a: &Ibz, b: &Ibz) -> Ibz {
        let (abs_a, abs_b, _l, ulen, vlen, a_neg, b_neg) = abs_limbs(a, b);
        let mut r = Ibz::INIT0;
        let mut qb = [0u64; WS];
        let mut rb = [0u64; WS];
        mp_divmod(&mut qb, &mut rb, &abs_a.limbs, ulen, &abs_b.limbs, vlen);
        r.limbs[..vlen].copy_from_slice(&rb[..vlen]);
        r.bitlen = b.bitlen;
        if a_neg != 0 {
            r = r.neg();
        }
        if !r.is_positive() {
            r = if b_neg != 0 { r.sub(b) } else { r.add(b) };
        }
        r
    }

    /// Value, bound and every limb inside the bound.
    pub(super) fn same(a: &Ibz, b: &Ibz) -> bool {
        let n = nlimbs(a.bitlen);
        a.bitlen == b.bitlen && a.limbs[..n] == b.limbs[..n]
    }

    /// A nonzero divisor-shaped sample: random, small, or a power of two,
    /// any sign.
    fn sample_nonzero(r: &mut Rng) -> Ibz {
        loop {
            let x = match r.next() % 4 {
                0 => Ibz::set((r.next() % 7) as i64 - 3, 2 + (r.next() % 300) as i32),
                1 => {
                    let k = (r.next() % 200) as u32;
                    let x = Ibz::ONE
                        .mul_2exp(k)
                        .with_bound(k as i32 + 2 + (r.next() % 80) as i32);
                    if r.next() & 1 == 1 { x.neg() } else { x }
                }
                _ => sample(r),
            };
            if !x.is_zero() {
                return x;
            }
        }
    }

    fn check_gcd_family(a: &Ibz, b: &Ibz) {
        // The reference's quotient copies overflow at the full width.
        if a.bitlen.max(b.bitlen) > MAXB - 130 {
            return;
        }
        let g = Ibz::gcd(a, b);
        let wg = ref_gcd(a, b);
        assert_eq!(g.cmp(&wg), 0, "gcd {a:?} {b:?}");
        if !(a.is_zero() && b.is_zero()) {
            assert!(same(&g, &wg), "gcd {a:?} {b:?}");
        }
        let (g, u, v) = Ibz::xgcd(a, b);
        let (wg, wu, wv) = ref_xgcd(a, b);
        assert!(same(&g, &wg), "xgcd g {a:?} {b:?}");
        assert!(same(&u, &wu), "xgcd u {a:?} {b:?}: {u:?} vs {wu:?}");
        assert!(same(&v, &wv), "xgcd v {a:?} {b:?}: {v:?} vs {wv:?}");
        if b.is_positive() && !b.is_zero() {
            let (inv, ok) = Ibz::invmod(a, b);
            let (winv, wok) = ref_invmod(a, b);
            assert_eq!(ok, wok, "invmod {a:?} {b:?}");
            assert_eq!(inv.cmp(&winv), 0, "invmod {a:?} {b:?}: {inv:?} vs {winv:?}");
            assert_eq!(inv.bitlen, b.bitlen);
            let n = nlimbs(inv.bitlen);
            assert_eq!(inv.limbs[..n], winv.limbs[..n]);
        }
    }

    #[test]
    fn ct_gcd_family_small_exhaustive() {
        for bound in [3, 5, 8, 9, 64, 65, 130] {
            let lim = (1i64 << (bound - 1).min(6)) - 1;
            for x in -lim..=lim {
                for y in -lim..=lim {
                    check_gcd_family(&Ibz::set(x, bound), &Ibz::set(y, bound.min(7) + 1));
                    check_gcd_family(&Ibz::set(x, bound), &Ibz::set(y, bound));
                }
            }
        }
    }

    #[test]
    fn ct_gcd_family_matches_reference() {
        let mut r = Rng(0x6cd0_6cd0_1234_abcd);
        for round in 0..6000 {
            let a = sample(&mut r);
            let b = match round % 6 {
                0 => a,
                1 => a.neg(),
                2 => {
                    let k = Ibz::set((r.next() % 2000) as i64 - 1000, 13);
                    a.mul(&k).with_bound((a.bitlen + 12).min(MAXB))
                }
                3 => {
                    // a common factor
                    let cb = 1 + (r.next() % 200) as i32;
                    let c = positive(&mut r, cb, 260);
                    let xb = 1 + (r.next() % 300) as i32;
                    let x = positive(&mut r, xb, 320);
                    let y = sample_nonzero(&mut r).with_bound(320);
                    let (a2, b2) = (x.mul(&c), y.mul(&c));
                    check_gcd_family(&a2, &b2);
                    check_gcd_family(&b2, &a2);
                    sample(&mut r)
                }
                4 => sample_nonzero(&mut r),
                _ => sample(&mut r),
            };
            check_gcd_family(&a, &b);
            check_gcd_family(&b, &a);
        }
    }

    #[test]
    fn ct_jacobi_family_matches_reference() {
        let mut r = Rng(0x1ac0_b1ac_0b1a_c0b1);
        // Small exhaustive: odd n, every a below 3n.
        for n in (1i64..200).step_by(2) {
            for a in 0..3 * n {
                let ai = Ibz::set(a, 12);
                let ni = Ibz::set(n, 10);
                let want = ref_jacobi_small(a, &ni);
                let l = 1;
                assert_eq!(
                    ct_jacobi_raw(&ai.limbs, &ni.limbs, l, 22),
                    want,
                    "({a}/{n})"
                );
                if a > 0 && Ibz::gcd(&ai, &ni).is_one() {
                    assert_eq!(Ibz::legendre(&ai, &ni), ref_legendre(&ai, &ni), "({a}/{n})");
                }
                if a == 0 {
                    assert_eq!(Ibz::legendre(&ai, &ni), 0);
                }
            }
        }
        // Wide: random odd n, random a (coprime for the reference legendre).
        for _ in 0..3000 {
            let nb = 3 + (r.next() % 600) as i32;
            let ns = nb + 1 + (r.next() % 64) as i32;
            let mut n = positive(&mut r, nb, ns);
            n.limbs[0] |= 1;
            let ab = 1 + (r.next() % 700) as i32;
            let as_ = ab + 1 + (r.next() % 64) as i32;
            let a = positive(&mut r, ab, as_);
            if Ibz::gcd(&a, &n).is_one() && !a.is_zero() {
                assert_eq!(Ibz::legendre(&a, &n), ref_legendre(&a, &n), "{a:?} {n:?}");
            }
        }
    }

    #[test]
    fn ct_selfridge_symbols_match_reference() {
        let mut r = Rng(0x5e1f_7d9e_0011_2233);
        for _ in 0..3000 {
            let nb = 3 + (r.next() % 600) as i32;
            let mut n = positive(&mut r, nb, nb + 1);
            n.limbs[0] |= 1;
            let d = 5 + 2 * (r.next() % 300);
            let neg = r.next() & 1 == 1;
            let dd = if neg { -(d as i64) } else { d as i64 };
            assert_eq!(
                jacobi_small(&n, d, neg),
                ref_jacobi_small(dd, &n),
                "{dd} {n:?}"
            );
        }
    }

    /// `n` and every odd number up to `n + 2·span`, through both
    /// primality tests with twin PRNG streams: same verdicts, same stream.
    fn check_bpsw_run(n0: &Ibz, span: i64, reps: i32, seed: u8) {
        use crate::sqisign::prng::{DS_DEFAULT_DOMAIN, PRNG_SEED_BYTES};
        let seed = [seed; PRNG_SEED_BYTES];
        let mut a = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
        let mut b = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
        let mut primes = 0;
        for k in 0..span {
            let n = n0.add(&Ibz::set(2 * k, 34)).with_bound(n0.bitlen + 2);
            let tight = n.bitsize() + 1;
            let arg = if n.is_positive() && tight < n.bitlen {
                tight
            } else {
                n.bitlen
            };
            let got = bpsw(&mut a, &n, arg, reps);
            let want = ref_bpsw(&mut b, &n, arg, reps);
            assert_eq!(got, want, "{n:?}");
            primes += got as u32;
        }
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        a.fill(&mut x);
        b.fill(&mut y);
        assert_eq!(x, y);
        let _ = primes;
    }

    #[test]
    fn ct_bpsw_matches_reference() {
        let mut r = Rng(0xb05e_77ab_cdef_0123);
        // Every small value, then runs of odd numbers at several sizes,
        // with and without the extra rounds.
        check_bpsw_run(&Ibz::set(-5, 8), 700, 32, 1);
        check_bpsw_run(&Ibz::set(-4, 8), 700, 24, 2);
        for (i, bits) in [20, 33, 64, 65, 100, 128, 200, 300].into_iter().enumerate() {
            let slack = (r.next() % 70) as i32;
            let n = positive(&mut r, bits, bits + 1 + slack);
            check_bpsw_run(&n, 150, if i % 2 == 0 { 32 } else { 24 }, 3 + i as u8);
        }
        // Strong pseudoprimes to base 2 (Lucas rejects them), Carmichael
        // numbers, squares of primes and prime powers.
        for v in [
            2047i64,
            3277,
            4033,
            4681,
            8321,
            15841,
            29341,
            42799,
            49141,
            52633,
            65281,
            74665,
            80581,
            85489,
            88357,
            90751,
            561,
            1105,
            1729,
            2465,
            2821,
            6601,
            8911,
            1_373_653,
            25_326_001,
            3_215_031_751,
            2_152_302_898_747,
            3_474_749_660_383,
            1_022_117 * 1_022_117,
            1009 * 1009,
            7919 * 7919 * 7919,
            1_000_003 * 1_000_003,
        ] {
            check_bpsw_run(&Ibz::copy_bits(&[v as u64], 64), 1, 32, 9);
        }
    }

    /// A prime `p ≡ 1 mod 2^s`, `p ≢ 1 mod 2^(s+1)`, of about `bits` bits.
    fn prime_with_two_adicity(r: &mut Rng, bits: i32, s: u32) -> Ibz {
        use crate::sqisign::prng::{DS_DEFAULT_DOMAIN, PRNG_SEED_BYTES};
        let mut d = PrngDomain::new(&[7u8; PRNG_SEED_BYTES], DS_DEFAULT_DOMAIN);
        loop {
            let mut m = positive(r, bits - s as i32, bits + 2);
            m.limbs[0] |= 1;
            let p = m.mul_2exp(s).add(&Ibz::ONE).with_bound(bits + 2);
            if ref_bpsw(&mut d, &p, p.bitlen, 24) {
                return p;
            }
        }
    }

    #[test]
    fn ct_sqrt_mod_p_matches_reference() {
        use crate::sqisign::prng::{DS_DEFAULT_DOMAIN, PRNG_SEED_BYTES};
        let mut r = Rng(0x7055_e11e_5a17_0001);
        for (i, (bits, s)) in [
            (64, 1),
            (64, 2),
            (80, 3),
            (100, 5),
            (130, 9),
            (200, 2),
            (250, 17),
        ]
        .into_iter()
        .enumerate()
        {
            let p = if s == 1 {
                // p ≡ 3 mod 4
                loop {
                    let mut m = positive(&mut r, bits, bits + 2);
                    m.limbs[0] |= 3;
                    let mut d = PrngDomain::new(&[8u8; PRNG_SEED_BYTES], DS_DEFAULT_DOMAIN);
                    if ref_bpsw(&mut d, &m, m.bitlen, 24) {
                        break m;
                    }
                }
            } else {
                prime_with_two_adicity(&mut r, bits, s)
            };
            let seed = [i as u8; PRNG_SEED_BYTES];
            let mut da = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
            let mut db = PrngDomain::new(&seed, DS_DEFAULT_DOMAIN);
            for k in 0..60 {
                let x = Ibz::modulo(&positive(&mut r, bits + 8, bits + 9), &p);
                // Squares, plus some arbitrary values (non-residues half the time).
                let a = if k % 3 == 0 {
                    x
                } else {
                    Ibz::modulo(&x.mul(&x), &p)
                };
                let (got, ok) = Ibz::sqrt_mod_p(&mut da, &a, &p);
                let (want, wok) = ref_sqrt_mod_p(&mut db, &a, &p);
                assert_eq!(ok, wok, "{a:?} mod {p:?}");
                if wok {
                    assert!(same(&got, &want), "{a:?} mod {p:?}: {got:?} vs {want:?}");
                }
            }
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            da.fill(&mut x);
            db.fill(&mut y);
            assert_eq!(x, y);
        }
    }

    #[test]
    fn ct_sqrt_floor_near_squares() {
        let mut r = Rng(0x5a2e_0f5a_2e0f_0001);
        for _ in 0..400 {
            let bits = 1 + (r.next() % 900) as i32;
            let root = positive(&mut r, bits, bits + 1);
            let sq = root.mul(&root);
            for delta in [-1i64, 0, 1] {
                let x = sq.add(&Ibz::set(delta, 3));
                if !x.is_positive() {
                    continue;
                }
                let slack = (r.next() % 100) as i32;
                let x = x.with_bound(2 * bits + 3 + slack);
                let want = ref_sqrt_floor(&x);
                let got = x.sqrt_floor();
                assert!(got.cmp(&want) == 0 && got.bitlen == want.bitlen, "{x:?}");
            }
        }
    }

    #[test]
    fn ct_small_mods_match() {
        let mut r = Rng(0x5a5a_a5a5_1234_4321);
        for _ in 0..2000 {
            let x = sample(&mut r);
            for &q in SMALL_PRIMES
                .iter()
                .chain(&[2u32, 4, 6, 1 << 20, (1 << 31) - 1])
            {
                assert_eq!(mod_digit(&x, q as u64), ref_mod_digit(&x, q as u64));
            }
            let v = r.next();
            for d in [2u64, 3, 509, 1021, 65537, (1 << 32) - 5] {
                assert_eq!(ct_mod_small(v, d, u64::MAX / d), v % d);
            }
        }
        for n in 0..5000u64 {
            let mut x = Ibz::INIT0;
            x.bitlen = 40;
            x.limbs[0] = n * 8 + 1;
            assert_eq!(
                find_jacobi_minus_one(&x),
                ref_find_jacobi_minus_one(&x),
                "{n}"
            );
        }
    }

    #[test]
    fn ct_div2by1_matches_u128() {
        let mut r = Rng(0x0dd5_eed5_1234_5678);
        for i in 0..200000 {
            let d = match i % 4 {
                0 => 1 << 63,
                1 => u64::MAX,
                _ => r.next() | 1 << 63,
            };
            let u1 = match i % 3 {
                0 => d - 1,
                1 => 0,
                _ => r.next() % d,
            };
            let u0 = if i % 5 == 0 { u64::MAX } else { r.next() };
            let want = (((u1 as u128) << 64 | u0 as u128) / d as u128) as u64;
            assert_eq!(
                ct_div2by1(u1, u0, d, ct_reciprocal(d)),
                want,
                "{u1:x}{u0:016x} / {d:x}"
            );
        }
    }

    #[test]
    fn ct_division_matches_reference() {
        let mut r = Rng(0xd1d1_5eed_0bad_cafe);
        for round in 0..20000 {
            let a = if round % 9 == 0 {
                sample_nonzero(&mut r)
            } else {
                sample(&mut r)
            };
            let b = match round % 5 {
                0 => a.abs().add(&Ibz::ONE).with_bound(a.bitlen + 1),
                1 => {
                    // a multiple of b
                    let b = sample_nonzero(&mut r).with_bound(1 + (r.next() % 400) as i32);
                    if b.is_zero() {
                        continue;
                    }
                    let k = Ibz::set((r.next() % 1000) as i64 - 500, 12);
                    let m = b.mul(&k);
                    let (q, rr) = Ibz::div(&m, &b);
                    let (wq, wr) = ref_div(&m, &b);
                    assert!(same(&q, &wq) && same(&rr, &wr), "{m:?} / {b:?}");
                    b
                }
                _ => sample_nonzero(&mut r),
            };
            if b.is_zero() {
                continue;
            }
            let (q, rr) = Ibz::div(&a, &b);
            let (wq, wr) = ref_div(&a, &b);
            assert!(same(&q, &wq), "q {a:?} / {b:?}: {q:?} vs {wq:?}");
            assert!(same(&rr, &wr), "r {a:?} / {b:?}: {rr:?} vs {wr:?}");
            assert_eq!(q.limbs, wq.limbs, "{a:?} / {b:?}");
            let m = Ibz::modulo(&a, &b);
            let wm = ref_modulo(&a, &b);
            assert_eq!(m.cmp(&wm), 0, "{a:?} mod {b:?}");
            assert_eq!(m.bitlen, b.bitlen);
            assert!(wm.bitlen == b.bitlen || wm.bitlen == (b.bitlen + 1).min(MAXB));
            let n = nlimbs(m.bitlen);
            assert_eq!(m.limbs[..n], wm.limbs[..n], "{a:?} mod {b:?}");
        }
    }

    #[test]
    fn ct_scans_match_reference() {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20000 {
            let a = sample(&mut r);
            let b = if r.next().is_multiple_of(4) {
                a
            } else {
                sample(&mut r)
            };
            assert_eq!(a.bitsize(), ref_bitsize(&a), "{a:?}");
            assert_eq!(a.two_adic(), ref_two_adic(&a), "{a:?}");
            let mut want = [7u64; IBZ_NLIMBS + 1];
            let nd = nlimbs(ref_bitsize(&a));
            want[..nd].copy_from_slice(&a.limbs[..nd]);
            let mut got = [7u64; IBZ_NLIMBS + 1];
            a.to_digits(&mut got);
            assert_eq!(got, want, "{a:?}");
            assert_eq!(a.cmp(&b), ref_cmp(&a, &b), "{a:?} {b:?}");
            let n = nlimbs(a.bitlen);
            let m = nlimbs(b.bitlen);
            assert_eq!(a.is_zero(), a.limbs[..n].iter().all(|&w| w == 0));
            assert_eq!(
                a.is_one(),
                a.limbs[0] == 1 && a.limbs[1..n].iter().all(|&w| w == 0)
            );
            assert_eq!(
                mp_compare(&a.limbs[..n], &b.limbs[..m]),
                ref_mp_compare(&a.limbs[..n], &b.limbs[..m])
            );
        }
    }
}

#[cfg(test)]
mod reference {
    //! The reference's variable-time Knuth division and Lehmer gcd, kept
    //! as oracles for the constant-time rewrites.
    #![allow(clippy::too_many_arguments)]
    use super::*;

    /// Unsigned `u / v` (Knuth D). `u` has `ulen` limbs, `v` has `vlen` limbs
    /// with `v[vlen−1] != 0`. Writes `q` (`ulen − vlen + 1` limbs, rest zero up to
    /// `q.len()`) and `r` (`vlen` limbs).
    pub(super) fn mp_divmod(
        q: &mut [u64],
        r: &mut [u64],
        u: &[u64],
        ulen: usize,
        v: &[u64],
        vlen: usize,
    ) {
        for x in q.iter_mut() {
            *x = 0;
        }
        for x in r.iter_mut().take(vlen) {
            *x = 0;
        }
        // compare
        if ulen < vlen || (ulen == vlen && mp_compare(&u[..ulen], &v[..vlen]) < 0) {
            r[..ulen].copy_from_slice(&u[..ulen]);
            return;
        }
        if vlen == 1 {
            let d = v[0] as u128;
            let mut rem: u128 = 0;
            for i in (0..ulen).rev() {
                let cur = (rem << 64) | u[i] as u128;
                q[i] = (cur / d) as u64;
                rem = cur % d;
            }
            r[0] = rem as u64;
            return;
        }
        let s = v[vlen - 1].leading_zeros();
        let mut vn = [0u64; WS];
        let mut un = [0u64; WS];
        for i in (1..vlen).rev() {
            vn[i] = (v[i] << s) | if s > 0 { v[i - 1] >> (64 - s) } else { 0 };
        }
        vn[0] = v[0] << s;
        un[ulen] = if s > 0 { u[ulen - 1] >> (64 - s) } else { 0 };
        for i in (1..ulen).rev() {
            un[i] = (u[i] << s) | if s > 0 { u[i - 1] >> (64 - s) } else { 0 };
        }
        un[0] = u[0] << s;
        let b: u128 = 1 << 64;
        for j in (0..=(ulen - vlen)).rev() {
            let num = ((un[j + vlen] as u128) << 64) | un[j + vlen - 1] as u128;
            let mut qhat = num / vn[vlen - 1] as u128;
            let mut rhat = num % vn[vlen - 1] as u128;
            while qhat >= b
                || qhat * vn[vlen - 2] as u128 > ((rhat << 64) | un[j + vlen - 2] as u128)
            {
                qhat -= 1;
                rhat += vn[vlen - 1] as u128;
                if rhat >= b {
                    break;
                }
            }
            // multiply and subtract
            let mut borrow: i128 = 0;
            let mut carry: u128 = 0;
            for i in 0..vlen {
                let p = qhat * vn[i] as u128 + carry;
                carry = p >> 64;
                let t = un[i + j] as i128 - borrow - (p as u64) as i128;
                un[i + j] = t as u64;
                borrow = if t < 0 { 1 } else { 0 };
            }
            let t = un[j + vlen] as i128 - borrow - carry as i128;
            un[j + vlen] = t as u64;
            if t < 0 {
                qhat -= 1;
                let mut c: u128 = 0;
                for i in 0..vlen {
                    let s2 = un[i + j] as u128 + vn[i] as u128 + c;
                    un[i + j] = s2 as u64;
                    c = s2 >> 64;
                }
                un[j + vlen] = un[j + vlen].wrapping_add(c as u64);
            }
            q[j] = qhat as u64;
        }
        for i in 0..vlen {
            r[i] = if s > 0 {
                (un[i] >> s) | (un[i + 1] << (64 - s))
            } else {
                un[i]
            };
        }
    }

    /// Reference `mp_div_qlen`.
    fn mp_div_qlen(ulen: usize, vlen: usize) -> usize {
        let n = vlen;
        let un_len = ulen + 1;
        let mut t = un_len / n;
        if !un_len.is_multiple_of(n) {
            t += 1;
        }
        t * n + 1
    }

    // ---------------------------------------------------------------------------
    // Lehmer (Jebelean double-digit) helpers, ported verbatim.
    // ---------------------------------------------------------------------------

    fn mp_lehmer_inner(x: u128, y: u128) -> (i32, i64, i64, i64, i64) {
        let (mut a, mut b, mut c, mut d): (i128, i128, i128, i128) = (1, 0, 0, 1);
        let mut xx = x;
        let mut yy = y;
        let bound: i128 = 1 << 62;
        let q_bound: u128 = 1 << 64;
        let q_small = 32;
        let mut steps = 0;
        loop {
            if yy == 0 {
                break;
            }
            let q;
            let rem;
            {
                let mut r = xx;
                let mut cnt = 0;
                while cnt < q_small && r >= yy {
                    r -= yy;
                    cnt += 1;
                }
                if r < yy {
                    q = cnt as u128;
                    rem = r;
                } else {
                    let extra_q = r / yy;
                    q = q_small as u128 + extra_q;
                    rem = r - extra_q * yy;
                }
            }
            if q >= q_bound {
                break;
            }
            let w = q as i128;
            let nc = a - w * c;
            let nd = b - w * d;
            if nc > bound || nc < -bound || nd > bound || nd < -bound {
                break;
            }
            let na = c;
            let nb = d;
            let nx = yy;
            let ny = rem;
            let mut v_diff = nd - d;
            if v_diff < 0 {
                v_diff = -v_diff;
            }
            let abs_nd = if nd < 0 { -nd } else { nd };
            if !(ny >= abs_nd as u128 && nx - ny >= v_diff as u128) {
                break;
            }
            a = na;
            b = nb;
            c = nc;
            d = nd;
            xx = nx;
            yy = ny;
            steps += 1;
            if b == 0 {
                break;
            }
        }
        (steps, a as i64, b as i64, c as i64, d as i64)
    }

    /// `result[0..reslen] = A*u + B*v`.
    fn mp_lehmer_combine(
        result: &mut [u64],
        reslen: usize,
        a: i64,
        u: &[u64],
        len1: usize,
        b: i64,
        v: &[u64],
        len2: usize,
    ) {
        let neg1 = a < 0;
        let neg2 = b < 0;
        let abs1 = a.unsigned_abs();
        let abs2 = b.unsigned_abs();
        let mut term1 = [0u64; WS];
        let mut term2 = [0u64; WS];
        let mut tmp1 = [0u64; WS];
        let mut tmp2 = [0u64; WS];
        mp_mul_raw(&mut tmp1, u, len1, &[abs1], 1);
        mp_mul_raw(&mut tmp2, v, len2, &[abs2], 1);
        let c1 = (len1 + 1).min(reslen);
        let c2 = (len2 + 1).min(reslen);
        term1[..c1].copy_from_slice(&tmp1[..c1]);
        term2[..c2].copy_from_slice(&tmp2[..c2]);
        if neg1 == neg2 {
            mp_add_raw(result, reslen, &term1, reslen, &term2, reslen);
        } else {
            let (p, n) = if neg1 {
                (&term2, &term1)
            } else {
                (&term1, &term2)
            };
            mp_sub_raw(result, reslen, p, reslen, n, reslen);
        }
    }

    /// Strip and compare helpers for division-like routines.
    pub(super) fn abs_limbs(a: &Ibz, b: &Ibz) -> (Ibz, Ibz, usize, usize, usize, u64, u64) {
        let n = a.bitlen.max(b.bitlen);
        let l = nlimbs(n);
        let a_neg = a.sign_mask();
        let b_neg = b.sign_mask();
        let mut abs_a = Ibz::INIT0;
        let mut abs_b = Ibz::INIT0;
        let ca = a.cneg(a_neg);
        let cb = b.cneg(b_neg);
        let na = nlimbs(a.bitlen);
        let nb = nlimbs(b.bitlen);
        abs_a.limbs[..na].copy_from_slice(&ca.limbs[..na]);
        abs_b.limbs[..nb].copy_from_slice(&cb.limbs[..nb]);
        abs_a.bitlen = a.bitlen;
        abs_b.bitlen = b.bitlen;
        let mut ulen = l;
        while ulen > 1 && abs_a.limbs[ulen - 1] == 0 {
            ulen -= 1;
        }
        let mut vlen = l;
        while vlen > 1 && abs_b.limbs[vlen - 1] == 0 {
            vlen -= 1;
        }
        (abs_a, abs_b, l, ulen, vlen, a_neg, b_neg)
    }

    /// `ibz_gcd` (Lehmer, as in the reference).
    pub(super) fn ref_gcd(a: &Ibz, b: &Ibz) -> Ibz {
        if a.is_zero() && b.is_zero() {
            return Ibz::set(0, 0);
        }
        let (abs_a, abs_b, l, _, _, _, _) = abs_limbs(a, b);
        let n = a.bitlen.max(b.bitlen);
        let mut u = [0u64; WS];
        let mut v = [0u64; WS];
        if mp_compare(&abs_a.limbs[..l], &abs_b.limbs[..l]) >= 0 {
            u[..l].copy_from_slice(&abs_a.limbs[..l]);
            v[..l].copy_from_slice(&abs_b.limbs[..l]);
        } else {
            u[..l].copy_from_slice(&abs_b.limbs[..l]);
            v[..l].copy_from_slice(&abs_a.limbs[..l]);
        }
        let (mut ulen, mut vlen) = (strip(&u, l), strip(&v, l));
        loop {
            if v[vlen - 1] == 0 {
                break;
            }
            let (steps, ca, cb, cc, cd) = lehmer_step(&u, &v, ulen, vlen);
            if steps == 0 {
                let mut qb = [0u64; WS];
                let mut rb = [0u64; WS];
                mp_divmod(&mut qb, &mut rb, &u, ulen, &v, vlen);
                u[..vlen].copy_from_slice(&v[..vlen]);
                for x in u[vlen..l].iter_mut() {
                    *x = 0;
                }
                v[..vlen].copy_from_slice(&rb[..vlen]);
                for x in v[vlen..l].iter_mut() {
                    *x = 0;
                }
            } else {
                let reslen = ulen.max(vlen) + 2;
                let mut nu = [0u64; WS];
                let mut nv = [0u64; WS];
                mp_lehmer_combine(&mut nu, reslen, ca, &u, ulen, cb, &v, vlen);
                mp_lehmer_combine(&mut nv, reslen, cc, &u, ulen, cd, &v, vlen);
                for x in u[..l].iter_mut() {
                    *x = 0;
                }
                for x in v[..l].iter_mut() {
                    *x = 0;
                }
                let cc2 = reslen.min(l);
                u[..cc2].copy_from_slice(&nu[..cc2]);
                v[..cc2].copy_from_slice(&nv[..cc2]);
            }
            ulen = strip(&u, l);
            vlen = strip(&v, l);
        }
        let mut g = Ibz::INIT0;
        g.bitlen = n;
        g.limbs[..l].copy_from_slice(&u[..l]);
        g
    }

    /// `ibz_xgcd`: `(gcd, u, v)` with `gcd = u·a + v·b`.
    pub(super) fn ref_xgcd(a: &Ibz, b: &Ibz) -> (Ibz, Ibz, Ibz) {
        let (abs_a, abs_b, l, _, _, a_neg, b_neg) = abs_limbs(a, b);
        let n = a.bitlen.max(b.bitlen);
        let mut ru = [0u64; WS];
        let mut rv = [0u64; WS];
        let (mut cu_a, mut cu_b, mut cv_a, mut cv_b);
        if mp_compare(&abs_a.limbs[..l], &abs_b.limbs[..l]) >= 0 {
            ru[..l].copy_from_slice(&abs_a.limbs[..l]);
            rv[..l].copy_from_slice(&abs_b.limbs[..l]);
            cu_a = Ibz::set(1, 2);
            cu_b = Ibz::set(0, 2);
            cv_a = Ibz::set(0, 2);
            cv_b = Ibz::set(1, 2);
        } else {
            ru[..l].copy_from_slice(&abs_b.limbs[..l]);
            rv[..l].copy_from_slice(&abs_a.limbs[..l]);
            cu_a = Ibz::set(0, 2);
            cu_b = Ibz::set(1, 2);
            cv_a = Ibz::set(1, 2);
            cv_b = Ibz::set(0, 2);
        }
        let (mut ulen, mut vlen) = (strip(&ru, l), strip(&rv, l));
        loop {
            if rv[vlen - 1] == 0 {
                break;
            }
            let (steps, ca, cb, cc, cd) = lehmer_step(&ru, &rv, ulen, vlen);
            if steps == 0 {
                let qbuf_len = mp_div_qlen(ulen, vlen);
                let mut qb = [0u64; WS];
                let mut rb = [0u64; WS];
                mp_divmod(&mut qb, &mut rb, &ru, ulen, &rv, vlen);
                let mut qlen = qbuf_len.min(WS);
                while qlen > 1 && qb[qlen - 1] == 0 {
                    qlen -= 1;
                }
                let qz = Ibz::copy_digits(&qb, qlen);
                let new_cv_a = cu_a.sub(&qz.mul(&cv_a));
                let new_cv_b = cu_b.sub(&qz.mul(&cv_b));
                cu_a = cv_a;
                cu_b = cv_b;
                cv_a = new_cv_a;
                cv_b = new_cv_b;
                ru[..vlen].copy_from_slice(&rv[..vlen]);
                for x in ru[vlen..l].iter_mut() {
                    *x = 0;
                }
                rv[..vlen].copy_from_slice(&rb[..vlen]);
                for x in rv[vlen..l].iter_mut() {
                    *x = 0;
                }
            } else {
                let reslen = ulen.max(vlen) + 2;
                let mut nu = [0u64; WS];
                let mut nv = [0u64; WS];
                mp_lehmer_combine(&mut nu, reslen, ca, &ru, ulen, cb, &rv, vlen);
                mp_lehmer_combine(&mut nv, reslen, cc, &ru, ulen, cd, &rv, vlen);
                let new_cu_a = mul_small_signed(ca, &cu_a).add(&mul_small_signed(cb, &cv_a));
                let new_cv_a = mul_small_signed(cc, &cu_a).add(&mul_small_signed(cd, &cv_a));
                let new_cu_b = mul_small_signed(ca, &cu_b).add(&mul_small_signed(cb, &cv_b));
                let new_cv_b = mul_small_signed(cc, &cu_b).add(&mul_small_signed(cd, &cv_b));
                cu_a = new_cu_a;
                cv_a = new_cv_a;
                cu_b = new_cu_b;
                cv_b = new_cv_b;
                for x in ru[..l].iter_mut() {
                    *x = 0;
                }
                for x in rv[..l].iter_mut() {
                    *x = 0;
                }
                let cc2 = reslen.min(l);
                ru[..cc2].copy_from_slice(&nu[..cc2]);
                rv[..cc2].copy_from_slice(&nv[..cc2]);
            }
            ulen = strip(&ru, l);
            vlen = strip(&rv, l);
        }
        let mut g = Ibz::INIT0;
        g.bitlen = n;
        g.limbs[..l].copy_from_slice(&ru[..l]);
        // The reference tightens the coefficients' bounds to their bit sizes,
        // which are secret; the public bound of the inputs holds them too
        // (|u| <= |b| / gcd, |v| <= |a| / gcd) and gives the same values.
        cu_a.set_bound(n);
        cu_b.set_bound(n);
        (g, cu_a.cneg(a_neg), cu_b.cneg(b_neg))
    }

    /// `ibz_invmod`: returns `(inverse in [0, mod), exists)`.
    pub(super) fn ref_invmod(a: &Ibz, m: &Ibz) -> (Ibz, bool) {
        let n = a.bitlen.max(m.bitlen);
        let l = nlimbs(n);
        let a_neg = a.sign_mask();
        let mut abs_a = Ibz::INIT0;
        let ca = a.cneg(a_neg);
        abs_a.limbs[..nlimbs(a.bitlen)].copy_from_slice(&ca.limbs[..nlimbs(a.bitlen)]);
        let mut abs_mod = Ibz::INIT0;
        abs_mod.limbs[..nlimbs(m.bitlen)].copy_from_slice(&m.limbs[..nlimbs(m.bitlen)]);
        let mut u = [0u64; WS];
        let mut v = [0u64; WS];
        let (mut cu, mut cv);
        if mp_compare(&abs_a.limbs[..l], &abs_mod.limbs[..l]) >= 0 {
            u[..l].copy_from_slice(&abs_a.limbs[..l]);
            v[..l].copy_from_slice(&abs_mod.limbs[..l]);
            cu = Ibz::set(1, 2);
            cv = Ibz::set(0, 2);
        } else {
            u[..l].copy_from_slice(&abs_mod.limbs[..l]);
            v[..l].copy_from_slice(&abs_a.limbs[..l]);
            cu = Ibz::set(0, 2);
            cv = Ibz::set(1, 2);
        }
        let (mut ulen, mut vlen) = (strip(&u, l), strip(&v, l));
        loop {
            if v[vlen - 1] == 0 {
                break;
            }
            let (steps, ca, cb, cc, cd) = lehmer_step(&u, &v, ulen, vlen);
            if steps == 0 {
                let qbuf_len = mp_div_qlen(ulen, vlen);
                let mut qb = [0u64; WS];
                let mut rb = [0u64; WS];
                mp_divmod(&mut qb, &mut rb, &u, ulen, &v, vlen);
                let mut qlen = qbuf_len.min(WS);
                while qlen > 1 && qb[qlen - 1] == 0 {
                    qlen -= 1;
                }
                let qz = Ibz::copy_digits(&qb, qlen);
                let new_cv = cu.sub(&qz.mul(&cv));
                cu = cv;
                cv = new_cv;
                u[..vlen].copy_from_slice(&v[..vlen]);
                for x in u[vlen..l].iter_mut() {
                    *x = 0;
                }
                v[..vlen].copy_from_slice(&rb[..vlen]);
                for x in v[vlen..l].iter_mut() {
                    *x = 0;
                }
            } else {
                let reslen = ulen.max(vlen) + 2;
                let mut nu = [0u64; WS];
                let mut nv = [0u64; WS];
                mp_lehmer_combine(&mut nu, reslen, ca, &u, ulen, cb, &v, vlen);
                mp_lehmer_combine(&mut nv, reslen, cc, &u, ulen, cd, &v, vlen);
                let new_cu = mul_small_signed(ca, &cu).add(&mul_small_signed(cb, &cv));
                let new_cv = mul_small_signed(cc, &cu).add(&mul_small_signed(cd, &cv));
                cu = new_cu;
                cv = new_cv;
                for x in u[..l].iter_mut() {
                    *x = 0;
                }
                for x in v[..l].iter_mut() {
                    *x = 0;
                }
                let cc2 = reslen.min(l);
                u[..cc2].copy_from_slice(&nu[..cc2]);
                v[..cc2].copy_from_slice(&nv[..cc2]);
            }
            ulen = strip(&u, l);
            vlen = strip(&v, l);
        }
        let coeff = cu.cneg(a_neg);
        let inv = super::tests::ref_modulo(&coeff, m);
        (inv, ulen == 1 && u[0] == 1)
    }

    fn strip(x: &[u64], l: usize) -> usize {
        let mut n = l;
        while n > 1 && x[n - 1] == 0 {
            n -= 1;
        }
        n
    }

    fn lehmer_step(u: &[u64], v: &[u64], ulen: usize, vlen: usize) -> (i32, i64, i64, i64, i64) {
        if ulen - vlen >= 2 {
            return (0, 0, 0, 0, 0);
        }
        let has_lo = ulen >= 2;
        let x = ((u[ulen - 1] as u128) << 64) | if has_lo { u[ulen - 2] as u128 } else { 0 };
        let y = ((v[ulen - 1] as u128) << 64) | if has_lo { v[ulen - 2] as u128 } else { 0 };
        mp_lehmer_inner(x, y)
    }

    /// Reference `mp_mul_small_signed`.
    fn mul_small_signed(coef: i64, x: &Ibz) -> Ibz {
        if coef == 0 || x.is_zero() {
            return Ibz::set(0, 1);
        }
        let x_neg = x.sign_mask();
        let result_neg = ((coef < 0) as u64 ^ x_neg) & 1;
        let abs_coef = coef.unsigned_abs();
        let abs_x = x.cneg(x_neg);
        let xlen = nlimbs(abs_x.bitlen);
        let mut result = [0u64; WS];
        mp_mul_raw(&mut result, &abs_x.limbs, xlen, &[abs_coef], 1);
        let result_bitlen = (abs_x.bitlen + digit_bitlen(abs_coef) - 1).min(MAXB - 1);
        let prod = Ibz::copy_bits(&result, result_bitlen);
        if result_neg != 0 { prod.neg() } else { prod }
    }
    /// `n mod m` for a small positive `m`, reading `NUM_LIMBS(bitlen)` limbs.
    pub(super) fn ref_mod_digit(n: &Ibz, m: u64) -> u64 {
        let mut r: u64 = 0;
        for i in (0..nlimbs(n.bitlen)).rev() {
            let x = ((r as u128) << 64) + n.limbs[i] as u128;
            r = (x % m as u128) as u64;
        }
        r
    }

    /// `ibz_legendre` (Jacobi symbol, reference loop).
    pub(super) fn ref_legendre(a: &Ibz, p: &Ibz) -> i32 {
        if a.is_zero() {
            return 0;
        }
        let mut u = *a;
        let mut v = *p;
        let mut sym = true;
        while !u.is_one() {
            let u4 = u.limbs[0] % 4;
            if u4 == 0 {
                u = u.div_2exp(2);
                continue;
            }
            if u4 == 2 {
                u = u.div_2exp(1);
                if v.limbs[0] % 8 == 3 || v.limbs[0] % 8 == 5 {
                    sym = !sym;
                }
                continue;
            }
            if u.cmp(&v) >= 0 {
                u = u.sub(&v);
                continue;
            }
            if u4 == 3 && v.limbs[0] % 4 == 3 {
                sym = !sym;
            }
            core::mem::swap(&mut u, &mut v);
        }
        if sym { 1 } else { -1 }
    }

    pub(super) fn ref_find_jacobi_minus_one(n: &Ibz) -> u32 {
        for &a in JACOBI_BASES.iter() {
            if a == 2 {
                if n.limbs[0] & 7 == 5 {
                    return 2;
                }
                continue;
            }
            let r = ref_mod_digit(n, a as u64) as u32;
            if r == 0 {
                continue;
            }
            let mut e = (a - 1) >> 1;
            let mut base = r as u64;
            let mut acc = 1u64;
            while e != 0 {
                if e & 1 == 1 {
                    acc = (acc * base) % a as u64;
                }
                base = (base * base) % a as u64;
                e >>= 1;
            }
            if acc == a as u64 - 1 {
                return a;
            }
        }
        0
    }
    /// Strong probable-prime test to base `x` (Montgomery form).
    pub(super) fn ref_mr_round(
        ctx: &MontCtx,
        x: &[u64; IBZ_NLIMBS],
        d: &Ibz,
        s: i32,
        minus_one: &[u64; IBZ_NLIMBS],
    ) -> bool {
        let mut y = ctx.pow(x, d);
        if ctx.eq(&y, &ctx.one) || ctx.eq(&y, minus_one) {
            return true;
        }
        for _ in 1..s {
            y = ctx.mul(&y, &y);
            if ctx.eq(&y, minus_one) {
                return true;
            }
            if ctx.eq(&y, &ctx.one) {
                return false;
            }
        }
        false
    }

    /// `n > 0`.
    pub(super) fn ref_is_perfect_square(n: &Ibz) -> bool {
        let (r, _) = n.sqrt_floor_bounded(n.bitlen - 1);
        r.mul(&r).cmp(n) == 0
    }

    /// Strong Lucas probable-prime test with Selfridge parameters.
    pub(super) fn ref_strong_lucas(n: &Ibz, ctx: &MontCtx) -> bool {
        if ref_is_perfect_square(n) {
            return false;
        }
        // Find D in 5, -7, 9, -11, ... with Jacobi(D/n) = -1.
        let mut dabs: i64 = 5;
        let mut sign: i64 = 1;
        let dval;
        loop {
            let dd = dabs * sign;
            let j = ref_jacobi_small(dd, n);
            if j == -1 {
                dval = dd;
                break;
            }
            if j == 0 {
                // n shares a factor with |D|; composite unless n == |D|
                let nd = Ibz::set(dabs, 32);
                if n.cmp(&nd) != 0 {
                    return false;
                }
            }
            dabs += 2;
            sign = -sign;
        }
        let p: i64 = 1;
        let q: i64 = (1 - dval) / 4;
        // n + 1 = d * 2^s
        let np1 = n.add(&Ibz::ONE);
        let s = np1.two_adic();
        let d = np1.ct_shift(-s, np1.bitlen, np1.bitlen);
        let to_m = |v: i64| -> [u64; IBZ_NLIMBS] {
            let x = Ibz::modulo(&Ibz::set(v, 33), n);
            ctx.to_mont(&x)
        };
        let pm = to_m(p);
        let qm = to_m(q);
        let dm = to_m(dval);
        let inv2 = {
            let half = n.add(&Ibz::ONE).div_2exp(1);
            ctx.to_mont(&half)
        };
        // Binary Lucas chain on U, V, Q^k over the public bound of `d`. It
        // starts from k = 0, (U, V, Q^k) = (0, 2, 1), which doubling leaves
        // unchanged and one step turns into (1, P, Q): so leading zero bits
        // and the first set bit need no special case, and every bit costs a
        // doubling plus a step kept or dropped with a mask.
        let mut u = ctx.zero();
        let mut v = to_m(2);
        let mut qk = ctx.one;
        for i in (0..d.bitlen.max(1)).rev() {
            u = ctx.mul(&u, &v);
            v = ctx.sub(&ctx.mul(&v, &v), &ctx.add(&qk, &qk));
            qk = ctx.mul(&qk, &qk);
            // k -> k+1: U' = (P U + V)/2, V' = (D U + P V)/2
            let nu = ctx.mul(&ctx.add(&ctx.mul(&pm, &u), &v), &inv2);
            let nv = ctx.mul(&ctx.add(&ctx.mul(&dm, &u), &ctx.mul(&pm, &v)), &inv2);
            let nq = ctx.mul(&qk, &qm);
            let li = (i / 64) as usize;
            let bit = if li < nlimbs(d.bitlen) {
                (d.limbs[li] >> (i % 64)) & 1
            } else {
                0
            };
            let m = core::hint::black_box(bit.wrapping_neg());
            for j in 0..ctx.nl {
                u[j] = ct_sel(m, nu[j], u[j]);
                v[j] = ct_sel(m, nv[j], v[j]);
                qk[j] = ct_sel(m, nq[j], qk[j]);
            }
        }
        if ctx.eq(&u, &ctx.zero()) || ctx.eq(&v, &ctx.zero()) {
            return true;
        }
        for _ in 1..s {
            v = ctx.sub(&ctx.mul(&v, &v), &ctx.add(&qk, &qk));
            qk = ctx.mul(&qk, &qk);
            if ctx.eq(&v, &ctx.zero()) {
                return true;
            }
        }
        false
    }

    /// Jacobi symbol `(a / n)` for small signed `a` and odd positive `n`.
    pub(super) fn ref_jacobi_small(a: i64, n: &Ibz) -> i32 {
        let mut aa = Ibz::modulo(&Ibz::set(a, 33), n);
        let mut nn = *n;
        let mut t = 1;
        while !aa.is_zero() {
            while aa.is_even() {
                aa = aa.div_2exp(1);
                let r = nn.limbs[0] & 7;
                if r == 3 || r == 5 {
                    t = -t;
                }
            }
            core::mem::swap(&mut aa, &mut nn);
            if aa.limbs[0] & 3 == 3 && nn.limbs[0] & 3 == 3 {
                t = -t;
            }
            aa = Ibz::modulo(&aa, &nn);
        }
        if nn.is_one() { t } else { 0 }
    }

    /// BPSW on `n` (public bound); `arg_bitlen` is the reference's (secret)
    /// bound for `n`, which decides only how many bytes the extra rounds draw.
    pub(super) fn ref_bpsw(
        prng_default: &mut PrngDomain,
        n: &Ibz,
        arg_bitlen: i32,
        reps: i32,
    ) -> bool {
        if n.cmp(&Ibz::TWO) < 0 {
            return false;
        }
        if n.cmp(&Ibz::TWO) == 0 || n.cmp(&Ibz::THREE) == 0 {
            return true;
        }
        if n.is_even() {
            return false;
        }
        let sieve_bound = 509u32;
        let small = n.bitsize() <= 32;
        for &q in SMALL_PRIMES.iter() {
            if q > sieve_bound {
                break;
            }
            if ref_mod_digit(n, q as u64) == 0 {
                if small && n.limbs[0] == q as u64 {
                    continue;
                }
                return false;
            }
        }
        if small && n.limbs[0] <= sieve_bound as u64 {
            return true;
        }
        let ctx = MontCtx::new(n);
        let nm1 = n.sub(&Ibz::ONE);
        let s = nm1.two_adic();
        let d = nm1.ct_shift(-s, nm1.bitlen, nm1.bitlen);
        let minus_one = ctx.sub(&ctx.zero(), &ctx.one);
        let two = ctx.add(&ctx.one, &ctx.one);
        if !ref_mr_round(&ctx, &two, &d, s, &minus_one) {
            return false;
        }
        if !ref_strong_lucas(n, &ctx) {
            return false;
        }
        let extra = if reps > 24 { reps - 24 } else { 0 };
        if extra == 0 {
            return true;
        }
        let n_m2 = n.sub(&Ibz::TWO);
        // The reference's bound for `n − 2` (`ibz_sub`: the larger bound + 1).
        // Masked max/min: `arg_bitlen` is secret.
        let below = ((arg_bitlen - Ibz::TWO.bitlen) >> 31) as i64 as u64;
        let n_m2_bitlen = ct_sel_i32(below, Ibz::TWO.bitlen, arg_bitlen) + 1;
        let over = ((MAXB - n_m2_bitlen) >> 31) as i64 as u64;
        let n_m2_bitlen = ct_sel_i32(over, MAXB, n_m2_bitlen);
        for _ in 0..extra {
            let a = Ibz::rand_interval_secret_bound(
                prng_default,
                &Ibz::TWO,
                &n_m2,
                n_m2_bitlen,
                Ibz::TWO.bitlen + 1,
            );
            let w = ctx.to_mont(&a);
            if !ref_mr_round(&ctx, &w, &d, s, &minus_one) {
                return false;
            }
        }
        true
    }
    /// `ibz_sqrt_mod_p`: returns `(root, is_square)`.
    pub(super) fn ref_sqrt_mod_p(prng_default: &mut PrngDomain, a: &Ibz, p: &Ibz) -> (Ibz, bool) {
        if p.get() & 3 == 3 {
            let e = p.add(&Ibz::ONE).div_2exp(2);
            let ctx = MontCtx::new(p);
            let aa = ctx.to_mont(a);
            let ss = ctx.pow(&aa, &e);
            let ok = ctx.eq(&ctx.mul(&ss, &ss), &aa);
            (ctx.to_ibz(&ss, p.bitlen), ok)
        } else if p.get() & 3 == 1 {
            // Tonelli-Shanks with a random non-residue from the default domain.
            let pm1 = p.sub(&Ibz::ONE);
            let s = pm1.two_adic();
            let q = pm1.div_2exp(s as u32);
            let qp1o2 = q.add(&Ibz::ONE).div_2exp(1);
            let mut z;
            loop {
                z = Ibz::rand_interval(prng_default, &Ibz::ONE, &pm1);
                if ref_legendre(&z, p) == -1 {
                    break;
                }
            }
            let ctx = MontCtx::new(p);
            let aa = ctx.to_mont(a);
            let zz = ctx.to_mont(&z);
            let mut cc = ctx.pow(&zz, &q);
            let mut tt = ctx.pow(&aa, &q);
            let mut rr = ctx.pow(&aa, &qp1o2);
            let mut m = s;
            while !ctx.eq(&tt, &ctx.one) {
                let mut tmp = tt;
                let mut i = 0;
                while !ctx.eq(&tmp, &ctx.one) {
                    tmp = ctx.mul(&tmp, &tmp);
                    i += 1;
                    if i >= m {
                        return (Ibz::INIT0, false);
                    }
                }
                let mut bb = cc;
                for _ in 0..(m - i - 1) {
                    bb = ctx.mul(&bb, &bb);
                }
                rr = ctx.mul(&rr, &bb);
                let bsq = ctx.mul(&bb, &bb);
                tt = ctx.mul(&tt, &bsq);
                cc = bsq;
                m = i;
            }
            (ctx.to_ibz(&rr, p.bitlen), true)
        } else {
            (Ibz::INIT0, false)
        }
    }
}
