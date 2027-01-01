//! Montgomery-curve x-only arithmetic, torsion bases and 2^n-isogenies
//! (reference `ec/ref/lvlx/{ec,basis,isog,normalize}.c`).
//!
//! Projective formulas are ported operation for operation: intermediate
//! projective representatives feed later steps, so the exact formulas
//! matter for byte-exact outputs.

#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]

use super::consts::{BASIS_E0_PX, BASIS_E0_QX};
use super::fp::Fp;
use super::fp2::Fp2;
use super::ibz::Ibz;
use super::params::{
    NWORDS_ORDER, P_COFACTOR_FOR_2F, P_COFACTOR_FOR_2F_BITLENGTH, TORSION_EVEN_POWER,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EcPoint {
    pub(crate) x: Fp2,
    pub(crate) z: Fp2,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EcBasis {
    pub(crate) p: EcPoint,
    pub(crate) q: EcPoint,
    pub(crate) pmq: EcPoint,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EcCurve {
    pub(crate) a: Fp2,
    pub(crate) c: Fp2,
    /// `(A + 2C : 4C)`, normalised when the flag is set.
    pub(crate) a24: EcPoint,
    pub(crate) is_a24_computed_and_normalized: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EcBaryCoordinates {
    pub(crate) u: Fp2,
    pub(crate) v: Fp2,
    pub(crate) w: Fp2,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EcChangeCoordMatrix {
    pub(crate) a: Fp2,
    pub(crate) b: Fp2,
    pub(crate) c: Fp2,
    pub(crate) d: Fp2,
}

impl EcPoint {
    /// The identity `(1 : 0)`.
    pub(crate) const INF: EcPoint = EcPoint {
        x: Fp2::ONE,
        z: Fp2::ZERO,
    };
}

impl EcBasis {
    pub(crate) const ZERO: EcBasis = EcBasis {
        p: EcPoint::INF,
        q: EcPoint::INF,
        pmq: EcPoint::INF,
    };
}

impl EcCurve {
    /// `ec_curve_init`: `A = 0`, `C = 1`, `A24` unset.
    pub(crate) const INIT: EcCurve = EcCurve {
        a: Fp2::ZERO,
        c: Fp2::ONE,
        a24: EcPoint::INF,
        is_a24_computed_and_normalized: false,
    };
}

#[inline]
fn select_point(p1: &EcPoint, p2: &EcPoint, option: u64) -> EcPoint {
    let o = option as u32;
    EcPoint {
        x: Fp2::select(&p1.x, &p2.x, o),
        z: Fp2::select(&p1.z, &p2.z, o),
    }
}

#[inline]
fn cswap_points(p: &mut EcPoint, q: &mut EcPoint, option: u64) {
    let o = option as u32;
    Fp2::cswap(&mut p.x, &mut q.x, o);
    Fp2::cswap(&mut p.z, &mut q.z, o);
}

pub(crate) fn ec_normalize_point(p: &mut EcPoint) {
    p.z = p.z.inv();
    p.x = p.x.mul(&p.z);
    p.z = Fp2::ONE;
}

pub(crate) fn ec_normalize_curve(e: &mut EcCurve) {
    e.c = e.c.inv();
    e.a = e.a.mul(&e.c);
    e.c = Fp2::ONE;
}

pub(crate) fn ec_curve_normalize_a24(e: &mut EcCurve) {
    if !e.is_a24_computed_and_normalized {
        e.a24.z = e.c.add(&e.c);
        e.a24.x = e.a.add(&e.a24.z);
        e.a24.z = e.a24.z.add(&e.a24.z);
        ec_normalize_point(&mut e.a24);
        e.is_a24_computed_and_normalized = true;
    }
}

pub(crate) fn ec_normalize_curve_and_a24(e: &mut EcCurve) {
    if e.c.is_one() == 0 {
        ec_normalize_curve(e);
    }
    if !e.is_a24_computed_and_normalized {
        let mut x = e.a.add_one();
        x = x.add_one();
        x.im = e.a.im;
        x = x.half();
        x = x.half();
        e.a24.x = x;
        e.a24.z = Fp2::ONE;
        e.is_a24_computed_and_normalized = true;
    }
}

/// Normalises a curve whose Montgomery coefficient is **published** and
/// marks it public for the constant-time harness.
///
/// The caller must justify that the normalised `A` is public: it is the
/// encoded public key (`E_pk`), the signature's `e_aux_a` (`E_aux`), or the
/// challenge curve `E_chall`, which the verifier recomputes from the public
/// key and the signature. Only `A` (with `C = 1`) and the `A24` derived from
/// it are declassified, never the projective representative the
/// computation produced. The commitment curve `E_com` must not go through
/// here: only its hash is published.
///
/// The normalisation is unconditional (the reference skips it when `C` is
/// already 1, a branch on the secret representative); normalising a curve
/// with `C = 1` leaves it unchanged.
pub(crate) fn ec_normalize_published_curve(e: &mut EcCurve) {
    ec_normalize_curve(e);
    ec_normalize_curve_and_a24(e);
    crate::ct::declassify_val(e);
}

#[inline]
pub(crate) fn ec_is_zero(p: &EcPoint) -> u32 {
    p.z.is_zero()
}

#[inline]
pub(crate) fn ec_has_zero_coordinate(p: &EcPoint) -> u32 {
    p.x.is_zero() | p.z.is_zero()
}

pub(crate) fn ec_is_equal(p: &EcPoint, q: &EcPoint) -> u32 {
    let l_zero = ec_is_zero(p);
    let r_zero = ec_is_zero(q);
    let t0 = p.x.mul(&q.z);
    let t1 = p.z.mul(&q.x);
    let lr_equal = t0.is_equal(&t1);
    (l_zero & r_zero) | (!l_zero & (!r_zero).wrapping_mul(lr_equal))
}

pub(crate) fn ec_is_two_torsion(p: &EcPoint, e: &EcCurve) -> u32 {
    // The point at infinity is not 2-torsion here; masked rather than an
    // early return, since `p` may be secret.
    let not_inf = !ec_is_zero(p);
    let t0 = p.x.add(&p.z).sqr();
    let t1 = p.x.sub(&p.z).sqr();
    let t2 = t0.sub(&t1);
    let t1 = t0.add(&t1);
    let t2 = t2.mul(&e.a);
    let t1 = t1.mul(&e.c);
    let t1 = t1.add(&t1);
    let t0 = t1.add(&t2);
    not_inf & (p.x.is_zero() | t0.is_zero())
}

pub(crate) fn ec_is_four_torsion(p: &EcPoint, e: &EcCurve) -> u32 {
    let test = ec_xdbl_a24(p, &e.a24, e.is_a24_computed_and_normalized);
    ec_is_two_torsion(&test, e)
}

/// `ec_curve_verify_A`: `A ≠ ±2`.
pub(crate) fn ec_curve_verify_a(a: &Fp2) -> bool {
    let mut t = Fp2::ONE;
    t.re = t.re.add(&t.re);
    if a.is_equal(&t) != 0 {
        return false;
    }
    t.re = t.re.neg();
    a.is_equal(&t) == 0
}

pub(crate) fn ec_curve_init_from_a(a: &Fp2) -> (EcCurve, bool) {
    let mut e = EcCurve::INIT;
    e.a = *a;
    (e, ec_curve_verify_a(a))
}

pub(crate) fn ec_xdbl_e0(p: &EcPoint) -> EcPoint {
    let t0 = p.x.add(&p.z).sqr();
    let t1 = p.x.sub(&p.z).sqr();
    let t2 = t0.sub(&t1);
    let t1 = t1.add(&t1);
    let x = t0.mul(&t1);
    let z = t1.add(&t2).mul(&t2);
    EcPoint { x, z }
}

/// Doubling with `(A : C)` given as a point.
pub(crate) fn ec_xdbl(p: &EcPoint, ac: &EcPoint) -> EcPoint {
    let t0 = p.x.add(&p.z).sqr();
    let t1 = p.x.sub(&p.z).sqr();
    let t2 = t0.sub(&t1);
    let t3 = ac.z.add(&ac.z);
    let t1 = t1.mul(&t3);
    let t1 = t1.add(&t1);
    let x = t0.mul(&t1);
    let t0 = t3.add(&ac.x);
    let t0 = t0.mul(&t2);
    let t0 = t0.add(&t1);
    let z = t0.mul(&t2);
    EcPoint { x, z }
}

pub(crate) fn ec_xdbl_a24(p: &EcPoint, a24: &EcPoint, a24_normalized: bool) -> EcPoint {
    let t0 = p.x.add(&p.z).sqr();
    let mut t1 = p.x.sub(&p.z).sqr();
    let t2 = t0.sub(&t1);
    if !a24_normalized {
        t1 = t1.mul(&a24.z);
    }
    let x = t0.mul(&t1);
    let t0 = t2.mul(&a24.x);
    let t0 = t0.add(&t1);
    let z = t0.mul(&t2);
    EcPoint { x, z }
}

pub(crate) fn ec_xadd(p: &EcPoint, q: &EcPoint, pq: &EcPoint) -> EcPoint {
    let t0 = p.x.add(&p.z);
    let t1 = p.x.sub(&p.z);
    let t2 = q.x.add(&q.z);
    let t3 = q.x.sub(&q.z);
    let t0 = t0.mul(&t3);
    let t1 = t1.mul(&t2);
    let t2 = t0.add(&t1);
    let t3 = t0.sub(&t1);
    let t2 = t2.sqr();
    let t3 = t3.sqr();
    let x = pq.z.mul(&t2);
    let z = pq.x.mul(&t3);
    EcPoint { x, z }
}

/// Simultaneous `R = 2P`, `S = P + Q` given `PQ = P − Q` and normalised A24.
pub(crate) fn ec_xdbladd(
    p: &EcPoint,
    q: &EcPoint,
    pq: &EcPoint,
    a24: &EcPoint,
) -> (EcPoint, EcPoint) {
    let t0 = p.x.add(&p.z);
    let t1 = p.x.sub(&p.z);
    let mut rx = t0.sqr();
    let t2 = q.x.sub(&q.z);
    let mut sx = q.x.add(&q.z);
    let t0 = t0.mul(&t2);
    let mut rz = t1.sqr();
    let t1 = t1.mul(&sx);
    let t2 = rx.sub(&rz);
    rx = rx.mul(&rz);
    sx = a24.x.mul(&t2);
    let mut sz = t0.sub(&t1);
    rz = rz.add(&sx);
    sx = t0.add(&t1);
    rz = rz.mul(&t2);
    sz = sz.sqr();
    sx = sx.sqr();
    sz = sz.mul(&pq.x);
    sx = sx.mul(&pq.z);
    (EcPoint { x: rx, z: rz }, EcPoint { x: sx, z: sz })
}

/// Montgomery ladder `k·P` for a `kbits`-bit scalar.
fn xmul(p: &EcPoint, k: &[u64], kbits: usize, curve: &EcCurve) -> EcPoint {
    let mut a24 = EcPoint::INF;
    if !curve.is_a24_computed_and_normalized {
        a24.x = curve.c.add(&curve.c);
        a24.z = a24.x.add(&a24.x);
        a24.x = a24.x.add(&curve.a);
    } else {
        a24.x = curve.a24.x;
        a24.z = curve.a24.z;
    }
    let mut r0 = EcPoint::INF;
    let mut r1 = *p;
    let mut prevbit = 0u64;
    for i in (0..kbits).rev() {
        let bit = (k[i >> 6] >> (i & 63)) & 1;
        let swap = bit ^ prevbit;
        prevbit = bit;
        let mask = swap.wrapping_neg();
        cswap_points(&mut r0, &mut r1, mask);
        let (a, b) = ec_xdbladd(&r0, &r1, p, &a24);
        r0 = a;
        r1 = b;
    }
    let mask = prevbit.wrapping_neg();
    cswap_points(&mut r0, &mut r1, mask);
    r0
}

/// The Montgomery bi-ladder `k·P + l·Q` (reference `xDBLMUL`).
#[allow(clippy::too_many_arguments)]
fn xdblmul(
    p: &EcPoint,
    k: &Ibz,
    q: &EcPoint,
    l: &Ibz,
    pq: &EcPoint,
    kbits: usize,
    curve: &EcCurve,
) -> Option<EcPoint> {
    // Degenerate inputs are detected here but only acted on at the end, so
    // the ladder runs the same way whatever the (possibly secret) points.
    let invalid_input =
        ec_has_zero_coordinate(p) | ec_has_zero_coordinate(q) | ec_has_zero_coordinate(pq);
    let maskk0 = k.odd_mask();
    let maskl0 = l.odd_mask();
    let bitk0 = maskk0 & 1;
    let bitl0 = maskl0 & 1;
    let mut sigma = [bitk0 ^ 1, bitl0 ^ 1];
    let evens = sigma[0] + sigma[1];
    let mevens = (evens & 1).wrapping_neg();
    sigma[0] &= mevens;
    sigma[1] = (sigma[1] & mevens) | (1 & !mevens);

    let k_t = Ibz::ct_select(maskk0, k, &k.sub(&Ibz::ONE).mod2exp(kbits as u32));
    let l_t = Ibz::ct_select(maskl0, l, &l.sub(&Ibz::ONE).mod2exp(kbits as u32));

    let mut r = [0u64; 2 * TORSION_EVEN_POWER + 8];
    for i in 0..kbits {
        // Each digit is the XOR of adjacent bits. Both copy_bits and
        // mod2exp leave bit kbits clear, including at a limb boundary.
        // The reference swaps the scalars each time sigma[0] changes, so
        // sigma[0] itself gives their current order. Swap only the digits:
        // swapping whole Ibz values also selects their width metadata,
        // which then controls the shift loops on AArch64.
        let digit = |s: &Ibz| {
            let bit = |j: usize| (s.limbs[j / 64] >> (j % 64)) & 1;
            bit(i) ^ bit(i + 1)
        };
        let a = digit(&k_t);
        let b = digit(&l_t);
        let swap = (a ^ b) & sigma[0];
        r[2 * i] = a ^ swap;
        r[2 * i + 1] = b ^ swap;
        let maskk = r[2 * i + 1].wrapping_neg();
        let temp = ((sigma[0] ^ sigma[1]) & maskk) ^ sigma[0];
        sigma[1] = ((sigma[1] ^ sigma[0]) & maskk) ^ sigma[1];
        sigma[0] = temp;
    }

    let mut rr = [EcPoint::INF; 3];
    let maskk = sigma[0].wrapping_neg();
    rr[1] = select_point(p, q, maskk);
    rr[2] = select_point(q, p, maskk);
    let mut diff1a = rr[1];
    let mut diff1b = rr[2];
    rr[2] = ec_xadd(&rr[1], &rr[2], pq);
    // `rr[2]` is `P + Q` whichever order the secret `sigma` picked.
    let invalid = invalid_input | ec_has_zero_coordinate(&rr[2]);
    let mut diff2a = rr[2];
    let mut diff2b = *pq;
    // The reference picks the `A = 0` doubling formula with a branch on the
    // curve. The curve is secret here (the auxiliary curve of signing before
    // the dimension-2 isogeny), so both doublings are computed and the
    // result selected; each gives the same projective point as the branch.
    let a_is_zero = curve.a.is_zero() as i32 as i64 as u64;

    for i in (0..kbits).rev() {
        let h = r[2 * i] + r[2 * i + 1];
        let maskk = (h & 1).wrapping_neg();
        let mut t0 = select_point(&rr[0], &rr[1], maskk);
        let maskk = (h >> 1).wrapping_neg();
        t0 = select_point(&t0, &rr[2], maskk);
        let t0_e0 = ec_xdbl_e0(&t0);
        let t0_a24 = ec_xdbl_a24(&t0, &curve.a24, true);
        t0 = select_point(&t0_a24, &t0_e0, a_is_zero);
        let maskk = r[2 * i + 1].wrapping_neg();
        let t1 = select_point(&rr[0], &rr[1], maskk);
        let t2 = select_point(&rr[1], &rr[2], maskk);
        cswap_points(&mut diff1a, &mut diff1b, maskk);
        let t1 = ec_xadd(&t1, &t2, &diff1a);
        let t2 = ec_xadd(&rr[0], &rr[2], &diff2a);
        let maskk = (h & 1).wrapping_neg();
        cswap_points(&mut diff2a, &mut diff2b, maskk);
        rr[0] = t0;
        rr[1] = t1;
        rr[2] = t2;
    }
    let mut s = select_point(&rr[0], &rr[1], mevens);
    let maskk = (bitk0 & bitl0).wrapping_neg();
    s = select_point(&s, &rr[2], maskk);
    // Declassified verdict: `P`, `Q`, `P − Q` and `P + Q` have a zero
    // coordinate only if one of them is the point at infinity or the
    // 2-torsion point `(0, 0)`, which a basis of `E[2^f]` with `f >= 2` (what
    // every caller passes) never contains. Failure therefore means a
    // malformed input, and the caller aborts the whole operation.
    if crate::ct::declassify_value(invalid) != 0 {
        return None;
    }
    Some(s)
}

/// `P + m·Q` given `PQ = P − Q`; the curve must have normalised A24.
pub(crate) fn ec_ladder3pt(
    m: &[u64],
    p: &EcPoint,
    q: &EcPoint,
    pq: &EcPoint,
    e: &EcCurve,
) -> Option<EcPoint> {
    if e.a24.z.is_one() == 0 {
        return None;
    }
    if ec_has_zero_coordinate(pq) != 0 {
        return None;
    }
    let mut x0 = *q;
    let mut x1 = *p;
    let mut x2 = *pq;
    for i in 0..NWORDS_ORDER {
        let mut t: u64 = 1;
        for _ in 0..64 {
            let mask = (((t & m[i]) == 0) as u64).wrapping_neg();
            cswap_points(&mut x1, &mut x2, mask);
            let (a, b) = ec_xdbladd(&x0, &x1, &x2, &e.a24);
            x0 = a;
            x1 = b;
            cswap_points(&mut x1, &mut x2, mask);
            t <<= 1;
        }
    }
    Some(x1)
}

pub(crate) fn ec_dbl(p: &EcPoint, curve: &EcCurve) -> EcPoint {
    if curve.is_a24_computed_and_normalized {
        ec_xdbl_a24(p, &curve.a24, true)
    } else {
        ec_xdbl(
            p,
            &EcPoint {
                x: curve.a,
                z: curve.c,
            },
        )
    }
}

pub(crate) fn ec_dbl_iter(p: &EcPoint, n: usize, curve: &mut EcCurve) -> EcPoint {
    if n == 0 {
        return *p;
    }
    if n > 50 {
        ec_curve_normalize_a24(curve);
    }
    let mut res;
    if curve.is_a24_computed_and_normalized {
        res = ec_xdbl_a24(p, &curve.a24, true);
        for _ in 0..n - 1 {
            res = ec_xdbl_a24(&res, &curve.a24, true);
        }
    } else {
        let ac = EcPoint {
            x: curve.a,
            z: curve.c,
        };
        res = ec_xdbl(p, &ac);
        for _ in 0..n - 1 {
            res = ec_xdbl(&res, &ac);
        }
    }
    res
}

pub(crate) fn ec_dbl_iter_basis(b: &EcBasis, n: usize, curve: &mut EcCurve) -> EcBasis {
    EcBasis {
        p: ec_dbl_iter(&b.p, n, curve),
        q: ec_dbl_iter(&b.q, n, curve),
        pmq: ec_dbl_iter(&b.pmq, n, curve),
    }
}

pub(crate) fn ec_mul(p: &EcPoint, scalar: &[u64], kbits: usize, curve: &mut EcCurve) -> EcPoint {
    if kbits > 50 {
        ec_curve_normalize_a24(curve);
    }
    xmul(p, scalar, kbits, curve)
}

/// `[scalarP]P + [scalarQ]Q` on a basis (constant-time bi-ladder).
pub(crate) fn ec_biscalar_mul(
    scalar_p: &[u64],
    scalar_q: &[u64],
    kbits: usize,
    pq: &EcBasis,
    curve: &EcCurve,
) -> Option<EcPoint> {
    if kbits == 1 {
        let valid = !pq.pmq.z.is_zero()
            & ec_is_two_torsion(&pq.p, curve)
            & ec_is_two_torsion(&pq.q, curve)
            & ec_is_two_torsion(&pq.pmq, curve);
        let bp = scalar_p[0] & 1;
        let bq = scalar_q[0] & 1;
        let t0 = select_point(&EcPoint::INF, &pq.q, bq.wrapping_neg());
        let t1 = select_point(&pq.p, &pq.pmq, bq.wrapping_neg());
        let r = select_point(&t0, &t1, bp.wrapping_neg());
        // Declassified verdict: a basis of `E[2]` is three distinct points of
        // order 2, so this fails only on a malformed basis, and the caller
        // aborts the whole operation.
        if crate::ct::declassify_value(valid) == 0 {
            return None;
        }
        Some(r)
    } else {
        // `P − Q` at infinity is rejected by `xdblmul` (which checks every
        // input coordinate), so the reference's separate early check on
        // `PQ.z` is not repeated here.
        // `A24` is normalised whatever `A` (the reference skips it for
        // `A = 0`, a branch on the curve); `xdblmul` ignores it when `A = 0`.
        let mut e = *curve;
        let sp = Ibz::copy_bits(scalar_p, kbits as i32);
        let sq = Ibz::copy_bits(scalar_q, kbits as i32);
        ec_curve_normalize_a24(&mut e);
        xdblmul(&pq.p, &sp, &pq.q, &sq, &pq.pmq, kbits, &e)
    }
}

/// Variable-time `[scalarP]P + [scalarQ]Q` for verification (Algorithm 9
/// of eprint 2017/212).
pub(crate) fn ec_biscalar_mul_verif(
    scalar_p: &[u64],
    scalar_q: &[u64],
    kbits: usize,
    pq: &EcBasis,
    curve: &mut EcCurve,
) -> Option<EcPoint> {
    if (ec_has_zero_coordinate(&pq.p)
        | ec_has_zero_coordinate(&pq.q)
        | ec_has_zero_coordinate(&pq.pmq))
        != 0
    {
        return None;
    }
    let mut s0 = Ibz::copy_bits(scalar_p, kbits as i32);
    let mut s1 = Ibz::copy_bits(scalar_q, kbits as i32);
    if s0.is_zero() && s1.is_zero() {
        return None;
    }
    let mut x0 = pq.p;
    let mut x1 = pq.q;
    let mut xdiff = pq.pmq;
    if curve.a.is_zero() == 0 {
        ec_curve_normalize_a24(curve);
    }
    let n = curve.is_a24_computed_and_normalized;
    while !s0.is_zero() {
        if s1.cmp(&s0) < 0 {
            core::mem::swap(&mut s0, &mut s1);
            core::mem::swap(&mut x0, &mut x1);
        }
        let t0 = s0.mul_2exp(2);
        if s1.cmp(&t0) < 0 {
            s1 = s1.sub(&s0);
            let xtmp = x0;
            x0 = ec_xadd(&x1, &x0, &xdiff);
            xdiff = xtmp;
            if ec_has_zero_coordinate(&x0) != 0 {
                return None;
            }
        } else if s1.is_odd() == s0.is_odd() {
            s1 = s1.sub(&s0).div_2exp(1);
            x0 = ec_xadd(&x1, &x0, &xdiff);
            x1 = ec_xdbl_a24(&x1, &curve.a24, n);
            if (ec_has_zero_coordinate(&x0) | ec_has_zero_coordinate(&x1)) != 0 {
                return None;
            }
        } else if !s1.is_odd() {
            s1 = s1.div_2exp(1);
            xdiff = ec_xadd(&x1, &xdiff, &x0);
            x1 = ec_xdbl_a24(&x1, &curve.a24, n);
            if (ec_has_zero_coordinate(&xdiff) | ec_has_zero_coordinate(&x1)) != 0 {
                return None;
            }
        } else {
            s0 = s0.div_2exp(1);
            xdiff = ec_xadd(&x0, &xdiff, &x1);
            x0 = ec_xdbl_a24(&x0, &curve.a24, n);
            if (ec_has_zero_coordinate(&xdiff) | ec_has_zero_coordinate(&x0)) != 0 {
                return None;
            }
        }
    }
    while !s1.is_odd() {
        s1 = s1.div_2exp(1);
        x1 = ec_xdbl_a24(&x1, &curve.a24, n);
    }
    if !s1.is_one() {
        let limbs = s1.limbs;
        x1 = ec_mul(&x1, &limbs, kbits, curve);
    }
    if ec_has_zero_coordinate(&x1) != 0 {
        return None;
    }
    Some(x1)
}

pub(crate) fn ec_points_to_bary_coordinates(
    p: &EcPoint,
    q: &EcPoint,
    pmq: &EcPoint,
) -> EcBaryCoordinates {
    let t0 = p.x.add(&p.z);
    let t1 = p.x.sub(&p.z);
    let t2 = q.x.add(&q.z);
    let t3 = q.x.sub(&q.z);
    let t0 = t0.mul(&t3);
    let t1 = t1.mul(&t2);
    let t2 = t1.add(&t0);
    let t3 = t1.sub(&t0);
    let t0 = pmq.z.mul(&t2).sqr();
    let t1 = t3.mul(&pmq.x);
    let t2 = t3.mul(&pmq.z);
    let t3 = t1.sqr();
    let w = t1.mul(&t2);
    EcBaryCoordinates {
        u: t3.add(&t0),
        v: t3.sub(&t0),
        w: w.add(&w),
    }
}

// ---------------------------------------------------------------------------
// basis.c
// ---------------------------------------------------------------------------

/// Deterministic `x(P+Q)`, `x(P−Q)` (Proposition 3 of eprint 2017/518).
fn difference_point(p: &EcPoint, q: &EcPoint, curve: &EcCurve) -> (EcPoint, EcPoint) {
    let t0 = p.x.mul(&q.x);
    let t1 = p.z.mul(&q.z);
    let mut bxx = t0.sub(&t1).sqr();
    bxx = bxx.mul(&curve.c);
    let mut bxz = t0.add(&t1);
    let t0 = p.x.mul(&q.z);
    let t1 = p.z.mul(&q.x);
    let mut bzz = t0.add(&t1);
    bxz = bxz.mul(&bzz);
    bzz = t0.sub(&t1).sqr();
    bzz = bzz.mul(&curve.c);
    bxz = bxz.mul(&curve.c);
    let t0 = t0.mul(&t1).mul(&curve.a);
    let t0 = t0.add(&t0);
    bxz = bxz.add(&t0);

    let t0 = curve.c.frob().mul(&curve.c);
    let t1 = bzz.frob();
    let t0 = t0.mul(&t1);
    bxx = bxx.mul(&t0);
    bxz = bxz.mul(&t0);
    bzz = bzz.mul(&t0);

    let t0 = bxz.sqr();
    let t1 = bxx.mul(&bzz);
    let t0 = t0.sub(&t1).sqrt();
    (
        EcPoint {
            x: bxz.add(&t0),
            z: bzz,
        },
        EcPoint {
            x: bxz.sub(&t0),
            z: bzz,
        },
    )
}

fn is_on_curve(x: &Fp2, curve: &EcCurve) -> u32 {
    let t0 = x.add(&curve.a).mul(x).add_one().mul(x);
    t0.is_square()
}

fn clear_cofactor_for_maximal_even_order(p: &mut EcPoint, curve: &mut EcCurve, f: usize) {
    *p = ec_mul(p, &P_COFACTOR_FOR_2F, P_COFACTOR_FOR_2F_BITLENGTH, curve);
    for _ in 0..TORSION_EVEN_POWER - f {
        *p = ec_xdbl_a24(p, &curve.a24, curve.is_a24_computed_and_normalized);
    }
}

/// First candidate the verifier tries when the hint says that none of the
/// first 127 worked.
const HINT_FALLBACK_START: u16 = 128;

/// End (exclusive) of both candidate searches, which the reference leaves
/// unbounded: 256 candidates past [`HINT_FALLBACK_START`].
///
/// The verifier runs them on a curve and a hint chosen by the sender. For a
/// coefficient with `Re(A²) = 2` every value [`find_nqr_factor`] tests lies
/// in `GF(p)` and is a square in `GF(p²)`, so no candidate ever succeeds. An
/// honest curve gets here with probability about 2^−64 (half of the
/// candidates are non-squares `1 + i·n`, and half of those succeed) and runs
/// out of candidates with probability about 2^−128 on top. Signer and
/// verifier stop at the same candidate, so both find the same one or none.
const HINT_SEARCH_END: u16 = HINT_FALLBACK_START + 256;

fn find_nqr_factor(curve: &EcCurve, start: u16) -> Option<(EcPoint, u8)> {
    for n in start..HINT_SEARCH_END {
        let tmp = Fp::set_small((n as u32 * n as u32 + 1) as u64);
        if tmp.is_square() != 0 {
            continue;
        }
        let b = Fp::set_small(n as u64);
        let mut t0 = Fp2::ZERO;
        let mut z = Fp2::ONE;
        z.im = b;
        t0.im = b;
        let t1 = curve.a.sqr();
        let t0 = t0.mul(&t1);
        let t1 = z.sqr();
        let t0 = t0.sub(&t1);
        if t0.is_square() == 0 {
            let p = EcPoint {
                x: curve.a.neg(),
                z,
            };
            let hint = if n < 128 { n as u8 } else { 0 };
            return Some((p, hint));
        }
    }
    None
}

fn pq_from_nqr(curve: &EcCurve, start: u16) -> Option<(EcPoint, EcPoint, u8)> {
    let (p, hint) = find_nqr_factor(curve, start)?;
    let qx = curve.a.mul(&p.z).add(&p.x).neg();
    Some((p, EcPoint { x: qx, z: p.z }, hint))
}

fn find_na_x_coord(curve: &EcCurve, start: u16) -> Option<(Fp2, u8)> {
    let mut x = if start == 1 {
        curve.a
    } else {
        curve.a.mul_small(start as u32)
    };
    for n in start..HINT_SEARCH_END {
        if is_on_curve(&x, curve) != 0 {
            let hint = if n < 128 { n as u8 } else { 0 };
            return Some((x, hint));
        }
        x = x.add(&curve.a);
    }
    None
}

fn pq_from_qr(curve: &EcCurve, start: u16) -> Option<(EcPoint, EcPoint, u8)> {
    let (px, hint) = find_na_x_coord(curve, start)?;
    let p = EcPoint { x: px, z: Fp2::ONE };
    let q = EcPoint {
        x: curve.a.add(&p.x).neg(),
        z: Fp2::ONE,
    };
    Some((p, q, hint))
}

fn ec_basis_e0_2f(curve: &EcCurve, f: usize) -> EcBasis {
    let mut p = EcPoint {
        x: BASIS_E0_PX,
        z: Fp2::ONE,
    };
    let mut q = EcPoint {
        x: BASIS_E0_QX,
        z: Fp2::ONE,
    };
    for _ in 0..TORSION_EVEN_POWER - f {
        p = ec_xdbl_e0(&p);
        q = ec_xdbl_e0(&q);
    }
    let (_, pmq) = difference_point(&p, &q, curve);
    EcBasis { p, q, pmq }
}

/// Canonical basis of `E[2^f]` with `Q` above `(0, 0)`, returning the hint.
/// `None` if the search runs out of candidates (see [`HINT_SEARCH_END`]; the
/// verifier could not recompute the basis either).
pub(crate) fn ec_curve_to_basis_2f_to_hint(
    curve: &mut EcCurve,
    f: usize,
    e: usize,
) -> Option<(EcBasis, u8)> {
    ec_normalize_curve_and_a24(curve);
    if curve.a.is_zero() != 0 {
        return Some((ec_basis_e0_2f(curve, f), 0));
    }
    let hint_a = curve.a.is_square() != 0;
    let (mut p, mut q, hint) = if !hint_a {
        pq_from_qr(curve, 1)?
    } else {
        pq_from_nqr(curve, 1)?
    };
    clear_cofactor_for_maximal_even_order(&mut p, curve, f);
    clear_cofactor_for_maximal_even_order(&mut q, curve, f);
    let mut pq2 = EcBasis {
        p,
        q: EcPoint::INF,
        pmq: q,
    };
    let (ppq, pmq) = difference_point(&pq2.p, &pq2.pmq, curve);
    pq2.q = pmq;
    let p = ppq;
    if e > 0 {
        let q = ec_dbl_iter(&pq2.q, f - e, curve);
        let q2 = ec_dbl_iter(&p, f - e, curve);
        let t0 = q.x.mul(&q2.z).sub(&q2.x.mul(&q.z));
        let t1 = q.z.mul(&q2.z);
        let t2 = t1.frob().sqr();
        let t1 = t1.mul(&t2);
        let t0 = t0.mul(&t1);
        let t1 = t0.sqr().sqrt();
        pq2.q.x = Fp2::select(&pq2.q.x, &p.x, t0.is_equal(&t1));
    }
    Some((pq2, (hint << 1) | hint_a as u8))
}

/// Recomputes the canonical basis of `E[2^f]` from its hint; `None` if the
/// hint asks for a search that finds nothing (see [`HINT_SEARCH_END`]).
pub(crate) fn ec_curve_to_basis_2f_from_hint(
    curve: &mut EcCurve,
    f: usize,
    hint: u8,
) -> Option<EcBasis> {
    ec_normalize_curve_and_a24(curve);
    if curve.a.is_zero() != 0 {
        return Some(ec_basis_e0_2f(curve, f));
    }
    let hint_a = hint & 1 == 1;
    let hint_p = hint >> 1;
    let (mut p, mut q);
    if hint_p == 0 {
        let r = if !hint_a {
            pq_from_qr(curve, HINT_FALLBACK_START)?
        } else {
            pq_from_nqr(curve, HINT_FALLBACK_START)?
        };
        p = r.0;
        q = r.1;
    } else if !hint_a {
        p = EcPoint {
            x: curve.a.mul_small(hint_p as u32),
            z: Fp2::ONE,
        };
        q = EcPoint {
            x: curve.a.add(&p.x).neg(),
            z: Fp2::ONE,
        };
    } else {
        let pz = Fp2 {
            re: Fp::ONE,
            im: Fp::set_small(hint_p as u64),
        };
        let px = curve.a.neg();
        let qx = curve.a.mul(&pz).add(&px).neg();
        p = EcPoint { x: px, z: pz };
        q = EcPoint { x: qx, z: pz };
    }
    clear_cofactor_for_maximal_even_order(&mut p, curve, f);
    clear_cofactor_for_maximal_even_order(&mut q, curve, f);
    let (_, pmq) = difference_point(&p, &q, curve);
    Some(EcBasis { p, q: pmq, pmq: q })
}

// ---------------------------------------------------------------------------
// isog.c
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub(crate) struct EcKps4 {
    pub(crate) k: [Fp2; 3],
}

pub(crate) fn iso_xisog_4(p: &EcPoint) -> (EcKps4, EcPoint) {
    let t1 = p.x.sqr();
    let t2 = p.z.sqr();
    let t3 = t2.add(&t1);
    let t4 = t2.sub(&t1);
    let bx = t3.mul(&t4);
    let bz = t2.sqr();
    let k2 = p.x.add(&p.z);
    let k1 = p.x.sub(&p.z);
    let t2 = t2.add(&t2);
    let k0 = t2.add(&t2);
    (EcKps4 { k: [k0, k1, k2] }, EcPoint { x: bx, z: bz })
}

pub(crate) fn iso_xeval_4(q: &EcPoint, kps: &EcKps4) -> EcPoint {
    let t0 = q.x.add(&q.z);
    let t1 = q.x.sub(&q.z);
    let mut rx = t0.mul(&kps.k[1]);
    let mut rz = t1.mul(&kps.k[2]);
    let t0 = t0.mul(&t1).mul(&kps.k[0]);
    let t1 = rx.add(&rz);
    rz = rx.sub(&rz);
    let t1 = t1.sqr();
    rz = rz.sqr();
    rx = t0.add(&t1);
    let t0 = t0.sub(&rz);
    rx = rx.mul(&t1);
    rz = rz.mul(&t0);
    EcPoint { x: rx, z: rz }
}

/// Codomain of the `2^len`-isogeny with kernel `<kernel>` (len even).
/// Returns `false` on an invalid kernel.
pub(crate) fn iso_isogeny_2chain(curve: &mut EcCurve, kernel: &EcPoint, isog_len: usize) -> bool {
    ec_curve_normalize_a24(curve);
    let mut a24 = curve.a24;
    let mut space = 1;
    let mut i = 1;
    while i < isog_len {
        space += 1;
        i *= 2;
    }
    let mut splits = [EcPoint::INF; 16];
    let mut todo = [0u16; 16];
    debug_assert!(space <= 16);
    splits[0] = *kernel;
    todo[0] = isog_len as u16;
    let mut current: usize = 0;
    for j in 0..isog_len / 2 - 1 {
        while todo[current] != 2 {
            current += 1;
            splits[current] = splits[current - 1];
            let mut num_dbls = todo[current - 1] / 4 * 2 + todo[current - 1] % 2;
            todo[current] = todo[current - 1] - num_dbls;
            while num_dbls > 0 {
                splits[current] = ec_xdbl_a24(&splits[current], &a24, false);
                num_dbls -= 1;
            }
        }
        if j == 0 {
            if ec_is_four_torsion(&splits[current], curve) == 0 {
                return false;
            }
            let t = ec_xdbl_a24(&splits[current], &a24, false);
            if t.x.is_zero() != 0 {
                return false;
            }
        }
        let (kps4, b) = iso_xisog_4(&splits[current]);
        a24 = b;
        for i in 0..current {
            splits[i] = iso_xeval_4(&splits[i], &kps4);
        }
        for i in 0..current {
            todo[i] -= 2;
        }
        current -= 1;
    }
    ec_normalize_montgomery(curve, &splits[current], None)
}

// ---------------------------------------------------------------------------
// normalize.c
// ---------------------------------------------------------------------------

pub(crate) fn ec_apply_isomorphism(p: &mut EcPoint, m: &EcChangeCoordMatrix) {
    let x = p.x.mul(&m.a);
    let z = p.z.mul(&m.b);
    let u = p.x.mul(&m.c);
    let v = p.z.mul(&m.d);
    p.x = x.add(&z);
    p.z = u.add(&v);
}

fn ec_compute_montgomery_coefficient(th: &EcPoint) -> EcPoint {
    let xx = th.x.sqr().sqr();
    let zz = th.z.sqr().sqr();
    let x = xx.add(&zz);
    EcPoint {
        x: x.add(&x),
        z: xx.sub(&zz),
    }
}

fn ec_find_max_coefficient_in_list(list: &[Fp2; 6]) -> (Fp2, u8) {
    let mut max_index = 0u32;
    let mut max = list[0];
    for (i, item) in list.iter().enumerate().skip(1) {
        let ctl = Fp2::less_than(&max, item);
        max = Fp2::select(&max, item, ctl);
        max_index ^= (max_index ^ i as u32) & ctl;
    }
    (max, max_index as u8)
}

/// Canonical Montgomery model from a level-2 theta null point.
pub(crate) fn ec_theta_to_montgomery(th: &EcPoint) -> Option<(EcCurve, EcChangeCoordMatrix)> {
    let (e, m, invalid) = ec_theta_to_montgomery_ct(th);
    // Declassified verdict: see `ec_theta_to_montgomery_ct`.
    if crate::ct::declassify_value(invalid) != 0 {
        return None;
    }
    Some((e, m))
}

/// [`ec_theta_to_montgomery`] without the abort: also returns an all-ones
/// mask if the theta null point is invalid (a zero Montgomery coefficient
/// denominator). The model is computed either way, so the caller can act on
/// the verdict once. An honest chain never produces an invalid null point
/// (it would mean the isogeny's codomain is not a product of elliptic
/// curves); a failure aborts the whole operation.
pub(crate) fn ec_theta_to_montgomery_ct(th: &EcPoint) -> (EcCurve, EcChangeCoordMatrix, u32) {
    let ma = th.x.neg();
    let mb = th.z.neg();
    let ia = th.x.mul_by_i(0);
    let ib = th.z.mul_by_i(0);
    let mut e = EcCurve::INIT;
    let mont1 = ec_compute_montgomery_coefficient(th);
    let th2 = EcPoint {
        x: th.x.add(&th.z),
        z: th.x.sub(&th.z),
    };
    let mont2 = ec_compute_montgomery_coefficient(&th2);
    let th3 = EcPoint {
        x: ia.add(&th.z),
        z: th.x.add(&ib),
    };
    let mont3 = ec_compute_montgomery_coefficient(&th3);
    let mut coefs = [Fp2::ZERO; 6];
    coefs[0] = mont1.z;
    coefs[1] = mont2.z;
    coefs[2] = mont3.z;
    Fp2::batched_inv(&mut coefs[..3]);
    let invalid = coefs[0].is_zero();
    coefs[0] = mont1.x.mul(&coefs[0]);
    coefs[1] = mont2.x.mul(&coefs[1]);
    coefs[2] = mont3.x.mul(&coefs[2]);
    coefs[3] = coefs[0].neg();
    coefs[4] = coefs[1].neg();
    coefs[5] = coefs[2].neg();
    let (a, max) = ec_find_max_coefficient_in_list(&coefs);
    e.a = a;
    ec_normalize_curve_and_a24(&mut e);
    // Non-short-circuit `|`: `max` is secret.
    let sel = |c: bool| -> u32 { (c as u32).wrapping_neg() };
    let mut m = EcChangeCoordMatrix {
        a: Fp2::select(&th.z, &ma, sel((max == 1) | (max == 4))),
        b: Fp2::select(&th.x, &th.z, sel((max == 1) | (max == 4))),
        c: Fp2::select(&th.z, &mb, sel((max == 2) | (max == 3) | (max == 4))),
        d: Fp2::select(&th.x, &ma, sel((max == 0) | (max == 1) | (max == 5))),
    };
    m.a = Fp2::select(&m.a, &ia, sel((max == 2) | (max == 5)));
    m.b = Fp2::select(&m.b, &ib, sel((max == 2) | (max == 5)));
    (e, m, invalid)
}

/// Replaces `E` by its canonical model through the given 4-torsion point,
/// mapping `B` along. Returns `false` on an invalid theta null point.
pub(crate) fn ec_normalize_montgomery(
    e: &mut EcCurve,
    four_torsion: &EcPoint,
    b: Option<&mut EcBasis>,
) -> bool {
    match ec_theta_to_montgomery(four_torsion) {
        None => false,
        Some((ne, m)) => {
            *e = ne;
            if let Some(b) = b {
                ec_apply_isomorphism(&mut b.p, &m);
                ec_apply_isomorphism(&mut b.q, &m);
                ec_apply_isomorphism(&mut b.pmq, &m);
            }
            true
        }
    }
}

#[test]
fn biscalar_digits_at_limb_boundaries() {
    use super::id2iso::CURVE_E0;

    for bits in [63, 64, 65] {
        let basis = ec_basis_e0_2f(&CURVE_E0, bits);
        let zero = [0u64; 2];
        let one = [1, 0];
        // The excess bits must be ignored. On this basis 2^bits - 1 acts
        // as -1, and P - Q and Q - P have the same x-coordinate.
        let minus_one = [u64::MAX; 2];
        for (k, l, expected) in [
            (&one, &zero, &basis.p),
            (&zero, &one, &basis.q),
            (&one, &minus_one, &basis.pmq),
            (&minus_one, &one, &basis.pmq),
        ] {
            let got = ec_biscalar_mul(k, l, bits, &basis, &CURVE_E0).unwrap();
            assert_ne!(ec_is_equal(&got, expected), 0, "{bits} bits, {k:?}, {l:?}");
        }
    }
}
