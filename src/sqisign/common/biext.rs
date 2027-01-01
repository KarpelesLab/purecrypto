//! Biextension (cubical) arithmetic: reduced Tate pairings and 2^e discrete
//! logarithms of torsion points (reference `ec/ref/lvlx/biextension.c`).
//!
//! As in the reference, `cubical_add` is off by a factor 4 from the true
//! cubical arithmetic, which the final exponentiation of the pairing over
//! `GF(p²)` absorbs. Projective formulas are ported operation for operation.

#![allow(dead_code)]

use super::ec::{EcBasis, EcCurve, EcPoint, ec_curve_normalize_a24};
use super::fp2::Fp2;
use super::ibz::Ibz;
use super::params::{NWORDS_ORDER, P_COFACTOR_FOR_2F, TORSION_EVEN_POWER};

struct PairingParams {
    e: u32,
    p: EcPoint,
    q: EcPoint,
    pq: EcPoint,
    ixp: Fp2,
    ixq: Fp2,
    a24: EcPoint,
}

#[derive(Clone, Copy)]
struct PairingDlogDiffPoints {
    pmr: EcPoint,
    pms: EcPoint,
    rmq: EcPoint,
    smq: EcPoint,
}

struct PairingDlogParams {
    e: u32,
    pq: EcBasis,
    rs: EcBasis,
    diff: PairingDlogDiffPoints,
    ixp: Fp2,
    ixq: Fp2,
    a24: EcPoint,
}

/// Montgomery batch inversion (all inputs nonzero; zero propagates to all).
fn batched_inv(x: &mut [Fp2]) {
    let len = x.len();
    let mut t1 = [Fp2::ZERO; 12];
    let mut t2 = [Fp2::ZERO; 12];
    t1[0] = x[0];
    for i in 1..len {
        t1[i] = t1[i - 1].mul(&x[i]);
    }
    t2[0] = t1[len - 1].inv();
    for i in 1..len {
        t2[i] = t2[i - 1].mul(&x[len - i]);
    }
    x[0] = t2[len - 1];
    for i in 1..len {
        x[i] = t1[i - 1].mul(&t2[len - i - 1]);
    }
}

/// `R = P + Q` given `x(P − Q) = (1 : ixPQ)` (off by a factor 4).
fn cubical_add(p: &EcPoint, q: &EcPoint, ixpq: &Fp2) -> EcPoint {
    let t0 = p.x.add(&p.z);
    let t1 = p.x.sub(&p.z);
    let t2 = q.x.add(&q.z);
    let t3 = q.x.sub(&q.z);
    let t0 = t0.mul(&t3);
    let t1 = t1.mul(&t2);
    let t2 = t0.add(&t1);
    let t3 = t0.sub(&t1);
    let z = t3.sqr();
    let t2 = t2.sqr();
    EcPoint {
        x: ixpq.mul(&t2),
        z,
    }
}

/// `(P + Q, [2]Q)` given `x(P − Q) = (1 : ixPQ)` and normalised A24.
fn cubical_dbladd(p: &EcPoint, q: &EcPoint, ixpq: &Fp2, a24: &EcPoint) -> (EcPoint, EcPoint) {
    let t0 = p.x.add(&p.z);
    let t1 = p.x.sub(&p.z);
    let mut ppq_x = q.x.add(&q.z);
    let t3 = q.x.sub(&q.z);
    let t2 = ppq_x.sqr();
    let mut qq_z = t3.sqr();
    let t0 = t0.mul(&t3);
    let t1 = t1.mul(&ppq_x);
    ppq_x = t0.add(&t1);
    let t3 = t0.sub(&t1);
    let ppq_z = t3.sqr();
    ppq_x = ppq_x.sqr();
    ppq_x = ixpq.mul(&ppq_x);
    let t3 = t2.sub(&qq_z);
    let qq_x = t2.mul(&qq_z);
    let t0 = t3.mul(&a24.x);
    let t0 = t0.add(&qq_z);
    qq_z = t0.mul(&t3);
    (EcPoint { x: ppq_x, z: ppq_z }, EcPoint { x: qq_x, z: qq_z })
}

fn biext_ladder_2e(
    e: u32,
    pq: &EcPoint,
    q: &EcPoint,
    ixp: &Fp2,
    a24: &EcPoint,
) -> (EcPoint, EcPoint) {
    let mut pnq = *pq;
    let mut nq = *q;
    for _ in 0..e {
        let (a, b) = cubical_dbladd(&pnq, &nq, ixp, a24);
        pnq = a;
        nq = b;
    }
    (pnq, nq)
}

/// Monodromy ratio as an `(X : Z)` point (implicitly `(1, 0)` above `0_E`).
fn point_ratio(pnq: &EcPoint, nq: &EcPoint, p: &EcPoint) -> EcPoint {
    EcPoint {
        x: nq.x.mul(&p.x),
        z: pnq.x,
    }
}

/// Cubical translation of `P` by the 2-torsion point `T` (constant time).
fn translate(p: &mut EcPoint, t: &EcPoint) {
    let mut px_new = t.x.mul(&p.x).sub(&t.z.mul(&p.z));
    let mut pz_new = t.z.mul(&p.x).sub(&t.x.mul(&p.z));
    let ta_is_zero = t.x.is_zero();
    px_new = Fp2::select(&px_new, &p.z, ta_is_zero);
    pz_new = Fp2::select(&pz_new, &p.x, ta_is_zero);
    let tb_is_zero = t.z.is_zero();
    px_new = Fp2::select(&px_new, &p.x, tb_is_zero);
    pz_new = Fp2::select(&pz_new, &p.z, tb_is_zero);
    p.x = px_new;
    p.z = pz_new;
}

fn monodromy_i(pd: &PairingParams, swap_pq: bool) -> EcPoint {
    let (p, q, ixp) = if !swap_pq {
        (pd.p, pd.q, pd.ixp)
    } else {
        (pd.q, pd.p, pd.ixq)
    };
    let (mut pnq, mut nq) = biext_ladder_2e(pd.e - 1, &pd.pq, &q, &ixp, &pd.a24);
    let nq0 = nq;
    translate(&mut pnq, &nq0);
    translate(&mut nq, &nq0);
    point_ratio(&pnq, &nq, &p)
}

fn cubical_normalization(pd: &mut PairingParams, p: &EcPoint, q: &EcPoint) {
    let mut t = [p.x, p.z, q.x, q.z];
    batched_inv(&mut t);
    pd.ixp = p.z.mul(&t[0]);
    pd.ixq = q.z.mul(&t[2]);
    pd.p.x = p.x.mul(&t[1]);
    pd.q.x = q.x.mul(&t[3]);
    pd.p.z = Fp2::ONE;
    pd.q.z = Fp2::ONE;
}

/// Raises to the odd cofactor `(p + 1) / 2^f` (public exponent).
fn clear_cofac(a: &Fp2) -> Fp2 {
    a.pow_vartime(&P_COFACTOR_FOR_2F)
}

/// Reduced Tate pairing of `P`, `Q` of order `2^e` (`PQ = P + Q`), raised
/// to `(p² − 1) / 2^e`. Normalises the curve's A24.
pub(crate) fn pairing_reduced_tate(
    e: u32,
    p: &EcPoint,
    q: &EcPoint,
    pq: &EcPoint,
    e_curve: &mut EcCurve,
) -> Fp2 {
    let e_full = TORSION_EVEN_POWER as u32;
    let e_diff = e_full - e;
    let mut pd = PairingParams {
        e,
        p: EcPoint::INF,
        q: EcPoint::INF,
        pq: *pq,
        ixp: Fp2::ZERO,
        ixq: Fp2::ZERO,
        a24: EcPoint::INF,
    };
    cubical_normalization(&mut pd, p, q);
    ec_curve_normalize_a24(e_curve);
    pd.a24 = e_curve.a24;
    let mut r = monodromy_i(&pd, true);
    let tmp = r.x;
    let frob = r.x.frob();
    r.x = r.z.mul(&frob);
    let frob = r.z.frob();
    r.z = tmp.mul(&frob);
    r.x = r.x.inv();
    let mut res = r.x.mul(&r.z);
    res = clear_cofac(&res);
    for _ in 0..e_diff {
        res = res.sqr();
    }
    res
}

const DLOG_STACK: usize = 16;

/// Recursive 2^len discrete logarithm (reference `fp2_dlog_2e_rec`).
///
/// Returns an all-ones mask on success, zero if some step found `f`
/// outside the subgroup generated by `g`. The reference returns early on a
/// failing half; here both halves always run, so the work done does not
/// depend on the (secret) values. A failure is only acted on by
/// [`fp2_dlog_2e`], which reproduces the reference's result.
fn fp2_dlog_2e_rec(
    a: &mut Ibz,
    len: i64,
    pows_f: &mut [Fp2; DLOG_STACK],
    pows_g: &mut [Fp2; DLOG_STACK],
    stacklen: usize,
) -> u32 {
    let bound = NWORDS_ORDER as i32 * 64 + 1;
    if len == 0 {
        *a = Ibz::set(0, 1);
        a.set_bound(bound);
        u32::MAX
    } else if len == 1 {
        let f_is_one = pows_f[stacklen - 1].is_one();
        let f_equals_g = pows_f[stacklen - 1].is_equal(&pows_g[stacklen - 1]);
        *a = Ibz::set(0, 1);
        a.set_bound(bound);
        a.limbs[0] = f_is_one.wrapping_add(1) as u64;
        for i in 0..stacklen - 1 {
            let fg = pows_f[i].mul(&pows_g[i]);
            pows_f[i] = Fp2::select(&pows_f[i], &fg, !f_is_one);
            pows_g[i] = pows_g[i].sqr();
        }
        f_is_one | f_equals_g
    } else {
        let right = len / 2;
        let left = len - right;
        pows_f[stacklen] = pows_f[stacklen - 1];
        pows_g[stacklen] = pows_g[stacklen - 1];
        for _ in 0..left {
            pows_f[stacklen] = pows_f[stacklen].sqr();
            pows_g[stacklen] = pows_g[stacklen].sqr();
        }
        let mut dlp1 = Ibz::INIT0;
        let mut dlp2 = Ibz::INIT0;
        let ok1 = fp2_dlog_2e_rec(&mut dlp1, right, pows_f, pows_g, stacklen + 1);
        let ok2 = fp2_dlog_2e_rec(&mut dlp2, left, pows_f, pows_g, stacklen);
        dlp2 = dlp2.mul_2exp(right as u32);
        *a = dlp2.add(&dlp1);
        a.set_bound(bound);
        ok1 & ok2
    }
}

/// `scal` with `f = g^scal`, given `f` and `1/g`.
fn fp2_dlog_2e(f: &Fp2, g_inverse: &Fp2, e: i32) -> ([u64; NWORDS_ORDER], bool) {
    let mut ibz_scal = Ibz::INIT0;
    let mut pows_f = [Fp2::ZERO; DLOG_STACK];
    let mut pows_g = [Fp2::ZERO; DLOG_STACK];
    pows_f[0] = *f;
    pows_g[0] = *g_inverse;
    let ok = fp2_dlog_2e_rec(&mut ibz_scal, e as i64, &mut pows_f, &mut pows_g, 1);
    // On a failure with `e >= 2` the reference's early returns leave the
    // result unwritten (zero); with `e < 2` it is written either way.
    let keep = if e >= 2 {
        core::hint::black_box(((ok & 1) as u64).wrapping_neg())
    } else {
        u64::MAX
    };
    // The logarithm is non-negative and below 2^e <= 2^(64·NWORDS_ORDER)
    // (bound 64·NWORDS_ORDER + 1), so its low NWORDS_ORDER limbs are what
    // the reference's `ibz_to_digits` writes into the zeroed buffer; that
    // copies only the `bitsize`-many significant limbs, a secret-length
    // copy. Copy the fixed width instead.
    let mut scal = [0u64; NWORDS_ORDER];
    for (d, s) in scal.iter_mut().zip(ibz_scal.limbs.iter()) {
        *d = s & keep;
    }
    (scal, ok != 0)
}

fn cubical_normalization_dlog(pd: &mut PairingDlogParams, curve: &mut EcCurve) {
    let mut t = [
        curve.c,
        pd.pq.p.x,
        pd.pq.q.x,
        pd.pq.p.z,
        pd.pq.q.z,
        pd.rs.p.z,
        pd.rs.q.z,
        pd.pq.pmq.z,
        pd.diff.pmr.z,
        pd.diff.pms.z,
        pd.diff.rmq.z,
        pd.diff.smq.z,
    ];
    batched_inv(&mut t);
    curve.a = curve.a.mul(&t[0]);
    curve.c = Fp2::ONE;
    pd.ixp = pd.pq.p.z.mul(&t[1]);
    pd.ixq = pd.pq.q.z.mul(&t[2]);
    let norm = |pt: &mut EcPoint, inv: &Fp2| {
        pt.x = pt.x.mul(inv);
        pt.z = Fp2::ONE;
    };
    norm(&mut pd.pq.p, &t[3]);
    norm(&mut pd.pq.q, &t[4]);
    norm(&mut pd.rs.p, &t[5]);
    norm(&mut pd.rs.q, &t[6]);
    norm(&mut pd.pq.pmq, &t[7]);
    norm(&mut pd.diff.pmr, &t[8]);
    norm(&mut pd.diff.pms, &t[9]);
    norm(&mut pd.diff.rmq, &t[10]);
    norm(&mut pd.diff.smq, &t[11]);
}

fn compute_kappa(p: &EcPoint, q: &EcPoint, e: &EcCurve) -> (Fp2, Fp2, Fp2) {
    let mut xp1xp2 = p.x.mul(&q.x);
    let mut xp1zp2 = p.x.mul(&q.z);
    let zp1xp2 = p.z.mul(&q.x);
    let zp1zp2 = p.z.mul(&q.z);
    let k00 = xp1xp2.sub(&zp1zp2).sqr();
    let k11 = xp1zp2.sub(&zp1xp2).sqr();
    let mut k01 = xp1xp2.mul(&zp1zp2).mul(&e.a);
    k01 = k01.add(&k01);
    xp1xp2 = xp1xp2.add(&zp1zp2);
    xp1zp2 = xp1zp2.add(&zp1xp2);
    xp1xp2 = xp1xp2.mul(&xp1zp2).mul(&e.c);
    k01 = k01.add(&xp1xp2);
    k01 = k01.add(&k01);
    (k00, k01, k11)
}

fn shared_difference_point(
    p1: &EcPoint,
    p2: &EcPoint,
    p1q: &EcPoint,
    p2q: &EcPoint,
    curve: &EcCurve,
) -> EcPoint {
    let (k00, k01, k11) = compute_kappa(p1, p2, curve);
    let (k00b, k01b, k11b) = compute_kappa(p1q, p2q, curve);
    let t = k01.mul(&k00b);
    let x = k01b.mul(&k00).sub(&t);
    let t = k11.mul(&k00b);
    let z = k11b.mul(&k00).sub(&t).mul(&curve.c);
    EcPoint { x, z }
}

fn compute_shared_difference_points(pd: &mut PairingDlogParams, curve: &EcCurve) {
    let (k00, k01, k11) = compute_kappa(&pd.pq.p, &pd.rs.p, curve);
    let mut z = k00.mul(&k11);
    z = z.add(&z);
    z = z.add(&z);
    let mut x = k01.sqr().sub(&z);
    x = x.sqrt_verify().0;
    x = k01.add(&x);
    z = k11.add(&k11);
    pd.diff.pmr = EcPoint { x, z };
    pd.diff.rmq = shared_difference_point(&pd.rs.p, &pd.pq.q, &pd.diff.pmr, &pd.pq.pmq, curve);
    pd.diff.pms = shared_difference_point(&pd.pq.p, &pd.rs.q, &pd.diff.pmr, &pd.rs.pmq, curve);
    pd.diff.smq = shared_difference_point(&pd.rs.q, &pd.pq.q, &pd.diff.pms, &pd.pq.pmq, curve);
}

type Scal = [u64; NWORDS_ORDER];

/// The four logarithms, and whether all of them exist (secret; see
/// [`pairing_dlog_2_tate`]).
fn tate_dlog_partial(pd: &PairingDlogParams) -> ((Scal, Scal, Scal, Scal), bool) {
    let e_full = TORSION_EVEN_POWER as u32;
    let e_diff = e_full - pd.e;
    let mut np = pd.pq.p;
    let mut nr = pd.rs.p;
    let mut ns = pd.rs.q;
    let mut npq = pd.pq.pmq;
    let mut pnr = pd.diff.pmr;
    let mut pns = pd.diff.pms;
    let mut nrq = pd.diff.rmq;
    let mut nsq = pd.diff.smq;

    for _ in 0..e_full - 1 {
        let (a, b) = cubical_dbladd(&npq, &np, &pd.ixq, &pd.a24);
        npq = a;
        np = b;
    }
    for _ in 0..pd.e - 1 {
        pnr = cubical_add(&pnr, &nr, &pd.ixp);
        let (a, b) = cubical_dbladd(&nrq, &nr, &pd.ixq, &pd.a24);
        nrq = a;
        nr = b;
        pns = cubical_add(&pns, &ns, &pd.ixp);
        let (a, b) = cubical_dbladd(&nsq, &ns, &pd.ixq, &pd.a24);
        nsq = a;
        ns = b;
    }

    translate(&mut npq, &np);
    translate(&mut pnr, &nr);
    translate(&mut nrq, &nr);
    translate(&mut pns, &ns);
    translate(&mut nsq, &ns);
    let t = np;
    translate(&mut np, &t);
    let t = nr;
    translate(&mut nr, &t);
    let t = ns;
    translate(&mut ns, &t);

    let mut w1 = [Fp2::ZERO; 5];
    let mut w2 = [Fp2::ZERO; 5];
    let t0 = point_ratio(&npq, &np, &pd.pq.q);
    w1[0] = t0.x;
    w2[0] = t0.z;
    let t0 = point_ratio(&pnr, &nr, &pd.pq.p);
    w1[1] = t0.x;
    w2[1] = t0.z;
    let t0 = point_ratio(&nrq, &nr, &pd.pq.q);
    w2[2] = t0.x;
    w1[2] = t0.z;
    let t0 = point_ratio(&pns, &ns, &pd.pq.p);
    w1[3] = t0.x;
    w2[3] = t0.z;
    let t0 = point_ratio(&nsq, &ns, &pd.pq.q);
    w2[4] = t0.x;
    w1[4] = t0.z;

    for i in 0..5 {
        let tmp = w1[i];
        let frob = w1[i].frob();
        w1[i] = w2[i].mul(&frob);
        let frob = w2[i].frob();
        w2[i] = tmp.mul(&frob);
    }
    batched_inv(&mut w2);
    for i in 0..5 {
        w1[i] = w1[i].mul(&w2[i]);
    }
    for w in w1.iter_mut() {
        *w = clear_cofac(w);
        for _ in 0..e_diff {
            *w = w.sqr();
        }
    }
    let e = pd.e as i32;
    let (r2, ok_r2) = fp2_dlog_2e(&w1[1], &w1[0], e);
    let (r1, ok_r1) = fp2_dlog_2e(&w1[2], &w1[0], e);
    let (s2, ok_s2) = fp2_dlog_2e(&w1[3], &w1[0], e);
    let (s1, ok_s1) = fp2_dlog_2e(&w1[4], &w1[0], e);
    ((r1, r2, s1, s2), ok_r1 & ok_r2 & ok_s1 & ok_s2)
}

/// Given a full `E[2^TORSION_EVEN_POWER]` basis `PQ` and a basis `RS` of
/// `E[2^e]`, returns `(r1, r2, s1, s2)` with `R = [r1]P + [r2]Q` and
/// `S = [s1]P + [s2]Q` (up to `2^(e_full − e)` scaling of `P, Q`).
///
/// Like the reference, normalises the curve in place (`A24`, then `C = 1`).
/// `None` if `PQ` and `RS` are not such bases, so that a pairing value has no
/// logarithm (the reference returns zeros there).
pub(crate) fn pairing_dlog_2_tate(
    pq: &EcBasis,
    rs: &EcBasis,
    curve: &mut EcCurve,
    e: i32,
) -> Option<(Scal, Scal, Scal, Scal)> {
    ec_curve_normalize_a24(curve);
    let mut pd = PairingDlogParams {
        e: e as u32,
        pq: *pq,
        rs: *rs,
        diff: PairingDlogDiffPoints {
            pmr: EcPoint::INF,
            pms: EcPoint::INF,
            rmq: EcPoint::INF,
            smq: EcPoint::INF,
        },
        ixp: Fp2::ZERO,
        ixq: Fp2::ZERO,
        a24: curve.a24,
    };
    compute_shared_difference_points(&mut pd, curve);
    cubical_normalization_dlog(&mut pd, curve);
    let (dlogs, ok) = tate_dlog_partial(&pd);
    // Declassified verdict: every pairing value is a power of the basis's own
    // (an element of order `2^e`) whenever `PQ` and `RS` are bases, so this
    // fails only on a malformed basis, and the caller aborts the whole
    // operation.
    crate::ct::declassify_value(ok).then_some(dlogs)
}

#[cfg(test)]
#[path = "biext_tests.rs"]
mod tests;
