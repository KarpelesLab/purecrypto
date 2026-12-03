//! The Qlapoty norm-equation solver behind the ideal-to-isogeny
//! translation (reference `quaternion/ref/lvlx/qlapoty.c`).
//!
//! Variable time, like the reference.

#![allow(dead_code)]

use super::consts::QUATALG_PINFTY_P;
use super::ibz::Ibz;
use super::ideal::{SHORT_SEARCH_CAP, quat_ideal_odd_inert_gen, quat_ideal_shortest_equivalent};
use super::lll::quat_lll_dim2_short_basis;
use super::params::{QUAT_PRIMALITY_NUM_ITER, QUAT_QLAPOTY_USED_POWER_OF_TWO};
use super::quat::*;
use crate::sqisign::prng::PrngDomain;

fn quat_qlapoty_dim2_reduce_last_step(ipt: &IbzMat2x2) -> IbzMat2x2 {
    let n0 = ibz_sum_two_squares(&ipt.m[0][0], &ipt.m[1][0]);
    let tmp = ipt.m[0][0].mul(&ipt.m[0][1]);
    let t = ipt.m[1][0].mul(&ipt.m[1][1]);
    let t = tmp.add(&t);
    let tmp = ibz_rounded_div(&t, &n0);
    let mut mat = IbzMat2x2::new();
    mat.m[0][0] = ipt.m[0][0];
    mat.m[1][0] = ipt.m[1][0];
    mat.m[0][1] = tmp.mul(&ipt.m[0][0]);
    mat.m[0][1] = ipt.m[0][1].sub(&mat.m[0][1]);
    mat.m[1][1] = tmp.mul(&ipt.m[1][0]);
    mat.m[1][1] = ipt.m[1][1].sub(&mat.m[1][1]);
    mat
}

/// Returns `(lattice, target)` (`target` only when `want_target`).
fn quat_qlapoty_gen_to_dim2_lattice(
    gn: &QuatAlgElem,
    n: &Ibz,
    want_target: bool,
) -> (IbzMat2x2, Option<IbzVec2>) {
    let ab = IbzVec2 {
        v: [gn.coord.v[0], gn.coord.v[1]],
    };
    let n4 = n.mul_2exp(2);
    let gcd = Ibz::gcd(&ab.v[0], &n4);
    let n4div = Ibz::div(&n4, &gcd).0;
    let mut c = Ibz::div(&ab.v[0], &gcd).0;
    c = Ibz::invmod(&c, &n4div).0;
    c = c.mul(&ab.v[1]);
    c = c.neg();
    c = Ibz::modulo(&c, &n4div);
    let mut lat = IbzMat2x2::new();
    lat.m[0][0] = c;
    lat.m[1][0] = gcd;
    lat.m[0][1] = n4div;
    lat.m[1][1] = Ibz::ZERO;
    let target = if want_target {
        let (g, _u0, _u1) = Ibz::xgcd(&ab.v[0], &ab.v[1]);
        let (_g2, k0, _k1) = Ibz::xgcd(&g, &n4);
        let (_g3, u0, u1) = Ibz::xgcd(&ab.v[0], &ab.v[1]);
        let mut t = IbzVec2 {
            v: [k0.mul(&u0), k0.mul(&u1)],
        };
        t.v[0] = Ibz::modulo(&t.v[0], &n4);
        t.v[1] = Ibz::modulo(&t.v[1], &n4);
        Some(t)
    } else {
        None
    };
    (lat, target)
}

fn quat_qlapoty_dim2_ct_reduce(li: &mut IbzMat2x2, n: &Ibz) {
    li.m[0].swap(0, 1);
    li.m[1].swap(0, 1);
    let det_bits = n.get_bound() + 2;
    *li = quat_lll_dim2_short_basis(li, det_bits);
}

/// Returns `(basis, target)`.
fn quat_qlapoty_get_short_basis(
    st: &IbzVec2,
    alpha0: &QuatAlgElem,
    n: &Ibz,
) -> (IbzMat2x2, IbzVec2) {
    let n4 = n.mul_2exp(2);
    let (mut basis, target) = quat_qlapoty_gen_to_dim2_lattice(alpha0, n, true);
    let c = basis.m[0][0];
    let gcd = basis.m[1][0];
    let omega = *st;
    let mut xy = IbzMat2x2::new();
    xy.m[0][0] = Ibz::div(&omega.v[1], &gcd).0;
    xy.m[1][0] = c.mul(&omega.v[1]);
    let tmp = gcd.mul(&omega.v[0]);
    xy.m[1][0] = tmp.sub(&xy.m[1][0]);
    xy.m[1][0] = Ibz::div(&xy.m[1][0], &n4).0;
    let (_r, a, b) = Ibz::xgcd(&xy.m[0][0], &xy.m[1][0]);
    xy.m[1][1] = a;
    xy.m[0][1] = b.neg();
    basis = ibz_mat_2x2_mul(&basis, &xy);
    let n_len = n.get_bound();
    for i in 0..2 {
        for j in 0..2 {
            basis.m[i][j].set_bound(n_len + 10);
        }
    }
    (quat_qlapoty_dim2_reduce_last_step(&basis), target.unwrap())
}

/// Returns `None` on the (never expected) too-low-norm failure.
fn quat_qlapoty_initialize_bounds(
    gn: &mut QuatAlgElem,
    f_and_big_interval: &mut [u32; 2],
    n: &Ibz,
    li: &IbzMat2x2,
    twoe: &Ibz,
) -> Option<(IbzVec2, IbzVec2)> {
    let p = &QUATALG_PINFTY_P;
    let mut ab = IbzVec2::new();
    let mut omega = IbzVec2 {
        v: [li.m[0][0], li.m[1][0]],
    };
    let li_n = ibz_sum_two_squares(&omega.v[0], &omega.v[1]);
    let mut tmp = Ibz::set(5, 4);
    let mut b = IbzVec2::new();
    b.v[1] = n.mul(&tmp);
    b.v[1] = b.v[1].div_2exp(1);
    b.v[0] = n.div_2exp(1);
    let mut ba = twoe.mul_2exp(3);
    tmp = n.mul_2exp(4);
    ba = ba.sub(&tmp);
    ba = ba.mul(n);
    ba = Ibz::div(&ba, p).0;
    let r = li_n.mul(&ba);
    tmp = b.v[0].mul_2exp(1);
    if r.cmp(&tmp) <= 0 {
        return None;
    }
    let (q, r) = Ibz::div(&b.v[0], &li_n);
    ab.v[0] = q;
    if !r.is_zero() {
        ab.v[0] = ab.v[0].add(&Ibz::ONE);
    }
    ab.v[1] = Ibz::div(&b.v[1], &li_n).0;
    tmp = ba.div_2exp(1);
    if ab.v[1].cmp(&tmp) > 0 {
        ab.v[1] = tmp;
    }
    tmp = ab.v[1].sub(&ab.v[0]);
    let mut cst = Ibz::set(n.bitsize() as i64, 32);
    cst = cst.mul(&cst);
    f_and_big_interval[1] = (tmp.cmp(&cst) > 0) as u32;
    if f_and_big_interval[1] == 0 {
        let mut gcd = Ibz::gcd(&omega.v[0], &omega.v[1]);
        f_and_big_interval[0] = 0;
        let tmp5 = Ibz::set(5, 4);
        let mut fivef = Ibz::set(1, 2);
        let cst2 = cst.mul(&cst);
        while Ibz::divides(&gcd, &tmp5) && fivef.cmp(&cst2) < 0 {
            gcd = Ibz::div(&gcd, &tmp5).0;
            fivef = fivef.mul(&tmp5);
            f_and_big_interval[0] += 1;
        }
        if f_and_big_interval[0] != 0 {
            omega.v[0] = Ibz::div(&omega.v[0], &fivef).0;
            omega.v[1] = Ibz::div(&omega.v[1], &fivef).0;
            let mut r = omega.v[0].mul_2exp(1);
            r = r.sub(&omega.v[1]);
            let mut fivevec = QuatAlgElem::set(1, 2, 1, 0, 0);
            if Ibz::divides(&r, &tmp5) {
                fivevec.coord.v[1] = fivevec.coord.v[1].neg();
            }
            for _ in 1..f_and_big_interval[0] {
                let v = IbzVec2 {
                    v: [fivevec.coord.v[0], fivevec.coord.v[1]],
                };
                let sq = ibz_vec_2_gaussian_mul(&v, &v);
                fivevec.coord.v[0] = sq.v[0];
                fivevec.coord.v[1] = sq.v[1];
            }
            let fv = IbzVec2 {
                v: [fivevec.coord.v[0], fivevec.coord.v[1]],
            };
            omega = ibz_vec_2_gaussian_mul(&fv, &omega);
            *gn = quat_alg_mul(&fivevec, gn);
        }
        ab.v[0] = fivef.mul(&ab.v[0]);
        ab.v[1] = fivef.mul(&ab.v[1]);
        let tmp = ab.v[1].sub(&ab.v[0]);
        f_and_big_interval[1] = (tmp.cmp(&cst) > 0) as u32;
    } else {
        f_and_big_interval[0] = 0;
    }
    Some((ab, omega))
}

/// Returns `(alpha0, short_solution)`.
#[allow(clippy::too_many_arguments)]
fn quat_qlapoty_loop_one(
    prng_default: &mut PrngDomain,
    gn: &QuatAlgElem,
    n: &Ibz,
    absq: &IbzVec2,
    omega: &IbzVec2,
    f: u32,
    big_interval: bool,
) -> Option<(QuatAlgElem, IbzVec2)> {
    let p = &QUATALG_PINFTY_P;
    let gcdomega = Ibz::gcd(&omega.v[0], &omega.v[1]);
    let mut onebounds = IbzVec2::new();
    let mut twobounds = IbzVec2::new();
    let mut k = IbzVec2::new();
    let mut tmp = absq.v[0].div_2exp(1);
    onebounds.v[0] = tmp.sqrt_floor();
    let sum = onebounds.v[0].mul(&onebounds.v[0]);
    if sum.cmp(&tmp) != 0 && absq.v[0].is_even() {
        onebounds.v[0] = onebounds.v[0].add(&Ibz::ONE);
    }
    onebounds.v[1] = absq.v[1].sqrt_floor();
    let mut need_random_sampling = true;
    tmp = Ibz::set(11, 5);
    if onebounds.v[1].cmp(&tmp) != 1 {
        k.v[0] = Ibz::set(4, 4);
        k.v[1] = Ibz::set(3, 4);
        need_random_sampling = false;
    }
    tmp = Ibz::set(4, 4);
    if onebounds.v[1].cmp(&tmp) != 1 {
        k.v[0] = Ibz::set(2, 3);
        k.v[1] = Ibz::set(1, 3);
        need_random_sampling = false;
    }
    tmp = Ibz::set(2, 3);
    if onebounds.v[1].cmp(&tmp) != 1 {
        k.v[0] = Ibz::set(1, 2);
        k.v[1] = Ibz::set(0, 2);
        need_random_sampling = false;
    }
    let mut work;
    // Capped (the reference loops forever): with the fixed small `k` of the
    // non-sampling branch a failing check would otherwise never change.
    let mut iterations = 0u32;
    loop {
        iterations += 1;
        if iterations > SHORT_SEARCH_CAP {
            return None;
        }
        if need_random_sampling {
            k.v[0] = Ibz::rand_interval(prng_default, &onebounds.v[0], &onebounds.v[1]);
            let ksq = k.v[0].mul(&k.v[0]);
            if absq.v[0].cmp(&ksq) > 0 {
                let t = absq.v[0].sub(&ksq);
                twobounds.v[0] = t.sqrt_floor();
                let sum = twobounds.v[0].mul(&twobounds.v[0]);
                if sum.cmp(&t) < 0 {
                    twobounds.v[0] = twobounds.v[0].add(&Ibz::ONE);
                }
            } else {
                twobounds.v[0] = Ibz::set(0, 0);
            }
            let t = absq.v[1].sub(&ksq);
            twobounds.v[1] = t.sqrt_floor();
            if twobounds.v[0].cmp(&twobounds.v[1]) > 0 {
                continue;
            }
            k.v[1] = Ibz::rand_interval(prng_default, &twobounds.v[0], &twobounds.v[1]);
        }
        if k.v[0].is_even() == k.v[1].is_even() {
            continue;
        }
        let g = Ibz::gcd(&k.v[1], &k.v[0]);
        if !g.is_one() {
            continue;
        }
        let t = k.v[1].mul(&k.v[1]);
        let ksq = k.v[0].mul(&k.v[0]);
        let t = ksq.add(&t);
        let g = if big_interval {
            Ibz::gcd(&t, n)
        } else {
            Ibz::gcd(&t, &gcdomega)
        };
        if !g.is_one() {
            continue;
        }
        if k.v[0].is_odd() {
            k.v.swap(0, 1);
        }
        if f & 1 == 1 {
            k.v.swap(0, 1);
            k.v[0] = k.v[0].neg();
        }
        let kc = IbzVec2 {
            v: [k.v[0], k.v[1].neg()],
        };
        let mut gamma = ibz_vec_2_gaussian_gcd(&kc, omega);
        let mut ngamma = ibz_sum_two_squares(&gamma.v[0], &gamma.v[1]);
        let mut size_k = 2 * k.v[0].get_bound();
        if size_k < 2 * k.v[1].get_bound() {
            size_k = 2 * k.v[1].get_bound();
        }
        while !ngamma.is_one() {
            gamma = ibz_vec_2_gaussian_mul(&gamma, &gamma);
            k = ibz_vec_2_gaussian_mul(&k, &gamma);
            k.v[0] = Ibz::div(&k.v[0], &ngamma).0;
            k.v[1] = Ibz::div(&k.v[1], &ngamma).0;
            k.v[0].set_bound(size_k);
            k.v[1].set_bound(size_k);
            let kc = IbzVec2 {
                v: [k.v[0], k.v[1].neg()],
            };
            gamma = ibz_vec_2_gaussian_gcd(&kc, omega);
            ngamma = ibz_sum_two_squares(&gamma.v[0], &gamma.v[1]);
        }
        gamma = ibz_vec_2_gaussian_mul(&gamma, &gamma);
        k = ibz_vec_2_gaussian_mul(&k, &gamma);
        k.v[0] = Ibz::div(&k.v[0], &ngamma).0;
        k.v[1] = Ibz::div(&k.v[1], &ngamma).0;
        let b = (n.get_bound() + p.bitsize()) / 2;
        k.v[0].set_bound(b);
        k.v[1].set_bound(b);
        work = QuatAlgElem::set(1, 0, 0, 0, 0);
        work.coord.v[0] = k.v[0];
        work.coord.v[1] = k.v[1];
        work = quat_alg_mul(&work, gn);
        let g = Ibz::gcd(&work.coord.v[0], &work.coord.v[1]);
        let g = Ibz::gcd(n, &g);
        if !g.is_one() {
            continue;
        }
        break;
    }
    let st = ibz_vec_2_gaussian_mul(&k, omega);
    Some((work, st))
}

/// Returns `Some((l, s, t, sc, tc))` on success.
fn quat_qlapoty_loop_two(
    prng_default: &mut PrngDomain,
    alpha0: &QuatAlgElem,
    r: &Ibz,
    st0: &IbzVec2,
    n: &Ibz,
    twoe: &Ibz,
) -> Option<(Ibz, Ibz, Ibz, Ibz, Ibz)> {
    let mut delta_n = Ibz::set(1 + 2 * (!r.is_odd()) as i64, 3);
    delta_n = delta_n.mul(n);
    let (rr, mut target0) = quat_qlapoty_get_short_basis(st0, alpha0, n);
    let (_ok, rinv, rdet) = ibz_mat_2x2_inv_with_det_as_denom(&rr);
    target0.v[0] = target0.v[0].neg();
    target0.v[1] = target0.v[1].neg();
    let n_len = n.get_bound();
    let e = twoe.get_bound();
    target0.v[0].set_bound(2 * n_len + 10);
    target0.v[1].set_bound(2 * n_len + 10);
    let mut lambda = Ibz::set(1, 2);
    lambda = lambda.neg();
    let rtwo = r.mul_2exp(1);
    let twoemd_n = twoe.sub(&delta_n);
    let quad_n = n.mul_2exp(2);
    let bound = Ibz::div(twoe, r).0;
    let bound = bound.sqrt_floor_bounded(bound.get_bound() - 1).0;
    let mut sc_tc = None;
    let mut target = IbzVec2::new();
    while lambda.cmp(&bound) <= 0 {
        lambda = lambda.add(&Ibz::TWO);
        lambda.set_bound(50);
        let g = Ibz::gcd(&lambda, &quad_n);
        if !g.is_one() {
            continue;
        }
        let mut tmp = rtwo.mul(&lambda);
        tmp = tmp.mul(&lambda);
        let mut sum = twoemd_n.sub(&tmp);
        sum.set_bound(e);
        let (lambdainv, _) = Ibz::invmod(&lambda, &quad_n);
        tmp = sum.mul(&lambdainv);
        tmp = Ibz::modulo(&tmp, &quad_n);
        tmp.set_bound(n_len + 10);
        let mut targetl = IbzVec2 {
            v: [target0.v[0].mul(&tmp), target0.v[1].mul(&tmp)],
        };
        targetl.v[0] = targetl.v[0].neg();
        targetl.v[1] = targetl.v[1].neg();
        targetl.v[0] = Ibz::modulo(&targetl.v[0], &quad_n);
        targetl.v[1] = Ibz::modulo(&targetl.v[1], &quad_n);
        target = ibz_mat_2x2_eval(&rinv, &targetl);
        target.v[0] = ibz_rounded_div(&target.v[0], &rdet);
        target.v[1] = ibz_rounded_div(&target.v[1], &rdet);
        target = ibz_mat_2x2_eval(&rr, &target);
        target.v[0] = targetl.v[0].sub(&target.v[0]);
        target.v[1] = targetl.v[1].sub(&target.v[1]);
        target.v[0].set_bound(2 * n_len + 10);
        target.v[1].set_bound(2 * n_len + 10);
        if target.v[0].is_even() == target.v[1].is_even() {
            continue;
        }
        let mut k = sum.add(&delta_n);
        let tmp = target.v[0].mul(&alpha0.coord.v[0]);
        let s2 = target.v[1].mul(&alpha0.coord.v[1]);
        let s2 = tmp.add(&s2);
        let mut tmp = s2.mul(&lambda);
        tmp.set_bound(2 * n_len + 20);
        k = k.sub(&tmp);
        k = Ibz::div(&k, n).0;
        k.set_bound(e);
        let mut z = k.add(&k);
        let sum = target.v[0].mul(&target.v[0]);
        let tmp = target.v[1].mul(&target.v[1]);
        z = z.sub(&tmp);
        z = z.sub(&sum);
        z.set_bound(2 * n_len + 10);
        if z.cmp(&Ibz::ZERO) < 0 {
            continue;
        }
        if (z.get() & 3) == 1 && Ibz::probab_prime(prng_default, &z, QUAT_PRIMALITY_NUM_ITER) {
            sc_tc = ibz_cornacchia_prime(&z);
        }
        if sc_tc.is_some() {
            break;
        }
    }
    let (sc, tc) = sc_tc?;
    let mut s = target.v[0];
    let mut t = target.v[1];
    s.set_bound(n_len + 10);
    t.set_bound(n_len + 10);
    Some((lambda, s, t, sc, tc))
}

/// Returns `(mu1, mu2, theta, smallest)`.
fn quat_qlapoty_normeq(
    prng_default: &mut PrngDomain,
    ideal: &QuatIdeal,
) -> Option<(QuatAlgElem, QuatAlgElem, QuatAlgElem, QuatAlgElem)> {
    let p = &QUATALG_PINFTY_P;
    let (_g, smallest, mut small) = quat_ideal_shortest_equivalent(prng_default, ideal)?;
    small.norm.set_bound(p.bitsize() / 2 + 10);
    let mut gn = quat_ideal_odd_inert_gen(&small);
    gn.coord.v[0].set_bound(small.norm.get_bound());
    gn.coord.v[1].set_bound(small.norm.get_bound());
    gn.coord.v[2].set_bound(2);
    gn.coord.v[3].set_bound(1);
    gn.denom.set_bound(3);
    let (mut li, _) = quat_qlapoty_gen_to_dim2_lattice(&gn, &small.norm, false);
    quat_qlapoty_dim2_ct_reduce(&mut li, &small.norm);
    let twoe = Ibz::ONE.mul_2exp(QUAT_QLAPOTY_USED_POWER_OF_TWO as u32);
    let mut fbi = [0u32; 2];
    let (ab, omega) = quat_qlapoty_initialize_bounds(&mut gn, &mut fbi, &small.norm, &li, &twoe)?;
    let (alpha0, st0) = quat_qlapoty_loop_one(
        prng_default,
        &gn,
        &small.norm,
        &ab,
        &omega,
        fbi[0],
        fbi[1] != 0,
    )?;
    let (r, _) = quat_alg_norm(&alpha0);
    let r = Ibz::div(&r, &small.norm).0;
    let (lambda, s, t, mut sc, mut tc) =
        quat_qlapoty_loop_two(prng_default, &alpha0, &r, &st0, &small.norm, &twoe)?;
    if s.is_even() != sc.is_even() {
        core::mem::swap(&mut sc, &mut tc);
    }
    let mut mu1 = QuatAlgElem::set(2, 0, 0, 0, 0);
    let mut mu2 = QuatAlgElem::set(2, 0, 0, 0, 0);
    mu1.coord.v[0] = s.add(&sc);
    mu1.coord.v[1] = t.add(&tc);
    mu2.coord.v[0] = s.sub(&sc);
    mu2.coord.v[1] = t.sub(&tc);
    let temp = quat_alg_elem_scalar_mul(&lambda, &alpha0);
    mu1 = quat_alg_elem_scalar_mul(&small.norm, &mu1);
    mu2 = quat_alg_elem_scalar_mul(&small.norm, &mu2);
    mu1 = quat_alg_add(&mu1, &temp);
    mu2 = quat_alg_add(&mu2, &temp);
    let mut temp = quat_alg_conj(&mu1);
    temp.denom = temp.denom.mul(&small.norm);
    let theta = quat_alg_mul(&mu2, &temp);
    Some((mu1, mu2, theta, smallest))
}

/// `quat_qlapoty`: returns `(beta1, d1, theta)`.
pub(crate) fn quat_qlapoty(
    prng_default: &mut PrngDomain,
    ideal: &QuatIdeal,
) -> Option<(QuatAlgElem, Ibz, QuatAlgElem)> {
    let p = &QUATALG_PINFTY_P;
    let (mu1, _mu2, mut theta, small) = quat_qlapoty_normeq(prng_default, ideal)?;
    quat_alg_normalize(&mut theta);
    theta = quat_alg_conj(&theta);
    let (n, _) = quat_alg_norm(&small);
    let mut n = Ibz::div(&n, &ideal.norm).0;
    n.set_bound(p.bitsize() / 2 + 1);
    let (d1, _) = quat_alg_norm(&mu1);
    let mut d1 = Ibz::div(&d1, &n).0;
    d1.set_bound(QUAT_QLAPOTY_USED_POWER_OF_TWO + 2);
    let mut beta1 = quat_alg_mul(&mu1, &small);
    beta1.denom = beta1.denom.mul(&n);
    quat_alg_normalize(&mut beta1);
    let b = (ideal.norm.get_bound() + d1.get_bound()) / 2 + 3;
    for i in 0..4 {
        beta1.coord.v[i].set_bound(b);
    }
    beta1.denom.set_bound(3);
    let tb = 2 * (beta1.coord.v[0].get_bound() + 1);
    for i in 0..4 {
        theta.coord.v[i].set_bound(tb);
    }
    theta.denom.set_bound(4);
    Some((beta1, d1, theta))
}
