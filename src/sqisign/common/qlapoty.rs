//! The Qlapoty norm-equation solver behind the ideal-to-isogeny
//! translation (reference `quaternion/ref/lvlx/qlapoty.c`).
//!
//! Constant time in the values except for declassified verdicts: the
//! search loops declassify one verdict per decision the reference's draws
//! or iteration counts depend on, each with its argument at the site (see
//! `docs/sqisign-constant-time.md` and `docs/validation.md`).

#![allow(dead_code)]

use super::consts::QUATALG_PINFTY_P;
use super::ibz::{Ibz, ct_mask};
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

/// The largest number of factors 5 the bound initialisation can remove:
/// it stops before `5^f` reaches `bits(n)^4`, and `bits(n)` is at most the
/// public bound of `n`.
fn five_power_cap(n: &Ibz) -> u32 {
    let b = n.get_bound().max(2) as u64;
    let lim = b * b * b * b;
    let mut f = 0u32;
    let mut pw = 1u64;
    while pw < lim {
        pw *= 5;
        f += 1;
    }
    f
}

/// Returns `None` on the (never expected) too-low-norm failure, otherwise
/// `(ab, omega)` and sets `f_and_big_interval` to `[f, big_interval]`,
/// `big_interval` as an all-ones / zero mask.
///
/// Constant time but for the declassified `f` (see the site): the ceiling,
/// the minimum and the interval-size test are masks, and the search for
/// factors 5 runs its full public number of masked steps whether the
/// interval is small or not.
fn quat_qlapoty_initialize_bounds(
    gn: &mut QuatAlgElem,
    f_and_big_interval: &mut [u64; 2],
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
    // Declassified: never true (the reference's "norm too low" failure;
    // `2^QUAT_QLAPOTY_USED_POWER_OF_TWO` is far above the products of the
    // half-size norms involved); a failure aborts the translation.
    if crate::ct::declassify_value(ct_mask(r.cmp(&tmp) <= 0)) != 0 {
        return None;
    }
    // A ceiling division: the add always runs (its bound, the same value).
    let (q, r) = Ibz::div(&b.v[0], &li_n);
    let mut inc = Ibz::ONE;
    inc.limbs[0] &= r.ct_nonzero_mask();
    ab.v[0] = q.add(&inc);
    ab.v[1] = Ibz::div(&b.v[1], &li_n).0;
    tmp = ba.div_2exp(1);
    ab.v[1] = Ibz::ct_select(ct_mask(ab.v[1].cmp(&tmp) > 0), &tmp, &ab.v[1]);
    tmp = ab.v[1].sub(&ab.v[0]);
    let mut cst = Ibz::set(n.bitsize() as i64, 32);
    cst = cst.mul(&cst);
    let big = ct_mask(tmp.cmp(&cst) > 0);
    // The reference looks for factors 5 of `gcd(omega)` only for a small
    // interval; the count runs here in every case over the public cap.
    let mut gcd = Ibz::gcd(&omega.v[0], &omega.v[1]);
    let tmp5 = Ibz::set(5, 4);
    let cst2 = cst.mul(&cst);
    let mut fivef = Ibz::set(1, 2);
    let mut going = !big;
    let mut f = 0u32;
    for _ in 0..five_power_cap(n) {
        let (q5, r5) = Ibz::div(&gcd, &tmp5);
        going &= r5.zero_mask() & ct_mask(fivef.cmp(&cst2) < 0);
        gcd = Ibz::ct_select(going, &q5, &gcd);
        fivef = Ibz::ct_select(going, &fivef.mul(&tmp5), &fivef);
        f += (going & 1) as u32;
    }
    // Declassified: `f`, the number of factors 5 removed. It is almost
    // always 0 (a small interval and a lattice vector divisible by 5 are
    // both rare: 30 nonzero values in the 900 Qlapoty runs of the official
    // KATs, never above 2); it sets how many squarings below run and the
    // size of the values that follow, which constant-time code could only
    // absorb by computing with the worst-case `(2 ± i)^(2^(cap−1))`, far
    // beyond the integer width.
    let f = crate::ct::declassify_value(f);
    if f == 0 {
        // The reference multiplies by `5^0 = 1` (bound 2) for a small
        // interval only; doing it in every case gives the same values.
        let one = Ibz::set(1, 2);
        ab.v[0] = one.mul(&ab.v[0]);
        ab.v[1] = one.mul(&ab.v[1]);
        *f_and_big_interval = [0, big];
        return Some((ab, omega));
    }
    // `f > 0` implies a small interval: the reference's path, with the
    // now public `f`.
    let mut fivef = Ibz::set(1, 2);
    for _ in 0..f {
        fivef = fivef.mul(&tmp5);
    }
    omega.v[0] = Ibz::div(&omega.v[0], &fivef).0;
    omega.v[1] = Ibz::div(&omega.v[1], &fivef).0;
    let mut r = omega.v[0].mul_2exp(1);
    r = r.sub(&omega.v[1]);
    let mut fivevec = QuatAlgElem::set(1, 2, 1, 0, 0);
    fivevec.coord.v[1] = fivevec.coord.v[1].cneg(Ibz::modulo(&r, &tmp5).zero_mask());
    for _ in 1..f {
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
    ab.v[0] = fivef.mul(&ab.v[0]);
    ab.v[1] = fivef.mul(&ab.v[1]);
    let tmp = ab.v[1].sub(&ab.v[0]);
    *f_and_big_interval = [f as u64, ct_mask(tmp.cmp(&cst) > 0)];
    Some((ab, omega))
}

/// Returns `(alpha0, short_solution)`.
///
/// Every check is constant time; what is declassified is the control flow
/// the reference's draws depend on, one verdict per decision (see the
/// sites): whether the coefficients are drawn at all, a draw's empty range,
/// a trial's acceptance, and the steps of the Gaussian clean-up loop.
///
/// The drawn coefficients carry public bounds: the reference bounds them by
/// the bit sizes of the square roots that bound the draws (secret), which
/// here only set how many bytes are drawn
/// ([`Ibz::rand_interval_secret_bound`]); the values are the same. Those
/// bounds also size the clean-up loop's truncations (`size_k`), which
/// never cut a value: each step replaces `k` by `k·γ/γ̄`, of the same norm,
/// so its coordinates stay below `√absq₁`, within the root's bound and so
/// within either `size_k`.
#[allow(clippy::too_many_arguments)]
fn quat_qlapoty_loop_one(
    prng_default: &mut PrngDomain,
    gn: &QuatAlgElem,
    n: &Ibz,
    absq: &IbzVec2,
    omega: &IbzVec2,
    f: u64,
    big_interval: u64,
) -> Option<(QuatAlgElem, IbzVec2)> {
    let p = &QUATALG_PINFTY_P;
    let gcdomega = Ibz::gcd(&omega.v[0], &omega.v[1]);
    let mut onebounds = IbzVec2::new();
    let mut k = IbzVec2::new();
    let tmp = absq.v[0].div_2exp(1);
    onebounds.v[0] = tmp.sqrt_floor_bounded(tmp.get_bound() - 1).0;
    let sum = onebounds.v[0].mul(&onebounds.v[0]);
    let mut inc = Ibz::ONE;
    inc.limbs[0] &= ct_mask(sum.cmp(&tmp) != 0) & !absq.v[0].odd_mask();
    onebounds.v[0] = onebounds.v[0].add(&inc);
    let (ob1, ob1_bitlen) = absq.v[1].sqrt_floor_bounded(absq.v[1].get_bound() - 1);
    onebounds.v[1] = ob1;
    // The fixed small coefficients for a small bound, by masked selects
    // (all under the bound 4; see above for why the bound is free).
    let le = |c: i64, b: i32| ct_mask(ob1.cmp(&Ibz::set(c, b)) != 1);
    let (le11, le4, le2) = (le(11, 5), le(4, 4), le(2, 3));
    for (m, x0, x1) in [(le11, 4, 3), (le4, 2, 1), (le2, 1, 0)] {
        k.v[0] = Ibz::ct_select(m, &Ibz::set(x0, 4), &k.v[0].with_bound(4));
        k.v[1] = Ibz::ct_select(m, &Ibz::set(x1, 4), &k.v[1].with_bound(4));
    }
    // Declassified: whether the coefficients are drawn (only when the bound
    // on the second one is above 11), which decides whether the search
    // reads the stream at all. It is set by the norm-equation interval of
    // the (per-signature, or per-key-generation-attempt) ideal being
    // translated; see docs/validation.md. The coefficients were drawn in
    // 4 of the 900 Qlapoty runs of the official KATs.
    let need_random_sampling = crate::ct::declassify_value(!le11) != 0;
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
            // The reference draws below `onebounds[1]` with that root's
            // (secret) bound: same bytes, public bound (at least 5 bits, as
            // the root is above 11).
            k.v[0] = Ibz::rand_interval_secret_bound(
                prng_default,
                &onebounds.v[0],
                &onebounds.v[1],
                ob1_bitlen,
                3,
            );
            let ksq = k.v[0].mul(&k.v[0]);
            let pos = ct_mask(absq.v[0].cmp(&ksq) > 0);
            let mut t = absq.v[0].sub(&ksq);
            for l in t.limbs.iter_mut() {
                *l &= pos;
            }
            let mut tb0 = t.sqrt_floor_bounded(t.get_bound() - 1).0;
            let sum = tb0.mul(&tb0);
            let mut inc = Ibz::ONE;
            inc.limbs[0] &= ct_mask(sum.cmp(&t) < 0);
            tb0 = tb0.add(&inc);
            // `k0 <= sqrt(absq1)`, so this is non-negative.
            let t = absq.v[1].sub(&ksq);
            let (tb1, tb1_bitlen) = t.sqrt_floor_bounded(t.get_bound() - 1);
            // Declassified per-draw verdict: an empty range for the second
            // coefficient (the first one drawn too large); the draw is
            // discarded and the reference draws again.
            if crate::ct::declassify_value(ct_mask(tb0.cmp(&tb1) > 0)) != 0 {
                continue;
            }
            k.v[1] = Ibz::rand_interval_secret_bound(prng_default, &tb0, &tb1, tb1_bitlen, 1);
            let kb = k.v[0].get_bound().max(k.v[1].get_bound());
            k.v[0].set_bound(kb);
            k.v[1].set_bound(kb);
        }
        let t = k.v[1].mul(&k.v[1]);
        let ksq = k.v[0].mul(&k.v[0]);
        let t = ksq.add(&t);
        let g_n = Ibz::gcd(&t, n).one_mask();
        let g_w = Ibz::gcd(&t, &gcdomega).one_mask();
        let ok = ct_mask(k.v[0].is_even() != k.v[1].is_even())
            & Ibz::gcd(&k.v[1], &k.v[0]).one_mask()
            & ((big_interval & g_n) | (!big_interval & g_w));
        // Declassified per-trial verdict (opposite parities, coprime
        // coordinates, a norm prime to `n` or to the content of `omega`):
        // a rejected trial is discarded (with fixed coefficients the
        // search gives up at the cap).
        if crate::ct::declassify_value(ok) == 0 {
            continue;
        }
        let swap = k.v[0].odd_mask();
        let (k0, k1) = k.v.split_at_mut(1);
        Ibz::cswap(&mut k0[0], &mut k1[0], swap);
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
        // Declassified per-step verdict: whether `k̄` still shares a
        // Gaussian prime with `omega` (`γ ≠ 1`). With the fixed small
        // coefficients (nearly every run) this is whether `omega` is
        // divisible by a prime above 5; at most two steps were taken in the
        // official KATs.
        while crate::ct::declassify_value(!ngamma.one_mask()) != 0 {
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
        // Declassified per-trial verdict (never false in the official KATs).
        if crate::ct::declassify_value(g.one_mask()) == 0 {
            continue;
        }
        break;
    }
    let st = ibz_vec_2_gaussian_mul(&k, omega);
    Some((work, st))
}

/// Returns `Some((l, s, t, sc, tc))` on success.
///
/// The search over `λ = 1, 3, 5, …` is the reference's; each candidate's
/// computation is constant time and its verdict is declassified once (and
/// the primality and Cornacchia verdicts where the reference tests them).
/// See docs/validation.md for the argument.
///
/// Unlike the other searches this one has no cap of its own, only the
/// reference's bound on `λ`, which is out of reach. Its length has a heavy
/// tail (over 1,200 key-generation ideals at level III the mean was 2,600
/// and the maximum 44,000), so a cap low enough to matter would make some
/// honest signatures fail. An imported key does not steer the search: both
/// runs of a signature work on ideals randomised for that signature, and
/// test keys with ideal norms from 2 to `8·FP_ENCODED_BYTES` bits gave
/// lengths in the same range.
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
    // Declassified: `λ` is public (it is `2·i − 1` at step `i`), and the
    // bound `√(2^e / r)` is astronomically far beyond the steps the search
    // takes, so the test is never false.
    while crate::ct::declassify_value(ct_mask(lambda.cmp(&bound) <= 0)) != 0 {
        lambda = lambda.add(&Ibz::TWO);
        lambda.set_bound(50);
        let g = Ibz::gcd(&lambda, &quad_n);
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
        // Declassified per-candidate verdict, before the primality test the
        // reference runs only for candidates that pass: `λ` prime to `4n`,
        // a target of mixed parity, and `z ≥ 0` with `z ≡ 1 mod 4`.
        let pass = g.one_mask()
            & ct_mask(target.v[0].is_even() != target.v[1].is_even())
            & !z.sign_mask()
            & ct_mask((z.get() & 3) == 1);
        if crate::ct::declassify_value(pass) == 0 {
            continue;
        }
        if Ibz::probab_prime(prng_default, &z, QUAT_PRIMALITY_NUM_ITER) {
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
    let mut fbi = [0u64; 2];
    let (ab, omega) = quat_qlapoty_initialize_bounds(&mut gn, &mut fbi, &small.norm, &li, &twoe)?;
    let (alpha0, st0) =
        quat_qlapoty_loop_one(prng_default, &gn, &small.norm, &ab, &omega, fbi[0], fbi[1])?;
    let (r, _) = quat_alg_norm(&alpha0);
    let r = Ibz::div(&r, &small.norm).0;
    let (lambda, s, t, mut sc, mut tc) =
        quat_qlapoty_loop_two(prng_default, &alpha0, &r, &st0, &small.norm, &twoe)?;
    let swap = ct_mask(s.is_even() != sc.is_even());
    Ibz::cswap(&mut sc, &mut tc, swap);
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

#[cfg(test)]
mod tests {
    //! The constant-time Qlapoty steps against the reference's (kept in
    //! [`reference`]): the same outputs and the same stream position.
    use super::super::consts::COM_DEGREE;
    use super::super::ideal::{
        quat_ideal_small_equivalent_coprime, quat_random_ideal_o0_given_prime_norm,
    };
    use super::*;

    fn same_elem(a: &QuatAlgElem, b: &QuatAlgElem) -> bool {
        a.denom.cmp(&b.denom) == 0 && (0..4).all(|i| a.coord.v[i].cmp(&b.coord.v[i]) == 0)
    }

    fn same_stream(a: &mut PrngDomain, b: &mut PrngDomain) -> bool {
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        a.fill(&mut x);
        b.fill(&mut y);
        x == y
    }

    /// A commitment-like ideal: random prime norm, then a small equivalent
    /// one of odd norm.
    fn test_ideal(seed: &[u8; 48]) -> Option<QuatIdeal> {
        let mut d = PrngDomain::new(seed, b"tsd");
        let mut c = PrngDomain::new(seed, b"tsc");
        let id = quat_random_ideal_o0_given_prime_norm(&mut d, &COM_DEGREE, &mut c);
        let (found, _, id) =
            quat_ideal_small_equivalent_coprime(&mut d, false, &id, &Ibz::TWO, Some(&mut c));
        found.then_some(id)
    }

    #[test]
    fn qlapoty_matches_reference() {
        for i in 0..12u8 {
            let Some(id) = test_ideal(&[i; 48]) else {
                continue;
            };
            let mut p1 = PrngDomain::new(&[i; 48], b"qlp");
            let mut p2 = PrngDomain::new(&[i; 48], b"qlp");
            let want = reference::quat_qlapoty(&mut p1, &id);
            let got = quat_qlapoty(&mut p2, &id);
            assert_eq!(want.is_some(), got.is_some());
            if let (Some((wb, wd, wt)), Some((gb, gd, gt))) = (want, got) {
                assert!(same_elem(&gb, &wb) && same_elem(&gt, &wt));
                assert_eq!(gd.cmp(&wd), 0);
            }
            assert!(same_stream(&mut p1, &mut p2));
        }
    }

    /// The first Qlapoty loop with drawn coefficients (rare in practice: an
    /// interval bound above 11), forced with a wide synthetic interval on
    /// the data of real runs, for both interval kinds and parities of `f`.
    #[test]
    fn loop_one_with_draws_matches_reference() {
        let mut drawn = 0;
        for i in 0..8u8 {
            let Some(id) = test_ideal(&[i.wrapping_add(100); 48]) else {
                continue;
            };
            let mut pd = PrngDomain::new(&[i; 48], b"lp1");
            let p = &QUATALG_PINFTY_P;
            let Some((_g, _smallest, mut small)) = quat_ideal_shortest_equivalent(&mut pd, &id)
            else {
                continue;
            };
            small.norm.set_bound(p.bitsize() / 2 + 10);
            let gn = quat_ideal_odd_inert_gen(&small);
            let (mut li, _) = quat_qlapoty_gen_to_dim2_lattice(&gn, &small.norm, false);
            quat_qlapoty_dim2_ct_reduce(&mut li, &small.norm);
            let omega = IbzVec2 {
                v: [li.m[0][0], li.m[1][0]],
            };
            for (j, width) in [20u32, 41, 70].into_iter().enumerate() {
                let lo = Ibz::ONE.mul_2exp(width).with_bound(80);
                let hi = lo.add(&Ibz::ONE.mul_2exp(width + 1)).with_bound(80);
                let absq = IbzVec2 { v: [lo, hi] };
                let f = (i as u32 + j as u32) & 1;
                let big = j != 1;
                let mut p1 = PrngDomain::new(
                    &[
                        i, j as u8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                    ],
                    b"lp2",
                );
                let mut p2 = PrngDomain::new(
                    &[
                        i, j as u8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                    ],
                    b"lp2",
                );
                let want = reference::quat_qlapoty_loop_one(
                    &mut p1,
                    &gn,
                    &small.norm,
                    &absq,
                    &omega,
                    f,
                    big,
                );
                let got = quat_qlapoty_loop_one(
                    &mut p2,
                    &gn,
                    &small.norm,
                    &absq,
                    &omega,
                    f as u64,
                    (big as u64).wrapping_neg(),
                );
                assert_eq!(want.is_some(), got.is_some());
                if let (Some((wa, ws)), Some((ga, gs))) = (want, got) {
                    assert!(same_elem(&ga, &wa));
                    assert!(ws.v[0].cmp(&gs.v[0]) == 0 && ws.v[1].cmp(&gs.v[1]) == 0);
                    drawn += 1;
                }
                assert!(same_stream(&mut p1, &mut p2));
            }
        }
        assert!(drawn > 4);
    }
}

/// The reference's variable-time Qlapoty steps that this module replaced,
/// kept to test the constant-time versions against.
#[cfg(test)]
#[allow(clippy::all)]
mod reference {
    use super::*;

    /// Returns `None` on the (never expected) too-low-norm failure.
    pub(super) fn quat_qlapoty_initialize_bounds(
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
    pub(super) fn quat_qlapoty_loop_one(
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
    pub(super) fn quat_qlapoty_loop_two(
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
    pub(super) fn quat_qlapoty_normeq(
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
        let (ab, omega) =
            quat_qlapoty_initialize_bounds(&mut gn, &mut fbi, &small.norm, &li, &twoe)?;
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
    pub(super) fn quat_qlapoty(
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
}
