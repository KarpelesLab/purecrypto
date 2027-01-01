//! Left `O0`-ideals in inert-HNF form, equivalent-ideal search and lattice
//! sampling (reference `quaternion/ref/lvlx/{ideal,lll_applications,protocol}.c`
//! and `quat_lattice_sample_from_ball` of `lattice.c`).
//!
//! Constant time in the values except for declassified verdicts: case
//! splits on secret parities and norms are masked selects, and the
//! searches (prime-norm sampling, small-equivalent enumeration, ball
//! sampling) declassify one verdict per trial, each with its argument at
//! the site (see `docs/sqisign-constant-time.md` and `docs/validation.md`).

#![allow(dead_code)]

use super::consts::{QUAT_PRIME_COFACTOR, QUATALG_PINFTY_P};
use super::ibz::{Ibz, ct_mask};
use super::lll::{quat_lll_dual_reduce_ideal, quat_lll_reduce_o0_ideal};
use super::params::{QUAT_EQUIV_BOUND_COEFF, QUAT_PRIMALITY_NUM_ITER};
use super::quat::*;
use crate::sqisign::prng::PrngDomain;

// Iteration caps for the randomised searches on the signing path (not in
// the reference, whose loops are unbounded). Each is over a hundred times
// the largest count observed across all 300 official KAT key generations
// and signatures (and about a thousand times the mean), so for well-formed
// inputs the chance of reaching one is astronomically small; they only stop
// a corrupted secret key from looping forever. Reaching a cap makes signing
// fail with the usual "retry" error. The second Qlapoty loop is the one
// search without a cap; see `quat_qlapoty_loop_two` for the reason.

/// Equivalent-ideal enumeration (KAT maximum 2156).
pub(crate) const EQUIV_SEARCH_CAP: u32 = 1 << 18;
/// Lattice ball sampling (KAT maximum 41).
pub(crate) const BALL_SAMPLE_CAP: u32 = 1 << 14;
/// Short loops: generator re-randomisation (KAT maximum 9) and the first
/// Qlapoty loop (KAT maximum 4).
pub(crate) const SHORT_SEARCH_CAP: u32 = 1 << 12;

/// `quat_to_lattice`: the HNF basis of an inert ideal.
pub(crate) fn quat_to_lattice(ideal: &QuatIdeal) -> QuatLattice {
    let mut lattice = quat_lattice_o0_set();
    let nb = ideal.norm.get_bound();
    let b = &mut lattice.basis.m;
    b[0][0] = ideal.norm.mul_2exp(1);
    b[0][0].set_bound(nb + 1);
    b[1][1] = b[0][0];
    b[2][2] = Ibz::set(1, 2);
    b[0][2] = ideal.x.mul_2exp(1);
    b[1][2] = ideal.y.mul_2exp(1);
    b[0][2].set_bound(nb + 1);
    b[1][2].set_bound(nb + 1);
    b[1][2] = b[1][2].add(&Ibz::ONE);
    b[1][3] = b[0][2];
    b[0][3] = b[0][0].sub(&b[1][2]);
    b[0][3].set_bound(nb + 1);
    lattice
}

pub(crate) fn quat_xyn_to_inert_ideal(x: &Ibz, y: &Ibz, n: &Ibz) -> QuatIdeal {
    let mut ideal = QuatIdeal {
        norm: *n,
        x: *x,
        y: *y,
    };
    ideal.x.set_bound(ideal.norm.get_bound());
    ideal.y.set_bound(ideal.norm.get_bound());
    ideal
}

pub(crate) fn quat_ideal_odd_inert_gen(ideal: &QuatIdeal) -> QuatAlgElem {
    let mut gn = QuatAlgElem::set(2, 0, 0, 1, 0);
    gn.coord.v[0] = ideal.x.add(&ideal.x);
    gn.coord.v[1] = ideal.y.add(&ideal.y);
    gn.coord.v[1] = gn.coord.v[1].add(&Ibz::ONE);
    gn
}

fn vec2(a: &Ibz, b: &Ibz) -> IbzVec2 {
    IbzVec2 { v: [*a, *b] }
}

/// `quat_ideal_create_O0_inert_odd`; leaves `ideal` untouched when the
/// generator does not give an inert ideal.
///
/// The reference's fix-up for a generator whose `j`-part norm `s` shares a
/// factor with `norm` (multiply by `q + j`, `q` the largest divisor of
/// `norm` prime to `s`) is computed in every case and selected with a
/// mask. Its loop dividing `norm` by `gcd(q, s)` until they are coprime is
/// replaced by one gcd: `q = norm / gcd(norm, s^(2^t) mod norm)` with
/// `2^t` at least the largest exponent of a prime in the odd `norm`.
pub(crate) fn quat_ideal_create_o0_inert_odd(
    ideal: &mut QuatIdeal,
    gn: &QuatAlgElem,
    norm: &Ibz,
) -> bool {
    let mut tmp_gen = *gn;
    quat_alg_normalize(&mut tmp_gen);
    tmp_gen = quat_mod_o0(&tmp_gen, norm);
    tmp_gen.denom = Ibz::set(1, 2);
    let mut tmp = tmp_gen.coord.v[2].mul(&tmp_gen.coord.v[2]);
    let r = tmp_gen.coord.v[3].mul(&tmp_gen.coord.v[3]);
    tmp = tmp.add(&r);
    let s0 = Ibz::modulo(&tmp, norm);
    let g0 = Ibz::gcd(norm, &s0);
    let fix = !g0.one_mask();
    // An odd `norm < 2^B` has prime exponents below `B`.
    let rounds = 32 - (norm.get_bound().max(1) as u32).leading_zeros();
    let mut pw = s0;
    for _ in 0..rounds {
        pw = Ibz::modulo(&pw.mul(&pw), norm);
    }
    let q = Ibz::div(norm, &Ibz::gcd(norm, &pw)).0;
    let mut mul_helper = QuatAlgElem::set(1, 0, 0, 1, 0);
    mul_helper.coord.v[0] = q;
    let mut fixed = quat_alg_mul(&mul_helper, &tmp_gen);
    for i in 0..4 {
        fixed.coord.v[i] = Ibz::modulo(&fixed.coord.v[i], norm);
    }
    quat_alg_normalize(&mut fixed);
    let t2 = fixed.coord.v[2].mul(&fixed.coord.v[2]);
    let r = fixed.coord.v[3].mul(&fixed.coord.v[3]);
    let s1 = t2.add(&r);
    let g1 = Ibz::gcd(&s1, norm);
    tmp_gen = quat_alg_elem_select(fix, &fixed, &tmp_gen);
    let s = Ibz::ct_select(fix, &s1, &s0);
    let tmp = Ibz::ct_select(fix, &g1, &g0);
    // Declassified: after the fix-up `s` is prime to `norm` for every
    // generator this layer produces (true in every one of the ~2,200 calls
    // of the 300 official KAT runs); the reference leaves `ideal` as it is
    // otherwise.
    if crate::ct::declassify_value(tmp.one_mask()) != 0 {
        let tmp = s.add(&s);
        let (t, _) = Ibz::invmod(&tmp, norm);
        let d_neg = tmp_gen.coord.v[3].neg();
        let mut tmp_g = ibz_vec_2_gaussian_mul(
            &vec2(&tmp_gen.coord.v[0], &tmp_gen.coord.v[1]),
            &vec2(&tmp_gen.coord.v[2], &d_neg),
        );
        tmp_g.v[0] = Ibz::modulo(&tmp_g.v[0], norm);
        tmp_g.v[1] = Ibz::modulo(&tmp_g.v[1], norm);
        let x = Ibz::modulo(&tmp_g.v[0].mul(&t), norm);
        let mut tmp = tmp_g.v[1].sub(&s);
        tmp = Ibz::modulo(&tmp, norm);
        tmp = tmp.mul(&t);
        let y = Ibz::modulo(&tmp, norm);
        *ideal = quat_xyn_to_inert_ideal(&x, &y, norm);
    }
    true
}

/// `quat_ideal_create_O0_odd`: the ideal `O0·gn + O0·norm`, split as
/// `split_gen · inert`; writes `ideal` and returns `split_gen`.
pub(crate) fn quat_ideal_create_o0_odd(
    ideal: &mut QuatIdeal,
    gn: &QuatAlgElem,
    norm: &Ibz,
) -> QuatAlgElem {
    let mut tmp_gen = *gn;
    tmp_gen = quat_mod_o0(&tmp_gen, norm);
    quat_alg_normalize(&mut tmp_gen);
    tmp_gen.denom = Ibz::set(1, 2);
    let d_neg = tmp_gen.coord.v[3].neg();
    let mut uv = ibz_vec_2_gaussian_gcd(
        &vec2(&tmp_gen.coord.v[0], &tmp_gen.coord.v[1]),
        &vec2(&tmp_gen.coord.v[2], &d_neg),
    );
    let mut setter = QuatAlgElem::set(1, 0, 0, 0, 0);
    setter.coord.v[0] = *norm;
    uv = ibz_vec_2_gaussian_gcd(&uv, &vec2(&setter.coord.v[0], &setter.coord.v[1]));
    // The unit `±i` becomes 1 (a masked select; the selected pair carries
    // the larger bounds of the two, the same values).
    let tmp = uv.v[1].neg();
    let unit_i = uv.v[0].zero_mask() & (tmp.one_mask() | uv.v[1].one_mask());
    let one = ibz_vec_2_set(1, 0);
    for i in 0..2 {
        uv.v[i] = Ibz::ct_select(unit_i, &one.v[i], &uv.v[i]);
    }
    let n2 = ibz_sum_two_squares(&uv.v[0], &uv.v[1]);
    let n = Ibz::div(norm, &n2).0;
    let mut setter = QuatAlgElem::set(1, 0, 0, 0, 0);
    setter.coord.v[0] = uv.v[0];
    setter.coord.v[1] = uv.v[1].neg();
    setter.denom = n2;
    tmp_gen = quat_alg_mul(&tmp_gen, &setter);
    tmp_gen = quat_mod_o0(&tmp_gen, norm);
    quat_alg_normalize(&mut tmp_gen);
    quat_ideal_create_o0_inert_odd(ideal, &tmp_gen, &n);
    let mut split_gen = QuatAlgElem::set(1, 1, 0, 0, 0);
    split_gen.coord.v[0] = uv.v[0];
    split_gen.coord.v[1] = uv.v[1];
    split_gen
}

/// `quat_ideal_create_O0_pow_two`, for a norm `2^k` whose exponent may be
/// secret (its bound is public).
///
/// Both of the reference's generator fix-ups are computed and selected
/// with masks, and so is its special ideal for `norm = 1` (with the general
/// ideal's bounds, the same values). The only verdict is whether the
/// generator is cyclic at 2, declassified: see the site.
pub(crate) fn quat_ideal_create_o0_pow_two(gn: &QuatAlgElem, norm: &Ibz) -> Option<QuatIdeal> {
    let is_one = norm.one_mask();
    let mut tmp_gen = *gn;
    quat_alg_normalize(&mut tmp_gen);
    tmp_gen = quat_mod_o0(&tmp_gen, norm);
    let abcd = quat_change_to_o0_basis(&tmp_gen);
    let same = ct_mask(abcd.v[2].is_even() == abcd.v[3].is_even());
    let fixable = abcd.v[2].odd_mask()
        & abcd.v[3].odd_mask()
        & ct_mask(abcd.v[1].is_even() != abcd.v[0].is_even());
    // Declassified: a generator that is not cyclic at 2 (the only failure)
    // never reaches this function. The challenge ideal comes from the
    // kernel of a cyclic 2^f-isogeny, and `quat_ideal_create_o0_inert`
    // first strips the non-cyclic part of its 2-part; neither failed in the
    // 300 official KAT runs. A failure aborts the signature or restarts the
    // key-generation attempt.
    if crate::ct::declassify_value(!is_one & same & !fixable) != 0 {
        return None;
    }
    let setter = QuatAlgElem::set(2, 0, 1, 1, 0);
    let mut fixed = quat_alg_mul(&setter, &tmp_gen);
    quat_alg_normalize(&mut fixed);
    fixed = quat_mod_o0(&fixed, norm);
    tmp_gen = quat_alg_elem_select(same, &fixed, &tmp_gen);
    let abcd = quat_change_to_o0_basis(&tmp_gen);
    let setter = QuatAlgElem::set(1, 0, 1, 0, 0);
    let turned = quat_mod_o0(&quat_alg_mul(&setter, &tmp_gen), norm);
    tmp_gen = quat_alg_elem_select(abcd.v[2].odd_mask(), &turned, &tmp_gen);
    let abcd = quat_change_to_o0_basis(&tmp_gen);
    let mut s = abcd.v[2].mul(&abcd.v[2]);
    let d2 = abcd.v[3].mul(&abcd.v[3]);
    s = s.add(&d2);
    let (t, _) = Ibz::invmod(&s, norm);
    let mut x = abcd.v[0].mul(&abcd.v[2]);
    let mut y = abcd.v[1].mul(&abcd.v[3]);
    x = x.add(&y);
    y = abcd.v[2].mul(&abcd.v[3]);
    x = x.add(&y);
    x = Ibz::modulo(&x, norm);
    x = t.mul(&x);
    x = Ibz::modulo(&x, norm);
    y = abcd.v[1].mul(&abcd.v[2]);
    let tmp = abcd.v[0].mul(&abcd.v[3]);
    y = y.sub(&tmp);
    y = y.sub(&d2);
    y = Ibz::modulo(&y, norm);
    y = y.mul(&t);
    y = Ibz::modulo(&y, norm);
    let general = quat_xyn_to_inert_ideal(&x, &y, norm);
    Some(QuatIdeal {
        norm: Ibz::ct_select(is_one, &Ibz::set(1, 2), &general.norm),
        x: Ibz::ct_select(is_one, &Ibz::set(0, 0), &general.x),
        y: Ibz::ct_select(is_one, &Ibz::set(1, 2), &general.y),
    })
}

/// `quat_random_ideal_O0_given_prime_norm`.
pub(crate) fn quat_random_ideal_o0_given_prime_norm(
    prng_default: &mut PrngDomain,
    norm: &Ibz,
    prng: &mut PrngDomain,
) -> QuatIdeal {
    let p = &QUATALG_PINFTY_P;
    let n2 = norm.add(norm);
    let n4 = n2.add(&n2);
    let nm1 = norm.sub(&Ibz::ONE);
    let mut x;
    let mut tmp;
    let mut rp;
    loop {
        x = Ibz::rand_interval(prng, &Ibz::ZERO, &nm1);
        x = x.add(&x);
        tmp = x.mul(&x);
        tmp = Ibz::modulo(&tmp, &n4);
        tmp = p.add(&tmp);
        tmp = tmp.neg();
        tmp = Ibz::modulo(&tmp, &n4);
        rp = Ibz::modulo(&tmp, norm);
        // Declassified per-draw verdict: `x` is a fresh uniform draw and
        // the norm is public (the fixed key or commitment degree), so the
        // acceptance probability depends on public values only (`tmp mod 4`
        // is `−p mod 4`, a constant, and `−(p + x²)` is a square modulo the
        // norm about half the time); a rejected draw is discarded.
        let ok = ct_mask(Ibz::legendre(&rp, norm) == 1) & ct_mask((tmp.get() & 3) < 2);
        if crate::ct::declassify_value(ok) != 0 {
            break;
        }
    }
    let (rp, _) = Ibz::sqrt_mod_p(prng_default, &rp, norm);
    let r4 = Ibz::set((tmp.get() & 1) as i64, 2);
    let y = Ibz::set(4, 4);
    let mut y = Ibz::crt(&r4, &rp, &y, norm);
    let r4 = Ibz::rand_interval(prng, &Ibz::ZERO, &Ibz::ONE);
    let bit = r4.get() & 1;
    y = y.cneg(((bit & 1) as u64).wrapping_neg());
    y = Ibz::modulo(&y, &n2);
    y = y.sub(&Ibz::ONE);
    y = y.div_2exp(1);
    let x = x.div_2exp(1);
    quat_xyn_to_inert_ideal(&x, &y, norm)
}

/// `quat_random_ideal_O0_given_arbitrary_odd_norm`: returns
/// `(ideal, split_gen)`.
pub(crate) fn quat_random_ideal_o0_given_arbitrary_odd_norm(
    prng_default: &mut PrngDomain,
    norm: &Ibz,
    shift_gen: &QuatAlgElem,
    prng: &mut PrngDomain,
) -> Option<(QuatIdeal, QuatAlgElem)> {
    let mut gen_rerand = QuatAlgElem::new();
    gen_rerand.denom = Ibz::set(1, 2);
    let n_temp = QUAT_PRIME_COFACTOR.mul(norm);
    let mut gn = quat_represent_integer(prng_default, &n_temp, prng)?;
    // Declassified: never true (a representation found by Cornacchia has
    // nonzero `j` and `ij` coordinates).
    if crate::ct::declassify_value(ibz_vec_4_zero_mask(&gn.coord)) != 0 {
        return None;
    }
    let mut iterations = 0u32;
    loop {
        iterations += 1;
        if iterations > SHORT_SEARCH_CAP {
            return None;
        }
        for i in 0..4 {
            gen_rerand.coord.v[i] = Ibz::rand_interval(prng, &Ibz::ONE, norm);
        }
        let (n_temp, _) = quat_alg_norm(&gen_rerand);
        let disc = Ibz::gcd(&n_temp, norm);
        // Declassified per-draw verdict: four fresh uniform coordinates in
        // `[1, norm]` (fixed-length draws, so the stream advances alike),
        // rejected when their norm shares a factor with `norm` (the
        // coordinates are never all zero). A rejected draw is discarded;
        // the rejection rate depends only on the small prime factors of
        // the per-signature auxiliary norm.
        let ok = disc.one_mask() & !ibz_vec_4_zero_mask(&gen_rerand.coord);
        if crate::ct::declassify_value(ok) != 0 {
            break;
        }
    }
    gn = quat_alg_mul(&gn, &gen_rerand);
    gn = quat_mod_o0(&gn, norm);
    let shift = quat_mod_o0(shift_gen, norm);
    gn = quat_alg_mul(&gn, &shift);
    gn = quat_mod_o0(&gn, norm);
    let mut ideal = QuatIdeal::new();
    let split_gen = quat_ideal_create_o0_odd(&mut ideal, &gn, norm);
    Some((ideal, split_gen))
}

/// `quat_ideal_intersect_O0`.
pub(crate) fn quat_ideal_intersect_o0(
    a: &QuatIdeal,
    b: &QuatIdeal,
    split_a: Option<&QuatAlgElem>,
) -> QuatIdeal {
    // A zero norm only arises from a corrupted secret key; return the
    // (zero-norm) degenerate ideal instead of dividing by zero, for the
    // callers to reject.
    if crate::ct::declassify_value(a.norm.zero_mask() | b.norm.zero_mask()) != 0 {
        return QuatIdeal::new();
    }
    let (x, y);
    match split_a {
        None => {
            x = b.x;
            y = b.y;
        }
        Some(split_a) => {
            let mut setter = IbzVec2::new();
            setter.v[0] = b.x.add(&b.x);
            setter.v[1] = b.y.add(&b.y);
            setter.v[1] = setter.v[1].add(&Ibz::ONE);
            let mut tmp = IbzVec2 {
                v: [split_a.coord.v[0], split_a.coord.v[1].neg()],
            };
            let t = b.norm.add(&b.norm);
            tmp = ibz_vec_2_gaussian_mul(&tmp, &tmp);
            tmp.v[0] = Ibz::modulo(&tmp.v[0], &t);
            tmp.v[1] = Ibz::modulo(&tmp.v[1], &t);
            tmp = ibz_vec_2_gaussian_mul(&setter, &tmp);
            tmp.v[0] = Ibz::modulo(&tmp.v[0], &t);
            tmp.v[1] = Ibz::modulo(&tmp.v[1], &t);
            let u2 = split_a.coord.v[0].mul(&split_a.coord.v[0]);
            let v2 = split_a.coord.v[1].mul(&split_a.coord.v[1]);
            let t = u2.add(&v2);
            let (t, _) = Ibz::invmod(&t, &b.norm);
            let mut xx = tmp.v[0].div_2exp(1);
            xx = xx.mul(&t);
            x = Ibz::modulo(&xx, &b.norm);
            let mut yy = tmp.v[1].sub(&u2);
            yy = yy.sub(&v2);
            yy = yy.div_2exp(1);
            yy = yy.mul(&t);
            y = Ibz::modulo(&yy, &b.norm);
        }
    }
    let x2 = a.x;
    let y2 = a.y;
    let x = Ibz::crt(&x2, &x, &a.norm, &b.norm);
    let y = Ibz::crt(&y2, &y, &a.norm, &b.norm);
    let r = a.norm.mul(&b.norm);
    quat_xyn_to_inert_ideal(&x, &y, &r)
}

/// `quat_ideal_mul_O0`: the lattice of the product of two inert ideals of
/// coprime norms.
pub(crate) fn quat_ideal_mul_o0(a: &QuatIdeal, b: &QuatIdeal) -> QuatLattice {
    let (_d, u, v) = Ibz::xgcd(&a.norm, &b.norm);
    let mut d = a.x.add(&a.x);
    d = v.mul(&d);
    d = d.neg();
    let an2 = a.norm.add(&a.norm);
    d = Ibz::modulo(&d, &an2);
    let x1 = d.mul(&b.norm);
    d = b.x.add(&b.x);
    d = u.mul(&d);
    let bn2 = b.norm.add(&b.norm);
    d = Ibz::modulo(&d, &bn2);
    let x2 = d.mul(&a.norm);
    let mut tmp = a.y.add(&a.y);
    tmp = tmp.add(&Ibz::ONE);
    d = v.mul(&tmp);
    d = d.neg();
    d = Ibz::modulo(&d, &an2);
    let y1 = d.mul(&b.norm);
    tmp = b.y.add(&b.y);
    tmp = tmp.add(&Ibz::ONE);
    d = u.mul(&tmp);
    d = Ibz::modulo(&d, &bn2);
    let y2 = d.mul(&a.norm);
    let tmp = a.norm.mul(&b.norm);
    let mut prod = QuatLattice {
        denom: Ibz::set(2, 3),
        basis: ibz_mat_4x4_identity(),
    };
    let m = &mut prod.basis.m;
    m[0][0] = tmp.add(&tmp);
    m[1][1] = m[0][0];
    m[0][2] = x2.add(&x1);
    m[1][2] = y2.sub(&y1);
    m[1][3] = x2.sub(&x1);
    m[0][3] = y2.add(&y1);
    m[0][3] = m[0][3].neg();
    prod
}

/// `quat_ideal_product_gram_matrix` (for lattices from `quat_ideal_mul_O0`).
pub(crate) fn quat_ideal_product_gram_matrix(lat: &QuatLattice) -> IbzMat4x4 {
    let p = &QUATALG_PINFTY_P;
    let mut gram = ibz_mat_4x4_zero();
    let b = &lat.basis.m;
    let mut ax2 = b[0][2].sub(&b[1][3]);
    let mut bx2 = b[0][2].add(&b[1][3]);
    ax2 = ax2.div_2exp(1);
    bx2 = bx2.div_2exp(1);
    let mut by = b[0][3].add(&b[1][2]);
    by = by.neg();
    let mut ay = b[1][2].sub(&b[0][3]);
    ay = ay.div_2exp(1);
    by = by.div_2exp(1);
    let nanb = b[0][0].div_2exp(1);
    gram.m[1][1] = b[0][0];
    gram.m[0][0] = gram.m[1][1];
    let mut tmp = ax2.add(&bx2);
    gram.m[2][2] = tmp.mul(&tmp);
    tmp = ay.sub(&by);
    tmp = tmp.mul(&tmp);
    gram.m[2][2] = gram.m[2][2].add(&tmp);
    gram.m[2][2] = gram.m[2][2].add(p);
    gram.m[2][2] = Ibz::div(&gram.m[2][2], &gram.m[0][0]).0;
    let r = ay.mul(&by);
    let s = ax2.mul(&bx2);
    let tmp = ax2.add(&by);
    let mut t = bx2.add(&ay);
    t = t.mul(&tmp);
    gram.m[3][3] = r.sub(&s);
    gram.m[3][3] = Ibz::div(&gram.m[3][3], &nanb).0;
    gram.m[3][3] = gram.m[3][3].mul_2exp(1);
    gram.m[3][3] = gram.m[3][3].add(&gram.m[2][2]);
    gram.m[2][3] = r.add(&s);
    gram.m[2][3] = gram.m[2][3].sub(&t);
    gram.m[2][3] = Ibz::div(&gram.m[2][3], &nanb).0;
    gram.m[0][2] = ax2.add(&bx2);
    gram.m[0][3] = ay.add(&by);
    gram.m[0][3] = gram.m[0][3].neg();
    gram.m[1][2] = ay.sub(&by);
    gram.m[1][3] = bx2.sub(&ax2);
    let norms_bound = nanb.get_bound();
    let mut upper = norms_bound;
    if p.bitsize() > upper {
        upper = p.bitsize();
    }
    for i in 0..4 {
        for j in 0..=i {
            gram.m[j][i].set_bound(upper + 5);
            if i != j {
                gram.m[i][j] = gram.m[j][i];
            }
        }
    }
    gram
}

/// `quat_ideal_create_O0_inert`: returns `(ideal, is_inert)`.
pub(crate) fn quat_ideal_create_o0_inert(gn: &QuatAlgElem, norm: &Ibz) -> (QuatIdeal, bool) {
    let mut inert_two = true;
    // `val` is secret: the shifts run in constant time under the public
    // bound of `norm` (the reference's bounds follow `val`).
    let val = norm.two_adic();
    let n_odd = norm.ct_shift(-val, norm.bitlen, norm.bitlen);
    let mut elem = *gn;
    let mut odd = QuatIdeal::new();
    let split = quat_ideal_create_o0_odd(&mut odd, &elem, &n_odd);
    let (n_odd, _) = quat_alg_norm(&split);
    let inert_odd = n_odd.one_mask();
    let mut n_even = Ibz::ONE.ct_shl(val, norm.bitlen, norm.bitlen);
    // The reduction modulo `2^val` happens only for an even norm; it is
    // computed in every case and selected (an odd norm keeps `gn`, with
    // the larger bounds of the two).
    let reduced = quat_mod_o0(&elem, &n_even);
    elem = quat_alg_elem_select(ct_mask(val > 0), &reduced, &elem);
    let mut coeffs = quat_change_to_o0_basis(&elem);
    let split = QuatAlgElem::set(2, 1, -1, 0, 0);
    // Declassified loop verdict: never true. The loop strips a factor of
    // the norm-2 ideal `O0·(1 + i)` from the 2-part of the ideal of `gn`,
    // and the callers pass a generator of an ideal of minimal norm in its
    // class up to the LLL factor (a shortest-vector element; at most 1.5
    // times the minimum in dimension 4 with the package's parameters):
    // one with such a factor would have an equivalent ideal of half its
    // norm. It ran zero times in the 300 official KAT runs.
    while crate::ct::declassify_value(
        !n_even.one_mask()
            & ct_mask(coeffs.v[2].is_odd() == coeffs.v[3].is_odd())
            & (ct_mask(coeffs.v[1].is_even() == coeffs.v[0].is_even()) | !coeffs.v[3].odd_mask()),
    ) != 0
    {
        inert_two = false;
        elem = quat_alg_mul(&split, &elem);
        elem = quat_mod_o0(&elem, &n_even);
        coeffs = quat_change_to_o0_basis(&elem);
        n_even = n_even.div_2exp(1);
    }
    let even = quat_ideal_create_o0_pow_two(&elem, &n_even).unwrap_or_else(QuatIdeal::new);
    let ideal = quat_ideal_intersect_o0(&odd, &even, None);
    (ideal, (inert_odd != 0) & inert_two)
}

/// `quat_ideal_reduce_basis` (lll_applications.c).
pub(crate) fn quat_ideal_reduce_basis(ideal: &QuatIdeal) -> QuatLattice {
    let ipt = quat_to_lattice(ideal);
    let bound = ideal.norm.get_bound() + 2;
    let mut reduced = quat_lll_reduce_o0_ideal(&ipt, bound);
    reduced.denom = Ibz::set(2, 3);
    let pbits = QUATALG_PINFTY_P.bitsize();
    let nb = ideal.norm.get_bound();
    for i in 0..4 {
        for j in 0..4 {
            let b = 1 + (((i < 2) as i32 * pbits + nb) / 2);
            reduced.basis.m[i][j].set_bound_ct(b);
        }
    }
    for j in 0..2 {
        let b = 1 + ((pbits / 2 + nb) / 2) + 1;
        reduced.basis.m[j][0].set_bound_ct(b);
    }
    for j in 2..4 {
        let mut b = 1 + (-pbits / 2 + nb) + 1;
        if b < 1 {
            b = 1;
        }
        reduced.basis.m[j][0].set_bound_ct(b);
    }
    reduced
}

/// `quat_lattice_bound_parallelogram`: returns `(non_trivial, box, U,
/// box_bitlen)`.
///
/// The reference tightens the bounds of `box` and `U` to their bit sizes
/// plus one, which makes them secret. Here they keep public bounds (the
/// values are the same); the reference's bounds of `box`, which decide how
/// many bytes the sampler draws, are returned separately (secret).
pub(crate) fn quat_lattice_bound_parallelogram(
    lat: &QuatLattice,
    radius: &Ibz,
) -> (bool, IbzVec4, IbzMat4x4, [i32; 4]) {
    let (_reduced, gram_diag, ainv) = quat_lll_dual_reduce_ideal(lat);
    let mut u = IbzMat4x4::new();
    for i in 0..4 {
        for j in 0..4 {
            u.m[i][j] = ainv.m[j][i];
        }
    }
    let den = lat.basis.m[0][0].mul(&QUATALG_PINFTY_P);
    let mut trivial = true;
    let mut bx = IbzVec4::new();
    for i in 0..4 {
        let num = gram_diag[i].mul(radius);
        let num = Ibz::div(&num, &den).0;
        bx.v[i] = num.sqrt_floor_bounded(num.get_bound() - 1).0;
        trivial &= bx.v[i].is_zero();
    }
    let bx_bitlen = core::array::from_fn(|i| bx.v[i].bitsize() + 1);
    (!trivial, bx, u, bx_bitlen)
}

/// `quat_lattice_sample_from_ball`: returns `(element, norm / lattice norm)`.
pub(crate) fn quat_lattice_sample_from_ball(
    lattice: &QuatLattice,
    radius: &Ibz,
    prng: &mut PrngDomain,
) -> Option<(QuatAlgElem, Ibz)> {
    let lat = *lattice;
    let g = quat_ideal_product_gram_matrix(&lat);
    let rad = radius.mul_2exp(1);
    let (ok, bx, u, bx_bitlen) = quat_lattice_bound_parallelogram(&lat, &rad);
    // Declassified: never true. The radius is 2^RESPONSE_BITS while the
    // lattice is the product of two ideals of about half of p's size, so
    // every side of the box is large (no side was zero in the 300 official
    // KAT runs). A zero side means a degenerate lattice from a corrupted
    // key: the reference does not draw for it, so keep its loop then.
    let any_zero = bx.v.iter().fold(0u64, |m, b| m | b.zero_mask());
    if crate::ct::declassify_value(!ct_mask(ok) | any_zero) != 0 {
        if !ok {
            return None;
        }
        return quat_lattice_sample_from_ball_degenerate(
            &lat, radius, prng, &g, &rad, &bx, &u, &bx_bitlen,
        );
    }
    let mut x = IbzVec4::new();
    let mut tmp;
    let mut iterations = 0u32;
    loop {
        iterations += 1;
        if iterations > BALL_SAMPLE_CAP {
            return None;
        }
        for i in 0..4 {
            // `2·box` has the reference bound `bx_bitlen + 1` (secret).
            let t = bx.v[i].mul_2exp(1);
            x.v[i] = Ibz::rand_interval_secret_bound(prng, &Ibz::ZERO, &t, bx_bitlen[i] + 1, 3);
            x.v[i] = x.v[i].sub(&bx.v[i]);
            x.v[i].set_bound(bx.v[i].get_bound());
        }
        x = ibz_mat_4x4_eval_t(&x, &u);
        tmp = quat_qf_eval(&g, &x);
        // Declassified per-draw verdict of the rejection sampler: the draw
        // is fresh and uniform in the box, a rejected one is discarded, and
        // the accepted element is uniform among the box's lattice points of
        // norm below the radius whatever the number of rejections. The
        // acceptance rate is the share of such points in the box, set by
        // the shape of the (secret, per-signature) product lattice; see
        // docs/validation.md for why that is accepted.
        let reject = ct_mask(tmp.get() % 4 == 0) | ct_mask(tmp.cmp(&rad) > 0);
        if crate::ct::declassify_value(reject) == 0 {
            break;
        }
    }
    Some(quat_lattice_sample_finish(&lat, radius, &x, &tmp))
}

/// The reference's ball sampler, for a box with a zero side (only from a
/// corrupted key; see [`quat_lattice_sample_from_ball`]).
#[allow(clippy::too_many_arguments)]
fn quat_lattice_sample_from_ball_degenerate(
    lat: &QuatLattice,
    radius: &Ibz,
    prng: &mut PrngDomain,
    g: &IbzMat4x4,
    rad: &Ibz,
    bx: &IbzVec4,
    u: &IbzMat4x4,
    bx_bitlen: &[i32; 4],
) -> Option<(QuatAlgElem, Ibz)> {
    let mut x = IbzVec4::new();
    let mut tmp;
    let mut iterations = 0u32;
    loop {
        iterations += 1;
        if iterations > BALL_SAMPLE_CAP {
            return None;
        }
        for i in 0..4 {
            if crate::ct::declassify_value(bx.v[i].zero_mask()) != 0 {
                x.v[i] = Ibz::ZERO;
            } else {
                let t = bx.v[i].mul_2exp(1);
                x.v[i] = Ibz::rand_interval_secret_bound(prng, &Ibz::ZERO, &t, bx_bitlen[i] + 1, 3);
                x.v[i] = x.v[i].sub(&bx.v[i]);
                x.v[i].set_bound(bx.v[i].get_bound());
            }
        }
        x = ibz_mat_4x4_eval_t(&x, u);
        tmp = quat_qf_eval(g, &x);
        let reject = ct_mask(tmp.get() % 4 == 0) | ct_mask(tmp.cmp(rad) > 0);
        if crate::ct::declassify_value(reject) == 0 {
            break;
        }
    }
    Some(quat_lattice_sample_finish(lat, radius, &x, &tmp))
}

/// The accepted draw of the ball sampler as an element and its norm.
fn quat_lattice_sample_finish(
    lat: &QuatLattice,
    radius: &Ibz,
    x: &IbzVec4,
    tmp: &Ibz,
) -> (QuatAlgElem, Ibz) {
    let mut res_norm = tmp.div_2exp(1);
    let mut res = QuatAlgElem {
        coord: ibz_mat_4x4_eval(&lat.basis, x),
        denom: lat.denom,
    };
    quat_alg_normalize(&mut res);
    res.denom.set_bound(3);
    let b = (radius.get_bound() + lat.basis.m[0][0].get_bound()) / 2 + res.denom.get_bound() + 3;
    for i in 0..4 {
        res.coord.v[i].set_bound(b);
    }
    res_norm.set_bound(radius.get_bound());
    (res, res_norm)
}

/// `quat_ideal_shortest_equivalent`: returns `(gn, equiv, red)`, or `None`
/// for a degenerate input ideal (zero norm or zero shortest vector, only
/// reachable from a corrupted secret key) and when the coprime enumeration
/// finds nothing.
pub(crate) fn quat_ideal_shortest_equivalent(
    prng_default: &mut PrngDomain,
    ideal: &QuatIdeal,
) -> Option<(QuatAlgElem, QuatAlgElem, QuatIdeal)> {
    // Declassified degenerate-input verdicts here and below (a zero norm or
    // a zero shortest vector come only from a corrupted secret key).
    if crate::ct::declassify_value(ideal.norm.zero_mask()) != 0 {
        return None;
    }
    let pbits = QUATALG_PINFTY_P.bitsize();
    let lat = quat_ideal_reduce_basis(ideal);
    let coeffs = ibz_vec_4_set(1, 0, 0, 0);
    let mut elem = QuatAlgElem {
        coord: ibz_mat_4x4_eval(&lat.basis, &coeffs),
        denom: lat.denom,
    };
    let nb = ideal.norm.get_bound();
    for i in 0..2 {
        elem.coord.v[i].set_bound((pbits / 2 + nb) / 2 + 1);
    }
    for i in 2..4 {
        let mut b = (-pbits / 2 + nb) / 2 + 1;
        if b < 1 {
            b = 1;
        }
        elem.coord.v[i].set_bound(b);
    }
    elem.denom.set_bound(3);
    let mut equiv = elem;
    let (n, _) = quat_alg_norm(&elem);
    let mut n = Ibz::div(&n, &ideal.norm).0;
    if crate::ct::declassify_value(n.zero_mask()) != 0 {
        return None;
    }
    n.set_bound(pbits + 1);
    let gcd = Ibz::gcd(&n, &ideal.norm);
    elem = quat_alg_conj(&elem);
    // Declassified: whether the shortest equivalent norm shares a factor
    // with the ideal's norm, which decides whether the coprime enumeration
    // (and its draws from the default stream) runs. See docs/validation.md:
    // the input of the Qlapoty translation is a per-signature (or
    // per-key-generation-attempt) ideal, and the verdict concerns the small
    // factors of its norm (in signing, mostly the random auxiliary norm's).
    if crate::ct::declassify_value(!gcd.one_mask()) != 0 {
        let prod = n.mul(&ideal.norm);
        let mut intermediary = QuatIdeal::new();
        let (_, g) = quat_ideal_small_equivalent_coprime_enumeration(
            prng_default,
            true,
            &mut intermediary,
            &lat,
            &ideal.norm,
            Some(&prod),
            None,
        );
        // No generator: the enumeration ran out of trials.
        elem = quat_alg_mul(&g?, &elem);
        elem.denom = elem.denom.mul(&ideal.norm);
        quat_alg_normalize(&mut elem);
        elem = quat_mod_o0(&elem, &n);
    }
    let (mut red, _) = quat_ideal_create_o0_inert(&elem, &n);
    if crate::ct::declassify_value(red.norm.zero_mask()) != 0 {
        return None;
    }
    // The `2x > N` normalisation as a masked select (both outcomes carry
    // the larger bounds, the same values).
    let d = red.x.mul_2exp(1);
    let flip = ct_mask(d.cmp(&red.norm) > 0);
    let x2 = red.norm.sub(&red.x);
    let y2 = red.norm.sub(&red.y).sub(&Ibz::ONE);
    red.x = Ibz::ct_select(flip, &x2, &red.x);
    red.y = Ibz::ct_select(flip, &y2, &red.y);
    let e = QuatAlgElem::set(1, 0, 1, 0, 0);
    equiv = quat_alg_elem_select(flip, &quat_alg_mul(&e, &equiv), &equiv);
    let gn = quat_alg_elem_select(flip, &quat_alg_mul(&elem, &e), &elem);
    Some((gn, equiv, red))
}

/// `quat_ideal_small_equivalent_coprime_enumeration`. Writes `equiv`;
/// returns `(found, gn)` (`gn` only when `want_gen`). When `prng` is
/// `None` the default domain is used for the coefficients too.
pub(crate) fn quat_ideal_small_equivalent_coprime_enumeration(
    prng_default: &mut PrngDomain,
    want_gen: bool,
    equiv: &mut QuatIdeal,
    ideal: &QuatLattice,
    ideal_norm: &Ibz,
    coprime_to: Option<&Ibz>,
    mut prng: Option<&mut PrngDomain>,
) -> (bool, Option<QuatAlgElem>) {
    // Which test applies is fixed by the caller: 0 (prime norm) and 2 (odd
    // norm) are constants, and the coprimality target of
    // `quat_ideal_shortest_equivalent` (an odd norm times a nonzero one) is
    // never 0 or 2, so these verdicts are public (declassified).
    let prime = coprime_to.is_none_or(|c| crate::ct::declassify_value(c.zero_mask()) != 0);
    let add_check = coprime_to.is_none_or(|c| crate::ct::declassify_value(c.cmp(&Ibz::TWO)) != 0);

    let pbits = QUATALG_PINFTY_P.bitsize();
    let mut elem = QuatAlgElem::new();
    elem.denom = ideal.denom;
    let mut coeffs = IbzVec4::new();
    let bound = 32 - (QUAT_EQUIV_BOUND_COEFF as u32).leading_zeros() as i32;
    let nb = ideal_norm.get_bound();
    let mut gen_out = None;
    for _ in 0..EQUIV_SEARCH_CAP {
        for i in 0..4 {
            coeffs.v[i] = match prng.as_deref_mut() {
                Some(p) => Ibz::rand_interval_minm_m(p, QUAT_EQUIV_BOUND_COEFF),
                None => Ibz::rand_interval_minm_m(prng_default, QUAT_EQUIV_BOUND_COEFF),
            };
        }
        // Declassified: fresh uniform coefficients, all zero with
        // probability (2m + 1)^−4 whatever the secret is; discarded.
        if crate::ct::declassify_value(ibz_vec_4_zero_mask(&coeffs)) != 0 {
            continue;
        }
        let n = ibz_vec_4_content(&coeffs);
        coeffs = ibz_vec_4_scalar_div(&n, &coeffs).0;
        elem.coord = ibz_mat_4x4_eval(&ideal.basis, &coeffs);
        elem.coord.v[0].set_bound((nb + bound * 2 + pbits) / 2);
        elem.coord.v[1].set_bound((nb + bound * 2 + pbits) / 2);
        elem.coord.v[2].set_bound((nb + bound * 2) / 2);
        elem.coord.v[3].set_bound((nb + bound * 2) / 2);
        let (n, _) = quat_alg_norm(&elem);
        let mut n = Ibz::div(&n, ideal_norm).0;
        // The reference truncates a found norm to this bound right after
        // the test below; applying it before the test changes nothing when
        // the norm fits (the only case in which the reference itself works)
        // and lets the primality test run at this public width instead of
        // the much looser bound of the division (constant-time code pays
        // for the bound, not for the value).
        n.set_bound(bound * 2 + pbits + 2);
        // Declassified per-trial verdicts (the norm's parity, then its
        // primality or its coprimality, where the reference tests them).
        // Each trial draws fresh coefficients and a rejected one is
        // discarded; the accepted ideal is distributed alike whatever the
        // number of rejections, which depends on the density of odd primes
        // (or of norms coprime to a public or per-signature value) among
        // the values of the ideal's norm form; see docs/validation.md.
        let found = if add_check && !prime {
            let gcd = Ibz::gcd(&n, coprime_to.unwrap());
            crate::ct::declassify_value(n.odd_mask() & gcd.one_mask()) != 0
        } else {
            let odd = crate::ct::declassify_value(n.odd_mask()) != 0;
            odd && (!add_check || Ibz::probab_prime(prng_default, &n, QUAT_PRIMALITY_NUM_ITER))
        };
        if found {
            let gen_copy = elem;
            elem = quat_alg_conj(&elem);
            let split = quat_ideal_create_o0_odd(equiv, &elem, &n);
            elem = split;
            if want_gen {
                let mut gn = quat_alg_mul(&elem, &gen_copy);
                let (nn, _) = quat_alg_norm(&elem);
                gn.coord = ibz_vec_4_scalar_div(&nn, &gn.coord).0;
                gen_out = Some(gn);
            }
            return (true, gen_out);
        }
    }
    (false, None)
}

/// `quat_ideal_small_equivalent_coprime`: returns `(found, gn, equiv)`.
pub(crate) fn quat_ideal_small_equivalent_coprime(
    prng_default: &mut PrngDomain,
    want_gen: bool,
    ideal: &QuatIdeal,
    coprime_to: &Ibz,
    prng: Option<&mut PrngDomain>,
) -> (bool, Option<QuatAlgElem>, QuatIdeal) {
    let red = quat_ideal_reduce_basis(ideal);
    let inn = ideal.norm;
    let mut equiv = *ideal;
    let (found, gn) = quat_ideal_small_equivalent_coprime_enumeration(
        prng_default,
        want_gen,
        &mut equiv,
        &red,
        &ideal.norm,
        Some(coprime_to),
        prng,
    );
    let gn = gn.map(|mut g| {
        quat_alg_normalize(&mut g);
        let b = (inn.get_bound() + equiv.norm.get_bound()) / 2 + 1;
        for j in 0..4 {
            g.coord.v[j].set_bound(b);
        }
        g.denom.set_bound(3);
        g
    });
    (found, gn, equiv)
}

/// `quat_response_element` (protocol.c): returns
/// `(sk_chall_ideal, resp_quat, norm, sk_chall_quat)`.
/// `None` when a step fails, which only happens for a corrupted secret key
/// (the reference carries on with zero values).
#[allow(clippy::type_complexity)]
pub(crate) fn quat_response_element(
    prng_default: &mut PrngDomain,
    sk_ideal: &QuatIdeal,
    ideal_chall_two: &QuatIdeal,
    chall_split: &QuatAlgElem,
    ideal_commit: &QuatIdeal,
    prng: &mut PrngDomain,
    e: i32,
) -> Option<(QuatIdeal, QuatAlgElem, Ibz, QuatAlgElem)> {
    // Declassified degenerate-input verdicts (a zero norm only from a
    // corrupted secret key or a failed challenge ideal; both abort).
    if crate::ct::declassify_value(ideal_chall_two.norm.zero_mask() | sk_ideal.norm.zero_mask())
        != 0
    {
        return None;
    }
    let sk_chall_ideal = quat_ideal_intersect_o0(ideal_chall_two, sk_ideal, Some(chall_split));
    let (found, sk_chall_quat, sk_chall_ideal) =
        quat_ideal_small_equivalent_coprime(prng_default, true, &sk_chall_ideal, &Ibz::ZERO, None);
    if !found || crate::ct::declassify_value(sk_chall_ideal.norm.zero_mask()) != 0 {
        return None;
    }

    let sk_chall_quat = quat_alg_conj(&sk_chall_quat?);
    let prod = quat_ideal_mul_o0(&sk_chall_ideal, ideal_commit);
    let mut bound = Ibz::ONE.mul_2exp(e as u32);
    bound = bound.sub(&Ibz::ONE);
    bound.set_bound(e + 1);
    let (resp_quat, mut norm) = quat_lattice_sample_from_ball(&prod, &bound, prng)?;
    norm.set_bound(e + 1);
    Some((sk_chall_ideal, resp_quat, norm, sk_chall_quat))
}

#[cfg(test)]
mod tests {
    //! The constant-time rewrites against the reference's branches (kept
    //! in [`reference`]).
    use super::reference;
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
        fn ibz(&mut self, bits: i32, bound: i32) -> Ibz {
            let mut x = Ibz::ZERO.with_bound(bound);
            let mut b = 0;
            while b < bits {
                let take = (bits - b).min(60);
                let w = self.next() >> (64 - take);
                x = x
                    .mul_2exp(take as u32)
                    .add(&Ibz::copy_bits(&[w], 64).with_bound(66));
                b += take;
            }
            if self.next() & 1 == 1 {
                x = x.neg();
            }
            x.with_bound(bound)
        }
        fn elem(&mut self, bits: i32) -> QuatAlgElem {
            let mut g = QuatAlgElem::new();
            for c in g.coord.v.iter_mut() {
                let b = 1 + (self.next() % bits as u64) as i32;
                *c = self.ibz(b, bits + 2);
            }
            g.denom = Ibz::set(1 + (self.next() & 1) as i64, 3);
            g
        }
        /// An odd norm, often with repeated small prime factors.
        fn odd_norm(&mut self, bits: i32) -> Ibz {
            let mut n = Ibz::set(1, 2);
            for p in [3i64, 5, 7, 11, 13] {
                for _ in 0..(self.next() % 3) {
                    n = n.mul(&Ibz::set(p, 5));
                }
            }
            let big = self.ibz(bits, bits + 1).abs();
            let big = big.add(&big).add(&Ibz::ONE);
            n.mul(&big).with_bound(bits + 30)
        }
    }

    fn same_ideal(a: &QuatIdeal, b: &QuatIdeal) -> bool {
        a.norm.cmp(&b.norm) == 0 && a.x.cmp(&b.x) == 0 && a.y.cmp(&b.y) == 0
    }

    #[test]
    fn create_o0_inert_odd_matches_reference() {
        let mut r = Rng(0x1dea_0001);
        let mut fixed = 0;
        for _ in 0..400 {
            let bits = 8 + (r.next() % 120) as i32;
            let norm = r.odd_norm(bits);
            let gn = r.elem(bits + 4);
            let start = QuatIdeal {
                norm: Ibz::set(7, 5),
                x: Ibz::set(3, 5),
                y: Ibz::set(2, 5),
            };
            let (mut want, mut got) = (start, start);
            reference::quat_ideal_create_o0_inert_odd(&mut want, &gn, &norm);
            quat_ideal_create_o0_inert_odd(&mut got, &gn, &norm);
            assert!(same_ideal(&got, &want), "{gn:?} {norm:?}");
            assert_eq!(got.x.get_bound(), want.x.get_bound());
            let mut t = gn;
            quat_alg_normalize(&mut t);
            let t = quat_mod_o0(&t, &norm);
            let s = t.coord.v[2]
                .mul(&t.coord.v[2])
                .add(&t.coord.v[3].mul(&t.coord.v[3]));
            fixed += !Ibz::gcd(&norm, &Ibz::modulo(&s, &norm)).is_one() as u32;
        }
        assert!(fixed > 50, "the fix-up path ran {fixed} times");
    }

    #[test]
    fn create_o0_odd_matches_reference() {
        let mut r = Rng(0x1dea_0004);
        let mut unit_i = 0;
        for _ in 0..300 {
            let bits = 8 + (r.next() % 100) as i32;
            let norm = r.odd_norm(bits);
            let gn = r.elem(bits + 4);
            let (mut want, mut got) = (QuatIdeal::new(), QuatIdeal::new());
            let ws = reference::quat_ideal_create_o0_odd(&mut want, &gn, &norm);
            let gs = quat_ideal_create_o0_odd(&mut got, &gn, &norm);
            assert!(same_ideal(&got, &want), "{gn:?} {norm:?}");
            for i in 0..4 {
                assert_eq!(gs.coord.v[i].cmp(&ws.coord.v[i]), 0);
            }
            unit_i += (ws.coord.v[0].is_one() && ws.coord.v[1].is_zero()) as u32;
        }
        assert!(unit_i > 30);
    }

    #[test]
    fn create_o0_pow_two_matches_reference() {
        let mut r = Rng(0x1dea_0002);
        let mut none = 0;
        for i in 0..600 {
            let k = (i % 24) as u32;
            let norm = Ibz::ONE.mul_2exp(k).with_bound(30 + (r.next() % 40) as i32);
            let b = 10 + (r.next() % 60) as i32;
            let gn = r.elem(b);
            let want = reference::quat_ideal_create_o0_pow_two(&gn, &norm);
            let got = quat_ideal_create_o0_pow_two(&gn, &norm);
            assert_eq!(want.is_some(), got.is_some(), "{gn:?} {k}");
            none += want.is_none() as u32;
            if let (Some(w), Some(g)) = (want, got) {
                assert!(same_ideal(&g, &w), "{gn:?} {k}");
            }
        }
        assert!(none > 20);
    }

    #[test]
    fn create_o0_inert_matches_reference() {
        let mut r = Rng(0x1dea_0003);
        for i in 0..300 {
            let bits = 8 + (r.next() % 100) as i32;
            let odd = r.odd_norm(bits);
            let norm = odd.mul_2exp((i % 7) as u32).with_bound(bits + 40);
            let gn = r.elem(bits + 4);
            let (want, wi) = reference::quat_ideal_create_o0_inert(&gn, &norm);
            let (got, gi) = quat_ideal_create_o0_inert(&gn, &norm);
            assert_eq!(wi, gi);
            assert!(same_ideal(&got, &want), "{gn:?} {norm:?}");
        }
    }
}

/// The reference's variable-time routines that this module replaced, kept
/// to test the constant-time versions against.
#[cfg(test)]
mod reference {
    use super::*;

    pub(super) fn quat_ideal_create_o0_inert_odd(
        ideal: &mut QuatIdeal,
        gn: &QuatAlgElem,
        norm: &Ibz,
    ) -> bool {
        let mut tmp_gen = *gn;
        quat_alg_normalize(&mut tmp_gen);
        tmp_gen = quat_mod_o0(&tmp_gen, norm);
        tmp_gen.denom = Ibz::set(1, 2);
        let mut tmp = tmp_gen.coord.v[2].mul(&tmp_gen.coord.v[2]);
        let r = tmp_gen.coord.v[3].mul(&tmp_gen.coord.v[3]);
        tmp = tmp.add(&r);
        let mut s = Ibz::modulo(&tmp, norm);
        tmp = Ibz::gcd(norm, &s);
        if !tmp.is_one() {
            let mut q = *norm;
            while !tmp.is_one() {
                q = Ibz::div(&q, &tmp).0;
                tmp = Ibz::gcd(&q, &s);
            }
            let mut mul_helper = QuatAlgElem::set(1, 0, 0, 1, 0);
            mul_helper.coord.v[0] = q;
            tmp_gen = quat_alg_mul(&mul_helper, &tmp_gen);
            for i in 0..4 {
                tmp_gen.coord.v[i] = Ibz::modulo(&tmp_gen.coord.v[i], norm);
            }
            quat_alg_normalize(&mut tmp_gen);
            let t2 = tmp_gen.coord.v[2].mul(&tmp_gen.coord.v[2]);
            let r = tmp_gen.coord.v[3].mul(&tmp_gen.coord.v[3]);
            s = t2.add(&r);
            tmp = Ibz::gcd(&s, norm);
        }
        if tmp.is_one() {
            let tmp = s.add(&s);
            let (t, _) = Ibz::invmod(&tmp, norm);
            let d_neg = tmp_gen.coord.v[3].neg();
            let mut tmp_g = ibz_vec_2_gaussian_mul(
                &vec2(&tmp_gen.coord.v[0], &tmp_gen.coord.v[1]),
                &vec2(&tmp_gen.coord.v[2], &d_neg),
            );
            tmp_g.v[0] = Ibz::modulo(&tmp_g.v[0], norm);
            tmp_g.v[1] = Ibz::modulo(&tmp_g.v[1], norm);
            let x = Ibz::modulo(&tmp_g.v[0].mul(&t), norm);
            let mut tmp = tmp_g.v[1].sub(&s);
            tmp = Ibz::modulo(&tmp, norm);
            tmp = tmp.mul(&t);
            let y = Ibz::modulo(&tmp, norm);
            *ideal = quat_xyn_to_inert_ideal(&x, &y, norm);
        }
        true
    }

    pub(super) fn quat_ideal_create_o0_odd(
        ideal: &mut QuatIdeal,
        gn: &QuatAlgElem,
        norm: &Ibz,
    ) -> QuatAlgElem {
        let mut tmp_gen = *gn;
        tmp_gen = quat_mod_o0(&tmp_gen, norm);
        quat_alg_normalize(&mut tmp_gen);
        tmp_gen.denom = Ibz::set(1, 2);
        let d_neg = tmp_gen.coord.v[3].neg();
        let mut uv = ibz_vec_2_gaussian_gcd(
            &vec2(&tmp_gen.coord.v[0], &tmp_gen.coord.v[1]),
            &vec2(&tmp_gen.coord.v[2], &d_neg),
        );
        let mut setter = QuatAlgElem::set(1, 0, 0, 0, 0);
        setter.coord.v[0] = *norm;
        uv = ibz_vec_2_gaussian_gcd(&uv, &vec2(&setter.coord.v[0], &setter.coord.v[1]));
        let tmp = uv.v[1].neg();
        if uv.v[0].is_zero() && (tmp.is_one() || uv.v[1].is_one()) {
            uv = ibz_vec_2_set(1, 0);
        }
        let n2 = ibz_sum_two_squares(&uv.v[0], &uv.v[1]);
        let n = Ibz::div(norm, &n2).0;
        let mut setter = QuatAlgElem::set(1, 0, 0, 0, 0);
        setter.coord.v[0] = uv.v[0];
        setter.coord.v[1] = uv.v[1].neg();
        setter.denom = n2;
        tmp_gen = quat_alg_mul(&tmp_gen, &setter);
        tmp_gen = quat_mod_o0(&tmp_gen, norm);
        quat_alg_normalize(&mut tmp_gen);
        quat_ideal_create_o0_inert_odd(ideal, &tmp_gen, &n);
        let mut split_gen = QuatAlgElem::set(1, 1, 0, 0, 0);
        split_gen.coord.v[0] = uv.v[0];
        split_gen.coord.v[1] = uv.v[1];
        split_gen
    }

    pub(super) fn quat_ideal_create_o0_pow_two(gn: &QuatAlgElem, norm: &Ibz) -> Option<QuatIdeal> {
        if norm.is_one() {
            return Some(QuatIdeal {
                norm: Ibz::set(1, 2),
                x: Ibz::set(0, 0),
                y: Ibz::set(1, 2),
            });
        }
        let mut tmp_gen = *gn;
        quat_alg_normalize(&mut tmp_gen);
        tmp_gen = quat_mod_o0(&tmp_gen, norm);
        let mut abcd = quat_change_to_o0_basis(&tmp_gen);
        if abcd.v[2].is_even() == abcd.v[3].is_even() {
            if abcd.v[2].is_odd()
                && abcd.v[3].is_odd()
                && (abcd.v[1].is_even() != abcd.v[0].is_even())
            {
                let setter = QuatAlgElem::set(2, 0, 1, 1, 0);
                tmp_gen = quat_alg_mul(&setter, &tmp_gen);
                quat_alg_normalize(&mut tmp_gen);
                tmp_gen = quat_mod_o0(&tmp_gen, norm);
                abcd = quat_change_to_o0_basis(&tmp_gen);
            } else {
                return None;
            }
        }
        if abcd.v[2].is_odd() {
            let setter = QuatAlgElem::set(1, 0, 1, 0, 0);
            tmp_gen = quat_alg_mul(&setter, &tmp_gen);
            tmp_gen = quat_mod_o0(&tmp_gen, norm);
            abcd = quat_change_to_o0_basis(&tmp_gen);
        }
        let mut s = abcd.v[2].mul(&abcd.v[2]);
        let d2 = abcd.v[3].mul(&abcd.v[3]);
        s = s.add(&d2);
        let (t, _) = Ibz::invmod(&s, norm);
        let mut x = abcd.v[0].mul(&abcd.v[2]);
        let mut y = abcd.v[1].mul(&abcd.v[3]);
        x = x.add(&y);
        y = abcd.v[2].mul(&abcd.v[3]);
        x = x.add(&y);
        x = Ibz::modulo(&x, norm);
        x = t.mul(&x);
        x = Ibz::modulo(&x, norm);
        y = abcd.v[1].mul(&abcd.v[2]);
        let tmp = abcd.v[0].mul(&abcd.v[3]);
        y = y.sub(&tmp);
        y = y.sub(&d2);
        y = Ibz::modulo(&y, norm);
        y = y.mul(&t);
        y = Ibz::modulo(&y, norm);
        Some(quat_xyn_to_inert_ideal(&x, &y, norm))
    }

    pub(super) fn quat_ideal_create_o0_inert(gn: &QuatAlgElem, norm: &Ibz) -> (QuatIdeal, bool) {
        let mut inert_two = true;
        let val = norm.two_adic();
        let n_odd = norm.ct_shift(-val, norm.bitlen, norm.bitlen);
        let mut elem = *gn;
        let mut odd = QuatIdeal::new();
        let split = quat_ideal_create_o0_odd(&mut odd, &elem, &n_odd);
        let (n_odd, _) = quat_alg_norm(&split);
        let inert_odd = n_odd.is_one();
        let mut n_even = Ibz::ONE.ct_shl(val, norm.bitlen, norm.bitlen);
        if n_even.two_adic() > 0 {
            elem = quat_mod_o0(&elem, &n_even);
            let mut coeffs = quat_change_to_o0_basis(&elem);
            let split = QuatAlgElem::set(2, 1, -1, 0, 0);
            while !n_even.is_one()
                && (coeffs.v[2].is_odd() == coeffs.v[3].is_odd())
                && ((coeffs.v[1].is_even() == coeffs.v[0].is_even()) || coeffs.v[3].is_even())
            {
                inert_two = false;
                elem = quat_alg_mul(&split, &elem);
                elem = quat_mod_o0(&elem, &n_even);
                coeffs = quat_change_to_o0_basis(&elem);
                n_even = n_even.div_2exp(1);
            }
        }
        let even = quat_ideal_create_o0_pow_two(&elem, &n_even).unwrap_or_else(QuatIdeal::new);
        let ideal = quat_ideal_intersect_o0(&odd, &even, None);
        (ideal, inert_odd && inert_two)
    }
}
