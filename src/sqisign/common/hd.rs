//! (2,2)-isogeny chains between elliptic products in the level-2 theta model
//! (reference `hd/ref/lvlx/{hd,theta_structure,gluing,theta_isogenies,splitting}.c`).

#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]

use super::ec::{
    EcBaryCoordinates, EcBasis, EcCurve, EcPoint, ec_apply_isomorphism, ec_curve_normalize_a24,
    ec_dbl, ec_is_equal, ec_is_two_torsion, ec_points_to_bary_coordinates,
    ec_theta_to_montgomery_ct,
};
use super::fp2::Fp2;

#[derive(Clone, Copy, Debug)]
pub(crate) struct ThetaCouplePoint {
    pub(crate) p1: EcPoint,
    pub(crate) p2: EcPoint,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ThetaKernelCouplePoints {
    pub(crate) t1: ThetaCouplePoint,
    pub(crate) t2: ThetaCouplePoint,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ThetaCoupleCurve {
    pub(crate) e1: EcCurve,
    pub(crate) e2: EcCurve,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ThetaCoupleCurveWithBasis {
    pub(crate) e1: EcCurve,
    pub(crate) e2: EcCurve,
    pub(crate) b1: EcBasis,
    pub(crate) b2: EcBasis,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ThetaPoint {
    pub(crate) x: Fp2,
    pub(crate) y: Fp2,
    pub(crate) z: Fp2,
    pub(crate) t: Fp2,
}

impl ThetaPoint {
    const ZERO: ThetaPoint = ThetaPoint {
        x: Fp2::ZERO,
        y: Fp2::ZERO,
        z: Fp2::ZERO,
        t: Fp2::ZERO,
    };
}

impl ThetaCouplePoint {
    pub(crate) const ZERO: ThetaCouplePoint = ThetaCouplePoint {
        p1: EcPoint::INF,
        p2: EcPoint::INF,
    };
}

#[derive(Clone, Copy)]
struct ThetaStructure {
    inv_dual_null_point: ThetaPoint,
    dbl_data: ThetaPoint,
    inv_sqr_null_point: ThetaPoint,
    precomputation: bool,
}

pub(crate) fn theta_dbl_couple_point(
    inp: &ThetaCouplePoint,
    e1e2: &ThetaCoupleCurve,
) -> ThetaCouplePoint {
    ThetaCouplePoint {
        p1: ec_dbl(&inp.p1, &e1e2.e1),
        p2: ec_dbl(&inp.p2, &e1e2.e2),
    }
}

pub(crate) fn theta_dbl_couple_point_iter(
    inp: &ThetaCouplePoint,
    n: u16,
    e1e2: &ThetaCoupleCurve,
) -> ThetaCouplePoint {
    let mut out = *inp;
    for _ in 0..n {
        out = theta_dbl_couple_point(&out, e1e2);
    }
    out
}

pub(crate) fn theta_copy_bases_to_kernel(b1: &EcBasis, b2: &EcBasis) -> ThetaKernelCouplePoints {
    ThetaKernelCouplePoints {
        t1: ThetaCouplePoint { p1: b1.p, p2: b2.p },
        t2: ThetaCouplePoint { p1: b1.q, p2: b2.q },
    }
}

// ---- theta_structure.h / .c

#[inline]
fn theta_hadamard(inp: &ThetaPoint) -> ThetaPoint {
    let t1 = inp.x.add(&inp.y);
    let t2 = inp.x.sub(&inp.y);
    let t3 = inp.z.add(&inp.t);
    let t4 = inp.z.sub(&inp.t);
    ThetaPoint {
        x: t1.add(&t3),
        y: t2.add(&t4),
        z: t1.sub(&t3),
        t: t2.sub(&t4),
    }
}

#[inline]
fn theta_invert_point(inp: &ThetaPoint) -> ThetaPoint {
    let a = inp.x.mul(&inp.y);
    let d = inp.z.mul(&inp.t);
    ThetaPoint {
        x: inp.y.mul(&d),
        y: inp.x.mul(&d),
        z: inp.t.mul(&a),
        t: inp.z.mul(&a),
    }
}

#[inline]
fn pointwise_square(inp: &ThetaPoint) -> ThetaPoint {
    ThetaPoint {
        x: inp.x.sqr(),
        y: inp.y.sqr(),
        z: inp.z.sqr(),
        t: inp.t.sqr(),
    }
}

#[inline]
fn pointwise_product(p: &ThetaPoint, q: &ThetaPoint) -> ThetaPoint {
    ThetaPoint {
        x: p.x.mul(&q.x),
        y: p.y.mul(&q.y),
        z: p.z.mul(&q.z),
        t: p.t.mul(&q.t),
    }
}

#[inline]
fn to_squared_theta(inp: &ThetaPoint) -> ThetaPoint {
    theta_hadamard(&pointwise_square(inp))
}

fn theta_extract_dual_null_point(a: &ThetaStructure) -> ThetaPoint {
    let tmp = a.dbl_data.x.mul(&a.dbl_data.t);
    ThetaPoint {
        t: a.inv_dual_null_point.z,
        z: a.inv_dual_null_point.t,
        x: tmp.mul(&a.dbl_data.y),
        y: tmp.mul(&a.dbl_data.z),
    }
}

fn theta_precomputation(a: &mut ThetaStructure) {
    if a.precomputation {
        return;
    }
    let d = theta_extract_dual_null_point(a);
    let d = to_squared_theta(&d);
    a.inv_sqr_null_point = theta_invert_point(&d);
    a.precomputation = true;
}

fn theta_dbl(a: &mut ThetaStructure, inp: &ThetaPoint) -> ThetaPoint {
    if !a.precomputation {
        theta_precomputation(a);
    }
    let out = to_squared_theta(inp);
    let out = pointwise_square(&out);
    let out = pointwise_product(&out, &a.inv_sqr_null_point);
    let out = theta_hadamard(&out);
    pointwise_product(&out, &a.inv_dual_null_point)
}

fn theta_dbl_iter(a: &mut ThetaStructure, inp: &ThetaPoint, exp: u16) -> ThetaPoint {
    let mut out = *inp;
    for _ in 0..exp {
        out = theta_dbl(a, &out);
    }
    out
}

fn theta_is_product_theta_point(p: &ThetaPoint) -> u32 {
    let t1 = p.x.mul(&p.t);
    let t2 = p.y.mul(&p.z);
    t1.is_equal(&t2)
}

// ---- gluing.c

struct GluingSymmetricElement {
    s00: Fp2,
    s01: Fp2,
    s10: Fp2,
}

struct GluingSymmetricElementBasis {
    delta: Fp2,
    g1: GluingSymmetricElement,
    g2: GluingSymmetricElement,
    g3: GluingSymmetricElement,
}

#[derive(Clone, Copy)]
struct GluingChangeCoordMatrix {
    m: [[Fp2; 4]; 4],
}

#[derive(Clone, Copy)]
struct ThetaGluing {
    inv_image_k1_8: ThetaPoint,
    inv_image_k2_8: ThetaPoint,
    m: GluingChangeCoordMatrix,
    inv_dual_theta_null: ThetaPoint,
    codomain: ThetaPoint,
}

/// All-ones if the 2-torsion kernel points are valid, as a mask (no early
/// exit on the points' values).
fn verify_two_torsion(
    k1_2: &ThetaCouplePoint,
    k2_2: &ThetaCouplePoint,
    e12: &ThetaCoupleCurve,
) -> u32 {
    ec_is_two_torsion(&k1_2.p1, &e12.e1)
        & ec_is_two_torsion(&k1_2.p2, &e12.e2)
        & ec_is_two_torsion(&k2_2.p1, &e12.e1)
        & ec_is_two_torsion(&k2_2.p2, &e12.e2)
        & !ec_is_equal(&k1_2.p1, &k2_2.p1)
        & !ec_is_equal(&k1_2.p2, &k2_2.p2)
}

/// xDBLADD specialised to the gluing (`PQ.z = 1`, A24 normalised).
fn gluing_special_xdbladd(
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
    (EcPoint { x: rx, z: rz }, EcPoint { x: sx, z: sz })
}

fn batch_ec_normalise_points(pts: &mut [EcPoint]) {
    let mut mem = [Fp2::ZERO; 8];
    let len = pts.len();
    for i in 0..len {
        mem[i] = pts[i].z;
    }
    Fp2::batched_inv(&mut mem[..len]);
    for i in 0..len {
        pts[i].x = pts[i].x.mul(&mem[i]);
        pts[i].z = Fp2::ONE;
    }
}

/// Returns `([2^pow2]P, [2^pow2]P − Q')` style ladder outputs (reference
/// `gluing_ladder`).
fn gluing_ladder(
    p: &EcPoint,
    q: &EcPoint,
    pmq: &EcPoint,
    pow2: usize,
    curve: &EcCurve,
) -> (EcPoint, EcPoint) {
    let mut r1 = *p;
    let mut r0 = *q;
    for _ in 0..pow2 {
        let (a, b) = gluing_special_xdbladd(&r1, &r0, pmq, &curve.a24);
        r1 = a;
        r0 = b;
    }
    (r1, r0)
}

fn gluing_double_kernel_couple_points(
    inp: &ThetaCouplePoint,
    diff: &EcPoint,
    pow2: usize,
    e: &EcCurve,
) -> ThetaCouplePoint {
    let (p1, p2) = gluing_ladder(&inp.p1, &inp.p2, diff, pow2, e);
    ThetaCouplePoint { p1, p2 }
}

fn gluing_apply_change_coord(
    m: &GluingChangeCoordMatrix,
    p: &ThetaPoint,
    pt_not_zero: bool,
) -> ThetaPoint {
    let row = |r: usize| -> Fp2 {
        let mut v = p.x.mul(&m.m[r][0]);
        v = v.add(&p.y.mul(&m.m[r][1]));
        v = v.add(&p.z.mul(&m.m[r][2]));
        v
    };
    let mut temp = ThetaPoint {
        x: row(0),
        y: row(1),
        z: row(2),
        t: row(3),
    };
    if pt_not_zero {
        temp.x = temp.x.add(&p.t.mul(&m.m[0][3]));
        temp.y = temp.y.add(&p.t.mul(&m.m[1][3]));
        temp.z = temp.z.add(&p.t.mul(&m.m[2][3]));
        temp.t = temp.t.add(&p.t.mul(&m.m[3][3]));
    }
    temp
}

fn gluing_couple_point_to_theta(m: &GluingChangeCoordMatrix, t: &ThetaCouplePoint) -> ThetaPoint {
    let null_point = ThetaPoint {
        x: t.p1.x.mul(&t.p2.x),
        y: t.p1.x.mul(&t.p2.z),
        z: t.p2.x.mul(&t.p1.z),
        t: t.p1.z.mul(&t.p2.z),
    };
    gluing_apply_change_coord(m, &null_point, true)
}

#[inline]
fn ct_eq_mask(a: u32, b: u32) -> u32 {
    let d = a ^ b;
    ((d | d.wrapping_neg()) >> 31).wrapping_sub(1)
}

fn compute_symmetric_element(t1_4: &EcPoint, t2_4: &EcPoint) -> GluingSymmetricElementBasis {
    let mut pos: u32 = 255;
    let r1 = t1_4.x.add(&t1_4.z);
    let s1 = t1_4.x.sub(&t1_4.z);
    let r2 = t2_4.x.add(&t2_4.z);
    let s2 = t2_4.x.sub(&t2_4.z);
    pos ^= pos & s1.is_zero();
    pos ^= (pos ^ 1) & r1.is_zero();
    pos ^= (pos ^ 2) & s2.is_zero();
    pos ^= (pos ^ 3) & r2.is_zero();
    let s2 = r1.mul(&s2);
    let r1 = s2.mul_by_i(1);
    let r2 = r2.mul(&s1);
    let s1 = r1.add(&r2);
    let s2 = r1.sub(&r2);
    pos ^= (pos ^ 4) & s1.is_zero();
    pos ^= (pos ^ 5) & s2.is_zero();

    let m01 = ct_eq_mask(pos >> 1, 0);
    let tmp1 = Fp2::select(&t1_4.x, &t2_4.x, m01);
    let tmp2 = Fp2::select(&t1_4.z, &t2_4.z, m01);
    let s1 = tmp1.sqr();
    let s2 = tmp2.sqr();
    let delta = s1.sub(&s2);
    let r1 = s1.add(&s2);
    let r2 = tmp1.mul(&tmp2);
    let r2 = r2.add(&r2);

    let mut g1 = GluingSymmetricElement {
        s00: r1.neg(),
        s01: r2,
        s10: r2.neg(),
    };
    let mut g2s01 = delta.neg();
    g2s01 = Fp2::select(&g2s01, &delta, (pos & 1).wrapping_neg());
    let mut g2 = GluingSymmetricElement {
        s00: Fp2::ZERO,
        s01: g2s01,
        s10: g2s01,
    };
    Fp2::cswap(&mut g1.s00, &mut g2.s00, m01);
    Fp2::cswap(&mut g1.s01, &mut g2.s01, m01);
    Fp2::cswap(&mut g1.s10, &mut g2.s10, m01);

    let flg1 = (ct_eq_mask(pos, 0) | ct_eq_mask(pos, 3) | ct_eq_mask(pos, 4)) & 1;
    let flg2 = (ct_eq_mask(pos, 1) | ct_eq_mask(pos, 2) | ct_eq_mask(pos, 5)) & 1;
    let mut g3 = GluingSymmetricElement {
        s00: r2.mul_by_i(flg1),
        s01: r1.mul_by_i(flg2),
        s10: r1.mul_by_i(flg1),
    };
    let m45 = ct_eq_mask(pos >> 1, 2);
    Fp2::cswap(&mut g2.s00, &mut g3.s00, m45);
    Fp2::cswap(&mut g2.s01, &mut g3.s01, m45);
    Fp2::cswap(&mut g2.s10, &mut g3.s10, m45);
    GluingSymmetricElementBasis { delta, g1, g2, g3 }
}

fn gluing_basis_compute(
    k1_4: &ThetaCouplePoint,
    k2_4: &ThetaCouplePoint,
) -> GluingChangeCoordMatrix {
    let b1 = compute_symmetric_element(&k1_4.p1, &k2_4.p1);
    let b2 = compute_symmetric_element(&k1_4.p2, &k2_4.p2);
    let delta12 = b1.delta.mul(&b2.delta);
    let mut m = [[Fp2::ZERO; 4]; 4];

    m[0][0] = delta12
        .add(&b1.g1.s00.mul(&b2.g1.s00))
        .add(&b1.g2.s00.mul(&b2.g2.s00))
        .sub(&b1.g3.s00.mul(&b2.g3.s00));
    m[0][1] = b1
        .g1
        .s00
        .mul(&b2.g1.s01)
        .add(&b1.g2.s00.mul(&b2.g2.s01))
        .sub(&b1.g3.s00.mul(&b2.g3.s01));
    m[0][2] = b1
        .g1
        .s01
        .mul(&b2.g1.s00)
        .add(&b1.g2.s01.mul(&b2.g2.s00))
        .sub(&b1.g3.s01.mul(&b2.g3.s00));
    m[0][3] = b1
        .g1
        .s01
        .mul(&b2.g1.s01)
        .add(&b1.g2.s01.mul(&b2.g2.s01))
        .sub(&b1.g3.s01.mul(&b2.g3.s01));

    m[1][0] = b2.g2.s00.mul(&m[0][0]).add(&b2.g2.s10.mul(&m[0][1]));
    m[1][1] = b2.g2.s01.mul(&m[0][0]).sub(&b2.g2.s00.mul(&m[0][1]));
    m[1][2] = b2.g2.s00.mul(&m[0][2]).add(&b2.g2.s10.mul(&m[0][3]));
    m[1][3] = b2.g2.s01.mul(&m[0][2]).sub(&b2.g2.s00.mul(&m[0][3]));

    m[2][0] = b1.g1.s00.mul(&m[0][0]).add(&b1.g1.s10.mul(&m[0][2]));
    m[2][1] = b1.g1.s00.mul(&m[0][1]).add(&b1.g1.s10.mul(&m[0][3]));
    m[2][2] = b1.g1.s01.mul(&m[0][0]).sub(&b1.g1.s00.mul(&m[0][2]));
    m[2][3] = b1.g1.s01.mul(&m[0][1]).sub(&b1.g1.s00.mul(&m[0][3]));

    m[3][0] = b1.g1.s00.mul(&m[1][0]).add(&b1.g1.s10.mul(&m[1][2]));
    m[3][1] = b1.g1.s00.mul(&m[1][1]).add(&b1.g1.s10.mul(&m[1][3]));
    m[3][2] = b1.g1.s01.mul(&m[1][0]).sub(&b1.g1.s00.mul(&m[1][2]));
    m[3][3] = b1.g1.s01.mul(&m[1][1]).sub(&b1.g1.s00.mul(&m[1][3]));

    for i in 0..4 {
        m[0][i] = m[0][i].mul(&delta12);
        m[1][i] = m[1][i].mul(&b1.delta);
        m[2][i] = m[2][i].mul(&b2.delta);
    }
    GluingChangeCoordMatrix { m }
}

/// The gluing isogeny, and an all-ones mask if the kernel is invalid (the
/// verdict is left to the caller, see [`theta_chain_compute_impl`]).
fn gluing_compute(
    e12: &ThetaCoupleCurve,
    k1_8: &ThetaCouplePoint,
    k2_8: &ThetaCouplePoint,
    dual_codomain_bool: bool,
    verify: bool,
) -> (ThetaGluing, u32) {
    let k1_4 = theta_dbl_couple_point(k1_8, e12);
    let k2_4 = theta_dbl_couple_point(k2_8, e12);
    let k1_2 = theta_dbl_couple_point(&k1_4, e12);
    let k2_2 = theta_dbl_couple_point(&k2_4, e12);
    let mut invalid = 0u32;
    if verify {
        invalid |= !verify_two_torsion(&k1_2, &k2_2, e12);
    }
    let m = gluing_basis_compute(&k1_4, &k2_4);
    let tt1 = to_squared_theta(&gluing_couple_point_to_theta(&m, k1_8));
    let tt2 = to_squared_theta(&gluing_couple_point_to_theta(&m, k2_8));
    invalid |= !(tt1.t.is_zero() & tt2.t.is_zero());
    invalid |=
        tt1.x.is_zero() | tt2.x.is_zero() | tt1.y.is_zero() | tt2.z.is_zero() | tt1.z.is_zero();
    let mut codomain = ThetaPoint {
        x: tt1.x.mul(&tt2.x),
        y: tt1.y.mul(&tt2.x),
        z: tt1.x.mul(&tt2.z),
        t: Fp2::ZERO,
    };
    let inv_dual_theta_null = ThetaPoint {
        x: tt1.y.mul(&tt2.z),
        y: codomain.z,
        z: codomain.y,
        t: Fp2::ZERO,
    };
    let a = tt1.z.mul(&inv_dual_theta_null.z);
    let c = tt1.x.mul(&inv_dual_theta_null.x);
    let inv_image_k1_8 = ThetaPoint {
        x: a,
        y: a,
        z: c,
        t: c,
    };
    let a = tt2.y.mul(&inv_dual_theta_null.y);
    let b = tt2.x.mul(&inv_dual_theta_null.x);
    let inv_image_k2_8 = ThetaPoint {
        x: a,
        y: b,
        z: a,
        t: b,
    };
    if !dual_codomain_bool {
        codomain = theta_hadamard(&codomain);
    }
    (
        ThetaGluing {
            inv_image_k1_8,
            inv_image_k2_8,
            m,
            inv_dual_theta_null,
            codomain,
        },
        invalid,
    )
}

fn gluing_eval_point_bary(
    add_comp1: &EcBaryCoordinates,
    add_comp2: &EcBaryCoordinates,
    phi: &ThetaGluing,
    aux_point_inv: &ThetaPoint,
    dual_codomain_bool: bool,
) -> ThetaPoint {
    let mut t1 = ThetaPoint::ZERO;
    let mut t2 = ThetaPoint::ZERO;
    t1.x = add_comp1.u.mul(&add_comp2.u);
    t2.t = add_comp1.v.mul(&add_comp2.v);
    t1.x = t1.x.add(&t2.t);
    t1.y = add_comp1.u.mul(&add_comp2.w);
    t1.z = add_comp1.w.mul(&add_comp2.u);
    t1.t = add_comp1.w.mul(&add_comp2.w);
    t2.x = add_comp1.u.add(&add_comp1.v);
    t2.y = add_comp2.u.add(&add_comp2.v);
    t2.x = t2.x.mul(&t2.y);
    t2.x = t2.x.sub(&t1.x);
    t2.y = add_comp1.v.mul(&add_comp2.w);
    t2.z = add_comp1.w.mul(&add_comp2.v);
    t2.t = Fp2::ZERO;

    let t1 = pointwise_square(&gluing_apply_change_coord(&phi.m, &t1, true));
    let t2 = pointwise_square(&gluing_apply_change_coord(&phi.m, &t2, false));
    let t1 = ThetaPoint {
        x: t1.x.sub(&t2.x),
        y: t1.y.sub(&t2.y),
        z: t1.z.sub(&t2.z),
        t: t1.t.sub(&t2.t),
    };
    let t1 = theta_hadamard(&t1);
    let image = pointwise_product(&t1, aux_point_inv);
    if !dual_codomain_bool {
        theta_hadamard(&image)
    } else {
        image
    }
}

/// The image of `p`, and an all-ones mask if `p` is not in the special
/// position the evaluation needs (verdict left to the caller).
fn gluing_eval_point_special_case(
    p: &ThetaCouplePoint,
    phi: &ThetaGluing,
    dual_codomain_bool: bool,
) -> (ThetaPoint, u32) {
    let t = to_squared_theta(&gluing_couple_point_to_theta(&phi.m, p));
    let invalid = !t.t.is_zero();
    let image = ThetaPoint {
        x: t.x.mul(&phi.inv_dual_theta_null.x),
        y: t.y.mul(&phi.inv_dual_theta_null.y),
        z: t.z.mul(&phi.inv_dual_theta_null.z),
        t: Fp2::ZERO,
    };
    let image = if !dual_codomain_bool {
        theta_hadamard(&image)
    } else {
        image
    };
    (image, invalid)
}

const SPACE_MAX: usize = 16;

/// Reference `gluing_start_chain`; returns the new `current` index and an
/// all-ones mask on failure (verdict left to the caller).
#[allow(clippy::too_many_arguments)]
fn gluing_start_chain(
    theta_q1: &mut [ThetaPoint; SPACE_MAX],
    theta_q2: &mut [ThetaPoint; SPACE_MAX],
    pts: &mut [ThetaPoint],
    todo: &mut [u16; SPACE_MAX],
    space: usize,
    e12: &ThetaCoupleCurve,
    p12: &[ThetaCouplePoint],
    ker: &ThetaKernelCouplePoints,
    mode: i8,
) -> (ThetaGluing, isize, u32) {
    let mut current = 0usize;
    let mut t11 = [ThetaCouplePoint::ZERO; SPACE_MAX];
    let mut t12 = [ThetaCouplePoint::ZERO; SPACE_MAX];
    let mut t21 = [ThetaCouplePoint::ZERO; SPACE_MAX];
    let mut t22 = [ThetaCouplePoint::ZERO; SPACE_MAX];
    {
        let mut ker_pts = [ker.t1.p1, ker.t1.p2, ker.t2.p1, ker.t2.p2];
        batch_ec_normalise_points(&mut ker_pts);
        t11[0] = ThetaCouplePoint {
            p1: ker_pts[0],
            p2: EcPoint::INF,
        };
        t12[0] = ThetaCouplePoint {
            p1: ker_pts[1],
            p2: EcPoint::INF,
        };
        t21[0] = ThetaCouplePoint {
            p1: ker_pts[2],
            p2: EcPoint::INF,
        };
        t22[0] = ThetaCouplePoint {
            p1: ker_pts[3],
            p2: EcPoint::INF,
        };
    }
    while todo[current] != 1 {
        current += 1;
        debug_assert!(current < space);
        let num_dbls = if todo[current - 1] >= 16 {
            todo[current - 1] / 2
        } else {
            todo[current - 1] - 1
        };
        let nd = num_dbls as usize;
        t11[current] =
            gluing_double_kernel_couple_points(&t11[current - 1], &t11[0].p1, nd, &e12.e1);
        t12[current] =
            gluing_double_kernel_couple_points(&t12[current - 1], &t12[0].p1, nd, &e12.e2);
        t21[current] =
            gluing_double_kernel_couple_points(&t21[current - 1], &t21[0].p1, nd, &e12.e1);
        t22[current] =
            gluing_double_kernel_couple_points(&t22[current - 1], &t22[0].p1, nd, &e12.e2);
        todo[current] = todo[current - 1] - num_dbls;
    }
    let k1_8 = ThetaCouplePoint {
        p1: t11[current].p1,
        p2: t12[current].p1,
    };
    let k2_8 = ThetaCouplePoint {
        p1: t21[current].p1,
        p2: t22[current].p1,
    };
    let (first_step, mut invalid) = gluing_compute(e12, &k1_8, &k2_8, false, mode == -1);
    for j in 0..pts.len() {
        let (pt, bad) = gluing_eval_point_special_case(&p12[j], &first_step, false);
        pts[j] = pt;
        invalid |= bad;
    }
    let ac1 = ec_points_to_bary_coordinates(&k1_8.p1, &t11[0].p1, &t11[current].p2);
    let ac2 = ec_points_to_bary_coordinates(&k1_8.p2, &t12[0].p1, &t12[current].p2);
    theta_q1[0] = gluing_eval_point_bary(&ac1, &ac2, &first_step, &first_step.inv_image_k1_8, true);
    let ac1 = ec_points_to_bary_coordinates(&k2_8.p1, &t21[0].p1, &t21[current].p2);
    let ac2 = ec_points_to_bary_coordinates(&k2_8.p2, &t22[0].p1, &t22[current].p2);
    theta_q2[0] = gluing_eval_point_bary(&ac1, &ac2, &first_step, &first_step.inv_image_k2_8, true);
    todo[0] -= 1;
    let inv_phi_k1 = theta_invert_point(&theta_q1[0]);
    let inv_phi_k2 = theta_invert_point(&theta_q2[0]);
    theta_q1[0] = theta_hadamard(&theta_q1[0]);
    theta_q2[0] = theta_hadamard(&theta_q2[0]);
    for j in 1..current {
        let ac1 = ec_points_to_bary_coordinates(&t11[j].p1, &t11[0].p1, &t11[j].p2);
        let ac2 = ec_points_to_bary_coordinates(&t12[j].p1, &t12[0].p1, &t12[j].p2);
        theta_q1[j] = gluing_eval_point_bary(&ac1, &ac2, &first_step, &inv_phi_k1, false);
        let ac1 = ec_points_to_bary_coordinates(&t21[j].p1, &t21[0].p1, &t21[j].p2);
        let ac2 = ec_points_to_bary_coordinates(&t22[j].p1, &t22[0].p1, &t22[j].p2);
        theta_q2[j] = gluing_eval_point_bary(&ac1, &ac2, &first_step, &inv_phi_k2, false);
        todo[j] -= 1;
    }
    (first_step, current as isize - 1, invalid)
}

// ---- theta_isogenies.c

fn theta_isogeny_compute(
    t1_8: &ThetaPoint,
    t2_8: &ThetaPoint,
    dual_domain_bool: bool,
    verify: bool,
) -> Option<ThetaStructure> {
    let (tt1, tt2) = if dual_domain_bool {
        (
            to_squared_theta(&theta_hadamard(t1_8)),
            to_squared_theta(&theta_hadamard(t2_8)),
        )
    } else {
        (to_squared_theta(t1_8), to_squared_theta(t2_8))
    };
    if verify
        && (tt2.x.is_zero()
            | tt2.y.is_zero()
            | tt2.z.is_zero()
            | tt2.t.is_zero()
            | tt1.x.is_zero()
            | tt1.y.is_zero())
            != 0
    {
        return None;
    }
    let t1 = tt1.y.mul(&tt2.t);
    let t2 = tt1.x.mul(&tt2.z);
    let inv_dual_null_point = ThetaPoint {
        x: t1.mul(&tt2.z),
        z: t1.mul(&tt2.x),
        y: t2.mul(&tt2.t),
        t: t2.mul(&tt2.y),
    };
    let dbl_data = ThetaPoint {
        x: tt2.x,
        y: tt1.x,
        z: tt1.y,
        t: tt2.y,
    };
    if verify {
        let t1 = tt1.z.mul(&inv_dual_null_point.z);
        let t2 = tt1.t.mul(&inv_dual_null_point.t);
        if t1.is_equal(&t2) == 0 {
            return None;
        }
    }
    Some(ThetaStructure {
        inv_dual_null_point,
        dbl_data,
        inv_sqr_null_point: ThetaPoint::ZERO,
        precomputation: false,
    })
}

fn theta_isogeny_eval(phi: &ThetaStructure, p: &ThetaPoint, dual_domain_bool: bool) -> ThetaPoint {
    let out = if dual_domain_bool {
        to_squared_theta(&theta_hadamard(p))
    } else {
        to_squared_theta(p)
    };
    pointwise_product(&out, &phi.inv_dual_null_point)
}

fn theta_chain_compute_impl(
    n: u16,
    e12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    p12: &mut [ThetaCouplePoint],
    mode: i8,
) -> Option<ThetaCoupleCurve> {
    ec_curve_normalize_a24(&mut e12.e1);
    ec_curve_normalize_a24(&mut e12.e2);
    let num_p = p12.len();
    let mut pts = [ThetaPoint::ZERO; 4];
    debug_assert!(num_p <= 4);
    let mut space = 1usize;
    let mut i = 1u16;
    while i < n {
        space += 1;
        i *= 2;
    }
    let mut todo = [0u16; SPACE_MAX];
    todo[0] = n;
    let mut theta_q1 = [ThetaPoint::ZERO; SPACE_MAX];
    let mut theta_q2 = [ThetaPoint::ZERO; SPACE_MAX];
    let (first_step, cur, mut invalid) = gluing_start_chain(
        &mut theta_q1,
        &mut theta_q2,
        &mut pts[..num_p],
        &mut todo,
        space,
        e12,
        p12,
        ker,
        mode,
    );
    let mut current = cur;

    let mut step = ThetaStructure {
        inv_dual_null_point: theta_invert_point(&first_step.codomain),
        dbl_data: ThetaPoint::ZERO,
        inv_sqr_null_point: theta_invert_point(&to_squared_theta(&first_step.codomain)),
        precomputation: true,
    };
    let mut i: u16 = 1;
    while current >= 0 && todo[current as usize] != 0 {
        let is_not_step2 = i != 1;
        while todo[current as usize] != 1 {
            current += 1;
            let c = current as usize;
            let num_dbls = todo[c - 1] / 2;
            theta_q1[c] = theta_dbl_iter(&mut step, &theta_q1[c - 1], num_dbls);
            theta_q2[c] = theta_dbl_iter(&mut step, &theta_q2[c - 1], num_dbls);
            todo[c] = todo[c - 1] - num_dbls;
        }
        let c = current as usize;
        let verify = if i == n - 1 { false } else { mode == -1 };
        step = theta_isogeny_compute(&theta_q1[c], &theta_q2[c], is_not_step2, verify)?;
        for j in 0..num_p {
            pts[j] = theta_isogeny_eval(&step, &pts[j], is_not_step2);
        }
        for j in 0..c {
            theta_q1[j] = theta_isogeny_eval(&step, &theta_q1[j], is_not_step2);
            theta_q2[j] = theta_isogeny_eval(&step, &theta_q2[j], is_not_step2);
            todo[j] -= 1;
        }
        current -= 1;
        i += 1;
    }
    let dual_null_pt = theta_extract_dual_null_point(&step);
    let (codomain, bad) =
        splitting_to_elliptic_product(p12, &dual_null_pt, &mut pts[..num_p], mode as i32);
    invalid |= bad;
    // Declassified verdict, the chain's only one outside verification
    // (`verify` above is set only in mode -1, which handles public data).
    // The degenerate cases of the gluing and splitting steps (a zero theta
    // coordinate, a point not of product form, an invalid theta null point)
    // do not occur for the kernel of a (2^n, 2^n)-isogeny between products
    // of elliptic curves, which is what key generation and signing build.
    // Every step above runs in full whatever the outcome; a failure aborts
    // the operation (key generation retries with a fresh ideal).
    if crate::ct::declassify_value(invalid) != 0 {
        return None;
    }
    Some(codomain)
}

/// Computes the `(2^n, 2^n)` chain, pushing `p12` through it in place.
pub(crate) fn theta_chain_compute_and_eval(
    n: u16,
    e12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    p12: &mut [ThetaCouplePoint],
) -> Option<ThetaCoupleCurve> {
    theta_chain_compute_impl(n, e12, ker, p12, 0)
}

pub(crate) fn theta_chain_compute_and_eval_e1(
    n: u16,
    e12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    p12: &mut [ThetaCouplePoint],
) -> Option<ThetaCoupleCurve> {
    theta_chain_compute_impl(n, e12, ker, p12, 1)
}

pub(crate) fn theta_chain_compute_and_eval_e2(
    n: u16,
    e12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    p12: &mut [ThetaCouplePoint],
) -> Option<ThetaCoupleCurve> {
    theta_chain_compute_impl(n, e12, ker, p12, 2)
}

/// Verification variant with extra sanity checks.
pub(crate) fn theta_chain_compute_and_eval_verify(
    n: u16,
    e12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    p12: &mut [ThetaCouplePoint],
) -> Option<ThetaCoupleCurve> {
    theta_chain_compute_impl(n, e12, ker, p12, -1)
}

// ---- splitting.c

fn splitting_change_coord_to_product_theta_struct(p: &ThetaPoint) -> ThetaPoint {
    ThetaPoint {
        x: p.x.add(&p.z),
        y: p.y.add(&p.t),
        z: p.y.sub(&p.t),
        t: p.x.sub(&p.z),
    }
}

/// The couple point, and an all-ones mask if `p` is not of product form.
fn splitting_tensor_product_to_couple_point(p: &ThetaPoint) -> (ThetaCouplePoint, u32) {
    (
        ThetaCouplePoint {
            p2: EcPoint { x: p.x, z: p.y },
            p1: EcPoint { x: p.x, z: p.z },
        },
        !theta_is_product_theta_point(p),
    )
}

fn splitting_check_valid_theta_null_point(th: &EcPoint) -> bool {
    let xx = th.x.sqr().sqr();
    let zz = th.z.sqr().sqr();
    th.x.is_zero() == 0 && th.z.is_zero() == 0 && xx.is_equal(&zz) == 0
}

/// The product of elliptic curves, and an all-ones mask on a degenerate
/// input (verdict left to the caller, see [`theta_chain_compute_impl`]).
/// `index` is public.
fn splitting_to_elliptic_product(
    p12: &mut [ThetaCouplePoint],
    dual_null_point: &ThetaPoint,
    pts: &mut [ThetaPoint],
    index: i32,
) -> (ThetaCoupleCurve, u32) {
    let d = splitting_change_coord_to_product_theta_struct(dual_null_point);
    let mut invalid = d.x.is_zero() | d.y.is_zero() | d.z.is_zero() | d.t.is_zero();
    let (th1th2, bad) = splitting_tensor_product_to_couple_point(&d);
    invalid |= bad;
    for j in 0..pts.len() {
        pts[j] = splitting_change_coord_to_product_theta_struct(&pts[j]);
        let (pt, bad) = splitting_tensor_product_to_couple_point(&pts[j]);
        p12[j] = pt;
        invalid |= bad;
    }
    if index == -1 && !splitting_check_valid_theta_null_point(&th1th2.p2) {
        // Verification only (public data).
        invalid = u32::MAX;
    }
    let mut e12 = ThetaCoupleCurve {
        e1: EcCurve::INIT,
        e2: EcCurve::INIT,
    };
    if index == 0 || index == 1 || index == -1 {
        let (e, m, bad) = ec_theta_to_montgomery_ct(&th1th2.p1);
        invalid |= bad;
        e12.e1 = e;
        for item in p12.iter_mut().take(pts.len()) {
            ec_apply_isomorphism(&mut item.p1, &m);
        }
    }
    if index == 0 || index == 2 {
        let (e, m, bad) = ec_theta_to_montgomery_ct(&th1th2.p2);
        invalid |= bad;
        e12.e2 = e;
        for item in p12.iter_mut().take(pts.len()) {
            ec_apply_isomorphism(&mut item.p2, &m);
        }
    }
    (e12, invalid)
}
