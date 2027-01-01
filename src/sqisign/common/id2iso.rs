//! Ideal ↔ isogeny translation (reference `id2iso/ref/lvlx/{id2iso,dim2id2iso}.c`).

#![allow(dead_code)]

use super::biext::pairing_dlog_2_tate;
use super::consts::{
    ACTION_GEN2, ACTION_GEN3, ACTION_GEN4, ACTION_I, ACTION_J, BASIS_EVEN, CURVE_E0_A,
    CURVE_E0_A24, CURVE_E0_A24_NORMALIZED, CURVE_E0_C, MAXORD_O0, TWO_TO_CHALLENGE_BITS,
};
use super::ec::{EcBasis, EcCurve, EcPoint, ec_biscalar_mul};
use super::hd::{
    ThetaCoupleCurve, ThetaCouplePoint, theta_chain_compute_and_eval_e2, theta_copy_bases_to_kernel,
};
use super::ibz::Ibz;
use super::ideal::quat_ideal_create_o0_pow_two;
use super::params::{
    CHALLENGE_BITS, NWORDS_ORDER, QUAT_QLAPOTY_USED_POWER_OF_TWO, TORSION_EVEN_POWER,
};
use super::qlapoty::quat_qlapoty;
use super::quat::*;
use crate::sqisign::prng::PrngDomain;

pub(crate) const CURVE_E0: EcCurve = EcCurve {
    a: CURVE_E0_A,
    c: CURVE_E0_C,
    a24: CURVE_E0_A24,
    is_a24_computed_and_normalized: CURVE_E0_A24_NORMALIZED,
};

fn digit_array(x: &Ibz) -> [u64; NWORDS_ORDER] {
    let mut d = [0u64; NWORDS_ORDER];
    x.to_digit_array(&mut d);
    d
}

/// Applies `mat` (reduced mod `2^f` in place) to a basis of `E[2^f]`.
/// `false` if `bas` is not such a basis (see [`ec_biscalar_mul`]); it is then
/// left partly updated and the caller must abort.
#[must_use]
pub(crate) fn id2iso_matrix_application_even_basis(
    bas: &mut EcBasis,
    e: &EcCurve,
    mat: &mut IbzMat2x2,
    f: usize,
    last_point: bool,
) -> bool {
    let pow_two = Ibz::ONE.mul_2exp(f as u32);
    let tmp_bas = *bas;
    for i in 0..2 {
        for j in 0..2 {
            mat.m[i][j] = Ibz::modulo(&mat.m[i][j], &pow_two);
        }
    }
    let s0 = digit_array(&mat.m[0][0]);
    let s1 = digit_array(&mat.m[1][0]);
    match ec_biscalar_mul(&s0, &s1, f, &tmp_bas, e) {
        Some(p) => bas.p = p,
        None => return false,
    }
    let s0 = digit_array(&mat.m[0][1]);
    let s1 = digit_array(&mat.m[1][1]);
    match ec_biscalar_mul(&s0, &s1, f, &tmp_bas, e) {
        Some(q) => bas.q = q,
        None => return false,
    }
    if last_point {
        let t = Ibz::modulo(&mat.m[0][0].sub(&mat.m[0][1]), &pow_two);
        let s0 = digit_array(&t);
        let t = Ibz::modulo(&mat.m[1][0].sub(&mat.m[1][1]), &pow_two);
        let s1 = digit_array(&t);
        match ec_biscalar_mul(&s0, &s1, f, &tmp_bas, e) {
            Some(pmq) => bas.pmq = pmq,
            None => return false,
        }
    }
    true
}

/// Applies an endomorphism of `E0` (given as a quaternion) to a basis of
/// `E0[2^f]`. `false` as for [`id2iso_matrix_application_even_basis`].
#[must_use]
pub(crate) fn id2iso_endomorphism_application_even_basis(
    bas: &mut EcBasis,
    e: &EcCurve,
    theta: &QuatAlgElem,
    f: usize,
    last_point: bool,
) -> bool {
    let two_e = Ibz::ONE.mul_2exp(f as u32);
    let (mut coeffs, content) = quat_alg_make_primitive(theta, &MAXORD_O0);
    for i in 0..4 {
        coeffs.v[i] = Ibz::modulo(&coeffs.v[i], &two_e);
    }
    let content = Ibz::modulo(&content, &two_e);
    let mut mat = IbzMat2x2 {
        m: [[Ibz::set(0, 0); 2]; 2],
    };
    for i in 0..2 {
        mat.m[i][i] = mat.m[i][i].add(&coeffs.v[0]);
        for j in 0..2 {
            let tmp = ACTION_GEN2.m[i][j].mul(&coeffs.v[1]);
            mat.m[i][j] = Ibz::modulo(&mat.m[i][j].add(&tmp), &two_e);
            let tmp = ACTION_GEN3.m[i][j].mul(&coeffs.v[2]);
            mat.m[i][j] = Ibz::modulo(&mat.m[i][j].add(&tmp), &two_e);
            let tmp = ACTION_GEN4.m[i][j].mul(&coeffs.v[3]);
            mat.m[i][j] = Ibz::modulo(&mat.m[i][j].add(&tmp), &two_e);
            mat.m[i][j] = Ibz::modulo(&mat.m[i][j].mul(&content), &two_e);
        }
    }
    id2iso_matrix_application_even_basis(bas, e, &mut mat, f, last_point)
}

/// The ideal of the `2^f`-isogeny from `E0` with kernel
/// `vec2[0]·B0[0] + vec2[1]·B0[1]`; returns `(ideal, split)`, or `None` if
/// that point does not have order `2^f`.
pub(crate) fn id2iso_kernel_dlogs_to_ideal_even(
    vec2: &IbzVec2,
    f: usize,
) -> Option<(QuatIdeal, QuatAlgElem)> {
    let mut two_pow = if f == CHALLENGE_BITS {
        TWO_TO_CHALLENGE_BITS
    } else {
        Ibz::ONE.mul_2exp(f as u32)
    };
    let mut vec;
    {
        let mut mat = IbzMat2x2::new();
        mat.m[0][0] = vec2.v[0];
        mat.m[1][0] = vec2.v[1];
        vec = ibz_mat_2x2_eval(&ACTION_J, vec2);
        mat.m[0][1] = vec.v[0];
        mat.m[1][1] = vec.v[1];
        vec = ibz_mat_2x2_eval(&ACTION_GEN4, vec2);
        mat.m[0][1] = mat.m[0][1].add(&vec.v[0]);
        mat.m[1][1] = mat.m[1][1].add(&vec.v[1]);
        mat.m[0][1] = Ibz::modulo(&mat.m[0][1], &two_pow);
        mat.m[1][1] = Ibz::modulo(&mat.m[1][1], &two_pow);
        let (inv, exists) = ibz_mat_2x2_inv_mod(&mat, &two_pow);
        // Declassified: always true. The columns are `vec2` and its image
        // by `j + (1 + ij)/2`, whose trace 1 and odd norm leave it without
        // an eigenvector modulo 2, so they are independent for every point
        // of order `2^f`. `vec2` is one: the image of `(1, c)` by the key's
        // matrix, which the import checks to be invertible.
        if !crate::ct::declassify_value(exists) {
            return None;
        }
        vec = ibz_mat_2x2_eval(&ACTION_I, vec2);
        vec = ibz_mat_2x2_eval(&inv, &vec);
        vec.v[0] = Ibz::modulo(&vec.v[0], &two_pow);
        vec.v[1] = Ibz::modulo(&vec.v[1], &two_pow);
    }
    let mut gn = QuatAlgElem::new();
    gn.denom = Ibz::set(2, 3);
    gn.coord.v[0] = vec.v[0].add(&vec.v[0]);
    gn.coord.v[1] = Ibz::set(-2, 3);
    gn.coord.v[2] = vec.v[1].add(&vec.v[1]);
    gn.coord.v[3] = vec.v[1];
    gn.coord.v[0] = gn.coord.v[0].add(&vec.v[1]);
    for i in 0..4 {
        gn.coord.v[i].set_bound(f as i32 + 10);
    }
    let mut split_test = QuatAlgElem::set(1, 1, 1, 0, 0);
    split_test = quat_alg_mul(&gn, &split_test);
    let (_content, n) = quat_alg_make_primitive(&split_test, &MAXORD_O0);
    // The case split on the parity of the (secret) content is a masked
    // select of both outcomes; each value carries the larger of the two
    // bounds (the same values), and the ideal's norm `2^(f−1)` or `2^f` is
    // a secret value under a public bound.
    let even = !n.odd_mask();
    let one = Ibz::ONE.with_bound(n.get_bound());
    let d = Ibz::ct_select(n.zero_mask(), &one, &n);
    split_test.coord = ibz_vec_4_scalar_div(&d, &split_test.coord).0;
    gn = quat_alg_elem_select(even, &split_test, &gn);
    let split = quat_alg_elem_select(
        even,
        &QuatAlgElem::set(1, 1, -1, 0, 0),
        &QuatAlgElem::set(1, 1, 0, 0, 0),
    );
    two_pow = Ibz::ct_select(even, &Ibz::ONE.mul_2exp(f as u32 - 1), &two_pow);
    Some((quat_ideal_create_o0_pow_two(&gn, &two_pow)?, split))
}

fn change_of_basis_matrix_tate_impl(
    b1: &EcBasis,
    b2: &EcBasis,
    e: &mut EcCurve,
    f: usize,
    invert: bool,
) -> Option<IbzMat2x2> {
    let (x1, x2, x3, x4) = if invert {
        pairing_dlog_2_tate(b1, b2, e, f as i32)?
    } else {
        pairing_dlog_2_tate(b2, b1, e, f as i32)?
    };
    let mut mat = IbzMat2x2 {
        m: [
            [
                Ibz::copy_digits(&x1, NWORDS_ORDER),
                Ibz::copy_digits(&x3, NWORDS_ORDER),
            ],
            [
                Ibz::copy_digits(&x2, NWORDS_ORDER),
                Ibz::copy_digits(&x4, NWORDS_ORDER),
            ],
        ],
    };
    if invert {
        let [[mut a, mut c], [mut b, mut d]] = mat.m;
        // Declassified: the determinant of a change of basis is odd, so this
        // fails only on a malformed basis, and the caller aborts.
        let exists = Ibz::invmat(&mut a, &mut b, &mut c, &mut d, f as i32);
        if !crate::ct::declassify_value(exists) {
            return None;
        }
        mat.m = [[a, c], [b, d]];
    }
    Some(mat)
}

/// `mat` with `(mat·v)·B2 = v·B1` (`B2` full `2^TORSION_EVEN_POWER` torsion);
/// `None` if `B1` and `B2` are not such bases.
pub(crate) fn id2iso_change_of_basis_matrix_tate(
    b1: &EcBasis,
    b2: &EcBasis,
    e: &mut EcCurve,
    f: usize,
) -> Option<IbzMat2x2> {
    change_of_basis_matrix_tate_impl(b1, b2, e, f, false)
}

/// Inverse variant (`B1` full torsion).
pub(crate) fn id2iso_change_of_basis_matrix_tate_invert(
    b1: &EcBasis,
    b2: &EcBasis,
    e: &mut EcCurve,
    f: usize,
) -> Option<IbzMat2x2> {
    change_of_basis_matrix_tate_impl(b1, b2, e, f, true)
}

/// `dim2id2iso_ideal_to_isogeny_qlapoty`: returns
/// `(beta1, d1, codomain, basis)` — the codomain of the isogeny of
/// `ideal` and the image of the `E0[2^TORSION_EVEN_POWER]` basis.
pub(crate) fn dim2id2iso_ideal_to_isogeny_qlapoty(
    prng_default: &mut PrngDomain,
    ideal: &QuatIdeal,
) -> Option<(QuatAlgElem, Ibz, EcCurve, EcBasis)> {
    let (beta1, d1, theta) = quat_qlapoty(prng_default, ideal)?;
    // Only a degenerate input ideal (a corrupted secret key) yields these;
    // applying such an endomorphism would divide by zero. Declassified
    // verdict (never true for a well-formed key; the operation aborts).
    if crate::ct::declassify_value(beta1.denom.zero_mask() | theta.denom.zero_mask()) != 0 {
        return None;
    }

    let two_e = Ibz::ONE.mul_2exp(TORSION_EVEN_POWER as u32);
    let (d1_inv, exists) = Ibz::invmod(&d1, &two_e);
    // Declassified: always true. The two degrees of a solution of Qlapoty's
    // norm equation are odd; a failure aborts.
    if !crate::ct::declassify_value(exists) {
        return None;
    }
    let apply = quat_alg_elem_scalar_mul(&d1_inv, &theta);
    let mut basis_temp = BASIS_EVEN;
    if !id2iso_endomorphism_application_even_basis(
        &mut basis_temp,
        &CURVE_E0,
        &apply,
        TORSION_EVEN_POWER,
        false,
    ) {
        return None;
    }
    let ker = theta_copy_bases_to_kernel(&basis_temp, &BASIS_EVEN);
    let mut e0e0 = ThetaCoupleCurve {
        e1: CURVE_E0,
        e2: CURVE_E0,
    };
    let mut basis_temp = BASIS_EVEN;
    let apply = quat_alg_elem_scalar_mul(&d1_inv, &beta1);
    if !id2iso_endomorphism_application_even_basis(
        &mut basis_temp,
        &CURVE_E0,
        &apply,
        TORSION_EVEN_POWER,
        true,
    ) {
        return None;
    }
    let mut push = [
        ThetaCouplePoint {
            p1: basis_temp.p,
            p2: EcPoint::INF,
        },
        ThetaCouplePoint {
            p1: basis_temp.q,
            p2: EcPoint::INF,
        },
        ThetaCouplePoint {
            p1: basis_temp.pmq,
            p2: EcPoint::INF,
        },
    ];
    let codomain = theta_chain_compute_and_eval_e2(
        QUAT_QLAPOTY_USED_POWER_OF_TWO as u16,
        &mut e0e0,
        &ker,
        &mut push,
    )?;
    let basis = EcBasis {
        p: push[0].p2,
        q: push[1].p2,
        pmq: push[2].p2,
    };
    Some((beta1, d1, codomain.e2, basis))
}

/// `dim2id2iso_arbitrary_isogeny_evaluation`: returns `(basis, codomain)`.
pub(crate) fn dim2id2iso_arbitrary_isogeny_evaluation(
    prng_default: &mut PrngDomain,
    ideal: &QuatIdeal,
) -> Option<(EcBasis, EcCurve)> {
    dim2id2iso_ideal_to_isogeny_qlapoty(prng_default, ideal).map(|(_, _, c, b)| (b, c))
}

/// Malformed bases and points are reported, not skipped over.
#[test]
fn malformed_bases_are_errors() {
    let f = TORSION_EVEN_POWER;
    let mut e0 = CURVE_E0;
    let apply = |bas: &mut EcBasis, [a, b, c, d]: [i64; 4]| {
        let mut mat = IbzMat2x2 {
            m: [
                [Ibz::set(a, 4), Ibz::set(b, 4)],
                [Ibz::set(c, 4), Ibz::set(d, 4)],
            ],
        };
        id2iso_matrix_application_even_basis(bas, &CURVE_E0, &mut mat, f, true)
    };
    let one = QuatAlgElem::set(1, 1, 0, 0, 0);

    let mut good = BASIS_EVEN;
    assert!(apply(&mut good, [3, 1, 2, 5]));
    assert!(id2iso_change_of_basis_matrix_tate(&good, &BASIS_EVEN, &mut e0, f).is_some());
    assert!(id2iso_change_of_basis_matrix_tate_invert(&BASIS_EVEN, &good, &mut e0, f).is_some());
    for i in 0..3 {
        let mut bad = BASIS_EVEN;
        *[&mut bad.p, &mut bad.q, &mut bad.pmq][i] = EcPoint::INF;
        let mut b = bad;
        assert!(!apply(&mut b, [3, 1, 2, 5]), "point {i}");
        assert!(
            !id2iso_endomorphism_application_even_basis(&mut bad, &CURVE_E0, &one, f, false),
            "point {i}"
        );
    }

    // `(2P, Q)` does not generate `E0[2^f]`: there is no matrix from it to a
    // basis, and the one from the basis to it has no inverse.
    let mut index_two = BASIS_EVEN;
    assert!(apply(&mut index_two, [2, 0, 0, 1]));
    assert!(id2iso_change_of_basis_matrix_tate(&BASIS_EVEN, &index_two, &mut e0, f).is_none());
    assert!(
        id2iso_change_of_basis_matrix_tate_invert(&BASIS_EVEN, &index_two, &mut e0, f).is_none()
    );

    // A kernel generator of order below `2^f`.
    let low_order = IbzVec2 {
        v: [Ibz::set(2, 4), Ibz::set(4, 4)],
    };
    assert!(id2iso_kernel_dlogs_to_ideal_even(&low_order, CHALLENGE_BITS).is_none());
}
