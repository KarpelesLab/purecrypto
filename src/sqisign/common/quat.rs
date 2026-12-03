//! Quaternion-algebra arithmetic over `B_{p,∞}` (reference
//! `quaternion/ref/lvlx/{finit,algebra,dim2,dim4,lattice,integers,stdorder}.c`).
//!
//! All routines are variable time, like the reference's quaternion layer.

#![allow(dead_code)]

use super::consts::{MAXORD_O0, QUATALG_PINFTY_P};
use super::ibz::Ibz;
use super::lll::quat_lll_dim2_sumofsquares;
use super::params::QUAT_PRIMALITY_NUM_ITER;
use crate::sqisign::prng::PrngDomain;

#[derive(Clone, Copy, Debug)]
pub(crate) struct IbzVec2 {
    pub(crate) v: [Ibz; 2],
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct IbzVec4 {
    pub(crate) v: [Ibz; 4],
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct IbzMat2x2 {
    pub(crate) m: [[Ibz; 2]; 2],
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct IbzMat4x4 {
    pub(crate) m: [[Ibz; 4]; 4],
}

/// A lattice: the columns of `basis / denom`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuatLattice {
    pub(crate) denom: Ibz,
    pub(crate) basis: IbzMat4x4,
}

/// `(denom, coord)`: `(c0 + c1·i + c2·j + c3·ij) / denom`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuatAlgElem {
    pub(crate) denom: Ibz,
    pub(crate) coord: IbzVec4,
}

/// A left `O0`-ideal in "inert HNF" form `(x, y, norm)`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuatIdeal {
    pub(crate) x: Ibz,
    pub(crate) y: Ibz,
    pub(crate) norm: Ibz,
}

// ---------------------------------------------------------------------------
// finit.c
// ---------------------------------------------------------------------------

impl IbzVec2 {
    pub(crate) fn new() -> IbzVec2 {
        IbzVec2 {
            v: [Ibz::new(), Ibz::new()],
        }
    }
}

impl IbzVec4 {
    pub(crate) fn new() -> IbzVec4 {
        IbzVec4 { v: [Ibz::new(); 4] }
    }
}

impl IbzMat2x2 {
    pub(crate) fn new() -> IbzMat2x2 {
        IbzMat2x2 {
            m: [[Ibz::new(); 2]; 2],
        }
    }
}

impl IbzMat4x4 {
    pub(crate) fn new() -> IbzMat4x4 {
        IbzMat4x4 {
            m: [[Ibz::new(); 4]; 4],
        }
    }
}

impl QuatLattice {
    pub(crate) fn new() -> QuatLattice {
        QuatLattice {
            denom: Ibz::set(1, 2),
            basis: IbzMat4x4::new(),
        }
    }
}

impl QuatAlgElem {
    pub(crate) fn new() -> QuatAlgElem {
        QuatAlgElem {
            denom: Ibz::set(1, 2),
            coord: IbzVec4::new(),
        }
    }

    /// `quat_alg_elem_set`.
    pub(crate) fn set(denom: i32, c0: i32, c1: i32, c2: i32, c3: i32) -> QuatAlgElem {
        QuatAlgElem {
            coord: IbzVec4 {
                v: [
                    Ibz::set(c0 as i64, 32),
                    Ibz::set(c1 as i64, 32),
                    Ibz::set(c2 as i64, 32),
                    Ibz::set(c3 as i64, 32),
                ],
            },
            denom: Ibz::set(denom as i64, 32),
        }
    }
}

impl QuatIdeal {
    pub(crate) fn new() -> QuatIdeal {
        QuatIdeal {
            x: Ibz::new(),
            y: Ibz::new(),
            norm: Ibz::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// algebra.c
// ---------------------------------------------------------------------------

pub(crate) fn quat_alg_coord_mul(a: &IbzVec4, b: &IbzVec4) -> IbzVec4 {
    let p = &QUATALG_PINFTY_P;
    let mut sum = IbzVec4 {
        v: [Ibz::set(0, 0); 4],
    };
    sum.v[0] = sum.v[0].sub(&a.v[2].mul(&b.v[2]));
    sum.v[0] = sum.v[0].sub(&a.v[3].mul(&b.v[3]));
    sum.v[0] = sum.v[0].mul(p);
    sum.v[0] = sum.v[0].add(&a.v[0].mul(&b.v[0]));
    sum.v[0] = sum.v[0].sub(&a.v[1].mul(&b.v[1]));

    sum.v[1] = sum.v[1].add(&a.v[2].mul(&b.v[3]));
    sum.v[1] = sum.v[1].sub(&a.v[3].mul(&b.v[2]));
    sum.v[1] = sum.v[1].mul(p);
    sum.v[1] = sum.v[1].add(&a.v[0].mul(&b.v[1]));
    sum.v[1] = sum.v[1].add(&a.v[1].mul(&b.v[0]));

    sum.v[2] = sum.v[2].add(&a.v[0].mul(&b.v[2]));
    sum.v[2] = sum.v[2].add(&a.v[2].mul(&b.v[0]));
    sum.v[2] = sum.v[2].sub(&a.v[1].mul(&b.v[3]));
    sum.v[2] = sum.v[2].add(&a.v[3].mul(&b.v[1]));

    sum.v[3] = sum.v[3].add(&a.v[0].mul(&b.v[3]));
    sum.v[3] = sum.v[3].add(&a.v[3].mul(&b.v[0]));
    sum.v[3] = sum.v[3].sub(&a.v[2].mul(&b.v[1]));
    sum.v[3] = sum.v[3].add(&a.v[1].mul(&b.v[2]));
    sum
}

pub(crate) fn quat_alg_equal_denom(a: &QuatAlgElem, b: &QuatAlgElem) -> (QuatAlgElem, QuatAlgElem) {
    let gcd = Ibz::gcd(&a.denom, &b.denom);
    let mut res_a = QuatAlgElem::new();
    let mut res_b = QuatAlgElem::new();
    res_a.denom = Ibz::div(&a.denom, &gcd).0;
    res_b.denom = Ibz::div(&b.denom, &gcd).0;
    for i in 0..4 {
        res_a.coord.v[i] = a.coord.v[i].mul(&res_b.denom);
        res_b.coord.v[i] = b.coord.v[i].mul(&res_a.denom);
    }
    res_a.denom = res_a.denom.mul(&res_b.denom);
    res_b.denom = res_a.denom.mul(&gcd);
    res_a.denom = res_a.denom.mul(&gcd);
    (res_a, res_b)
}

pub(crate) fn quat_alg_add(a: &QuatAlgElem, b: &QuatAlgElem) -> QuatAlgElem {
    let (ra, rb) = quat_alg_equal_denom(a, b);
    QuatAlgElem {
        denom: ra.denom,
        coord: ibz_vec_4_add(&ra.coord, &rb.coord),
    }
}

pub(crate) fn quat_alg_sub(a: &QuatAlgElem, b: &QuatAlgElem) -> QuatAlgElem {
    let (ra, rb) = quat_alg_equal_denom(a, b);
    QuatAlgElem {
        denom: ra.denom,
        coord: ibz_vec_4_sub(&ra.coord, &rb.coord),
    }
}

pub(crate) fn quat_alg_mul(a: &QuatAlgElem, b: &QuatAlgElem) -> QuatAlgElem {
    QuatAlgElem {
        denom: a.denom.mul(&b.denom),
        coord: quat_alg_coord_mul(&a.coord, &b.coord),
    }
}

/// Reduced norm as a fraction `(num, denom)` in lowest terms.
pub(crate) fn quat_alg_norm(a: &QuatAlgElem) -> (Ibz, Ibz) {
    let p = &QUATALG_PINFTY_P;
    let nd = a.coord.v[2].mul(&a.coord.v[2]);
    let mut norm = a.coord.v[3].mul(&a.coord.v[3]);
    norm = norm.add(&nd);
    norm = norm.mul(p);
    norm = norm.add(&a.coord.v[0].mul(&a.coord.v[0]));
    norm = norm.add(&a.coord.v[1].mul(&a.coord.v[1]));
    let nd = a.denom.mul(&a.denom);
    let g = Ibz::gcd(&norm, &nd);
    let num = Ibz::div(&norm, &g).0;
    let den = Ibz::div(&nd, &g).0;
    (num.abs(), den.abs())
}

pub(crate) fn quat_alg_scalar(numerator: &Ibz, denominator: &Ibz) -> QuatAlgElem {
    QuatAlgElem {
        denom: *denominator,
        coord: IbzVec4 {
            v: [*numerator, Ibz::set(0, 0), Ibz::set(0, 0), Ibz::set(0, 0)],
        },
    }
}

pub(crate) fn quat_alg_conj(x: &QuatAlgElem) -> QuatAlgElem {
    QuatAlgElem {
        denom: x.denom,
        coord: IbzVec4 {
            v: [
                x.coord.v[0],
                x.coord.v[1].neg(),
                x.coord.v[2].neg(),
                x.coord.v[3].neg(),
            ],
        },
    }
}

/// `quat_alg_make_primitive`: coordinates of `x` in `order`, divided by
/// their content; returns `(primitive, content)`.
pub(crate) fn quat_alg_make_primitive(x: &QuatAlgElem, order: &QuatLattice) -> (IbzVec4, Ibz) {
    let (_, mut prim) = quat_lattice_contains(order, x);
    let content = ibz_vec_4_content(&prim);
    if !content.is_zero() {
        for i in 0..4 {
            prim.v[i] = Ibz::div(&prim.v[i], &content).0;
        }
    }
    (prim, content)
}

pub(crate) fn quat_alg_normalize(x: &mut QuatAlgElem) {
    let mut gcd = ibz_vec_4_content(&x.coord);
    gcd = Ibz::gcd(&gcd, &x.denom);
    x.denom = Ibz::div(&x.denom, &gcd).0;
    let (q, _) = ibz_vec_4_scalar_div(&gcd, &x.coord);
    x.coord = q;
    let s = 2 * (0 > Ibz::ZERO.cmp(&x.denom)) as i64 - 1;
    let sign = Ibz::set(s, 2);
    x.coord = ibz_vec_4_scalar_mul(&sign, &x.coord);
    x.denom = sign.mul(&x.denom);
}

pub(crate) fn quat_alg_elem_equal(a: &QuatAlgElem, b: &QuatAlgElem) -> bool {
    quat_alg_elem_is_zero(&quat_alg_sub(a, b))
}

pub(crate) fn quat_alg_elem_is_zero(x: &QuatAlgElem) -> bool {
    ibz_vec_4_is_zero(&x.coord)
}

pub(crate) fn quat_alg_elem_scalar_mul(scalar: &Ibz, elem: &QuatAlgElem) -> QuatAlgElem {
    QuatAlgElem {
        denom: elem.denom,
        coord: IbzVec4 {
            v: [
                elem.coord.v[0].mul(scalar),
                elem.coord.v[1].mul(scalar),
                elem.coord.v[2].mul(scalar),
                elem.coord.v[3].mul(scalar),
            ],
        },
    }
}

// ---------------------------------------------------------------------------
// dim4.c
// ---------------------------------------------------------------------------

pub(crate) fn ibz_mat_4x4_mul(a: &IbzMat4x4, b: &IbzMat4x4) -> IbzMat4x4 {
    let mut mat = IbzMat4x4::new();
    for i in 0..4 {
        for j in 0..4 {
            mat.m[i][j] = Ibz::set(0, 0);
            for k in 0..4 {
                mat.m[i][j] = mat.m[i][j].add(&a.m[i][k].mul(&b.m[k][j]));
            }
        }
    }
    mat
}

pub(crate) fn ibz_vec_4_set(c0: i32, c1: i32, c2: i32, c3: i32) -> IbzVec4 {
    IbzVec4 {
        v: [
            Ibz::set(c0 as i64, 32),
            Ibz::set(c1 as i64, 32),
            Ibz::set(c2 as i64, 32),
            Ibz::set(c3 as i64, 32),
        ],
    }
}

pub(crate) fn ibz_vec_4_content(v: &IbzVec4) -> Ibz {
    let mut c = Ibz::gcd(&v.v[0], &v.v[1]);
    c = Ibz::gcd(&v.v[2], &c);
    Ibz::gcd(&v.v[3], &c)
}

pub(crate) fn ibz_vec_4_add(a: &IbzVec4, b: &IbzVec4) -> IbzVec4 {
    IbzVec4 {
        v: [
            a.v[0].add(&b.v[0]),
            a.v[1].add(&b.v[1]),
            a.v[2].add(&b.v[2]),
            a.v[3].add(&b.v[3]),
        ],
    }
}

pub(crate) fn ibz_vec_4_sub(a: &IbzVec4, b: &IbzVec4) -> IbzVec4 {
    IbzVec4 {
        v: [
            a.v[0].sub(&b.v[0]),
            a.v[1].sub(&b.v[1]),
            a.v[2].sub(&b.v[2]),
            a.v[3].sub(&b.v[3]),
        ],
    }
}

pub(crate) fn ibz_vec_4_is_zero(x: &IbzVec4) -> bool {
    x.v.iter().all(|e| e.is_zero())
}

pub(crate) fn ibz_vec_4_scalar_mul(scalar: &Ibz, vec: &IbzVec4) -> IbzVec4 {
    IbzVec4 {
        v: [
            vec.v[0].mul(scalar),
            vec.v[1].mul(scalar),
            vec.v[2].mul(scalar),
            vec.v[3].mul(scalar),
        ],
    }
}

/// Returns `(quotient, exact)`.
pub(crate) fn ibz_vec_4_scalar_div(scalar: &Ibz, vec: &IbzVec4) -> (IbzVec4, bool) {
    let mut res = true;
    let mut q = *vec;
    for i in 0..4 {
        let (qq, r) = Ibz::div(&vec.v[i], scalar);
        q.v[i] = qq;
        res = res && r.is_zero();
    }
    (q, res)
}

pub(crate) fn ibz_mat_4x4_transpose(mat: &IbzMat4x4) -> IbzMat4x4 {
    let mut work = IbzMat4x4::new();
    for i in 0..4 {
        for j in 0..4 {
            work.m[i][j] = mat.m[j][i];
        }
    }
    work
}

pub(crate) fn ibz_mat_4x4_zero() -> IbzMat4x4 {
    IbzMat4x4 {
        m: [[Ibz::set(0, 0); 4]; 4],
    }
}

pub(crate) fn ibz_mat_4x4_identity() -> IbzMat4x4 {
    let mut id = ibz_mat_4x4_zero();
    for i in 0..4 {
        id.m[i][i] = Ibz::set(1, 2);
    }
    id
}

pub(crate) fn ibz_mat_4x4_equal(a: &IbzMat4x4, b: &IbzMat4x4) -> bool {
    let mut res = 0;
    for i in 0..4 {
        for j in 0..4 {
            res |= a.m[i][j].cmp(&b.m[i][j]);
        }
    }
    res == 0
}

pub(crate) fn ibz_mat_4x4_scalar_mul(scalar: &Ibz, mat: &IbzMat4x4) -> IbzMat4x4 {
    let mut p = *mat;
    for i in 0..4 {
        for j in 0..4 {
            p.m[i][j] = mat.m[i][j].mul(scalar);
        }
    }
    p
}

pub(crate) fn ibz_mat_4x4_gcd(mat: &IbzMat4x4) -> Ibz {
    let mut d = mat.m[0][0];
    for i in 0..4 {
        for j in 0..4 {
            d = Ibz::gcd(&d, &mat.m[i][j]);
        }
    }
    d
}

pub(crate) fn ibz_mat_4x4_scalar_div(scalar: &Ibz, mat: &IbzMat4x4) -> (IbzMat4x4, bool) {
    let mut res = true;
    let mut q = *mat;
    for i in 0..4 {
        for j in 0..4 {
            let (qq, r) = Ibz::div(&mat.m[i][j], scalar);
            q.m[i][j] = qq;
            res = res && r.is_zero();
        }
    }
    (q, res)
}

fn ibz_mat_4x4_inv_make_coeff_pmp(
    a1: &Ibz,
    a2: &Ibz,
    b1: &Ibz,
    b2: &Ibz,
    c1: &Ibz,
    c2: &Ibz,
) -> Ibz {
    let sum = a1.mul(a2).sub(&b1.mul(b2));
    sum.add(&c1.mul(c2))
}

fn ibz_mat_4x4_inv_make_coeff_mpm(
    a1: &Ibz,
    a2: &Ibz,
    b1: &Ibz,
    b2: &Ibz,
    c1: &Ibz,
    c2: &Ibz,
) -> Ibz {
    let sum = b1.mul(b2).sub(&a1.mul(a2));
    sum.sub(&c1.mul(c2))
}

/// Adjugate and determinant: returns `(det ≠ 0, inv·det, det)`.
pub(crate) fn ibz_mat_4x4_inv_with_det_as_denom(mat: &IbzMat4x4) -> (bool, IbzMat4x4, Ibz) {
    let m = &mat.m;
    let mut s = [Ibz::new(); 6];
    let mut c = [Ibz::new(); 6];
    let mut work = IbzMat4x4::new();
    for i in 0..3 {
        s[i] = ibz_mat_2x2_det_from_ibz(&m[0][0], &m[0][i + 1], &m[1][0], &m[1][i + 1]);
        c[i] = ibz_mat_2x2_det_from_ibz(&m[2][0], &m[2][i + 1], &m[3][0], &m[3][i + 1]);
    }
    for i in 0..2 {
        s[3 + i] = ibz_mat_2x2_det_from_ibz(&m[0][1], &m[0][2 + i], &m[1][1], &m[1][2 + i]);
        c[3 + i] = ibz_mat_2x2_det_from_ibz(&m[2][1], &m[2][2 + i], &m[3][1], &m[3][2 + i]);
    }
    s[5] = ibz_mat_2x2_det_from_ibz(&m[0][2], &m[0][3], &m[1][2], &m[1][3]);
    c[5] = ibz_mat_2x2_det_from_ibz(&m[2][2], &m[2][3], &m[3][2], &m[3][3]);
    let mut work_det = Ibz::set(0, 0);
    for i in 0..6 {
        let prod = s[i].mul(&c[5 - i]);
        if i != 1 && i != 4 {
            work_det = work_det.add(&prod);
        } else {
            work_det = work_det.sub(&prod);
        }
    }
    let b = |x: bool| x as usize;
    for j in 0..4usize {
        for k in 0..2usize {
            let a1 = &m[1 - k][b(j == 0)];
            let a2 = &c[6 - j - b(j == 0)];
            let b1 = &m[1 - k][2 - b(j > 1)];
            let b2 = &c[4 - j - b(j == 1)];
            let c1 = &m[1 - k][3 - b(j == 3)];
            let c2 = &c[3 - j - b(j == 1) - b(j == 2)];
            work.m[j][k] = if (k + j + 1) % 2 == 1 {
                ibz_mat_4x4_inv_make_coeff_pmp(a1, a2, b1, b2, c1, c2)
            } else {
                ibz_mat_4x4_inv_make_coeff_mpm(a1, a2, b1, b2, c1, c2)
            };
        }
        for k in 2..4usize {
            let a1 = &m[3 - b(k == 3)][b(j == 0)];
            let a2 = &s[6 - j - b(j == 0)];
            let b1 = &m[3 - b(k == 3)][2 - b(j > 1)];
            let b2 = &s[4 - j - b(j == 1)];
            let c1 = &m[3 - b(k == 3)][3 - b(j == 3)];
            let c2 = &s[3 - j - b(j == 1) - b(j == 2)];
            work.m[j][k] = if (k + j + 1) % 2 == 1 {
                ibz_mat_4x4_inv_make_coeff_pmp(a1, a2, b1, b2, c1, c2)
            } else {
                ibz_mat_4x4_inv_make_coeff_mpm(a1, a2, b1, b2, c1, c2)
            };
        }
    }
    let res = !work_det.is_zero();
    let prod = Ibz::set(res as i64, 2);
    (res, ibz_mat_4x4_scalar_mul(&prod, &work), work_det)
}

pub(crate) fn ibz_mat_4x4_eval(mat: &IbzMat4x4, vec: &IbzVec4) -> IbzVec4 {
    let mut sum = IbzVec4 {
        v: [Ibz::set(0, 0); 4],
    };
    for i in 0..4 {
        for j in 0..4 {
            sum.v[i] = sum.v[i].add(&mat.m[i][j].mul(&vec.v[j]));
        }
    }
    sum
}

pub(crate) fn ibz_mat_4x4_eval_t(vec: &IbzVec4, mat: &IbzMat4x4) -> IbzVec4 {
    let mut sum = IbzVec4 {
        v: [Ibz::set(0, 0); 4],
    };
    for i in 0..4 {
        for j in 0..4 {
            sum.v[i] = sum.v[i].add(&mat.m[j][i].mul(&vec.v[j]));
        }
    }
    sum
}

pub(crate) fn quat_qf_eval(qf: &IbzMat4x4, coord: &IbzVec4) -> Ibz {
    let mut sum = ibz_mat_4x4_eval(qf, coord);
    for i in 0..4 {
        let prod = sum.v[i].mul(&coord.v[i]);
        if i > 0 {
            sum.v[0] = sum.v[0].add(&prod);
        } else {
            sum.v[0] = prod;
        }
    }
    sum.v[0]
}

// ---------------------------------------------------------------------------
// dim2.c
// ---------------------------------------------------------------------------

pub(crate) fn ibz_vec_2_set(a0: i32, a1: i32) -> IbzVec2 {
    IbzVec2 {
        v: [Ibz::set(a0 as i64, 32), Ibz::set(a1 as i64, 32)],
    }
}

pub(crate) fn ibz_mat_2x2_set(a00: i32, a01: i32, a10: i32, a11: i32) -> IbzMat2x2 {
    IbzMat2x2 {
        m: [
            [Ibz::set(a00 as i64, 32), Ibz::set(a01 as i64, 32)],
            [Ibz::set(a10 as i64, 32), Ibz::set(a11 as i64, 32)],
        ],
    }
}

pub(crate) fn ibz_mat_2x2_det_from_ibz(a11: &Ibz, a12: &Ibz, a21: &Ibz, a22: &Ibz) -> Ibz {
    let prod = a12.mul(a21);
    a11.mul(a22).sub(&prod)
}

pub(crate) fn ibz_mat_2x2_eval(mat: &IbzMat2x2, vec: &IbzVec2) -> IbzVec2 {
    let v0 = mat.m[0][0].mul(&vec.v[0]).add(&mat.m[0][1].mul(&vec.v[1]));
    let v1 = mat.m[1][0].mul(&vec.v[0]).add(&mat.m[1][1].mul(&vec.v[1]));
    IbzVec2 { v: [v0, v1] }
}

pub(crate) fn ibz_mat_2x2_scalar_mul(scalar: &Ibz, mat: &IbzMat2x2) -> IbzMat2x2 {
    let mut p = *mat;
    for i in 0..2 {
        for j in 0..2 {
            p.m[i][j] = scalar.mul(&mat.m[i][j]);
        }
    }
    p
}

pub(crate) fn ibz_mat_2x2_mul(a: &IbzMat2x2, b: &IbzMat2x2) -> IbzMat2x2 {
    let mut sums = IbzMat2x2 {
        m: [[Ibz::set(0, 0); 2]; 2],
    };
    for i in 0..2 {
        for j in 0..2 {
            for k in 0..2 {
                sums.m[i][j] = sums.m[i][j].add(&a.m[i][k].mul(&b.m[k][j]));
            }
        }
    }
    sums
}

/// Returns `(invertible, adj (only if invertible), det)`.
pub(crate) fn ibz_mat_2x2_inv_with_det_as_denom(mat: &IbzMat2x2) -> (bool, IbzMat2x2, Ibz) {
    let deti = mat.m[0][0]
        .mul(&mat.m[1][1])
        .sub(&mat.m[0][1].mul(&mat.m[1][0]));
    let res = !deti.is_zero();
    let mut inv = IbzMat2x2::new();
    if res {
        inv.m[0][0] = mat.m[1][1];
        inv.m[1][1] = mat.m[0][0];
        inv.m[1][0] = mat.m[1][0].neg();
        inv.m[0][1] = mat.m[0][1].neg();
    }
    (res, inv, deti)
}

pub(crate) fn ibz_mat_2x2_mul_mod(a: &IbzMat2x2, b: &IbzMat2x2, m: &Ibz) -> IbzMat2x2 {
    let mut sums = IbzMat2x2 {
        m: [[Ibz::set(0, 0); 2]; 2],
    };
    for i in 0..2 {
        for j in 0..2 {
            for k in 0..2 {
                sums.m[i][j] = sums.m[i][j].add(&a.m[i][k].mul(&b.m[k][j]));
                sums.m[i][j] = Ibz::modulo(&sums.m[i][j], m);
            }
        }
    }
    sums
}

pub(crate) fn ibz_mat_2x2_inv_mod(mat: &IbzMat2x2, m: &Ibz) -> (IbzMat2x2, bool) {
    let mut det = Ibz::modulo(&mat.m[0][0].mul(&mat.m[1][1]), m);
    det = det.sub(&mat.m[0][1].mul(&mat.m[1][0]));
    det = Ibz::modulo(&det, m);
    let (d, ok) = Ibz::invmod(&det, m);
    let prod = Ibz::set(ok as i64, 2);
    let det = d.mul(&prod);
    let mut inv = IbzMat2x2 {
        m: [
            [mat.m[1][1], mat.m[0][1].neg()],
            [mat.m[1][0].neg(), mat.m[0][0]],
        ],
    };
    for i in 0..2 {
        for j in 0..2 {
            inv.m[i][j] = Ibz::modulo(&inv.m[i][j].mul(&det), m);
        }
    }
    (inv, ok)
}

/// `ibz_mat_2x2_normalize`: canonical representative modulo sign.
pub(crate) fn ibz_mat_2x2_normalize(mat: &mut IbzMat2x2, e: i32) {
    let mut tmp = Ibz::ONE.mul_2exp((e - 1) as u32);
    for i in 0..2 {
        for j in 0..2 {
            if mat.m[i][j].is_zero() {
                continue;
            }
            let r = mat.m[i][j].cmp(&tmp);
            if r < 0 {
                return;
            }
            if r > 0 {
                tmp = tmp.mul_2exp(1);
                for k in 0..2 {
                    for l in 0..2 {
                        mat.m[k][l] = tmp.sub(&mat.m[k][l]);
                    }
                }
                return;
            }
        }
    }
}

pub(crate) fn ibz_vec_2_add(a: &IbzVec2, b: &IbzVec2) -> IbzVec2 {
    IbzVec2 {
        v: [a.v[0].add(&b.v[0]), a.v[1].add(&b.v[1])],
    }
}

pub(crate) fn ibz_vec_2_sub(a: &IbzVec2, b: &IbzVec2) -> IbzVec2 {
    IbzVec2 {
        v: [a.v[0].sub(&b.v[0]), a.v[1].sub(&b.v[1])],
    }
}

pub(crate) fn ibz_vec_2_is_zero(x: &IbzVec2) -> bool {
    x.v[0].is_zero() && x.v[1].is_zero()
}

pub(crate) fn ibz_vec_2_gaussian_mul(a: &IbzVec2, b: &IbzVec2) -> IbzVec2 {
    let r = a.v[0].add(&a.v[1]);
    let s = a.v[0].sub(&a.v[1]);
    let t = b.v[0].add(&b.v[1]);
    let r = r.mul(&b.v[0]);
    let s = s.mul(&b.v[1]);
    let t = t.mul(&a.v[1]);
    IbzVec2 {
        v: [r.sub(&t), t.add(&s)],
    }
}

/// Gaussian-integer Euclidean division; returns `(q, r)`.
pub(crate) fn ibz_vec_2_gaussian_euclidean_division(
    a: &IbzVec2,
    b: &IbzVec2,
) -> (IbzVec2, IbzVec2) {
    let n = ibz_sum_two_squares(&b.v[0], &b.v[1]);
    let mut tmp_q = *b;
    tmp_q.v[1] = tmp_q.v[1].neg();
    tmp_q = ibz_vec_2_gaussian_mul(&tmp_q, a);
    tmp_q.v[1] = ibz_rounded_div(&tmp_q.v[1], &n);
    tmp_q.v[0] = ibz_rounded_div(&tmp_q.v[0], &n);
    let prod = ibz_vec_2_gaussian_mul(&tmp_q, b);
    let mut tmp_r = ibz_vec_2_sub(a, &prod);
    let mut max_a = a.v[1].get_bound();
    if a.v[0].get_bound() > max_a {
        max_a = a.v[0].get_bound();
    }
    tmp_r.v[0].set_bound(b.v[0].get_bound());
    tmp_r.v[1].set_bound(b.v[1].get_bound());
    tmp_q.v[0].set_bound(max_a);
    tmp_q.v[1].set_bound(max_a);
    (tmp_q, tmp_r)
}

pub(crate) fn ibz_vec_2_gaussian_gcd(a: &IbzVec2, b: &IbzVec2) -> IbzVec2 {
    let mut r = *b;
    let mut q = *a;
    if ibz_vec_2_is_zero(a) {
        r = *a;
        q = *b;
    }
    while !ibz_vec_2_is_zero(&r) {
        let (_, rr) = ibz_vec_2_gaussian_euclidean_division(&q, &r);
        q = rr;
        core::mem::swap(&mut q.v[0], &mut r.v[0]);
        core::mem::swap(&mut q.v[1], &mut r.v[1]);
    }
    q
}

// ---------------------------------------------------------------------------
// lattice.c
// ---------------------------------------------------------------------------

pub(crate) fn quat_lattice_reduce_denom(lat: &QuatLattice) -> QuatLattice {
    let mut gcd = ibz_mat_4x4_gcd(&lat.basis);
    gcd = Ibz::gcd(&gcd, &lat.denom);
    let (basis, _) = ibz_mat_4x4_scalar_div(&gcd, &lat.basis);
    let denom = Ibz::div(&lat.denom, &gcd).0.abs();
    QuatLattice { denom, basis }
}

/// `quat_lattice_contains`: returns `(contained, coordinates)`.
pub(crate) fn quat_lattice_contains(lat: &QuatLattice, elem: &QuatAlgElem) -> (bool, IbzVec4) {
    let mut res = true;
    let mut replace_coords = IbzVec4::new();
    let mut elem_vec = ibz_vec_4_scalar_mul(&lat.denom, &elem.coord);
    let prod = ibz_mat_4x4_scalar_mul(&elem.denom, &lat.basis);
    for i in (0..4).rev() {
        let (q, r) = Ibz::div(&elem_vec.v[i], &prod.m[i][i]);
        replace_coords.v[i] = q;
        res = res && r.is_zero();
        let tmp = IbzVec4 {
            v: [prod.m[0][i], prod.m[1][i], prod.m[2][i], prod.m[3][i]],
        };
        let tmp = ibz_vec_4_scalar_mul(&replace_coords.v[i], &tmp);
        elem_vec = ibz_vec_4_sub(&elem_vec, &tmp);
    }
    (res, replace_coords)
}

pub(crate) fn quat_lattice_gram(lattice: &QuatLattice) -> IbzMat4x4 {
    let mut g = IbzMat4x4::new();
    for i in 0..4 {
        for j in 0..=i {
            g.m[i][j] = Ibz::set(0, 0);
            for k in 0..4 {
                let mut tmp = lattice.basis.m[k][i].mul(&lattice.basis.m[k][j]);
                if k >= 2 {
                    tmp = tmp.mul(&QUATALG_PINFTY_P);
                }
                g.m[i][j] = g.m[i][j].add(&tmp);
            }
            g.m[i][j] = g.m[i][j].mul(&Ibz::TWO);
        }
    }
    for i in 0..4 {
        for j in i + 1..4 {
            g.m[i][j] = g.m[j][i];
        }
    }
    g
}

// ---------------------------------------------------------------------------
// integers.c
// ---------------------------------------------------------------------------

pub(crate) fn ibz_sum_two_squares(a: &Ibz, b: &Ibz) -> Ibz {
    let prod = b.mul(b);
    a.mul(a).add(&prod)
}

/// Division rounded to the nearest integer (reference `ibz_rounded_div`).
pub(crate) fn ibz_rounded_div(a: &Ibz, b: &Ibz) -> Ibz {
    let abs_b = b.abs();
    let s = (2 * (a.cmp(&Ibz::ZERO) >= 0) as i64 - 1) * (2 * (b.cmp(&Ibz::ZERO) >= 0) as i64 - 1);
    let sign_q = Ibz::set(s, 2);
    let (q, r) = Ibz::div(a, b);
    let mut r = r.abs();
    r = r.add(&r);
    let s2 = (1 - 2 * (sign_q.cmp(&Ibz::ZERO) < 0) as i64) * (r.cmp(&abs_b) > 0) as i64;
    let sign_q = Ibz::set(s2, 2);
    q.add(&sign_q)
}

/// `ibz_cornacchia_prime`: `x² + y² = p` for prime `p`.
pub(crate) fn ibz_cornacchia_prime(p: &Ibz) -> Option<(Ibz, Ibz)> {
    if p.cmp(&Ibz::TWO) == 0 {
        return Some((Ibz::set(1, 2), Ibz::set(1, 2)));
    }
    if p.cmp(&Ibz::ONE) == 0 {
        return Some((Ibz::set(0, 0), Ibz::set(1, 2)));
    }
    if p.get() & 3 != 1 {
        return None;
    }
    let (root, ok) = Ibz::sqrt_m1_mod_verified(p);
    if !ok {
        return None;
    }
    let (mut x, mut y) = quat_lll_dim2_sumofsquares(p, &root);
    let x2 = x.mul(&x).add(&y.mul(&y));
    if x.cmp(&y) > 0 {
        core::mem::swap(&mut x, &mut y);
    }
    if x2.cmp(p) == 0 {
        Some((x, y))
    } else {
        // the reference still writes x, y; callers only use them on success
        None
    }
}

// ---------------------------------------------------------------------------
// stdorder.c
// ---------------------------------------------------------------------------

pub(crate) fn quat_lattice_o0_set() -> QuatLattice {
    let mut o0 = QuatLattice {
        denom: Ibz::set(2, 3),
        basis: ibz_mat_4x4_zero(),
    };
    o0.basis.m[0][0] = Ibz::set(2, 3);
    o0.basis.m[1][1] = Ibz::set(2, 3);
    o0.basis.m[2][2] = Ibz::set(1, 2);
    o0.basis.m[1][2] = Ibz::set(1, 2);
    o0.basis.m[3][3] = Ibz::set(1, 2);
    o0.basis.m[0][3] = Ibz::set(1, 2);
    o0
}

pub(crate) fn quat_mod_o0(x: &QuatAlgElem, m: &Ibz) -> QuatAlgElem {
    let mut coords = quat_change_to_o0_basis(x);
    for i in 0..4 {
        coords.v[i] = Ibz::modulo(&coords.v[i], m);
    }
    let mut red = QuatAlgElem {
        denom: MAXORD_O0.denom,
        coord: ibz_mat_4x4_eval(&MAXORD_O0.basis, &coords),
    };
    let len_n = m.get_bound();
    for i in 0..4 {
        red.coord.v[i].set_bound(len_n + 2);
    }
    red
}

/// `quat_represent_integer`: an element of `O0` of norm `n_gamma`.
pub(crate) fn quat_represent_integer(
    prng_default: &mut PrngDomain,
    n_gamma: &Ibz,
    prng: &mut PrngDomain,
) -> Option<QuatAlgElem> {
    let p = &QUATALG_PINFTY_P;
    let bit_bound = p.bitsize();
    let mut coeffs = IbzVec4::new();
    let temp = p.mul(p).sqrt_floor();
    let mut counter = Ibz::div(n_gamma, &temp).0;
    counter.set_bound(bit_bound);
    let mut sq_bound = Ibz::div(n_gamma, p).0;
    sq_bound = sq_bound.sub(&Ibz::ONE);
    sq_bound.set_bound(bit_bound);
    // The square roots below have secret reference bounds (from the bit
    // sizes of secret values), which set how many bytes are drawn. They are
    // computed with public bounds and the reference bounds kept aside for
    // the draws. `n_gamma >= p` (the signer passes a norm above
    // `2^(RESPONSE_BITS−1)` times the cofactor), so the radicands are
    // non-negative and below `2^sq_bits`.
    let sq_bits = (n_gamma.get_bound() - bit_bound).min(bit_bound - 1).max(1);
    let (bound, bound_bitlen) = sq_bound.sqrt_floor_bounded(sq_bits);
    let mut found = false;
    while !found && counter.cmp(&Ibz::ZERO) != 0 {
        counter = counter.sub(&Ibz::ONE);
        counter.set_bound(bit_bound);
        coeffs.v[2] = Ibz::rand_interval_secret_bound(prng, &Ibz::ONE, &bound, bound_bitlen, 1);
        let mut cornacchia_target = coeffs.v[2].mul(&coeffs.v[2]);
        let mut temp = cornacchia_target.mul(p);
        temp = n_gamma.sub(&temp);
        temp = Ibz::div(&temp, p).0;
        temp.set_bound(bit_bound);
        let (temp, temp_bitlen) = temp.sqrt_floor_bounded(sq_bits);
        if temp.cmp(&Ibz::ZERO) == 0 {
            continue;
        }
        coeffs.v[3] = Ibz::rand_interval_secret_bound(prng, &Ibz::ONE, &temp, temp_bitlen, 2);
        let temp = coeffs.v[3].mul(&coeffs.v[3]);
        cornacchia_target = cornacchia_target.add(&temp);
        cornacchia_target = cornacchia_target.mul(p);
        cornacchia_target = n_gamma.sub(&cornacchia_target);
        cornacchia_target.set_bound(n_gamma.get_bound());
        if Ibz::probab_prime(prng_default, &cornacchia_target, QUAT_PRIMALITY_NUM_ITER)
            && let Some((x, y)) = ibz_cornacchia_prime(&cornacchia_target)
        {
            coeffs.v[0] = x;
            coeffs.v[1] = y;
            found = true;
        }
        if found {
            for i in 0..2 {
                coeffs.v[i].set_bound(cornacchia_target.get_bound() / 2 + 2);
            }
        }
    }
    if found {
        Some(QuatAlgElem {
            coord: coeffs,
            denom: Ibz::set(1, 2),
        })
    } else {
        None
    }
}

pub(crate) fn quat_change_to_o0_basis(el: &QuatAlgElem) -> IbzVec4 {
    let mut vec = IbzVec4::new();
    vec.v[2] = el.coord.v[2].mul_2exp(1);
    vec.v[3] = el.coord.v[3].mul_2exp(1);
    vec.v[0] = el.coord.v[0].sub(&el.coord.v[3]);
    vec.v[1] = el.coord.v[1].sub(&el.coord.v[2]);
    for i in 0..4 {
        vec.v[i] = Ibz::div(&vec.v[i], &el.denom).0;
    }
    vec
}

#[cfg(test)]
mod tests {
    use super::super::consts::QUAT_PRIME_COFACTOR;
    use super::super::params::RESPONSE_BITS;
    use super::*;

    /// `quat_represent_integer` computes its square-root bounds for
    /// radicands in `[0, n_gamma / p)`, which needs `n_gamma >= p`: the
    /// signer's `n_gamma` is the cofactor times a norm above
    /// `2^(RESPONSE_BITS−1)`.
    #[test]
    fn represent_integer_target_is_at_least_p() {
        let lo = QUAT_PRIME_COFACTOR.mul_2exp(RESPONSE_BITS as u32 - 1);
        assert!(lo.cmp(&QUATALG_PINFTY_P) > 0);
    }
}
