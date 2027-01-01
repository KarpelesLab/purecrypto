//! Quaternion-algebra arithmetic over `B_{p,∞}` (reference
//! `quaternion/ref/lvlx/{finit,algebra,dim2,dim4,lattice,integers,stdorder}.c`).
//!
//! Constant time in the values, like the big-integer layer below it: the
//! reference's zero, sign and parity tests become masks and selects, the
//! Gaussian-integer Euclid runs a fixed number of masked steps, and the
//! verdicts that remain (Cornacchia's success on a public prime, the
//! representation search's per-draw verdicts) are declassified at the site
//! with the reason (see `docs/sqisign-constant-time.md`). Bounds stay
//! public: where the reference's bound follows a secret case split, the
//! selected value carries the larger of the two bounds (the same value).

#![allow(dead_code)]

use super::consts::{MAXORD_O0, QUATALG_PINFTY_P};
use super::ibz::{Ibz, ct_mask};
use super::lll::quat_lll_dim2_sumofsquares;
use super::params::QUAT_PRIMALITY_NUM_ITER;
use crate::sqisign::prng::PrngDomain;
use crate::zeroize::Zeroize;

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

impl Zeroize for IbzMat2x2 {
    fn zeroize(&mut self) {
        self.m.zeroize();
    }
}

impl Zeroize for QuatIdeal {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.norm.zeroize();
    }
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
    // A zero content means a zero vector, which the reference leaves as it
    // is; dividing it by one does the same without a branch.
    let one = Ibz::ONE.with_bound(content.get_bound());
    let d = Ibz::ct_select(content.zero_mask(), &one, &content);
    for i in 0..4 {
        prim.v[i] = Ibz::div(&prim.v[i], &d).0;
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

/// `if m { a } else { b }` for an all-ones / all-zeros mask, coordinate by
/// coordinate (see [`Ibz::ct_select`] for the bounds).
pub(crate) fn quat_alg_elem_select(m: u64, a: &QuatAlgElem, b: &QuatAlgElem) -> QuatAlgElem {
    QuatAlgElem {
        denom: Ibz::ct_select(m, &a.denom, &b.denom),
        coord: IbzVec4 {
            v: core::array::from_fn(|i| Ibz::ct_select(m, &a.coord.v[i], &b.coord.v[i])),
        },
    }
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

/// All-ones iff every coordinate is zero.
pub(crate) fn ibz_vec_4_zero_mask(x: &IbzVec4) -> u64 {
    x.v.iter().fold(u64::MAX, |m, e| m & e.zero_mask())
}

pub(crate) fn ibz_vec_4_is_zero(x: &IbzVec4) -> bool {
    ibz_vec_4_zero_mask(x) != 0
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
    let mut res = u64::MAX;
    let mut q = *vec;
    for i in 0..4 {
        let (qq, r) = Ibz::div(&vec.v[i], scalar);
        q.v[i] = qq;
        res &= r.zero_mask();
    }
    (q, res != 0)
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
    let mut res = u64::MAX;
    let mut q = *mat;
    for i in 0..4 {
        for j in 0..4 {
            let (qq, r) = Ibz::div(&mat.m[i][j], scalar);
            q.m[i][j] = qq;
            res &= r.zero_mask();
        }
    }
    (q, res != 0)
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

/// Returns `(invertible, adj (zero if not invertible), det)`.
///
/// The adjugate is computed in every case and cleared with a mask for a
/// singular matrix (its bounds are the adjugate's either way; the reference
/// leaves the zero matrix of `ibz_mat_2x2_init`, the same values).
pub(crate) fn ibz_mat_2x2_inv_with_det_as_denom(mat: &IbzMat2x2) -> (bool, IbzMat2x2, Ibz) {
    let deti = mat.m[0][0]
        .mul(&mat.m[1][1])
        .sub(&mat.m[0][1].mul(&mat.m[1][0]));
    let keep = !deti.zero_mask();
    let mut inv = IbzMat2x2 {
        m: [
            [mat.m[1][1], mat.m[0][1].neg()],
            [mat.m[1][0].neg(), mat.m[0][0]],
        ],
    };
    for row in inv.m.iter_mut() {
        for x in row.iter_mut() {
            for l in x.limbs.iter_mut() {
                *l &= keep;
            }
        }
    }
    (keep != 0, inv, deti)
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
///
/// The reference scans the entries in order, skips zeros and stops at the
/// first one that is not `2^(e−1)`: below it the matrix stays, above it
/// every entry `m` becomes `2^e − m`. Here every entry is read, the first
/// decisive one is found with masks, and the flip is a masked select. Both
/// outcomes carry the flipped entries' bound (the same values).
pub(crate) fn ibz_mat_2x2_normalize(mat: &mut IbzMat2x2, e: i32) {
    let half = Ibz::ONE.mul_2exp((e - 1) as u32);
    let full = half.mul_2exp(1);
    let mut decided = 0u64;
    let mut flip = 0u64;
    for i in 0..2 {
        for j in 0..2 {
            let r = mat.m[i][j].cmp(&half);
            let act = !mat.m[i][j].zero_mask() & !decided;
            flip |= act & ct_mask(r > 0);
            decided |= act & ct_mask(r != 0);
        }
    }
    for k in 0..2 {
        for l in 0..2 {
            let flipped = full.sub(&mat.m[k][l]);
            mat.m[k][l] = Ibz::ct_select(flip, &flipped, &mat.m[k][l]);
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

/// All-ones iff both coordinates are zero.
pub(crate) fn ibz_vec_2_zero_mask(x: &IbzVec2) -> u64 {
    x.v[0].zero_mask() & x.v[1].zero_mask()
}

pub(crate) fn ibz_vec_2_is_zero(x: &IbzVec2) -> bool {
    ibz_vec_2_zero_mask(x) != 0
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

/// Steps of the masked Gaussian Euclid after its first division by `b`.
///
/// Each step of the nearest-rounding Euclid in `Z[i]` at least halves the
/// norm of the remainder (the rounding error of each coordinate is at most
/// 1/2), so `2·B` steps finish any input whose coordinates fit `B` bits:
/// a norm below `2^(2B)`. The budget here is `B` steps (plus a margin),
/// half of that worst case, which costs half as much. On random inputs a
/// step shrinks the norm by 3.15 bits on average with a standard deviation
/// of 1.5 (measured over 10⁶ steps; never less than 1 bit), so `B + 8`
/// steps fall short of `2B` bits only for an average below 2 bits per
/// step: more than 10 standard deviations below the mean for the bounds of
/// this layer (150 bits and up), even for values that fill their bounds (in
/// this layer they typically fill about half, which leaves a far larger
/// margin). In the 300 official KAT runs the longest Euclid used under 40 %
/// of the budget. Running out is not an error:
/// the declassified check in [`ibz_vec_2_gaussian_gcd`] then finishes with
/// the reference's loop, so the result is always the reference's.
fn gaussian_euclid_rounds(b: &IbzVec2) -> usize {
    b.v[0].get_bound().max(b.v[1].get_bound()) as usize + 8
}

/// `ibz_vec_2_gaussian_gcd`: the reference's nearest-rounding Euclid in
/// `Z[i]` (so the same associate of the gcd), constant time in the values.
///
/// The first division (by `b`) always runs; the remaining ones run a fixed
/// number of masked steps for the public bound of `b` (see
/// [`gaussian_euclid_rounds`]): once the remainder is zero a step divides by
/// one and keeps its state. The bounds are the reference's: after its first
/// step every remainder carries `b`'s bounds (the division truncates the
/// remainder to the divisor's), so the masked state has public bounds.
pub(crate) fn ibz_vec_2_gaussian_gcd(a: &IbzVec2, b: &IbzVec2) -> IbzVec2 {
    // Declassified: `b = 0` never occurs for well-formed inputs (the callers
    // pass a nonzero norm, a lattice basis vector, or the j-part of a
    // generator reduced modulo a ~half-size norm, zero with negligible
    // probability). The reference then returns `a` (or `b` when `a` is zero
    // too), with that operand's bounds.
    if crate::ct::declassify_value(ibz_vec_2_zero_mask(b)) != 0 {
        return if crate::ct::declassify_value(ibz_vec_2_zero_mask(a)) != 0 {
            *b
        } else {
            *a
        };
    }
    // `gcd(0, b)`: the reference swaps and returns `b`; the first division
    // gives a zero remainder and the same `b` (with its bounds).
    let (_, r1) = ibz_vec_2_gaussian_euclidean_division(a, b);
    let mut q = *b;
    let mut r = r1;
    for _ in 0..gaussian_euclid_rounds(b) {
        let active = !ibz_vec_2_zero_mask(&r);
        let one0 = Ibz::ONE.with_bound(r.v[0].get_bound());
        let zero1 = Ibz::ZERO.with_bound(r.v[1].get_bound());
        let rs = IbzVec2 {
            v: [
                Ibz::ct_select(active, &r.v[0], &one0),
                Ibz::ct_select(active, &r.v[1], &zero1),
            ],
        };
        let (_, rr) = ibz_vec_2_gaussian_euclidean_division(&q, &rs);
        for i in 0..2 {
            let nq = Ibz::ct_select(active, &r.v[i], &q.v[i]);
            r.v[i] = Ibz::ct_select(active, &rr.v[i], &r.v[i]);
            q.v[i] = nq;
        }
    }
    // Declassified: never true in practice (see `gaussian_euclid_rounds`);
    // then the reference's loop finishes the job.
    while crate::ct::declassify_value(!ibz_vec_2_zero_mask(&r)) != 0 {
        let (_, rr) = ibz_vec_2_gaussian_euclidean_division(&q, &r);
        q = r;
        r = rr;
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
    let mut res = u64::MAX;
    let mut replace_coords = IbzVec4::new();
    let mut elem_vec = ibz_vec_4_scalar_mul(&lat.denom, &elem.coord);
    let prod = ibz_mat_4x4_scalar_mul(&elem.denom, &lat.basis);
    for i in (0..4).rev() {
        let (q, r) = Ibz::div(&elem_vec.v[i], &prod.m[i][i]);
        replace_coords.v[i] = q;
        res &= r.zero_mask();
        let tmp = IbzVec4 {
            v: [prod.m[0][i], prod.m[1][i], prod.m[2][i], prod.m[3][i]],
        };
        let tmp = ibz_vec_4_scalar_mul(&replace_coords.v[i], &tmp);
        elem_vec = ibz_vec_4_sub(&elem_vec, &tmp);
    }
    (res != 0, replace_coords)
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
///
/// Called only on a candidate whose primality verdict is already public.
/// The decomposition runs in full whatever `p mod 4` is, and the one
/// verdict (`p ≡ 1 mod 4`, a square root of −1 found, `x² + y² = p`) is
/// declassified: it is the candidate's accept/retry verdict in the
/// representation and Qlapoty searches, which declassify their
/// per-candidate verdicts (see the callers). For a prime `p ≡ 1 mod 4` it
/// is true except when no base in the fixed list is a non-residue.
pub(crate) fn ibz_cornacchia_prime(p: &Ibz) -> Option<(Ibz, Ibz)> {
    // Declassified: `p ≤ 2` never occurs (the targets are a prime from a
    // range hundreds of bits wide); the reference's special cases apply.
    if crate::ct::declassify_value(Ibz::ct_lt_mask(p, &Ibz::THREE)) != 0 {
        if p.cmp(&Ibz::TWO) == 0 {
            return Some((Ibz::set(1, 2), Ibz::set(1, 2)));
        }
        if p.cmp(&Ibz::ONE) == 0 {
            return Some((Ibz::set(0, 0), Ibz::set(1, 2)));
        }
        return None;
    }
    let mod4 = ct_mask(p.get() & 3 == 1);
    let (root, ok) = Ibz::sqrt_m1_mod_verified(p);
    let (mut x, mut y) = quat_lll_dim2_sumofsquares(p, &root);
    let x2 = x.mul(&x).add(&y.mul(&y));
    let swap = ct_mask(x.cmp(&y) > 0);
    Ibz::cswap(&mut x, &mut y, swap);
    let verdict = mod4 & ct_mask(ok) & ct_mask(x2.cmp(p) == 0);
    if crate::ct::declassify_value(verdict) != 0 {
        Some((x, y))
    } else {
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
    // Declassified loop and draw verdicts. The counter starts at
    // `n_gamma / p`, at least `cofactor·2^(RESPONSE_BITS−1) / p` (more than
    // 2^15 at every level), while a draw succeeds about once in a few
    // hundred (the KAT maximum is under 10,000 at level V, whose counter
    // starts above 2^17): running out has probability below e^−80, so the
    // counter's zero test is never true. The other verdicts are those of
    // fresh draws of `(c2, c3)`: an empty range for `c3` (`c2` at the top
    // of its range) and, through the primality and Cornacchia verdicts, the
    // target `n_gamma − p·(c2² + c3²)` being a prime `≡ 1 mod 4`. A rejected
    // draw is discarded, and the accepted one is distributed alike whatever
    // the number of rejections; their count depends on `n_gamma` (the
    // cofactor times the auxiliary norm, per-signature ephemeral) only
    // through the density of such primes near it.
    while !found && crate::ct::declassify_value(counter.zero_mask()) == 0 {
        counter = counter.sub(&Ibz::ONE);
        counter.set_bound(bit_bound);
        coeffs.v[2] = Ibz::rand_interval_secret_bound(prng, &Ibz::ONE, &bound, bound_bitlen, 1);
        let mut cornacchia_target = coeffs.v[2].mul(&coeffs.v[2]);
        let mut temp = cornacchia_target.mul(p);
        temp = n_gamma.sub(&temp);
        temp = Ibz::div(&temp, p).0;
        temp.set_bound(bit_bound);
        let (temp, temp_bitlen) = temp.sqrt_floor_bounded(sq_bits);
        if crate::ct::declassify_value(temp.zero_mask()) != 0 {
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

    /// xorshift64*, deterministic.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        /// A signed value of about `bits` bits under the bound `bound`.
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
        fn small(&mut self, m: i64, bound: i32) -> Ibz {
            Ibz::set((self.next() % (2 * m as u64 + 1)) as i64 - m, bound)
        }
    }

    fn same(a: &Ibz, b: &Ibz) -> bool {
        a.cmp(b) == 0 && a.get_bound() == b.get_bound()
    }

    /// The masked Gaussian Euclid against the reference's loop: the same
    /// associate and the same bounds, including the reference's per-
    /// coordinate truncation of remainders (a divisor such as `(norm, 0)`
    /// with a 32-bit second coordinate), units, zero `a` and small values.
    #[test]
    fn gaussian_gcd_matches_reference() {
        let mut r = Rng(0x5eed_0001);
        for i in 0..600 {
            let shape = i % 6;
            let bound = 2 + (r.next() % 200) as i32;
            let bs: [i32; 4] = core::array::from_fn(|_| 1 + (r.next() % (bound as u64 - 1)) as i32);
            let (a, b) = match shape {
                0 => {
                    let (x, y) = (bs[0], bs[1]);
                    (
                        IbzVec2 {
                            v: [r.ibz(x, bound), r.ibz(y, bound)],
                        },
                        IbzVec2 {
                            v: [r.ibz(y, bound), r.ibz(x, bound)],
                        },
                    )
                }
                1 => {
                    // gcd(uv, (norm, 0)) as in `quat_ideal_create_o0_odd`.
                    let n = r.ibz(bs[2], bound).abs();
                    (
                        IbzVec2 {
                            v: [r.small(3, bound + 2), r.small(3, bound + 2)],
                        },
                        IbzVec2 {
                            v: [n, Ibz::set(0, 32)],
                        },
                    )
                }
                2 => {
                    // A common factor: a·g, b·g.
                    let g = IbzVec2 {
                        v: [r.small(40, 16), r.small(40, 16)],
                    };
                    let x = IbzVec2 {
                        v: [r.ibz(bs[3] / 2, bound), r.ibz(30, bound)],
                    };
                    let y = IbzVec2 {
                        v: [r.ibz(bs[0] / 2, bound), r.ibz(20, bound)],
                    };
                    let mut a = ibz_vec_2_gaussian_mul(&x, &g);
                    let mut b = ibz_vec_2_gaussian_mul(&y, &g);
                    for v in a.v.iter_mut().chain(b.v.iter_mut()) {
                        v.set_bound(bound + 40);
                    }
                    (a, b)
                }
                3 => (
                    IbzVec2 {
                        v: [Ibz::ZERO.with_bound(bound), Ibz::ZERO.with_bound(5)],
                    },
                    IbzVec2 {
                        v: [r.ibz(bs[1], bound), r.ibz(bs[2], bound)],
                    },
                ),
                4 => (
                    IbzVec2 {
                        v: [r.small(5, 8), r.small(5, 8)],
                    },
                    IbzVec2 {
                        v: [r.small(5, 8), r.small(5, 8)],
                    },
                ),
                _ => (
                    IbzVec2 {
                        v: [r.ibz(bs[3], bound), r.ibz(bs[0], 2 * bound)],
                    },
                    IbzVec2 {
                        v: [r.ibz(bs[1], 2 * bound), r.ibz(bs[2], bound)],
                    },
                ),
            };
            let want = reference::ibz_vec_2_gaussian_gcd(&a, &b);
            let got = ibz_vec_2_gaussian_gcd(&a, &b);
            for j in 0..2 {
                assert!(same(&got.v[j], &want.v[j]), "case {i}: {a:?} {b:?}");
            }
        }
    }

    /// The masked normalisation against the reference's early returns
    /// (values; the bound is the flipped entries' in every case).
    #[test]
    fn mat_2x2_normalize_matches_reference() {
        let mut r = Rng(0x5eed_0002);
        for e in [2, 5, 64, 70, 196] {
            let half = Ibz::ONE.mul_2exp(e as u32 - 1);
            for _ in 0..500 {
                let mut m = IbzMat2x2::new();
                for i in 0..2 {
                    for j in 0..2 {
                        m.m[i][j] = match r.next() % 4 {
                            0 => Ibz::ZERO.with_bound(e + 1),
                            1 => half.with_bound(e + 1),
                            _ => r.ibz(e, e + 2).abs().mod2exp(e as u32),
                        };
                    }
                }
                let mut want = m;
                reference::ibz_mat_2x2_normalize(&mut want, e);
                let mut got = m;
                ibz_mat_2x2_normalize(&mut got, e);
                for i in 0..2 {
                    for j in 0..2 {
                        assert_eq!(got.m[i][j].cmp(&want.m[i][j]), 0, "{m:?}");
                        assert_eq!(got.m[i][j].get_bound(), e + 3);
                    }
                }
            }
        }
    }

    /// Cornacchia on primes of both residues mod 4 (and 1, 2) against the
    /// reference.
    #[test]
    fn cornacchia_matches_reference() {
        let is_prime = |n: u64| {
            n >= 2
                && (2..)
                    .take_while(|d| d * d <= n)
                    .all(|d| !n.is_multiple_of(d))
        };
        let mut r = Rng(0x5eed_0003);
        let mut cases = [0u64; 600];
        cases[..6].copy_from_slice(&[1, 2, 5, 13, 3, 7]);
        let mut n = 6;
        while n < cases.len() {
            let c = (r.next() >> 34) | 1;
            if is_prime(c) {
                cases[n] = c;
                n += 1;
            }
        }
        for c in cases {
            let p = Ibz::copy_bits(&[c], 64).with_bound(66);
            let want = reference::ibz_cornacchia_prime(&p);
            let got = ibz_cornacchia_prime(&p);
            assert_eq!(want.is_some(), got.is_some(), "{c}");
            if let (Some((wx, wy)), Some((gx, gy))) = (want, got) {
                assert!(same(&gx, &wx) && same(&gy, &wy), "{c}");
            }
        }
    }

    /// The masked inverse against the reference (zero adjugate for a
    /// singular matrix).
    #[test]
    fn mat_2x2_inv_matches_reference() {
        let mut r = Rng(0x5eed_0004);
        for i in 0..500 {
            let mut m = IbzMat2x2::new();
            for x in m.m.iter_mut().flatten() {
                let b = 1 + (r.next() % 100) as i32;
                *x = r.ibz(b, 120);
            }
            if i % 3 == 0 {
                // singular: second row a multiple of the first
                let k = r.small(3, 4);
                m.m[1][0] = m.m[0][0].mul(&k);
                m.m[1][1] = m.m[0][1].mul(&k);
            }
            let (wok, winv, wdet) = reference::ibz_mat_2x2_inv_with_det_as_denom(&m);
            let (gok, ginv, gdet) = ibz_mat_2x2_inv_with_det_as_denom(&m);
            assert_eq!(wok, gok);
            assert!(same(&gdet, &wdet));
            for (g, w) in ginv.m.iter().flatten().zip(winv.m.iter().flatten()) {
                assert_eq!(g.cmp(w), 0);
            }
        }
    }
}

/// The reference's variable-time routines that this module replaced, kept
/// to test the constant-time versions against.
#[cfg(test)]
mod reference {
    use super::*;

    pub(super) fn ibz_vec_2_gaussian_gcd(a: &IbzVec2, b: &IbzVec2) -> IbzVec2 {
        let mut r = *b;
        let mut q = *a;
        if a.v[0].is_zero() && a.v[1].is_zero() {
            r = *a;
            q = *b;
        }
        while !(r.v[0].is_zero() && r.v[1].is_zero()) {
            let (_, rr) = ibz_vec_2_gaussian_euclidean_division(&q, &r);
            q = rr;
            core::mem::swap(&mut q.v[0], &mut r.v[0]);
            core::mem::swap(&mut q.v[1], &mut r.v[1]);
        }
        q
    }

    pub(super) fn ibz_mat_2x2_normalize(mat: &mut IbzMat2x2, e: i32) {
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

    pub(super) fn ibz_cornacchia_prime(p: &Ibz) -> Option<(Ibz, Ibz)> {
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
        if x2.cmp(p) == 0 { Some((x, y)) } else { None }
    }

    pub(super) fn ibz_mat_2x2_inv_with_det_as_denom(mat: &IbzMat2x2) -> (bool, IbzMat2x2, Ibz) {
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
}
