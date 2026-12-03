//! Constant-time lattice reduction (reference
//! `quaternion/ref/lvlx/lll/{lll_config.h,lll_lg2.c,lehmer_xgcd.c,gaussian_xgcd.c,lll_dim4.c}`).
//!
//! A faithful port of the reference's fixed-point, constant-time reduction
//! package: Lehmer-style Lagrange-Gauss reduction in dimension 2 over `Z` and
//! `Z[i]`, and a fixed-schedule dimension-4 LLL followed by a constant-time
//! Minkowski selection for the dual of an `O0` ideal. Outputs (values and the
//! `ibz` bit-length bounds) are bit-identical to the reference. Loop counts,
//! bit lengths and shift bounds are public; the data path avoids
//! secret-dependent branches and memory indices, as in the reference.
//!
//! Word-level arithmetic follows the reference's compiled behaviour on
//! two's-complement machines: wrapping integer arithmetic and shift counts
//! taken modulo the word width.

#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]

use super::consts::QUATALG_PINFTY_P;
use super::ibz::Ibz;
use super::params::{QUAT_P_BITS, QUAT_SQRT_P_BITS, SECURITY_BITS};
use super::quat::{IbzMat2x2, IbzMat4x4, QuatLattice};
use core::hint::black_box;

// ---------------------------------------------------------------------------
// lll_config.h
// ---------------------------------------------------------------------------

const fn limb_align(bits: i32) -> i32 {
    ((bits + 63) / 64) * 64
}

const fn maxb(a: i32, b: i32) -> i32 {
    if a > b { a } else { b }
}

const fn log2(x: i32) -> i32 {
    63 - (x as u64).leading_zeros() as i32
}

const FP_LAMBDA: i32 = SECURITY_BITS as i32;
const FP_PRIME: i32 = QUAT_P_BITS;
const FP_NORM: i32 = FP_PRIME + FP_LAMBDA;
const FP_GAP_PUB: i32 = 2 * FP_NORM - FP_PRIME;
const FP_U_BITS: i32 = limb_align(FP_GAP_PUB / 4 + FP_LAMBDA / 2);
const FP_P_BITS: i32 = limb_align(2 * FP_U_BITS + FP_LAMBDA);
const FP_HEAD: i32 = FP_U_BITS;
const FP_L_BITS: i32 = limb_align(FP_P_BITS + FP_HEAD);
const FP_D_SHIFT: i32 = FP_PRIME - FP_LAMBDA - FP_LAMBDA / 2;
const FP_E_BITS: i32 = limb_align(2 * FP_NORM) - FP_D_SHIFT;
const BLOCK_U_BITS: i32 = limb_align(FP_GAP_PUB / 4 + FP_LAMBDA / 2);
const LG_OUTER_ITS: i32 = BLOCK_U_BITS / 8;
const LG_OUTER_MIN: i32 = 4;
const LG_OUTER_HALVE_ROUNDS: i32 = 3;
const GRAM_TOT_BITS: i32 = limb_align(maxb(FP_GAP_PUB + FP_LAMBDA, 0));
const GRAM_WORK_BITS: i32 = GRAM_TOT_BITS + 32;
const FP_NR_ROUNDS: i32 = 5;
const CT_LLL_TOURS: i32 = log2(FP_GAP_PUB) + 4;
const QUAT_HNF_BITS: i32 = FP_NORM + 2;
const QUAT_AINV_BITS: i32 = FP_U_BITS + 32;
const QUAT_AINVOUT_BITS: i32 = QUAT_AINV_BITS;
const QUAT_BASIS_BITS: i32 = limb_align(QUAT_HNF_BITS + QUAT_AINVOUT_BITS + 2);
const QUAT_GRAM_BITS: i32 = FP_E_BITS + 40;
const QUAT_GRAM_SHIFT: i32 = FP_D_SHIFT;

const DIM2_THRESHOLD: i32 = 30;
const DIM2_W: i32 = 2 * DIM2_THRESHOLD + 3;
const fn dim2_outer_its(inb: i32) -> i32 {
    inb / (DIM2_THRESHOLD - 1) + 1
}
const fn dim2_val_bits(inb: i32) -> i32 {
    inb + 1
}
const fn dim2_work_bits(inb: i32) -> i32 {
    dim2_val_bits(inb) + 32
}
const fn dim2_shift_max(inb: i32) -> i32 {
    maxb(dim2_val_bits(inb) - DIM2_THRESHOLD, 0)
}

const DIM2I_THRESHOLD: i32 = 27;
const DIM2I_W: i32 = 2 * DIM2I_THRESHOLD + 5;
const DIM2I_UP_SHIFT: i32 = 3;
const fn dim2i_req_drop(inb: i32) -> i32 {
    (maxb(inb - QUAT_SQRT_P_BITS, 0) + 1) / 2 + 1
}
const fn dim2i_outer_its(inb: i32) -> i32 {
    (dim2i_req_drop(inb) + DIM2I_THRESHOLD - 2) / (DIM2I_THRESHOLD - 1) + 4
}
const DIM2I_INNER_ITS: i32 = DIM2I_THRESHOLD + 1;
const fn dim2i_shift_max(inb: i32) -> i32 {
    maxb(dim2_val_bits(inb) - DIM2I_THRESHOLD, 0)
}
const fn dim2i_herm_bits(inb: i32) -> i32 {
    2 * dim2_val_bits(inb) + QUAT_P_BITS + 3
}

/// `floor(sqrt(p))` in hexadecimal (reference `QUAT_SQRT_P_HEX`).
const QUAT_SQRT_P_HEX: &str = match QUAT_P_BITS {
    326 => "6ed9eba16132a9cec95d0b5c1e2e0ee249760d331",
    505 => "14c8dc2e42397fd6c5c1722145a8a2ca6dc6227993ee3b5b295587cb652b43d2",
    _ => "41f83d9abfb41bd6b23c4654c2a2175832842012131573f2aa59916aca3991fcaec1b7c06fd19d2561ec",
};

fn lg_outer_its_for_round(round: i32) -> i32 {
    let shift = (if round > 1 { round - 1 } else { 0 }) / LG_OUTER_HALVE_ROUNDS;
    let its = LG_OUTER_ITS >> (if shift > 24 { 24 } else { shift });
    if its > LG_OUTER_MIN {
        its
    } else {
        LG_OUTER_MIN
    }
}

// ---------------------------------------------------------------------------
// mp_ct.h word-level helpers
// ---------------------------------------------------------------------------

#[inline]
fn ct_max0(e: i32) -> i32 {
    let sign_bit = (e as u32) >> 31;
    let mask_neg = 0u32.wrapping_sub(sign_bit);
    ((e as u32) & !mask_neg) as i32
}

#[inline]
fn ct_mask(condition: u64) -> u64 {
    black_box(((condition | condition.wrapping_neg()) >> 63).wrapping_neg())
}

#[inline]
fn ct_abs64(x: i64) -> u64 {
    let ux = x as u64;
    let mask = (x >> 63) as u64;
    (ux ^ mask).wrapping_sub(mask)
}

#[inline]
fn ct_shr_sat64(x: u64, s: u32) -> u64 {
    let in_range = ct_mask((s < 64) as u64);
    (x >> (s & 63)) & in_range
}

#[inline]
fn ct_negate_mask_i32(mask: u32, x: &mut i32) {
    let m = black_box(mask);
    let ux = *x as u32;
    *x = ((ux ^ m).wrapping_sub(m)) as i32;
}

#[inline]
fn ct_swap_u64(mask: u64, a: &mut u64, b: &mut u64) {
    let t = (*a ^ *b) & black_box(mask);
    *a ^= t;
    *b ^= t;
}

#[inline]
fn ct_swap_i32(mask: u32, a: &mut i32, b: &mut i32) {
    let t = (*a ^ *b) & black_box(mask as i32);
    *a ^= t;
    *b ^= t;
}

#[inline]
fn ct_swap_i64(mask: u64, a: &mut i64, b: &mut i64) {
    let t = (*a ^ *b) & (black_box(mask) as i64);
    *a ^= t;
    *b ^= t;
}

#[inline]
fn ct_select32(condition: bool, a: i32, b: i32) -> i32 {
    let mask = black_box((condition as i32).wrapping_neg());
    (a & mask) | (b & !mask)
}

/// `1` if `x != 0`, else `0`, as an opaque value.
///
/// A plain `(x != 0) as i32` fed into [`ct_select32`] lets LLVM see a
/// 0/1 operand and lower `test & mask` into a branch on the comparison
/// (`cmp; je`), which it did in [`select_basis`] on the secret Minkowski
/// candidates (found by the Valgrind harness). The barrier hides the
/// operand's range; the comparison itself stays a flag-setting `setcc`.
#[inline]
fn ct_is_nonzero01(x: i32) -> i32 {
    black_box((x != 0) as i32)
}

#[inline]
fn ct_max(a: i32, b: i32) -> i32 {
    ct_select32(a > b, a, b)
}

#[inline]
fn ct_min(a: i32, b: i32) -> i32 {
    ct_select32(a < b, a, b)
}

#[inline]
fn ct_select_u32(condition: bool, a: u32, b: u32) -> u32 {
    let mask = black_box((condition as u32).wrapping_neg());
    (a & mask) | (b & !mask)
}

#[inline]
fn ct_select_u64(condition: bool, a: u64, b: u64) -> u64 {
    let mask = black_box((condition as u64).wrapping_neg());
    (a & mask) | (b & !mask)
}

#[inline]
fn ct_max_u32(a: u32, b: u32) -> u32 {
    ct_select_u32(a > b, a, b)
}

#[inline]
fn ct_min_u32(a: u32, b: u32) -> u32 {
    ct_select_u32(a < b, a, b)
}

#[inline]
fn ct_max_u64(a: u64, b: u64) -> u64 {
    ct_select_u64(a > b, a, b)
}

#[inline]
fn ct_abs_sign_i64(scalar: i64) -> (u64, u64) {
    let u = scalar as u64;
    let mask = (scalar >> 63) as u64;
    ((u ^ mask).wrapping_sub(mask), mask & 1)
}

/// `floor(sqrt(n))` by a fixed 16-step masked binary search.
fn ct_isqrt_32(n: u32) -> u64 {
    let mut res: u32 = 0;
    for bit in (0..16).rev() {
        let temp = res | (1u32 << bit);
        let mask = black_box(((temp.wrapping_mul(temp) <= n) as u32).wrapping_neg());
        res = (mask & temp) | (!mask & res);
    }
    res as u64
}

#[inline]
fn ct_mul_high(a: i64, b: i64) -> i64 {
    ((a as i128 * b as i128) >> 64) as i64
}

#[inline]
fn ct_sqr_high(a: i64) -> u64 {
    ((a as i128 * a as i128) >> 64) as i64 as u64
}

fn ct_div_unsigned_nonzero(x: u64, y: u64) -> u64 {
    let mut q = 0u64;
    let mut r = 0u64;
    for i in (0..64).rev() {
        r = (r << 1) | ((x >> i) & 1);
        let diff = r.wrapping_sub(y);
        let borrow = ((!r & y) | ((!r | y) & diff)) >> 63;
        let mask = (1 - borrow).wrapping_neg();
        r = (diff & mask) | (r & !mask);
        q = (q << 1) | (1 & mask);
    }
    q
}

#[inline]
fn clz(x: u64) -> u32 {
    x.leading_zeros()
}

/// `__builtin_clrsbll`.
#[inline]
fn clrsb(x: i64) -> i32 {
    (x ^ (x >> 63)).leading_zeros() as i32 - 1
}

#[inline]
fn shl64(x: u64, k: i32) -> u64 {
    x.wrapping_shl(k as u32)
}

#[inline]
fn shl32(x: u32, k: u32) -> u32 {
    x.wrapping_shl(k)
}

#[inline]
fn sbc(mut x: Ibz, bound: i32) -> Ibz {
    x.set_bound_ct(bound);
    x
}

/// `~ibz_is_positive(x)` as a limb mask.
#[inline]
fn neg_mask(x: &Ibz) -> u64 {
    x.sign_mask()
}

// ---------------------------------------------------------------------------
// lll_lg2.c — block Gram materialisation and the Lehmer LG Gram kernel
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Gram2 {
    a: Ibz,
    b: Ibz,
    c: Ibz,
    e: i32,
}

const LG_LDL_WBITS: i32 = FP_E_BITS + 16;

fn quat_lll_materialise_block(dk: &Ibz, dkp1: &Ibz, mu: &Ibz, p: i32) -> Gram2 {
    let b_full = Ibz::ct_highmul_p(mu, dk, p, LG_LDL_WBITS);
    let mu_bfull = Ibz::ct_highmul_p(mu, &b_full, p, LG_LDL_WBITS);
    let c_full = dkp1.add_and_set_bound(&mu_bfull, LG_LDL_WBITS);
    let sum_ac = dk.add_and_set_bound(&c_full, LG_LDL_WBITS + 1);
    let bs = sum_ac.bitsize_ct();
    let e = ct_max0(bs - (GRAM_TOT_BITS - 1));
    let max_e = LG_LDL_WBITS + 1;
    Gram2 {
        a: dk.ct_shift(-e, max_e, GRAM_TOT_BITS),
        b: b_full.ct_shift(-e, max_e, GRAM_TOT_BITS),
        c: c_full.ct_shift(-e, max_e, GRAM_TOT_BITS),
        e,
    }
}

const THRESHOLD_PARAM: i32 = 29;
const EXTRACT_W_PARAM: i32 = 2 * THRESHOLD_PARAM + 3;
const LG_EXTRA_SHIFT_MAX: i32 = (GRAM_TOT_BITS - THRESHOLD_PARAM + 2) / 2;

fn fast_log2_ratio(a: u64, b: u64, clz_b: i32) -> i32 {
    let clz_a = clz(a | 1) as i32;
    let norm_a = shl64(a, clz_a) >> 2;
    let norm_b = shl64(b, clz_b) >> 2;
    let three_b = norm_b.wrapping_mul(3);
    let inc = (norm_a.wrapping_shl(1) >= three_b) as i32;
    let dec = (norm_a.wrapping_shl(2) < three_b) as i32;
    (clz_b - clz_a) + inc - dec
}

fn partial_gram_msb(mut a: u64, mut b: i64, mut c: u64, swap: bool) -> [[i32; 2]; 2] {
    let (mut u00, mut u01, mut u10, mut u11) = (1i32, 0i32, 0i32, 1i32);
    let mut valid_mask = u64::MAX;
    let global_swap_mask = ct_mask(swap as u64);
    for _ in 0..THRESHOLD_PARAM / 2 + 2 {
        valid_mask &= !ct_mask(((a == 0) | (c == 0)) as u64);
        let negate_mask = ct_mask((b < 0) as u64) & valid_mask;
        let b_abs = ct_abs64(b);
        b = b_abs as i64;
        ct_negate_mask_i32(negate_mask as u32, &mut u00);
        ct_negate_mask_i32(negate_mask as u32, &mut u10);
        let swap_mask = ct_mask((c < a) as u64) & valid_mask;
        valid_mask &= !swap_mask | global_swap_mask;
        let actual_swap = swap_mask & global_swap_mask;
        ct_swap_u64(actual_swap, &mut a, &mut c);
        ct_swap_i32(actual_swap as u32, &mut u00, &mut u01);
        ct_swap_i32(actual_swap as u32, &mut u10, &mut u11);
        valid_mask &= !ct_mask((b_abs.wrapping_mul(2) <= a) as u64);
        let clz_a = clz(a | 1);
        let clz_c = clz(c | 1);
        let lim = (64 - EXTRACT_W_PARAM + THRESHOLD_PARAM) as u32;
        valid_mask &= !ct_mask(((clz_a >= lim) | (clz_c >= lim)) as u64);
        let mut k = fast_log2_ratio(b_abs, a, clz_a as i32);
        k = ct_max(0, k);
        let t = shl64(b_abs, k + 1).wrapping_sub(shl64(a, 2 * k));
        c = c.wrapping_sub(t & valid_mask);
        b = b.wrapping_sub((shl64(a, k) & valid_mask) as i64);
        u01 = u01.wrapping_sub((shl32(u00 as u32, k as u32) & (valid_mask as u32)) as i32);
        u11 = u11.wrapping_sub((shl32(u10 as u32, k as u32) & (valid_mask as u32)) as i32);
    }
    [[u00, u01], [u10, u11]]
}

fn apply_matrix_2x2_shift(g: &mut Gram2, m: &[[i32; 2]; 2], extra_shift: i32, wbits: i32) {
    let (m00, m01, m10, m11) = (m[0][0], m[0][1], m[1][0], m[1][1]);
    let c_a0 = m00.wrapping_mul(m00);
    let c_a1 = 2i32.wrapping_mul(m00).wrapping_mul(m10);
    let c_a2 = m10.wrapping_mul(m10);
    let c_b0 = m00.wrapping_mul(m01);
    let c_b1 = m00.wrapping_mul(m11).wrapping_add(m01.wrapping_mul(m10));
    let c_b2 = m10.wrapping_mul(m11);
    let c_c0 = m01.wrapping_mul(m01);
    let c_c1 = 2i32.wrapping_mul(m01).wrapping_mul(m11);
    let c_c2 = m11.wrapping_mul(m11);
    let (a, b, c) = (g.a, g.b, g.c);

    let mut na = a.mul_by_int_and_set_bound(c_a0, wbits);
    na = na.add_and_set_bound(&b.mul_by_int_and_set_bound(c_a1, wbits), wbits);
    na = na.add_and_set_bound(&c.mul_by_int_and_set_bound(c_a2, wbits), wbits);

    let a_shifted = a.ct_shl(extra_shift, LG_EXTRA_SHIFT_MAX, wbits);
    let b_shifted = b.ct_shl(extra_shift, LG_EXTRA_SHIFT_MAX, wbits);
    let mut nb = a_shifted.mul_by_int_and_set_bound(c_b0, wbits);
    nb = nb.add_and_set_bound(&b.mul_by_int_and_set_bound(c_b1, wbits), wbits);
    nb = nb.add_and_set_bound(&c.mul_by_int_and_set_bound(c_b2, wbits), wbits);

    let a_shifted = a.ct_shl(2 * extra_shift, 2 * LG_EXTRA_SHIFT_MAX, wbits);
    let mut nc = a_shifted.mul_by_int_and_set_bound(c_c0, wbits);
    nc = nc.add_and_set_bound(&b_shifted.mul_by_int_and_set_bound(c_c1, wbits), wbits);
    nc = nc.add_and_set_bound(&c.mul_by_int_and_set_bound(c_c2, wbits), wbits);
    g.a = na;
    g.b = nb;
    g.c = nc;
}

fn apply_matrix_to_u_shift(u: &mut [[Ibz; 2]; 2], m: &[[i32; 2]; 2], extra_shift: i32) {
    let f = FP_U_BITS;
    let nu00 = u[0][0]
        .mul_by_int_and_set_bound(m[0][0], f)
        .add_and_set_bound(&u[0][1].mul_by_int_and_set_bound(m[1][0], f), f);
    let nu10 = u[1][0]
        .mul_by_int_and_set_bound(m[0][0], f)
        .add_and_set_bound(&u[1][1].mul_by_int_and_set_bound(m[1][0], f), f);
    let us = u[0][0].ct_shl(extra_shift, LG_EXTRA_SHIFT_MAX, f);
    let nu01 = us
        .mul_by_int_and_set_bound(m[0][1], f)
        .add_and_set_bound(&u[0][1].mul_by_int_and_set_bound(m[1][1], f), f);
    let us = u[1][0].ct_shl(extra_shift, LG_EXTRA_SHIFT_MAX, f);
    let nu11 = us
        .mul_by_int_and_set_bound(m[0][1], f)
        .add_and_set_bound(&u[1][1].mul_by_int_and_set_bound(m[1][1], f), f);
    u[0][0] = nu00;
    u[1][0] = nu10;
    u[0][1] = nu01;
    u[1][1] = nu11;
}

fn quat_lll_gram_lehmer(g: &mut Gram2, outer_iters: i32) -> [[Ibz; 2]; 2] {
    let mut u = [
        [
            sbc(Ibz::set(1, 2), FP_U_BITS),
            sbc(Ibz::set(0, 2), FP_U_BITS),
        ],
        [
            sbc(Ibz::set(0, 2), FP_U_BITS),
            sbc(Ibz::set(1, 2), FP_U_BITS),
        ],
    ];
    g.a.set_bound_ct(GRAM_WORK_BITS);
    g.b.set_bound_ct(GRAM_WORK_BITS);
    g.c.set_bound_ct(GRAM_WORK_BITS);
    for _ in 0..outer_iters {
        let diff = g.c.sub(&g.a);
        let borrow = neg_mask(&diff);
        Ibz::cswap(&mut g.a, &mut g.c, borrow);
        {
            let [r0, r1] = &mut u;
            let [a0, b0] = r0;
            Ibz::cswap(a0, b0, borrow);
            let [a1, b1] = r1;
            Ibz::cswap(a1, b1, borrow);
        }
        let bits_a = g.a.bitsize_ct();
        let bits_c = g.c.bitsize_ct();
        let rho = bits_c - bits_a;
        let large_diff = rho >= THRESHOLD_PARAM;
        let bits_from_c = ct_max(bits_c - EXTRACT_W_PARAM, 0);
        let extra_shift = ct_select32(large_diff, (rho - THRESHOLD_PARAM + 2) / 2, 0);
        let bits_from_a = ct_select32(large_diff, bits_from_c - 2 * extra_shift, bits_from_c);
        let bits_from_b = ct_select32(large_diff, bits_from_c - extra_shift, bits_from_c);
        let pa = g.a.extract_u64(bits_from_a);
        let pb = g.b.extract_i64(bits_from_b);
        let pc = g.c.extract_u64(bits_from_c);
        let m = partial_gram_msb(pa, pb, pc, !large_diff);
        apply_matrix_2x2_shift(g, &m, extra_shift, GRAM_WORK_BITS);
        apply_matrix_to_u_shift(&mut u, &m, extra_shift);
    }
    for r in u.iter_mut() {
        for x in r.iter_mut() {
            x.set_bound_ct(FP_U_BITS);
        }
    }
    u
}

// ---------------------------------------------------------------------------
// lehmer_xgcd.c — dimension 2 over Z
// ---------------------------------------------------------------------------

fn partial_xgcd_msb(mut a: u64, mut b: u64, sqrta: u64, swap: bool) -> [[i32; 2]; 2] {
    let (mut u00, mut u01, mut u10, mut u11) = (1i32, 0i32, 0i32, 1i32);
    let mut valid_mask = u64::MAX;
    let global_swap_mask = ct_mask(swap as u64);
    for _ in 0..DIM2_THRESHOLD + 1 {
        valid_mask &= !ct_mask(((a == 0) | (b == 0)) as u64);
        let swap_mask = ct_mask((a < b) as u64) & valid_mask;
        valid_mask &= !swap_mask | global_swap_mask;
        let actual_swap = swap_mask & global_swap_mask;
        ct_swap_u64(actual_swap, &mut a, &mut b);
        ct_swap_i32(actual_swap as u32, &mut u00, &mut u10);
        ct_swap_i32(actual_swap as u32, &mut u01, &mut u11);
        valid_mask &= !ct_mask((b < sqrta) as u64);
        let lza = clz(a | 1);
        let lzb = clz(b | 1);
        valid_mask &=
            !ct_mask(((lza > DIM2_THRESHOLD as u32) | (lzb > DIM2_THRESHOLD as u32)) as u64);
        let mut k = lzb.wrapping_sub(lza) & (valid_mask as u32);
        let b_shifted = b.wrapping_shl(k);
        k = k.wrapping_sub(1 & (ct_mask((b_shifted > a) as u64) as u32));
        k &= valid_mask as u32;
        a = a.wrapping_sub(b.wrapping_shl(k) & valid_mask);
        u00 = u00.wrapping_sub((shl32(u10 as u32, k) & (valid_mask as u32)) as i32);
        u01 = u01.wrapping_sub((shl32(u11 as u32, k) & (valid_mask as u32)) as i32);
    }
    [[u00, u01], [u10, u11]]
}

#[inline]
fn lg_window_u64(x: &Ibz, off: i32) -> u64 {
    shl64(x.extract_u64(ct_max0(off)), ct_max0(off.wrapping_neg()))
}

#[inline]
fn lg_window_i64(x: &Ibz, off: i32) -> i64 {
    shl64(
        x.extract_i64(ct_max0(off)) as u64,
        ct_max0(off.wrapping_neg()),
    ) as i64
}

fn ct_apply_matrix(a: &mut Ibz, b: &mut Ibz, m: &[[i32; 2]; 2], extra_shift: i32, det_bits: i32) {
    let wbits = dim2_work_bits(det_bits);
    let vbits = dim2_val_bits(det_bits);
    let t1 = a.mul_by_int_and_set_bound(m[1][0], wbits);
    let t2 = b.ct_shl(extra_shift, dim2_shift_max(det_bits), wbits);
    let t2 = t2.mul_by_int_and_set_bound(m[0][1], wbits);
    *a = a.mul_by_int_and_set_bound(m[0][0], wbits);
    *a = a.add_and_set_bound(&t2, vbits);
    *b = b.mul_by_int_and_set_bound(m[1][1], wbits);
    *b = b.add_and_set_bound(&t1, vbits);
}

fn ct_size_reduce(a: &mut Ibz, b: &Ibz, mu: i32, extra_shift: i32, det_bits: i32) {
    let t1 = b.ct_shl(
        extra_shift,
        dim2_shift_max(det_bits),
        dim2_work_bits(det_bits),
    );
    let t1 = t1.mul_by_int_and_set_bound(mu, dim2_work_bits(det_bits));
    *a = a.add_and_set_bound(&t1, dim2_val_bits(det_bits));
}

fn normalize_pair(aa: &mut Ibz, bb: &mut Ibz, cc: &mut Ibz, dd: &mut Ibz) {
    let neg_a = neg_mask(aa);
    *aa = aa.cneg(neg_a);
    *cc = cc.cneg(neg_a);
    let neg_b = neg_mask(bb);
    *bb = bb.cneg(neg_b);
    *dd = dd.cneg(neg_b);
}

fn partial_xgcd_lehmer(
    aa: &mut Ibz,
    bb: &mut Ibz,
    cc: &mut Ibz,
    dd: &mut Ibz,
    outer_iters: i32,
    det_bits: i32,
) {
    let det = sbc(aa.mul(dd), dim2_val_bits(det_bits));
    let ba = det.bitsize_ct();
    let shift_2k = (ba - DIM2_THRESHOLD) & !1;
    let shift_k = shift_2k / 2;
    let a_trunc = lg_window_u64(&det, shift_2k) as u32;
    let sqrta_trunc = ct_isqrt_32(a_trunc);
    for _ in 0..outer_iters {
        let diff = aa.sub(bb);
        let borrow = neg_mask(&diff);
        Ibz::cswap(aa, bb, borrow);
        Ibz::cswap(cc, dd, borrow);
        let bits_a = aa.bitsize_ct();
        let bits_b = bb.bitsize_ct();
        let rho = bits_a - bits_b + 1;
        let bits_from_a = bits_a - DIM2_W;
        let large_diff = rho >= DIM2_THRESHOLD;
        let bits_from_b = ct_select32(
            large_diff,
            bits_b - (DIM2_W - DIM2_THRESHOLD + 1),
            bits_from_a,
        );
        let extra_shift = ct_select32(large_diff, rho - DIM2_THRESHOLD, 0);
        let pa = lg_window_u64(aa, bits_from_a);
        let pb = lg_window_u64(bb, bits_from_b);
        let diff_sh = bits_from_b - shift_k;
        let shift_right = ct_min(16, ct_max0(diff_sh));
        let mut psqrta = (sqrta_trunc >> shift_right) as i64;
        let shift_left = ct_select32(diff_sh <= -48, 0, ct_max0(diff_sh.wrapping_neg()));
        psqrta = shl64(psqrta as u64, shift_left) as i64;
        psqrta |= ct_mask((diff_sh <= -48) as u64) as i64;
        let m = partial_xgcd_msb(pa, pb, psqrta as u64, !large_diff);
        ct_apply_matrix(aa, bb, &m, extra_shift, det_bits);
        ct_apply_matrix(cc, dd, &m, extra_shift, det_bits);
        normalize_pair(aa, bb, cc, dd);
    }
}

fn sizered_msb(a: u64, b: u64, c: i64, d: i64) -> i32 {
    let v1_shift = ct_min(clz(b | 1) as i32 - 1, clrsb(d | 1));
    let b_shifted = shl64(b, v1_shift) as i64;
    let d_shifted = shl64(d as u64, v1_shift) as i64;
    let num = (ct_mul_high(a as i64, b_shifted) >> 1).wrapping_add(ct_mul_high(c, d_shifted) >> 1);
    let denom =
        (ct_mul_high(b as i64, b_shifted) >> 1).wrapping_add(ct_mul_high(d, d_shifted) >> 1);
    let (num_abs, num_sign) = ct_abs_sign_i64(num);
    let k_abs = ct_div_unsigned_nonzero(
        num_abs.wrapping_mul(2).wrapping_add(denom as u64),
        (denom as u64).wrapping_mul(2),
    );
    let mask = (num_sign & 1).wrapping_neg();
    let signed_u = (k_abs ^ mask).wrapping_add(num_sign);
    (signed_u as i64 as i32).wrapping_neg()
}

fn sizered_lehmer(
    aa: &mut Ibz,
    bb: &mut Ibz,
    cc: &mut Ibz,
    dd: &mut Ibz,
    outer_iters: i32,
    det_bits: i32,
) {
    for _ in 0..outer_iters {
        let bits_a = aa.bitsize_ct();
        let bits_b = bb.bitsize_ct();
        let bits_c = cc.bitsize_ct();
        let bits_d = dd.bitsize_ct();
        let bits_v1 = ct_max(bits_b, bits_d);
        let bits_v2 = ct_max(bits_a, bits_c);
        let bits_max = ct_max(bits_v1, bits_v2);
        let rho = bits_max - bits_v1 + 1;
        let bits_from_v2 = bits_max - DIM2_W;
        let large_diff = rho >= DIM2_THRESHOLD;
        let bits_from_v1 = ct_select32(
            large_diff,
            bits_v1 - (DIM2_W - DIM2_THRESHOLD + 1),
            bits_from_v2,
        );
        let extra_shift = ct_select32(large_diff, rho - DIM2_THRESHOLD, 0);
        let pa = lg_window_u64(aa, bits_from_v2);
        let pb = lg_window_u64(bb, bits_from_v1);
        let pc = lg_window_i64(cc, bits_from_v2);
        let pd = lg_window_i64(dd, bits_from_v1);
        let mu = sizered_msb(pa, pb, pc, pd);
        ct_size_reduce(aa, bb, mu, extra_shift, det_bits);
        ct_size_reduce(cc, dd, mu, extra_shift, det_bits);
        normalize_pair(aa, bb, cc, dd);
    }
}

/// Lagrange-Gauss reduction of a 2x2 basis in HNF form
/// `[[A/g, 0], [B, g]]` with `det = A <= 2^det_bits` (reference
/// `quat_lll_dim2_short_basis`).
pub(crate) fn quat_lll_dim2_short_basis(basis: &IbzMat2x2, det_bits: i32) -> IbzMat2x2 {
    let outer_iters = dim2_outer_its(det_bits);
    let mut r = *basis;
    for i in 0..2 {
        for j in 0..2 {
            r.m[i][j].set_bound_ct(dim2_val_bits(det_bits));
        }
    }
    let [[mut a, mut b], [mut c, mut d]] = r.m;
    partial_xgcd_lehmer(&mut a, &mut b, &mut c, &mut d, outer_iters, det_bits);
    sizered_lehmer(&mut a, &mut b, &mut c, &mut d, outer_iters, det_bits);
    sizered_lehmer(&mut b, &mut a, &mut d, &mut c, 1, det_bits);

    let bits_a = a.bitsize_ct();
    let bits_b = b.bitsize_ct();
    let bits_c = c.bitsize_ct();
    let bits_d = d.bitsize_ct();
    let bits_v1 = ct_max(bits_b, bits_d);
    let bits_v2 = ct_max(bits_a, bits_c);
    let bits_max = ct_max(bits_v1, bits_v2);
    let bits_from_vecs = ct_select32(bits_max >= DIM2_W, bits_max - DIM2_W, 0);
    let up = ct_max0(DIM2_W - 1 - bits_max);
    let pa = shl64(a.extract_i64(bits_from_vecs) as u64, up) as i64;
    let pb = shl64(b.extract_i64(bits_from_vecs) as u64, up) as i64;
    let pc = shl64(c.extract_i64(bits_from_vecs) as u64, up) as i64;
    let pd = shl64(d.extract_i64(bits_from_vecs) as u64, up) as i64;
    let norm_v1 = ct_sqr_high(pa).wrapping_add(ct_sqr_high(pc));
    let norm_v2 = ct_sqr_high(pb).wrapping_add(ct_sqr_high(pd));
    let swap_mask = ct_mask((norm_v1 > norm_v2) as u64);
    Ibz::cswap(&mut a, &mut b, swap_mask);
    Ibz::cswap(&mut c, &mut d, swap_mask);
    IbzMat2x2 {
        m: [[a, b], [c, d]],
    }
}

/// `x² + y² = p` for a prime `p ≡ 1 mod 4` given `r² ≡ −1 mod p`
/// (reference `quat_lll_dim2_sumofsquares`); returns `(x, y)`.
pub(crate) fn quat_lll_dim2_sumofsquares(p: &Ibz, r: &Ibz) -> (Ibz, Ibz) {
    let det_bits = maxb(p.get_bound(), r.get_bound());
    let outer_iters = dim2_outer_its(det_bits);
    let vb = dim2_val_bits(det_bits);
    let mut a = sbc(*p, vb);
    let mut b = sbc(*r, vb);
    let mut c = sbc(Ibz::set(0, 2), vb);
    let mut d = sbc(Ibz::set(1, 2), vb);
    partial_xgcd_lehmer(&mut a, &mut b, &mut c, &mut d, outer_iters, det_bits);
    (b.abs(), d.abs())
}

// ---------------------------------------------------------------------------
// gaussian_xgcd.c — dimension 2 over Z[i]
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct CtComplex {
    re: Ibz,
    im: Ibz,
}

#[derive(Clone, Copy)]
struct I32c {
    re: i32,
    im: i32,
}

#[derive(Clone, Copy)]
struct I64c {
    re: i64,
    im: i64,
}

fn ct_complex_mul_si(a: &CtComplex, s: I32c, wbits: i32) -> CtComplex {
    let t1 = a.re.mul_by_int_and_set_bound(s.re, wbits);
    let t2 = a.im.mul_by_int_and_set_bound(s.im.wrapping_neg(), wbits);
    let res_re = t1.add_and_set_bound(&t2, wbits);
    let t1 = a.re.mul_by_int_and_set_bound(s.im, wbits);
    let t2 = a.im.mul_by_int_and_set_bound(s.re, wbits);
    let res_im = t1.add_and_set_bound(&t2, wbits);
    CtComplex {
        re: res_re,
        im: res_im,
    }
}

fn ct_complex_shift_left(a: &CtComplex, extra_shift: i32, max_shift: i32, wbits: i32) -> CtComplex {
    CtComplex {
        re: a.re.ct_shl(extra_shift, max_shift, wbits),
        im: a.im.ct_shl(extra_shift, max_shift, wbits),
    }
}

fn ct_complex_add(a: &CtComplex, b: &CtComplex, vbits: i32) -> CtComplex {
    CtComplex {
        re: a.re.add_and_set_bound(&b.re, vbits),
        im: a.im.add_and_set_bound(&b.im, vbits),
    }
}

fn ct_complex_sizeinbase_2(a: &CtComplex) -> u32 {
    ct_max_u32(a.re.bitsize_ct() as u32, a.im.bitsize_ct() as u32)
}

fn ct_complex_cond_swap(mask: u64, a: &mut CtComplex, b: &mut CtComplex) {
    Ibz::cswap(&mut a.re, &mut b.re, mask);
    Ibz::cswap(&mut a.im, &mut b.im, mask);
}

#[inline]
fn ct_norm64_approx(a: I64c) -> u64 {
    ct_sqr_high(a.re).wrapping_add(ct_sqr_high(a.im))
}

fn ct_swap_i32c(mask: u32, a: &mut I32c, b: &mut I32c) {
    ct_swap_i32(mask, &mut a.re, &mut b.re);
    ct_swap_i32(mask, &mut a.im, &mut b.im);
}

fn ct_swap_i64c(mask: u64, a: &mut I64c, b: &mut I64c) {
    ct_swap_i64(mask, &mut a.re, &mut b.re);
    ct_swap_i64(mask, &mut a.im, &mut b.im);
}

fn ct_mul_i32c(a: I32c, b: I32c) -> I32c {
    I32c {
        re: a
            .re
            .wrapping_mul(b.re)
            .wrapping_sub(a.im.wrapping_mul(b.im)),
        im: a
            .re
            .wrapping_mul(b.im)
            .wrapping_add(a.im.wrapping_mul(b.re)),
    }
}

/// `x << k` for a secret `k < 64`, the amount behind its own optimisation
/// barrier. Two such shifts by one shared amount (the parts of a complex
/// number) were SLP-vectorised on i686 into one SSE2 `psllq` with the
/// amount in an XMM register. That instruction takes the same time for
/// every amount, but Valgrind's memcheck requires the count of a vector
/// shift to be defined and reports it; with a barrier per lane the two
/// amounts are no longer provably equal and the shifts stay scalar.
#[inline]
fn shl64_secret(x: u64, k: u32) -> u64 {
    x.wrapping_shl(black_box(k))
}

fn ct_shift_i64c(a: I64c, k: u32) -> I64c {
    I64c {
        re: shl64_secret(a.re as u64, k) as i64,
        im: shl64_secret(a.im as u64, k) as i64,
    }
}

fn ct_shift_i32c(a: I32c, k: u32) -> I32c {
    I32c {
        re: (a.re as u32).wrapping_shl(k) as i32,
        im: (a.im as u32).wrapping_shl(k) as i32,
    }
}

fn ct_apply_matrix_gaussian(
    a: &mut CtComplex,
    b: &mut CtComplex,
    m: &[[I32c; 2]; 2],
    extra_shift: i32,
    in_bits: i32,
) {
    let wbits = dim2_work_bits(in_bits);
    let vbits = dim2_val_bits(in_bits);
    let t1 = ct_complex_mul_si(a, m[1][0], wbits);
    let t2 = ct_complex_shift_left(b, extra_shift, dim2i_shift_max(in_bits), wbits);
    let t2 = ct_complex_mul_si(&t2, m[0][1], wbits);
    *a = ct_complex_mul_si(a, m[0][0], wbits);
    *a = ct_complex_add(a, &t2, vbits);
    *b = ct_complex_mul_si(b, m[1][1], wbits);
    *b = ct_complex_add(b, &t1, vbits);
}

fn ceil_log2_diff_u64(a: u64, b: u64) -> i32 {
    let clz_a = clz(a | 1) as i32;
    let clz_b = clz(b | 1) as i32;
    let d = clz_b - clz_a;
    let sign_bit = (d as u32) >> 31;
    let mask_neg = black_box(0u32.wrapping_sub(sign_bit));
    let shift_b = (d as u32) & !mask_neg;
    let shift_a = (d.wrapping_neg() as u32) & mask_neg;
    let shifted_b = b.wrapping_shl(shift_b);
    let shifted_a = a.wrapping_shl(shift_a);
    let cond = (shifted_b.wrapping_sub(shifted_a) >> 63) as i32;
    d + cond
}

fn round_ratio_62bit_ct(a: i64, b: u64) -> i32 {
    let max_abs = ct_abs64(a);
    let t1 = b >> 1;
    let t2 = b.wrapping_add(t1);
    let is_1 = (max_abs > t1) as u32;
    let is_2 = (max_abs > t2) as u32;
    let res_abs = is_1 + is_2;
    let sign_mask = (a >> 63) as u32;
    ((res_abs ^ sign_mask).wrapping_sub(sign_mask)) as i32
}

#[allow(clippy::too_many_arguments)]
fn lg_gaussian_inner(
    mut a: I64c,
    mut b: I64c,
    mut c: I64c,
    mut d: I64c,
    swap: bool,
    mut bits_from_v1: i32,
    mut bits_from_v2: i32,
) -> [[I32c; 2]; 2] {
    let mut u00 = I32c { re: 1, im: 0 };
    let mut u01 = I32c { re: 0, im: 0 };
    let mut u10 = I32c { re: 0, im: 0 };
    let mut u11 = I32c { re: 1, im: 0 };
    let mut valid_mask = u64::MAX;
    let global_swap_mask = ct_mask(swap as u64);
    let lim = DIM2I_THRESHOLD + (64 - DIM2I_UP_SHIFT - DIM2I_W);
    for _ in 0..DIM2I_INNER_ITS {
        let clz_a = clz(ct_abs64(a.re) | ct_abs64(a.im) | 1);
        let clz_b = clz(ct_abs64(b.re) | ct_abs64(b.im) | 1);
        let clz_c = clz(ct_abs64(c.re) | ct_abs64(c.im) | 1);
        let clz_d = clz(ct_abs64(d.re) | ct_abs64(d.im) | 1);
        let mut base_shift_v1 = ct_max0(ct_min_u32(clz_a, clz_c) as i32 - DIM2I_UP_SHIFT);
        let mut base_shift_v2 = ct_max0(ct_min_u32(clz_b, clz_d) as i32 - DIM2I_UP_SHIFT);
        let stop_v1 = ct_mask((base_shift_v1 > lim) as u64) & ct_mask((bits_from_v1 > 0) as u64);
        let stop_v2 = ct_mask((base_shift_v2 > lim) as u64) & ct_mask((bits_from_v2 > 0) as u64);
        valid_mask = black_box(valid_mask & !(stop_v1 | stop_v2));

        let mut a_base = ct_shift_i64c(a, base_shift_v1 as u32);
        let mut b_base = ct_shift_i64c(b, base_shift_v2 as u32);
        let mut c_base = ct_shift_i64c(c, base_shift_v1 as u32);
        let mut d_base = ct_shift_i64c(d, base_shift_v2 as u32);
        let mut na = ct_norm64_approx(a_base).wrapping_add(ct_norm64_approx(c_base));
        let mut nb = ct_norm64_approx(b_base).wrapping_add(ct_norm64_approx(d_base));

        let mut base_shift_rel = base_shift_v2 - base_shift_v1;
        let v1_right =
            ct_select32(base_shift_rel < 0, (-2i32).wrapping_mul(base_shift_rel), 0) as u32;
        let v2_right = ct_select32(base_shift_rel > 0, 2i32.wrapping_mul(base_shift_rel), 0) as u32;
        let lt_mask = ((ct_shr_sat64(na, v1_right).wrapping_sub(ct_shr_sat64(nb, v2_right))) >> 63)
            .wrapping_neg();
        let swap_mask = black_box(lt_mask & valid_mask);
        valid_mask = black_box(valid_mask & (!swap_mask | global_swap_mask));
        let actual_swap = black_box(swap_mask & global_swap_mask);
        ct_swap_u64(actual_swap, &mut na, &mut nb);
        ct_swap_i64c(actual_swap, &mut a, &mut b);
        ct_swap_i64c(actual_swap, &mut c, &mut d);
        ct_swap_i32c(actual_swap as u32, &mut u00, &mut u10);
        ct_swap_i32c(actual_swap as u32, &mut u01, &mut u11);
        ct_swap_i64c(actual_swap, &mut a_base, &mut b_base);
        ct_swap_i64c(actual_swap, &mut c_base, &mut d_base);
        ct_swap_i32(actual_swap as u32, &mut base_shift_v1, &mut base_shift_v2);
        ct_swap_i32(actual_swap as u32, &mut bits_from_v1, &mut bits_from_v2);

        base_shift_rel = base_shift_v2 - base_shift_v1;
        let x = ct_mul_high(a_base.re, b_base.re)
            .wrapping_add(ct_mul_high(a_base.im, b_base.im))
            .wrapping_add(ct_mul_high(c_base.re, d_base.re))
            .wrapping_add(ct_mul_high(c_base.im, d_base.im));
        let y = ct_mul_high(a_base.im, b_base.re)
            .wrapping_sub(ct_mul_high(a_base.re, b_base.im))
            .wrapping_add(ct_mul_high(c_base.im, d_base.re))
            .wrapping_sub(ct_mul_high(c_base.re, d_base.im));
        let x_abs = ct_abs64(x);
        let y_abs = ct_abs64(y);

        let s = ceil_log2_diff_u64(ct_max_u64(x_abs, y_abs), nb) - 1;
        let k = ct_select_u32(base_shift_rel + s < 0, 0, (base_shift_rel + s) as u32);
        let b_shifted = ct_shift_i64c(b, k);
        let d_shifted = ct_shift_i64c(d, k);
        let shift_diff = base_shift_rel.wrapping_sub(k as i32);
        let shift_left_x = (shift_diff & !(shift_diff >> 31)) as u32;
        let nsd = shift_diff.wrapping_neg();
        let shift_left_nb = (nsd & !(nsd >> 31)) as u32;
        let x_adj = shl64_secret(x as u64, shift_left_x) as i64;
        let y_adj = shl64_secret(y as u64, shift_left_x) as i64;
        let nb_adj = nb.wrapping_shl(shift_left_nb);

        let xr = round_ratio_62bit_ct(x_adj, nb_adj);
        let yr = round_ratio_62bit_ct(y_adj, nb_adj);

        let zero_reduction = ct_mask((xr == 0) as u64) & ct_mask((yr == 0) as u64);
        valid_mask = black_box(valid_mask & !zero_reduction);

        let (xr64, yr64) = (xr as i64, yr as i64);
        let bf_re = xr64
            .wrapping_mul(b_shifted.re)
            .wrapping_sub(yr64.wrapping_mul(b_shifted.im));
        let bf_im = xr64
            .wrapping_mul(b_shifted.im)
            .wrapping_add(yr64.wrapping_mul(b_shifted.re));
        let df_re = xr64
            .wrapping_mul(d_shifted.re)
            .wrapping_sub(yr64.wrapping_mul(d_shifted.im));
        let df_im = xr64
            .wrapping_mul(d_shifted.im)
            .wrapping_add(yr64.wrapping_mul(d_shifted.re));
        a.re = a.re.wrapping_sub(((bf_re as u64) & valid_mask) as i64);
        a.im = a.im.wrapping_sub(((bf_im as u64) & valid_mask) as i64);
        c.re = c.re.wrapping_sub(((df_re as u64) & valid_mask) as i64);
        c.im = c.im.wrapping_sub(((df_im as u64) & valid_mask) as i64);
        let q = I32c { re: xr, im: yr };
        let u10s = ct_mul_i32c(q, ct_shift_i32c(u10, k));
        let u11s = ct_mul_i32c(q, ct_shift_i32c(u11, k));
        let vm = valid_mask as u32;
        u00.re = (u00.re as u32).wrapping_sub(u10s.re as u32 & vm) as i32;
        u00.im = (u00.im as u32).wrapping_sub(u10s.im as u32 & vm) as i32;
        u01.re = (u01.re as u32).wrapping_sub(u11s.re as u32 & vm) as i32;
        u01.im = (u01.im as u32).wrapping_sub(u11s.im as u32 & vm) as i32;
    }
    [[u00, u01], [u10, u11]]
}

/// Multiplies `(key, rest...)` by the unit of `Z[i]` making both parts of
/// `key` non-negative.
fn orient_canonical(key: &mut CtComplex, rest: &mut [&mut CtComplex]) {
    let neg_re = neg_mask(&key.re);
    let neg_im = neg_mask(&key.im);
    let swap_mask = neg_re ^ neg_im;
    let apply_swap = |t: &mut CtComplex| {
        Ibz::cswap(&mut t.re, &mut t.im, swap_mask);
        t.re = t.re.cneg(swap_mask);
    };
    apply_swap(key);
    for t in rest.iter_mut() {
        apply_swap(t);
    }
    let neg = neg_mask(&key.re) | neg_mask(&key.im);
    let apply_neg = |t: &mut CtComplex| {
        t.re = t.re.cneg(neg);
        t.im = t.im.cneg(neg);
    };
    apply_neg(key);
    for t in rest.iter_mut() {
        apply_neg(t);
    }
}

#[allow(clippy::too_many_arguments)]
fn lehmer_gaussian(
    aa: &mut CtComplex,
    bb: &mut CtComplex,
    cc: &mut CtComplex,
    dd: &mut CtComplex,
    ee: &mut CtComplex,
    ff: &mut CtComplex,
    outer_iters: i32,
    in_bits: i32,
) {
    for _ in 0..outer_iters {
        let bits_a = ct_complex_sizeinbase_2(aa) as i32;
        let bits_b = ct_complex_sizeinbase_2(bb) as i32;
        let bits_c = ct_complex_sizeinbase_2(cc) as i32;
        let bits_d = ct_complex_sizeinbase_2(dd) as i32;
        let mut bits_v1 = ct_max(bits_a, bits_c);
        let mut bits_v2 = ct_max(bits_b, bits_d);
        let swap_mask = ct_mask((bits_v1 < bits_v2) as u64);
        ct_complex_cond_swap(swap_mask, aa, bb);
        ct_complex_cond_swap(swap_mask, cc, dd);
        ct_complex_cond_swap(swap_mask, ee, ff);
        ct_swap_i32(swap_mask as u32, &mut bits_v1, &mut bits_v2);

        let rho = bits_v1 - bits_v2 + 1;
        let bits_from_v1 = ct_select32(bits_v1 >= DIM2I_W, bits_v1 - DIM2I_W, 0);
        let large_diff = rho >= DIM2I_THRESHOLD;
        let bfv2_ideal = ct_max0(bits_v2 - (DIM2I_W - DIM2I_THRESHOLD + 1));
        let bits_from_v2 = ct_select32(large_diff, bfv2_ideal, bits_from_v1);
        let extra_shift = ct_select32(large_diff, rho - DIM2I_THRESHOLD, 0);

        let pa = I64c {
            re: aa.re.extract_i64(bits_from_v1),
            im: aa.im.extract_i64(bits_from_v1),
        };
        let pb = I64c {
            re: bb.re.extract_i64(bits_from_v2),
            im: bb.im.extract_i64(bits_from_v2),
        };
        let pc = I64c {
            re: cc.re.extract_i64(bits_from_v1),
            im: cc.im.extract_i64(bits_from_v1),
        };
        let pd = I64c {
            re: dd.re.extract_i64(bits_from_v2),
            im: dd.im.extract_i64(bits_from_v2),
        };
        let m = lg_gaussian_inner(pa, pb, pc, pd, !large_diff, bits_from_v1, bits_from_v2);
        ct_apply_matrix_gaussian(aa, bb, &m, extra_shift, in_bits);
        ct_apply_matrix_gaussian(cc, dd, &m, extra_shift, in_bits);
        ct_apply_matrix_gaussian(ee, ff, &m, extra_shift, in_bits);
    }
    ct_complex_cond_swap(u64::MAX, aa, bb);
    ct_complex_cond_swap(u64::MAX, cc, dd);
    ct_complex_cond_swap(u64::MAX, ee, ff);
    orient_canonical(aa, &mut [cc, ee]);
    orient_canonical(bb, &mut [dd, ff]);
}

/// `H(v, w) = conj(v1)·w1 + p·conj(v2)·w2`.
fn ct_zi_hermitian(
    v1: &CtComplex,
    v2: &CtComplex,
    w1: &CtComplex,
    w2: &CtComplex,
    p: &Ibz,
    hbits: i32,
) -> CtComplex {
    let t1 = sbc(v2.re.mul(&w2.re), hbits);
    let t2 = sbc(v2.im.mul(&w2.im), hbits);
    let t3 = t1.add_and_set_bound(&t2, hbits);
    let acc = sbc(t3.mul(p), hbits);
    let t1 = sbc(v1.re.mul(&w1.re), hbits);
    let t2 = sbc(v1.im.mul(&w1.im), hbits);
    let t3 = t1.add_and_set_bound(&t2, hbits);
    let re = t3.add_and_set_bound(&acc, hbits);

    let t1 = sbc(v2.re.mul(&w2.im), hbits);
    let t2 = sbc(v2.im.mul(&w2.re), hbits);
    let t3 = sbc(t1.sub(&t2), hbits);
    let acc = sbc(t3.mul(p), hbits);
    let t1 = sbc(v1.re.mul(&w1.im), hbits);
    let t2 = sbc(v1.im.mul(&w1.re), hbits);
    let t3 = sbc(t1.sub(&t2), hbits);
    let im = t3.add_and_set_bound(&acc, hbits);
    CtComplex { re, im }
}

fn ct_complex_from_rows(re: &Ibz, im: &Ibz, wbits: i32) -> CtComplex {
    CtComplex {
        re: sbc(*re, wbits),
        im: sbc(*im, wbits),
    }
}

fn quat_write_zi_column_pair(
    basis: &mut IbzMat4x4,
    c: usize,
    z1: &CtComplex,
    z2: &CtComplex,
    wbits: i32,
) {
    basis.m[0][c] = z1.re;
    basis.m[1][c] = z1.im;
    basis.m[2][c] = z2.re;
    basis.m[3][c] = z2.im;
    basis.m[0][c + 1] = z1.im.neg();
    basis.m[1][c + 1] = z1.re;
    basis.m[2][c + 1] = z2.im.neg();
    basis.m[3][c + 1] = z2.re;
    for r in 0..4 {
        basis.m[r][c].set_bound_ct(wbits);
        basis.m[r][c + 1].set_bound_ct(wbits);
    }
}

/// LLL-reduces an `O0` ideal given by its inert HNF (reference
/// `quat_lll_reduce_O0_ideal`; the algebra is always `B_{p,∞}`).
pub(crate) fn quat_lll_reduce_o0_ideal(hnf: &QuatLattice, bound: i32) -> QuatLattice {
    let s = sbc(Ibz::set_from_hex(QUAT_SQRT_P_HEX), QUAT_SQRT_P_BITS + 1);
    let in_bits = maxb(bound, QUAT_SQRT_P_BITS + 1);
    let wbits = dim2_val_bits(in_bits);
    let hbits = dim2i_herm_bits(in_bits);
    let m = &hnf.basis.m;
    let mut aa = ct_complex_from_rows(&m[0][0], &m[1][0], wbits);
    let mut ee = ct_complex_from_rows(&m[2][0], &m[3][0], wbits);
    let mut bb = ct_complex_from_rows(&m[0][2], &m[1][2], wbits);
    let mut ff = ct_complex_from_rows(&m[2][2], &m[3][2], wbits);
    let mut cc = CtComplex {
        re: sbc(ee.re.mul(&s), wbits),
        im: sbc(ee.im.mul(&s), wbits),
    };
    let mut dd = CtComplex {
        re: sbc(ff.re.mul(&s), wbits),
        im: sbc(ff.im.mul(&s), wbits),
    };
    lehmer_gaussian(
        &mut aa,
        &mut bb,
        &mut cc,
        &mut dd,
        &mut ee,
        &mut ff,
        dim2i_outer_its(in_bits),
        in_bits,
    );
    let mut h = ct_zi_hermitian(&aa, &ee, &bb, &ff, &QUATALG_PINFTY_P, hbits);
    orient_canonical(&mut h, &mut [&mut bb, &mut dd, &mut ff]);
    for z in [&mut aa, &mut bb, &mut cc, &mut dd, &mut ee, &mut ff] {
        z.re.set_bound_ct(wbits);
        z.im.set_bound_ct(wbits);
    }
    let mut reduced = QuatLattice {
        denom: hnf.denom,
        basis: IbzMat4x4 {
            m: [[Ibz::INIT0; 4]; 4],
        },
    };
    quat_write_zi_column_pair(&mut reduced.basis, 0, &aa, &ee, wbits);
    quat_write_zi_column_pair(&mut reduced.basis, 2, &bb, &ff, wbits);
    reduced
}

// ---------------------------------------------------------------------------
// lll_dim4.c — fixed-schedule LLL + Minkowski selection on the dual
// ---------------------------------------------------------------------------

struct FpLdl {
    d: [Ibz; 4],
    l: [[Ibz; 4]; 4],
    ainv: [[Ibz; 4]; 4],
}

fn set_neg_ratio(x: &Ibz, r: &Ibz, s2n: i32, max_shift: i32) -> Ibz {
    let ratio = Ibz::ct_highmul_s(x, r, -s2n, max_shift, FP_E_BITS);
    sbc(ratio.neg(), FP_E_BITS)
}

#[allow(clippy::too_many_arguments)]
fn fp_ldl_init_dual(two_n: &Ibz, b: &Ibz, c: &Ibz, dq: &Ibz, e: &Ibz, p: &Ibz, pp: i32) -> FpLdl {
    let mut st = FpLdl {
        d: [Ibz::INIT0; 4],
        l: [[sbc(Ibz::set(0, 2), FP_L_BITS); 4]; 4],
        ainv: [[Ibz::INIT0; 4]; 4],
    };
    for i in 0..4 {
        st.l[i][i] = sbc(Ibz::set(1, 2).mul_2exp(pp as u32), FP_L_BITS);
    }
    let two_n_sq = two_n
        .mul(two_n)
        .ct_shift(-FP_D_SHIFT, FP_D_SHIFT, FP_E_BITS);
    st.d[0] = two_n_sq;
    st.d[1] = two_n_sq;
    let p_local = p.ct_shift(-FP_D_SHIFT, FP_D_SHIFT, FP_E_BITS);
    st.d[2] = p_local;
    st.d[3] = p_local;
    let (r, s2n) = Ibz::ct_fp_recip(two_n, pp, FP_NR_ROUNDS);
    let max_shift = two_n.get_bound();
    st.l[2][0] = set_neg_ratio(e, &r, s2n, max_shift);
    st.l[2][1] = set_neg_ratio(dq, &r, s2n, max_shift);
    st.l[3][0] = set_neg_ratio(c, &r, s2n, max_shift);
    st.l[3][1] = set_neg_ratio(b, &r, s2n, max_shift);
    for i in 0..4 {
        for j in 0..4 {
            st.ainv[i][j] = sbc(Ibz::set((i == j) as i64, 2), FP_U_BITS);
        }
    }
    fp_size_reduce_from(&mut st, 0, pp);
    st
}

fn fp_update_block(st: &mut FpLdl, k: usize, u: &[[Ibz; 2]; 2], pp: i32) {
    let kp1 = k + 1;
    let l = FP_L_BITS;
    let e = FP_E_BITS;
    let mu_old = sbc(st.l[kp1][k], l);
    let u00 = sbc(u[0][0], BLOCK_U_BITS);
    let u01 = sbc(u[0][1], BLOCK_U_BITS);
    let u10 = sbc(u[1][0], BLOCK_U_BITS);
    let u11 = sbc(u[1][1], BLOCK_U_BITS);
    let t1 = sbc(u00.mul(&u11), 2 * BLOCK_U_BITS);
    let t2 = sbc(u01.mul(&u10), 2 * BLOCK_U_BITS);
    let det = sbc(t1.sub(&t2), 32);
    let negate_det = Ibz::ct_lt_mask(&det, &Ibz::ZERO);

    let s0 = u00.mul_2exp(pp as u32);
    let m0 = mu_old.mul(&u10);
    let eta0 = sbc(s0.add(&m0), pp + 2);
    let s1 = sbc(u01.mul_2exp(pp as u32), l);
    let m1 = mu_old.mul(&u11);
    let eta1 = sbc(s1.add(&m1), l);
    let eta0_sq = Ibz::ct_highmul_p(&eta0, &eta0, pp, pp + 2);

    let g00 = {
        let term1 = Ibz::ct_highmul_p(&eta0_sq, &st.d[k], pp, e);
        let term2 = sbc(st.d[kp1].mul(&u10), e);
        let term2 = sbc(term2.mul(&u10), e);
        sbc(term1.add(&term2), e)
    };
    let g01 = {
        let eta0_eta1 = Ibz::ct_highmul_p(&eta0, &eta1, pp, e);
        let term1 = Ibz::ct_highmul_p(&eta0_eta1, &st.d[k], pp, e);
        let term2 = sbc(st.d[kp1].mul(&u10), e);
        let term2 = sbc(term2.mul(&u11), e);
        sbc(term1.add(&term2), e)
    };

    let (inv_g00, s_g00) = Ibz::ct_fp_recip(&g00, pp, FP_NR_ROUNDS);
    let new_mu = Ibz::ct_highmul_s(&g01, &inv_g00, -s_g00, l, l);
    let temp_inv = Ibz::ct_highmul_s(&st.d[kp1], &inv_g00, -s_g00, e, e);
    st.d[kp1] = Ibz::ct_highmul_p(&temp_inv, &st.d[k], pp, e);
    st.d[k] = sbc(g00, e);
    st.l[kp1][k] = sbc(new_mu, l);

    for j in 0..k {
        let a1 = sbc(st.l[k][j].mul(&u00), l);
        let a2 = sbc(st.l[kp1][j].mul(&u10), l);
        let new_lk = sbc(a1.add(&a2), l);
        let b1 = sbc(st.l[k][j].mul(&u01), l);
        let b2 = sbc(st.l[kp1][j].mul(&u11), l);
        let new_lkp1 = sbc(b1.add(&b2), l);
        st.l[k][j] = sbc(new_lk, l);
        st.l[kp1][j] = sbc(new_lkp1, l);
    }

    for i in kp1 + 1..4 {
        let old_lik = st.l[i][k];
        let old_likp1 = st.l[i][kp1];
        let m_ikp1 = Ibz::ct_highmul_p(&mu_old, &old_likp1, pp, l);
        let e0a = sbc(old_likp1.mul(&u00), l);
        let e0b = sbc(m_ikp1.mul(&u10), l);
        let eta0_l = sbc(e0a.add(&e0b), l);
        let e1a = sbc(old_likp1.mul(&u01), l);
        let e1b = sbc(m_ikp1.mul(&u11), l);
        let eta1_l = sbc(e1a.add(&e1b), l);
        let u10_lik = sbc(old_lik.mul(&u10), l);
        let term_kp1 = sbc(eta0_l.sub(&u10_lik), l);
        let new_likp1 = term_kp1.cneg(negate_det);
        let u11_lik = sbc(old_lik.mul(&u11), l);
        let term_k = sbc(u11_lik.sub(&eta1_l), l);
        let t_0 = term_k.cneg(negate_det);
        let hm = Ibz::ct_highmul_p(&new_mu, &new_likp1, pp, l);
        let new_lik = sbc(t_0.add(&hm), l);
        st.l[i][k] = sbc(new_lik, l);
        st.l[i][kp1] = sbc(new_likp1, l);
    }

    for r in 0..4 {
        let x = st.ainv[r][k];
        let y = st.ainv[r][kp1];
        let p1 = sbc(u11.mul(&x), FP_U_BITS + BLOCK_U_BITS);
        let p2 = u01.mul(&y);
        let newk = sbc(p1.sub(&p2), FP_U_BITS).cneg(negate_det);
        let p3 = u10.mul(&x);
        let p4 = u00.mul(&y);
        let newkp1 = sbc(p4.sub(&p3), FP_U_BITS).cneg(negate_det);
        st.ainv[r][k] = sbc(newk, FP_U_BITS);
        st.ainv[r][kp1] = sbc(newkp1, FP_U_BITS);
    }
}

fn fp_size_reduce_from(st: &mut FpLdl, k: usize, pp: i32) {
    let l = FP_L_BITS;
    for r in k..4 {
        for j in (0..r).rev() {
            let q = st.l[r][j].ct_round_shift_limb(pp, FP_HEAD);
            for m in 0..j {
                st.l[j][m].set_bound_ct(FP_P_BITS);
                let prod = sbc(st.l[j][m].mul(&q), l);
                st.l[r][m] = sbc(st.l[r][m].sub(&prod), l);
            }
            let prod = sbc(q.mul_2exp(pp as u32), l);
            st.l[r][j] = sbc(st.l[r][j].sub(&prod), l);
            for i in 0..4 {
                let prod = sbc(st.ainv[i][r].mul(&q), FP_U_BITS + FP_HEAD);
                st.ainv[i][j] = sbc(st.ainv[i][j].add(&prod), FP_U_BITS);
            }
        }
    }
}

fn ct_reduce_block(st: &mut FpLdl, k: usize, pp: i32, round: i32) {
    let kp1 = k + 1;
    let mut g = quat_lll_materialise_block(&st.d[k], &st.d[kp1], &st.l[kp1][k], pp);
    let u = quat_lll_gram_lehmer(&mut g, lg_outer_its_for_round(round));
    fp_update_block(st, k, &u, pp);
    fp_size_reduce_from(st, k, pp);
}

fn ct_lll_tour4(st: &mut FpLdl, pp: i32) {
    for t in 0..CT_LLL_TOURS {
        ct_reduce_block(st, 1, pp, 3 * t);
        ct_reduce_block(st, 0, pp, 3 * t + 1);
        ct_reduce_block(st, 2, pp, 3 * t + 2);
    }
}

const MK_WORK: i32 = FP_L_BITS;
const MK_NORM_BITS: i32 = QUAT_GRAM_BITS;
const MK_KEY_BITS: i32 = MK_NORM_BITS;
const MK_T0_BITS: i32 = FP_L_BITS - FP_P_BITS + 16;
const MK_ATOTAL_BITS: i32 = QUAT_AINV_BITS;
const MK_N_REAL: usize = 27;
const MK_N_TOTAL: usize = 32;

#[inline]
fn ct_sel8(cond: i32, a: i8, b: i8) -> i8 {
    let mask = black_box(((cond != 0) as i32).wrapping_neg()) as i8;
    (a & mask) | (b & !mask)
}

#[inline]
fn ct_swap_i8(mask: u64, a: &mut i8, b: &mut i8) {
    let m = black_box(mask) as i8;
    let t = (*a ^ *b) & m;
    *a ^= t;
    *b ^= t;
}

#[inline]
fn ct_cneg_i8(mask: u64, v: i8) -> i8 {
    let m = black_box(mask) as i8;
    (v.wrapping_neg() & m) | (v & !m)
}

fn ct_mk_build_gram(st: &FpLdl, pp: i32) -> [[Ibz; 4]; 4] {
    let mut dl = [[Ibz::INIT0; 4]; 4];
    for i in 0..4 {
        for k in 0..i {
            dl[k][i] = Ibz::ct_highmul_p(&st.d[k], &st.l[i][k], pp, MK_NORM_BITS);
        }
        dl[i][i] = sbc(st.d[i], MK_NORM_BITS);
    }
    let mut g = [[Ibz::INIT0; 4]; 4];
    for i in 0..4 {
        for j in 0..=i {
            let mut acc = sbc(dl[j][i], MK_NORM_BITS);
            for k in 0..j {
                let p = Ibz::ct_highmul_p(&dl[k][i], &st.l[j][k], pp, MK_NORM_BITS);
                acc = sbc(acc.add(&p), MK_NORM_BITS);
            }
            g[i][j] = acc;
        }
    }
    g
}

fn ct_mk_eval_norm(g: &[[Ibz; 4]; 4], t: &[i8; 4]) -> Ibz {
    let mut total = sbc(Ibz::set(0, 2), MK_NORM_BITS);
    for i in 0..4 {
        for j in 0..=i {
            let coeff = (t[i] as i32) * (t[j] as i32) * if i == j { 1 } else { 2 };
            let term = g[i][j].mul_by_int_and_set_bound(coeff, MK_NORM_BITS);
            total = sbc(total.add(&term), MK_NORM_BITS);
        }
    }
    total
}

fn ct_mk_eval_inner(g: &[[Ibz; 4]; 4], t: &[i8; 4], u: &[i8; 4]) -> Ibz {
    let mut total = sbc(Ibz::set(0, 2), MK_NORM_BITS);
    for i in 0..4 {
        for j in 0..=i {
            let coeff = if i == j {
                (t[i] as i32) * (u[i] as i32)
            } else {
                (t[i] as i32) * (u[j] as i32) + (t[j] as i32) * (u[i] as i32)
            };
            let term = g[i][j].mul_by_int_and_set_bound(coeff, MK_NORM_BITS);
            total = sbc(total.add(&term), MK_NORM_BITS);
        }
    }
    total
}

fn ct_mk_t0_floor(st: &FpLdl, t123: &[i8; 3], pp: i32) -> i32 {
    let mut shift = sbc(Ibz::set(0, 2), MK_WORK);
    for j in 1..=3 {
        let term = st.l[j][0].mul_by_int_and_set_bound(t123[j - 1] as i32, MK_WORK);
        shift = sbc(shift.add(&term), MK_WORK);
    }
    let neg_shift = sbc(shift.neg(), MK_WORK);
    let t0f = neg_shift.ct_shift(-pp, MK_WORK, MK_T0_BITS);
    t0f.get()
}

const MK_T_SUB: [[i8; 3]; 13] = [
    [0, 0, 1],
    [0, 1, -1],
    [0, 1, 0],
    [0, 1, 1],
    [1, -1, -1],
    [1, -1, 0],
    [1, -1, 1],
    [1, 0, -1],
    [1, 0, 0],
    [1, 0, 1],
    [1, 1, -1],
    [1, 1, 0],
    [1, 1, 1],
];

fn gen_candidates(
    key: &mut [Ibz; MK_N_TOTAL],
    tv: &mut [[i8; 4]; MK_N_TOTAL],
    st: &FpLdl,
    pp: i32,
) -> [[Ibz; 4]; 4] {
    let g = ct_mk_build_gram(st, pp);
    let mut idx = 0;
    let t = [1i8, 0, 0, 0];
    key[idx] = ct_mk_eval_norm(&g, &t);
    tv[idx] = t;
    idx += 1;
    for sub in MK_T_SUB.iter() {
        let t0 = ct_mk_t0_floor(st, sub, pp);
        for which in 0..2 {
            let t = [(t0 + which) as i8, sub[0], sub[1], sub[2]];
            key[idx] = ct_mk_eval_norm(&g, &t);
            tv[idx] = t;
            idx += 1;
        }
    }
    debug_assert_eq!(idx, MK_N_REAL);
    let sentinel = sbc(
        sbc(Ibz::set(1, 2), MK_KEY_BITS).mul_2exp((MK_KEY_BITS - 4) as u32),
        MK_KEY_BITS,
    );
    while idx < MK_N_TOTAL {
        tv[idx] = [0; 4];
        key[idx] = sentinel;
        idx += 1;
    }
    g
}

fn cex(
    key: &mut [Ibz; MK_N_TOTAL],
    tv: &mut [[i8; 4]; MK_N_TOTAL],
    i: usize,
    l: usize,
    ascending: bool,
) {
    let lt = Ibz::ct_lt_mask(&key[l], &key[i]);
    let swap_mask = if ascending { lt } else { !lt };
    let (lo, hi) = key.split_at_mut(l);
    Ibz::cswap(&mut lo[i], &mut hi[0], swap_mask);
    let (tlo, thi) = tv.split_at_mut(l);
    for c in 0..4 {
        ct_swap_i8(swap_mask, &mut tlo[i][c], &mut thi[0][c]);
    }
}

fn bitonic_sort32(key: &mut [Ibz; MK_N_TOTAL], tv: &mut [[i8; 4]; MK_N_TOTAL]) {
    for k in key.iter_mut() {
        k.set_bound_ct(MK_KEY_BITS);
    }
    let mut k = 2;
    while k <= MK_N_TOTAL {
        let mut j = k >> 1;
        while j > 0 {
            for i in 0..MK_N_TOTAL {
                let l = i ^ j;
                if l > i {
                    cex(key, tv, i, l, (i & k) == 0);
                }
            }
            j >>= 1;
        }
        k <<= 1;
    }
}

fn select_basis(sorted_t: &[[i8; 4]; MK_N_TOTAL]) -> [[i8; 4]; 4] {
    let mut tout = [[0i8; 4]; 4];
    let mut slot_count: i32 = 0;
    for st in sorted_t.iter() {
        let (v0, v1, v2, v3) = (st[0] as i32, st[1] as i32, st[2] as i32, st[3] as i32);
        let (m1_0, m1_1, m1_2, m1_3) = (
            tout[0][0] as i32,
            tout[0][1] as i32,
            tout[0][2] as i32,
            tout[0][3] as i32,
        );
        let t01 = m1_0 * v1 - m1_1 * v0;
        let t02 = m1_0 * v2 - m1_2 * v0;
        let t03 = m1_0 * v3 - m1_3 * v0;
        let t12 = m1_1 * v2 - m1_2 * v1;
        let t13 = m1_1 * v3 - m1_3 * v1;
        let t23 = m1_2 * v3 - m1_3 * v2;
        let test1 = ct_is_nonzero01(t01 | t02 | t03 | t12 | t13 | t23);
        let (m2_0, m2_1, m2_2, m2_3) = (
            tout[1][0] as i32,
            tout[1][1] as i32,
            tout[1][2] as i32,
            tout[1][3] as i32,
        );
        let mm01 = m1_0 * m2_1 - m1_1 * m2_0;
        let mm02 = m1_0 * m2_2 - m1_2 * m2_0;
        let mm03 = m1_0 * m2_3 - m1_3 * m2_0;
        let mm12 = m1_1 * m2_2 - m1_2 * m2_1;
        let mm13 = m1_1 * m2_3 - m1_3 * m2_1;
        let mm23 = m1_2 * m2_3 - m1_3 * m2_2;
        let s012 = v0 * mm12 - v1 * mm02 + v2 * mm01;
        let s013 = v0 * mm13 - v1 * mm03 + v3 * mm01;
        let s023 = v0 * mm23 - v2 * mm03 + v3 * mm02;
        let s123 = v1 * mm23 - v2 * mm13 + v3 * mm12;
        let test2 = ct_is_nonzero01(s012 | s013 | s023 | s123);
        let (m3_0, m3_1, m3_2, m3_3) = (
            tout[2][0] as i32,
            tout[2][1] as i32,
            tout[2][2] as i32,
            tout[2][3] as i32,
        );
        let c012 = m3_0 * mm12 - m3_1 * mm02 + m3_2 * mm01;
        let c013 = m3_0 * mm13 - m3_1 * mm03 + m3_3 * mm01;
        let c023 = m3_0 * mm23 - m3_2 * mm03 + m3_3 * mm02;
        let c123 = m3_1 * mm23 - m3_2 * mm13 + m3_3 * mm12;
        let det4 = v3 * c012 - v2 * c013 + v1 * c023 - v0 * c123;
        let test3 = ct_is_nonzero01(det4);
        let c_eq0 = black_box(slot_count == 0);
        let c_eq1 = black_box(slot_count == 1);
        let c_eq2 = black_box(slot_count == 2);
        let c_eq3 = black_box(slot_count == 3);
        let cur_test = ct_select32(
            c_eq0,
            1,
            ct_select32(
                c_eq1,
                test1,
                ct_select32(c_eq2, test2, ct_select32(c_eq3, test3, 0)),
            ),
        );
        let room = black_box((slot_count < 4) as i32);
        let accept = room & cur_test;
        for (dest, row) in tout.iter_mut().enumerate() {
            let mask = black_box(accept & black_box((slot_count == dest as i32) as i32));
            for c in 0..4 {
                row[c] = ct_sel8(mask, st[c], row[c]);
            }
        }
        slot_count += accept;
    }
    tout
}

fn ct_mk_invert_transpose_int(t: &[[i8; 4]; 4]) -> [[i64; 4]; 4] {
    let mut u = [[0i64; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            u[i][j] = t[i][j] as i64;
        }
    }
    let m01 = u[0][0] * u[1][1] - u[0][1] * u[1][0];
    let m02 = u[0][0] * u[1][2] - u[0][2] * u[1][0];
    let m03 = u[0][0] * u[1][3] - u[0][3] * u[1][0];
    let m12 = u[0][1] * u[1][2] - u[0][2] * u[1][1];
    let m13 = u[0][1] * u[1][3] - u[0][3] * u[1][1];
    let m23 = u[0][2] * u[1][3] - u[0][3] * u[1][2];
    let n01 = u[2][0] * u[3][1] - u[2][1] * u[3][0];
    let n02 = u[2][0] * u[3][2] - u[2][2] * u[3][0];
    let n03 = u[2][0] * u[3][3] - u[2][3] * u[3][0];
    let n12 = u[2][1] * u[3][2] - u[2][2] * u[3][1];
    let n13 = u[2][1] * u[3][3] - u[2][3] * u[3][1];
    let n23 = u[2][2] * u[3][3] - u[2][3] * u[3][2];
    let mut c = [[0i64; 4]; 4];
    c[0][0] = u[1][1] * n23 - u[1][2] * n13 + u[1][3] * n12;
    c[0][1] = -(u[1][0] * n23 - u[1][2] * n03 + u[1][3] * n02);
    c[0][2] = u[1][0] * n13 - u[1][1] * n03 + u[1][3] * n01;
    c[0][3] = -(u[1][0] * n12 - u[1][1] * n02 + u[1][2] * n01);
    c[1][0] = -(u[0][1] * n23 - u[0][2] * n13 + u[0][3] * n12);
    c[1][1] = u[0][0] * n23 - u[0][2] * n03 + u[0][3] * n02;
    c[1][2] = -(u[0][0] * n13 - u[0][1] * n03 + u[0][3] * n01);
    c[1][3] = u[0][0] * n12 - u[0][1] * n02 + u[0][2] * n01;
    c[2][0] = u[3][1] * m23 - u[3][2] * m13 + u[3][3] * m12;
    c[2][1] = -(u[3][0] * m23 - u[3][2] * m03 + u[3][3] * m02);
    c[2][2] = u[3][0] * m13 - u[3][1] * m03 + u[3][3] * m01;
    c[2][3] = -(u[3][0] * m12 - u[3][1] * m02 + u[3][2] * m01);
    c[3][0] = -(u[2][1] * m23 - u[2][2] * m13 + u[2][3] * m12);
    c[3][1] = u[2][0] * m23 - u[2][2] * m03 + u[2][3] * m02;
    c[3][2] = -(u[2][0] * m13 - u[2][1] * m03 + u[2][3] * m01);
    c[3][3] = u[2][0] * m12 - u[2][1] * m02 + u[2][2] * m01;
    let mut det_u = 0i64;
    for j in 0..4 {
        det_u += u[0][j] * c[0][j];
    }
    let mut v = [[0i64; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            v[i][j] = c[i][j] * det_u;
        }
    }
    v
}

fn ct_mk_canonicalize_t(t: &mut [[i8; 4]; 4], g: &[[Ibz; 4]; 4]) {
    for i in 1..4 {
        let ip = ct_mk_eval_inner(g, &t[0], &t[i]);
        let neg = neg_mask(&ip);
        for c in 0..4 {
            t[i][c] = ct_cneg_i8(neg, t[i][c]);
        }
    }
}

struct MkResult {
    t: [[i8; 4]; 4],
    ainv_total: [[Ibz; 4]; 4],
    g: [[Ibz; 4]; 4],
}

fn ct_minkowski_reduce(st: &FpLdl, pp: i32) -> MkResult {
    let mut key = [Ibz::INIT0; MK_N_TOTAL];
    let mut tv = [[0i8; 4]; MK_N_TOTAL];
    let g = gen_candidates(&mut key, &mut tv, st, pp);
    bitonic_sort32(&mut key, &mut tv);
    let mut t = select_basis(&tv);
    ct_mk_canonicalize_t(&mut t, &g);
    let v = ct_mk_invert_transpose_int(&t);
    let mut ainv_total = [[Ibz::INIT0; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            let mut acc = sbc(Ibz::set(0, 2), MK_ATOTAL_BITS);
            for c in 0..4 {
                let term = st.ainv[i][c].mul_by_int_and_set_bound(v[j][c] as i32, MK_ATOTAL_BITS);
                acc = sbc(acc.add(&term), MK_ATOTAL_BITS);
            }
            ainv_total[i][j] = acc;
        }
    }
    MkResult { t, ainv_total, g }
}

/// Minkowski-reduces the dual of an `O0` ideal given by its inert HNF
/// (reference `quat_lll_dual_reduce_ideal`; the algebra is always
/// `B_{p,∞}`). Returns `(reduced, gram_diag, Ainv)`.
pub(crate) fn quat_lll_dual_reduce_ideal(hnf: &QuatLattice) -> (QuatLattice, [Ibz; 4], IbzMat4x4) {
    let pp = FP_P_BITS;
    let m = &hnf.basis.m;
    let two_n = sbc(m[0][0], QUAT_HNF_BITS);
    let p = sbc(QUATALG_PINFTY_P, QUAT_HNF_BITS);
    let e = sbc(m[0][2], QUAT_HNF_BITS);
    let dq = sbc(m[0][3], QUAT_HNF_BITS);
    let c = sbc(m[1][2], QUAT_HNF_BITS);
    let b = sbc(m[1][3], QUAT_HNF_BITS);

    let mut st = fp_ldl_init_dual(&two_n, &b, &c, &dq, &e, &p, pp);
    ct_lll_tour4(&mut st, pp);
    let res = ct_minkowski_reduce(&st, pp);

    const SIGMA: [usize; 4] = [2, 3, 0, 1];
    let mut aout = [[Ibz::INIT0; 4]; 4];
    for i in 0..4 {
        for cc in 0..4 {
            aout[i][3 - cc] = sbc(res.ainv_total[SIGMA[i]][cc], QUAT_AINVOUT_BITS);
        }
    }
    let mut bout = [[Ibz::INIT0; 4]; 4];
    for r in 0..4 {
        for cc in 0..4 {
            let mut acc = sbc(Ibz::set(0, 2), QUAT_BASIS_BITS);
            for mm in 0..4 {
                let hm = sbc(m[r][mm], QUAT_HNF_BITS);
                let term = hm.mul(&aout[mm][cc]);
                acc = sbc(acc.add(&term), QUAT_BASIS_BITS);
            }
            bout[r][cc] = acc;
        }
    }
    let mut gram_diag = [Ibz::INIT0; 4];
    for i in 0..4 {
        let nrm = sbc(ct_mk_eval_norm(&res.g, &res.t[i]), QUAT_GRAM_BITS);
        gram_diag[3 - i] = nrm.mul_2exp(QUAT_GRAM_SHIFT as u32);
    }
    (
        QuatLattice {
            denom: hnf.denom,
            basis: IbzMat4x4 { m: bout },
        },
        gram_diag,
        IbzMat4x4 { m: aout },
    )
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    //! Vectors recorded from the reference implementation (tag `nist-v3`)
    //! by wrapping the four entry points during real key generation and
    //! signing runs (plus direct calls on product lattices of random
    //! ideals). Every output `ibz` is compared on its bound and on the limbs
    //! inside that bound.

    use super::*;
    extern crate alloc;
    use alloc::vec::Vec;

    const VECTORS: &str = include_str!("../../../testdata/sqisign/lll_vectors.txt");

    fn level_tag() -> &'static str {
        match QUAT_P_BITS {
            326 => "L1",
            505 => "L3",
            _ => "L5",
        }
    }

    fn parse_ibz(tok: &str) -> Ibz {
        let (bl, limbs) = tok.split_once(':').unwrap();
        let mut x = Ibz::INIT0;
        x.bitlen = bl.parse().unwrap();
        if limbs != "-" {
            for (i, l) in limbs.split(',').enumerate() {
                x.limbs[i] = u64::from_str_radix(l, 16).unwrap();
            }
        }
        x
    }

    fn same(a: &Ibz, b: &Ibz) -> bool {
        let n = ((a.bitlen + 63) / 64) as usize;
        a.bitlen == b.bitlen && a.limbs[..n] == b.limbs[..n]
    }

    fn parse_lat(t: &[&str]) -> QuatLattice {
        let mut basis = IbzMat4x4 {
            m: [[Ibz::INIT0; 4]; 4],
        };
        for i in 0..4 {
            for j in 0..4 {
                basis.m[i][j] = parse_ibz(t[1 + 4 * i + j]);
            }
        }
        QuatLattice {
            denom: parse_ibz(t[0]),
            basis,
        }
    }

    fn check_lat(got: &QuatLattice, want: &[&str]) {
        assert!(same(&got.denom, &parse_ibz(want[0])));
        for i in 0..4 {
            for j in 0..4 {
                assert!(
                    same(&got.basis.m[i][j], &parse_ibz(want[1 + 4 * i + j])),
                    "basis[{i}][{j}]"
                );
            }
        }
    }

    fn run(text: &str) -> [usize; 4] {
        let mut counts = [0usize; 4];
        for line in text.lines() {
            let mut it = line.split(' ');
            if it.next() != Some(level_tag()) {
                continue;
            }
            let kind = it.next().unwrap();
            let t: Vec<&str> = it.collect();
            match kind {
                "D2" => {
                    let det_bits: i32 = t[0].parse().unwrap();
                    let mut b = IbzMat2x2 {
                        m: [[Ibz::INIT0; 2]; 2],
                    };
                    for i in 0..4 {
                        b.m[i / 2][i % 2] = parse_ibz(t[1 + i]);
                    }
                    let r = quat_lll_dim2_short_basis(&b, det_bits);
                    for i in 0..4 {
                        assert!(
                            same(&r.m[i / 2][i % 2], &parse_ibz(t[5 + i])),
                            "D2 entry {i}"
                        );
                    }
                    counts[0] += 1;
                }
                "SS" => {
                    let (x, y) = quat_lll_dim2_sumofsquares(&parse_ibz(t[0]), &parse_ibz(t[1]));
                    assert!(
                        same(&x, &parse_ibz(t[2])) && same(&y, &parse_ibz(t[3])),
                        "SS"
                    );
                    counts[1] += 1;
                }
                "RO" => {
                    let bound: i32 = t[0].parse().unwrap();
                    let r = quat_lll_reduce_o0_ideal(&parse_lat(&t[1..18]), bound);
                    check_lat(&r, &t[18..35]);
                    counts[2] += 1;
                }
                "DR" => {
                    let (r, g, a) = quat_lll_dual_reduce_ideal(&parse_lat(&t[0..17]));
                    check_lat(&r, &t[17..34]);
                    for i in 0..4 {
                        assert!(same(&g[i], &parse_ibz(t[34 + i])), "gram_diag[{i}]");
                    }
                    for i in 0..16 {
                        assert!(same(&a.m[i / 4][i % 4], &parse_ibz(t[38 + i])), "Ainv {i}");
                    }
                    counts[3] += 1;
                }
                _ => panic!("unknown vector kind"),
            }
        }
        counts
    }

    #[test]
    fn reference_vectors() {
        let counts = run(VECTORS);
        assert!(counts.iter().all(|&c| c > 0), "{counts:?}");
    }
}
