//! The PIOP of SDitH v3 (spec §2.2 and §3.2.8): the regular-weight
//! syndrome relation `H x = y` checked through one q-ary MUX tree per RSD
//! block (selecting `γᵀ Φ(h_j)` at the secret position), the "unitary"
//! constraints on the MUX control bits, and the final check-zero gate.
//!
//! The prover works on polynomials (coefficient arrays, constant term
//! first, at most degree 4), the verifier on their evaluations at `Δ2`.
//! Prover gates are constant time: the secret control bits enter only as
//! field elements or through all-ones / all-zeros masks. The constant terms
//! of the control polynomials are witness bits and the linear ones their VOLE
//! masks, so the prover gates wipe what they derive from them. The verifier's
//! gates are separate functions, on public values, and wipe nothing.

use alloc::vec::Vec;

use super::field::Gf;
use super::params::Params;
use crate::zeroize::Zeroize;

/// Polynomials of degree ≤ 4 (PIOP degree `d = 4`).
pub(crate) type Poly<const N: usize> = [Gf<N>; 5];

/// The `x^32` separating the unitary challenges of successive levels.
#[inline]
fn x32<const N: usize>() -> Gf<N> {
    Gf::monomial(32)
}

/// `Σ_i e_i x^(stride·i)` applied to the constant and linear coefficients of
/// degree-1 polynomials.
#[inline]
fn echelon_poly<const N: usize>(stride: usize, ctrl: &[[Gf<N>; 2]]) -> [Gf<N>; 2] {
    let mut c = [Gf::<N>::zero(); 4];
    let mut l = [Gf::<N>::zero(); 4];
    for (i, x) in ctrl.iter().enumerate() {
        c[i] = x[0];
        l[i] = x[1];
    }
    let out = [
        Gf::echelon_pow2(stride, &c[..ctrl.len()]),
        Gf::echelon_pow2(stride, &l[..ctrl.len()]),
    ];
    c.zeroize();
    l.zeroize();
    out
}

/// Prover check-unitary gate: `coef · (E1(c) · E_{a−1}(c') + E_a(c'))`
/// with `c` the `a − 1` control polynomials and `c'` all but the last.
fn check_unitary<const N: usize>(arity: usize, ctrl: &[[Gf<N>; 2]], coef: &Gf<N>) -> [Gf<N>; 3] {
    let nc = arity - 1;
    let mut t1 = echelon_poly(1, &ctrl[..nc]);
    let mut t2 = echelon_poly(nc, &ctrl[..nc - 1]);
    let mut t3 = echelon_poly(nc + 1, &ctrl[..nc - 1]);
    let mut p = [
        t1[0].mul(&t2[0]).add(&t3[0]),
        t1[0].mul(&t2[1]).add(&t1[1].mul(&t2[0])).add(&t3[1]),
        t1[1].mul(&t2[1]),
    ];
    let out = [p[0].mul(coef), p[1].mul(coef), p[2].mul(coef)];
    for t in [&mut t1, &mut t2, &mut t3] {
        t.zeroize();
    }
    p.zeroize();
    out
}

/// Prover q-ary MUX gate on inputs of degree `deg`:
/// `in_0 + Σ_{i≥1} c_{i−1} (in_i − in_0)` (degree `deg + 1`).
fn qary_mux<const N: usize>(deg: usize, ctrl: &[[Gf<N>; 2]], inputs: &[Poly<N>]) -> Poly<N> {
    let mut res = inputs[0];
    res[deg + 1] = Gf::zero();
    let mut diff = Gf::zero();
    let mut term = Gf::zero();
    for i in 1..inputs.len() {
        let c = &ctrl[i - 1];
        // The constant term is the secret bit itself (as 0 / 1).
        let mask = core::hint::black_box((c[0].0[0] & 1).wrapping_neg());
        for j in 0..=deg {
            diff = inputs[i][j].add(&inputs[0][j]);
            term = diff.and_mask(mask);
            res[j].add_assign(&term);
            term = c[1].mul(&diff);
            res[j + 1].add_assign(&term);
        }
    }
    diff.zeroize();
    term.zeroize();
    res
}

/// The prover's MUX tree for one RSD block: `inputs` are the block's
/// `mux_inputs` degree-1 input polynomials, `chall_h` its `n/w` values
/// `γᵀ Φ(h_j)`. Returns the block's contribution (degree 4). That, `cur` and
/// `next` depend on the witness: the caller wipes them.
pub(crate) fn prover_mux<const N: usize>(
    p: &Params,
    inputs: &[[Gf<N>; 2]],
    chall_h: &[Gf<N>],
    chall_u: &Gf<N>,
    cur: &mut Vec<Poly<N>>,
    next: &mut Vec<Poly<N>>,
) -> Poly<N> {
    let mut result = [Gf::<N>::zero(); 5];
    cur.clear();
    for h in chall_h {
        let mut q = [Gf::<N>::zero(); 5];
        q[0] = *h;
        cur.push(q);
    }
    let mut pos = 0;
    let mut uc = *chall_u;
    for (level, &a) in p.arities.iter().enumerate() {
        let ctrl = &inputs[pos..pos + a - 1];
        if level > 0 {
            uc = uc.mul(&x32());
        }
        let mut u = check_unitary(a, ctrl, &uc);
        for j in 0..3 {
            result[j].add_assign(&u[j]);
        }
        u.zeroize();
        next.clear();
        let mut q = [Gf::<N>::zero(); 5];
        for chunk in cur.chunks(a) {
            q = qary_mux(level, ctrl, chunk);
            next.push(q);
        }
        q.zeroize();
        core::mem::swap(cur, next);
        pos += a - 1;
    }
    debug_assert_eq!(cur.len(), 1);
    for j in 0..5 {
        result[j].add_assign(&cur[0][j]);
    }
    result
}

/// Verifier check-unitary gate on evaluations.
fn check_unitary_v<const N: usize>(arity: usize, ctrl: &[Gf<N>], coef: &Gf<N>) -> Gf<N> {
    let nc = arity - 1;
    let t1 = Gf::echelon_pow2(1, &ctrl[..nc]);
    let t2 = Gf::echelon_pow2(nc, &ctrl[..nc - 1]);
    let t3 = Gf::echelon_pow2(nc + 1, &ctrl[..nc - 1]);
    t1.mul(&t2).add(&t3).mul(coef)
}

/// The verifier's MUX tree for one RSD block.
pub(crate) fn verifier_mux<const N: usize>(
    p: &Params,
    inputs: &[Gf<N>],
    chall_h: &[Gf<N>],
    chall_u: &Gf<N>,
    cur: &mut Vec<Gf<N>>,
    next: &mut Vec<Gf<N>>,
) -> Gf<N> {
    let mut result = Gf::<N>::zero();
    cur.clear();
    cur.extend_from_slice(chall_h);
    let mut pos = 0;
    let mut uc = *chall_u;
    for (level, &a) in p.arities.iter().enumerate() {
        let ctrl = &inputs[pos..pos + a - 1];
        if level > 0 {
            uc = uc.mul(&x32());
        }
        result.add_assign(&check_unitary_v(a, ctrl, &uc));
        next.clear();
        for chunk in cur.chunks(a) {
            let mut r = chunk[0];
            for i in 1..chunk.len() {
                r.add_assign(&ctrl[i - 1].mul(&chunk[i].add(&chunk[0])));
            }
            next.push(r);
        }
        core::mem::swap(cur, next);
        pos += a - 1;
    }
    result.add(&cur[0])
}
