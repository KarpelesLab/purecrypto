//! The MQ system and the polynomial IOP (spec §2.5.1): `ExpandEquations`,
//! the public-key evaluation `ŷ = F̂(x)`, `ComputePAlpha` (signing) and
//! `RecomputePAlpha` (verification).
//!
//! All three evaluate quadratic forms `vᵀ Âᵢ v` of the packed equations on
//! several vectors at once — the witness for key generation, the τ
//! execution lines plus the witness for signing, the τ opened evaluations
//! for verification — on the bitsliced representation of
//! [`field`](super::field), streaming the equations one at a time.

use alloc::vec;
use alloc::vec::Vec;

use super::field::{
    Bs, bs_bcast, bs_get, bs_mul, bs_mul_pub_acc, bs_set, bs_window_table, get_ext, kmul, set_ext,
    window_table_len,
};
use super::params::{MAX_ETA, MAX_LDA, MAX_M_HAT, Params};
use super::sym::{prg, xof};

/// XOF domain separators (spec Table 3).
pub(crate) const DOM_MQ_EQUATION_SEED: u8 = 0x00;
pub(crate) const DOM_GAMMA: u8 = 0x08;

/// Bytes of one packed equation `(Âᵢ, b̂ᵢ)`: the lower-triangular rows of
/// lengths `1..=n`, then `b̂ᵢ`.
fn eq_bytes(p: &Params) -> usize {
    (p.n * (p.n + 1) / 2 + p.n) * p.kbytes()
}

/// Streams the packed equations: for each `i`, computes
/// `T[j] = Σ_{k≤j} Âᵢ[j][k] · v[k]` on the bitsliced lanes of `v` (given
/// `d`, the window tables of every `v[k]`) and hands `(i, T, b̂ᵢ bytes)`
/// to `f`.
fn for_each_equation<const KB: usize>(
    p: &Params,
    mseed_eq: &[u8],
    d: &[Bs<KB>],
    mut f: impl FnMut(usize, &[Bs<KB>], &[u8]),
) {
    let n = p.n;
    let kb = p.kbytes();
    let tl = window_table_len(KB);
    let mut stream = vec![0u8; eq_bytes(p)];
    let mut t = vec![[0u64; KB]; n];
    for i in 0..p.m_hat() {
        let mut seed = [0u8; MAX_LDA];
        xof(
            p,
            DOM_MQ_EQUATION_SEED,
            &[&mseed_eq[..2 * p.lda], &(i as u16).to_le_bytes()],
            &mut seed[..p.lda],
        );
        prg(p, &seed[..p.lda], &mut stream);
        let mut off = 0;
        for (j, tj) in t.iter_mut().enumerate() {
            let mut acc = [0u64; KB];
            let row = &stream[off..off + (j + 1) * kb];
            for k in 0..=j {
                let a = get_ext(p.kbits, row, k);
                bs_mul_pub_acc(&mut acc, a, &d[tl * k..tl * (k + 1)]);
            }
            *tj = acc;
            off += (j + 1) * kb;
        }
        f(i, &t, &stream[off..off + n * kb]);
    }
    crate::zeroize::Zeroize::zeroize(&mut t);
}

/// Bitsliced lanes: `lanes[l][k]` is element `k` of vector `l`. Returns the
/// bitsliced vector and its window tables.
fn pack_lanes<const KB: usize>(n: usize, lanes: &[&[u16]]) -> (Vec<Bs<KB>>, Vec<Bs<KB>>) {
    let mut v = vec![[0u64; KB]; n];
    for (l, lane) in lanes.iter().enumerate() {
        for (k, vk) in v.iter_mut().enumerate() {
            bs_set(vk, l, lane[k]);
        }
    }
    let tl = window_table_len(KB);
    let mut d = vec![[0u64; KB]; tl * n];
    for k in 0..n {
        bs_window_table(&v[k], &mut d[tl * k..tl * (k + 1)]);
    }
    (v, d)
}

/// `ŷ = F̂(x)` for the lifted witness `x`: `ŷᵢ = xᵀ Âᵢ x + b̂ᵢᵀ x`. Writes
/// the serialized `ŷ` (`y_bytes`).
pub(crate) fn compute_y(p: &Params, mseed_eq: &[u8], x: &[u16], y: &mut [u8]) {
    if p.kbits == 8 {
        compute_y_k::<8>(p, mseed_eq, x, y)
    } else {
        compute_y_k::<16>(p, mseed_eq, x, y)
    }
}

fn compute_y_k<const KB: usize>(p: &Params, mseed_eq: &[u8], x: &[u16], y: &mut [u8]) {
    let tl = window_table_len(KB);
    let (mut v, mut d) = pack_lanes::<KB>(p.n, &[x]);
    for_each_equation::<KB>(p, mseed_eq, &d, |i, t, b| {
        let mut acc = [0u64; KB];
        for j in 0..p.n {
            let prod = bs_mul(&t[j], &v[j]);
            for q in 0..KB {
                acc[q] ^= prod[q];
            }
            bs_mul_pub_acc(&mut acc, get_ext(p.kbits, b, j), &d[tl * j..tl * (j + 1)]);
        }
        set_ext(p.kbits, y, i, bs_get(&acc, 0));
    });
    crate::zeroize::Zeroize::zeroize(&mut v);
    crate::zeroize::Zeroize::zeroize(&mut d);
}

/// Squeezes `Γ[e] = XOF₈(com1[e])` (η rows of m̂ elements, serialized).
fn gamma(p: &Params, com1: &[u8], out: &mut [u8]) {
    xof(p, DOM_GAMMA, &[com1], &mut out[..p.eta() * p.y_bytes()]);
}

/// `out = Γ · z` (η elements), constant time.
fn gamma_mul(p: &Params, g: &[u8], z: &[u16], out: &mut [u16]) {
    let mh = p.m_hat();
    for (r, o) in out.iter_mut().enumerate().take(p.eta()) {
        let row = &g[r * p.y_bytes()..];
        let mut s = 0u16;
        for (i, zi) in z.iter().enumerate().take(mh) {
            s ^= kmul(p.kbits, get_ext(p.kbits, row, i), *zi);
        }
        *o = s;
    }
}

/// Per-execution inputs and outputs of the PIOP, as K-element arrays.
pub(crate) struct Lines {
    /// `x0[e]` (signing) or `x_eval[e]` (verification): `τ × n`.
    pub(crate) x: Vec<u16>,
    /// `u0[e]` / `u_eval[e]`: `τ × η`.
    pub(crate) u0: Vec<u16>,
    /// `u1[e]` (signing only): `τ × η`.
    pub(crate) u1: Vec<u16>,
}

impl Drop for Lines {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.x);
        crate::zeroize::Zeroize::zeroize(&mut self.u0);
        crate::zeroize::Zeroize::zeroize(&mut self.u1);
    }
}

/// `ComputePAlpha`: returns the serialized `α0[e] ‖ α1[e]` for every `e`
/// (`τ × 2·u_bytes`, the exact input of `Hash1`).
pub(crate) fn compute_alpha(
    p: &Params,
    mseed_eq: &[u8],
    com1: &[u8],
    lines: &Lines,
    x: &[u16],
    out: &mut [u8],
) {
    if p.kbits == 8 {
        compute_alpha_k::<8>(p, mseed_eq, com1, lines, x, out)
    } else {
        compute_alpha_k::<16>(p, mseed_eq, com1, lines, x, out)
    }
}

fn compute_alpha_k<const KB: usize>(
    p: &Params,
    mseed_eq: &[u8],
    com1: &[u8],
    lines: &Lines,
    x: &[u16],
    out: &mut [u8],
) {
    let (n, tau, eta, mh) = (p.n, p.tau, p.eta(), p.m_hat());
    let mut lanes: Vec<&[u16]> = (0..tau).map(|e| &lines.x[e * n..(e + 1) * n]).collect();
    lanes.push(x);
    let (mut v, mut d) = pack_lanes::<KB>(n, &lanes);
    // z0[e][i], z1[e][i].
    let mut z0 = vec![0u16; tau * mh];
    let mut z1 = vec![0u16; tau * mh];
    for_each_equation::<KB>(p, mseed_eq, &d, |i, t, b| {
        let mut a0 = [0u64; KB];
        let mut a1 = [0u64; KB];
        for j in 0..n {
            // t1_j = (Âᵢ x)_j + b̂ᵢ_j, the witness lane of T plus b̂.
            let t1 = bs_get(&t[j], tau) ^ get_ext(p.kbits, b, j);
            let p0 = bs_mul(&t[j], &v[j]);
            let p1 = bs_mul(&t[j], &bs_bcast::<KB>(x[j]));
            let p2 = bs_mul(&bs_bcast::<KB>(t1), &v[j]);
            for q in 0..KB {
                a0[q] ^= p0[q];
                a1[q] ^= p1[q] ^ p2[q];
            }
        }
        for e in 0..tau {
            z0[e * mh + i] = bs_get(&a0, e);
            z1[e * mh + i] = bs_get(&a1, e);
        }
    });
    let ub = p.u_bytes();
    let mut g = [0u8; MAX_ETA * MAX_M_HAT * 2];
    let mut tmp = [0u16; MAX_ETA];
    for e in 0..tau {
        gamma(p, &com1[e * 2 * p.lda..(e + 1) * 2 * p.lda], &mut g);
        let o = &mut out[e * 2 * ub..(e + 1) * 2 * ub];
        gamma_mul(p, &g, &z0[e * mh..(e + 1) * mh], &mut tmp);
        for r in 0..eta {
            set_ext(p.kbits, &mut o[..ub], r, tmp[r] ^ lines.u0[e * eta + r]);
        }
        gamma_mul(p, &g, &z1[e * mh..(e + 1) * mh], &mut tmp);
        for r in 0..eta {
            set_ext(p.kbits, &mut o[ub..], r, tmp[r] ^ lines.u1[e * eta + r]);
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut v);
    crate::zeroize::Zeroize::zeroize(&mut d);
    crate::zeroize::Zeroize::zeroize(&mut z0);
    crate::zeroize::Zeroize::zeroize(&mut z1);
    crate::zeroize::Zeroize::zeroize(&mut tmp);
}

/// `RecomputePAlpha`: given the evaluations at `r[e]` and the signature's
/// `α1`, writes the serialized `α0[e] ‖ α1[e]` for every `e`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn recompute_alpha(
    p: &Params,
    mseed_eq: &[u8],
    y: &[u8],
    com1: &[u8],
    lines: &Lines,
    r: &[u16],
    alpha1: &[&[u8]],
    out: &mut [u8],
) {
    if p.kbits == 8 {
        recompute_alpha_k::<8>(p, mseed_eq, y, com1, lines, r, alpha1, out)
    } else {
        recompute_alpha_k::<16>(p, mseed_eq, y, com1, lines, r, alpha1, out)
    }
}

#[allow(clippy::too_many_arguments)]
fn recompute_alpha_k<const KB: usize>(
    p: &Params,
    mseed_eq: &[u8],
    y: &[u8],
    com1: &[u8],
    lines: &Lines,
    r: &[u16],
    alpha1: &[&[u8]],
    out: &mut [u8],
) {
    let (n, tau, eta, mh) = (p.n, p.tau, p.eta(), p.m_hat());
    let lanes: Vec<&[u16]> = (0..tau).map(|e| &lines.x[e * n..(e + 1) * n]).collect();
    let tl = window_table_len(KB);
    let (v, d) = pack_lanes::<KB>(n, &lanes);
    let mut br = [0u64; KB];
    for (e, re) in r.iter().enumerate() {
        bs_set(&mut br, e, *re);
    }
    let br2 = bs_mul(&br, &br);
    let mut vz = vec![0u16; tau * mh];
    for_each_equation::<KB>(p, mseed_eq, &d, |i, t, b| {
        // v_z,i = v_xᵀ Âᵢ v_x + r · b̂ᵢᵀ v_x − ŷᵢ · r².
        let mut s = [0u64; KB];
        let mut bv = [0u64; KB];
        for j in 0..n {
            let pr = bs_mul(&t[j], &v[j]);
            for q in 0..KB {
                s[q] ^= pr[q];
            }
            bs_mul_pub_acc(&mut bv, get_ext(p.kbits, b, j), &d[tl * j..tl * (j + 1)]);
        }
        let rb = bs_mul(&br, &bv);
        let yr = bs_mul(&bs_bcast::<KB>(get_ext(p.kbits, y, i)), &br2);
        for q in 0..KB {
            s[q] ^= rb[q] ^ yr[q];
        }
        for e in 0..tau {
            vz[e * mh + i] = bs_get(&s, e);
        }
    });
    let ub = p.u_bytes();
    let mut g = [0u8; MAX_ETA * MAX_M_HAT * 2];
    let mut tmp = [0u16; MAX_ETA];
    for e in 0..tau {
        gamma(p, &com1[e * 2 * p.lda..(e + 1) * 2 * p.lda], &mut g);
        gamma_mul(p, &g, &vz[e * mh..(e + 1) * mh], &mut tmp);
        let o = &mut out[e * 2 * ub..(e + 1) * 2 * ub];
        for k in 0..eta {
            // α0 = v_α − α1 · r.
            let a1 = get_ext(p.kbits, alpha1[e], k);
            let a0 = tmp[k] ^ lines.u0[e * eta + k] ^ kmul(p.kbits, a1, r[e]);
            set_ext(p.kbits, &mut o[..ub], k, a0);
        }
        o[ub..].copy_from_slice(&alpha1[e][..ub]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mqom::params::SETS;

    /// Scalar `ŷ = F̂(x)` straight from the specification.
    fn ref_y(p: &Params, mseed_eq: &[u8], x: &[u16]) -> Vec<u16> {
        let mut out = Vec::new();
        let mut stream = vec![0u8; eq_bytes(p)];
        for i in 0..p.m_hat() {
            let mut seed = [0u8; MAX_LDA];
            xof(
                p,
                DOM_MQ_EQUATION_SEED,
                &[mseed_eq, &(i as u16).to_le_bytes()],
                &mut seed[..p.lda],
            );
            prg(p, &seed[..p.lda], &mut stream);
            let mut off = 0;
            let mut y = 0u16;
            for j in 0..p.n {
                let mut t = 0u16;
                for k in 0..=j {
                    t ^= kmul(p.kbits, get_ext(p.kbits, &stream[off..], k), x[k]);
                }
                off += (j + 1) * p.kbytes();
                y ^= kmul(p.kbits, t, x[j]);
            }
            for j in 0..p.n {
                y ^= kmul(p.kbits, get_ext(p.kbits, &stream[off..], j), x[j]);
            }
            out.push(y);
        }
        out
    }

    #[test]
    fn compute_y_matches_scalar() {
        for p in [&SETS[0], &SETS[4]] {
            let mseed_eq: Vec<u8> = (0..2 * p.lda as u8).collect();
            let mask = if p.base_bits == 1 { 1 } else { 15 };
            let x: Vec<u16> = (0..p.n)
                .map(|j| super::super::field::lift(p.base_bits, (j * 7 + 3) as u8 & mask))
                .collect();
            let mut y = vec![0u8; p.y_bytes()];
            compute_y(p, &mseed_eq, &x, &mut y);
            let r = ref_y(p, &mseed_eq, &x);
            for i in 0..p.m_hat() {
                assert_eq!(get_ext(p.kbits, &y, i), r[i], "{} i={i}", p.name);
            }
        }
    }
}
