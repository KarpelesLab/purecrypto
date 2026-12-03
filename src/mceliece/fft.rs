//! Additive FFT over `GF(2^m)` (Gao–Mateer, in the formulation of
//! Bernstein–Chou–Schwabe, "McBits", CHES 2013) and its transpose.
//!
//! [`fft`] evaluates a polynomial at every field element, `out[a] = f(a)`,
//! in `O(q log q)` multiplications instead of the `O(q t)` of Horner's rule.
//! [`fft_tr`] is its exact transpose, `out[j] = Σ_a c[a] a^j`, which is how
//! the decoder computes syndromes. Both use the standard basis
//! `(1, z, ..., z^(m-1))`, so an output index *is* the field element.
//!
//! The control flow and memory access pattern depend only on the parameter
//! set; secrets only flow through constant-time field arithmetic.

use super::gf::{self, Gf};
use super::params::{MAX_Q, Params};

/// Taylor expansion at `x^2 + x`, in place: rewrites `f` (length a power
/// of two `>= 2`) as `[g0 | g1]` with `f(x) = g0(x^2 + x) + x g1(x^2 + x)`.
fn taylor(f: &mut [Gf]) {
    let n = f.len();
    if n <= 2 {
        return;
    }
    let k = n / 4;
    for i in 0..k {
        f[2 * k + i] ^= f[3 * k + i];
        f[k + i] ^= f[2 * k + i];
    }
    let (a, b) = f.split_at_mut(2 * k);
    taylor(a);
    taylor(b);
    // [A0 A1 B0 B1] -> [A0 B0 A1 B1]
    let (a1, b0) = f[k..3 * k].split_at_mut(k);
    a1.swap_with_slice(b0);
}

/// The transpose of [`taylor`].
fn taylor_tr(f: &mut [Gf]) {
    let n = f.len();
    if n <= 2 {
        return;
    }
    let k = n / 4;
    let (a1, b0) = f[k..3 * k].split_at_mut(k);
    a1.swap_with_slice(b0);
    let (a, b) = f.split_at_mut(2 * k);
    taylor_tr(a);
    taylor_tr(b);
    for i in 0..k {
        f[2 * k + i] ^= f[k + i];
        f[3 * k + i] ^= f[2 * k + i];
    }
}

/// `f[i] *= beta^i`.
fn twist<P: Params>(f: &mut [Gf], beta: Gf) {
    let mut pw: Gf = 1;
    for x in f.iter_mut() {
        *x = gf::mul::<P>(*x, pw);
        pw = gf::mul::<P>(pw, beta);
    }
}

/// From the basis `(β_0, ..., β_{k-1})`: `γ_i = β_i / β_{k-1}` (returned in
/// `gamma`) and the next level's basis `δ_i = γ_i^2 + γ_i`, `i < k - 1`.
fn next_basis<P: Params>(basis: &[Gf], gamma: &mut [Gf; 16], delta: &mut [Gf; 16]) {
    let k = basis.len();
    let inv = gf::inv::<P>(basis[k - 1]);
    for i in 0..k - 1 {
        gamma[i] = gf::mul::<P>(basis[i], inv);
        delta[i] = gf::sq::<P>(gamma[i]) ^ gamma[i];
    }
}

/// `span[idx] = Σ bit_i(idx) γ_i` for `idx < 2^(k-1)`.
fn span(gamma: &[Gf], out: &mut [Gf]) {
    out[0] = 0;
    for (i, &g) in gamma.iter().enumerate() {
        let h = 1 << i;
        for j in 0..h {
            out[h + j] = out[j] ^ g;
        }
    }
}

fn fft_rec<P: Params>(f: &mut [Gf], basis: &[Gf], out: &mut [Gf], scratch: &mut [Gf]) {
    let l = f.len();
    if l == 1 {
        out.fill(f[0]);
        return;
    }
    let k = basis.len();
    let h = 1 << (k - 1);
    let mut gamma = [0; 16];
    let mut delta = [0; 16];
    next_basis::<P>(basis, &mut gamma, &mut delta);

    twist::<P>(f, basis[k - 1]);
    taylor(f);
    let (g0, g1) = f.split_at_mut(l / 2);
    let (u, v) = out.split_at_mut(h);
    fft_rec::<P>(g0, &delta[..k - 1], u, scratch);
    fft_rec::<P>(g1, &delta[..k - 1], v, scratch);

    // f(β_{k-1} a) = u + a v,  f(β_{k-1} (a + 1)) = u + a v + v.
    let pts = &mut scratch[..h];
    span(&gamma[..k - 1], pts);
    for idx in 0..h {
        let lo = u[idx] ^ gf::mul::<P>(pts[idx], v[idx]);
        v[idx] ^= lo;
        u[idx] = lo;
    }
}

fn fft_tr_rec<P: Params>(c: &mut [Gf], basis: &[Gf], f: &mut [Gf], scratch: &mut [Gf]) {
    let l = f.len();
    if l == 1 {
        f[0] = c.iter().fold(0, |acc, &x| acc ^ x);
        return;
    }
    let k = basis.len();
    let h = 1 << (k - 1);
    let mut gamma = [0; 16];
    let mut delta = [0; 16];
    next_basis::<P>(basis, &mut gamma, &mut delta);

    let pts = &mut scratch[..h];
    span(&gamma[..k - 1], pts);
    let (u, v) = c.split_at_mut(h);
    for idx in 0..h {
        let sum = u[idx] ^ v[idx];
        u[idx] = sum;
        v[idx] ^= gf::mul::<P>(pts[idx], sum);
    }

    let (g0, g1) = f.split_at_mut(l / 2);
    fft_tr_rec::<P>(u, &delta[..k - 1], g0, scratch);
    fft_tr_rec::<P>(v, &delta[..k - 1], g1, scratch);
    taylor_tr(f);
    twist::<P>(f, basis[k - 1]);
}

/// Evaluates `f` (coefficients lowest first, `f.len()` a power of two at
/// most `q`; consumed as scratch) at every element: `out[a] = f(a)`.
pub(crate) fn fft<P: Params>(f: &mut [Gf], out: &mut [Gf; MAX_Q]) {
    let mut basis = [0 as Gf; 16];
    for (i, b) in basis[..P::M].iter_mut().enumerate() {
        *b = 1 << i;
    }
    let mut scratch = [0 as Gf; MAX_Q / 2];
    fft_rec::<P>(f, &basis[..P::M], &mut out[..P::Q], &mut scratch);
}

/// Transposed FFT: `f[j] = Σ_a c[a] a^j` for `j < f.len()` (a power of two
/// at most `q`). `c` (indexed by field element) is consumed as scratch.
pub(crate) fn fft_tr<P: Params>(c: &mut [Gf; MAX_Q], f: &mut [Gf]) {
    let mut basis = [0 as Gf; 16];
    for (i, b) in basis[..P::M].iter_mut().enumerate() {
        *b = 1 << i;
    }
    let mut scratch = [0 as Gf; MAX_Q / 2];
    fft_tr_rec::<P>(&mut c[..P::Q], &basis[..P::M], f, &mut scratch);
}

#[cfg(test)]
mod tests {
    use super::super::decrypt::eval;
    use super::super::params::{P348864, P8192128};
    use super::*;

    fn check<P: Params>(len: usize) {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s as Gf) & P::GFMASK
        };
        let poly: alloc::vec::Vec<Gf> = (0..len).map(|_| rnd()).collect();
        let mut f = poly.clone();
        let mut out = [0; MAX_Q];
        fft::<P>(&mut f, &mut out);
        for a in 0..P::Q {
            assert_eq!(out[a], eval::<P>(&poly, a as Gf), "a = {a}");
        }

        let c: alloc::vec::Vec<Gf> = (0..P::Q).map(|_| rnd()).collect();
        let mut cc = [0; MAX_Q];
        cc[..P::Q].copy_from_slice(&c);
        let mut tr = alloc::vec![0; len];
        fft_tr::<P>(&mut cc, &mut tr);
        for (j, &x) in tr.iter().enumerate().take(8) {
            let mut want = 0;
            for a in 0..P::Q {
                let mut p: Gf = 1;
                for _ in 0..j {
                    p = gf::mul::<P>(p, a as Gf);
                }
                want ^= gf::mul::<P>(c[a], p);
            }
            assert_eq!(x, want, "j = {j}");
        }
        // Transposition identity <c, E f> = <E^T c, f>.
        let mut lhs = 0;
        for a in 0..P::Q {
            lhs ^= gf::mul::<P>(c[a], out[a]);
        }
        let mut rhs = 0;
        for j in 0..len {
            rhs ^= gf::mul::<P>(tr[j], poly[j]);
        }
        assert_eq!(lhs, rhs);
    }

    #[test]
    fn fft_matches_horner() {
        check::<P348864>(128);
        check::<P8192128>(256);
        check::<P8192128>(2);
    }
}
