//! The shortened Reed–Solomon code `[n₁, k, 2t + 1]` over GF(2⁸).
//!
//! Encoding is systematic (parity first, message in the last `k` symbols)
//! via the generator-polynomial LFSR. Decoding follows the v5.1 reference's
//! constant-time design: syndromes, a branch-free Berlekamp–Massey whose
//! register update is selected by masks, then Chien search and Forney's
//! formula evaluated *only* at the `k` message positions, with every
//! correction applied through a mask. Loop bounds depend only on the
//! parameter set, never on the number or location of errors.

use super::gf;
use super::params::{MAX_K, MAX_N1, MAX_T, Params};
use crate::zeroize::Zeroize;

/// All-ones if `x != 0`, else zero, behind an optimization barrier.
#[inline(always)]
fn nonzero_mask(x: u8) -> u8 {
    core::hint::black_box(((x as u16).wrapping_neg() >> 8) as u8)
}

/// Systematic encoding of the `k`-byte message `msg` into `n₁` bytes.
pub(crate) fn encode<P: Params>(cdw: &mut [u8], msg: &[u8]) {
    let parity = P::N1 - P::K;
    let g = &P::RS_GEN;
    let mut c = [0u8; MAX_N1];
    for i in 0..P::K {
        let gate = msg[P::K - 1 - i] ^ c[parity - 1];
        for k in (1..parity).rev() {
            c[k] = c[k - 1] ^ gf::mul(gate, g[k]);
        }
        c[0] = gf::mul(gate, g[0]);
    }
    cdw[..parity].copy_from_slice(&c[..parity]);
    cdw[parity..P::N1].copy_from_slice(&msg[..P::K]);
    c.zeroize();
}

/// Evaluates `poly[0] + Σ_{j=1..t} poly[j]·β^j` where `β = α^e` for the
/// public exponent `e`.
#[inline]
fn eval_at<P: Params>(poly: &[u8], e: usize) -> u8 {
    let mut out = poly[0];
    for (j, &c) in poly[1..=P::T].iter().enumerate() {
        out ^= gf::mul(c, gf::alpha_pow(e * (j + 1)));
    }
    out
}

/// Decodes the `n₁`-byte received word `cdw` into the `k`-byte message.
pub(crate) fn decode<P: Params>(msg: &mut [u8], cdw: &[u8]) {
    let t2 = 2 * P::T;

    // Syndromes S_i = Σ_j cdw[j]·α^{(i+1)·j}, i in 0..2t.
    let mut syn = [0u8; 2 * MAX_T];
    for (i, s) in syn[..t2].iter_mut().enumerate() {
        let mut acc = cdw[0];
        for (j, &c) in cdw[1..P::N1].iter().enumerate() {
            acc ^= gf::mul(c, gf::alpha_pow((i + 1) * (j + 1)));
        }
        *s = acc;
    }

    let mut sigma = [0u8; MAX_T + 1];
    error_locator::<P>(&mut sigma, &syn);

    // Chien search restricted to the message positions: position
    // `pos = n₁ − k + i` is in error iff σ(α^{-pos}) = 0.
    let mut err_mask = [0u8; MAX_K];
    let mut betas = [0usize; MAX_K];
    for i in 0..P::K {
        let pos = P::N1 - P::K + i;
        betas[i] = (gf::ORDER - pos % gf::ORDER) % gf::ORDER;
        err_mask[i] = !nonzero_mask(eval_at::<P>(&sigma, betas[i]));
    }

    // Forney: Z(x) built from the syndromes and σ; the error value at a
    // located position is Z(β) / σ_odd(β).
    let mut z = [0u8; MAX_T + 1];
    z[0] = 1;
    for i in 0..P::T {
        let mut acc = syn[i] ^ sigma[i + 1];
        for j in 0..i {
            acc ^= gf::mul(sigma[j + 1], syn[i - 1 - j]);
        }
        z[i + 1] = acc;
    }
    let mut sigma_odd = [0u8; MAX_T + 1];
    for i in (1..=P::T).step_by(2) {
        sigma_odd[i] = sigma[i];
    }

    for i in 0..P::K {
        let num = eval_at::<P>(&z, betas[i]);
        let den = eval_at::<P>(&sigma_odd, betas[i]);
        let valid = err_mask[i] & nonzero_mask(den);
        let mag = gf::mul(num, gf::inv(den));
        msg[i] = cdw[i + P::N1 - P::K] ^ (valid & mag);
    }

    syn.zeroize();
    sigma.zeroize();
    err_mask.zeroize();
    z.zeroize();
    sigma_odd.zeroize();
}

/// Branch-free Berlekamp–Massey (the reference's
/// `compute_error_locator_polynomial`): computes the error-locator
/// polynomial `σ` (degree ≤ t) from the `2t` syndromes.
fn error_locator<P: Params>(sigma: &mut [u8], syn: &[u8]) {
    let t = P::T;
    let mut deg_sigma: u16 = 0;
    let mut sigma_mu = [0u8; MAX_T + 1];
    let mut x_sigma_rho = [0u8; MAX_T + 1];
    x_sigma_rho[1] = 1;
    let mut deg_sigma_rho: u16 = 0;
    let mut rho: u16 = u16::MAX;
    let mut d_rho: u8 = 1;
    let mut d_mu: u8 = syn[0];

    sigma[..=t].fill(0);
    sigma[0] = 1;
    for mu in 0..2 * t {
        let d_nonzero = (d_mu as u16).wrapping_neg() >> 15; // 1 iff d_mu != 0
        let d_nonzero_mask = d_nonzero.wrapping_neg();

        sigma_mu[..=t].copy_from_slice(&sigma[..=t]);
        let deg_sigma_mu = deg_sigma;

        let d = gf::mul(d_mu, gf::inv(d_rho));
        for i in 1..=core::cmp::min(mu + 1, t) {
            sigma[i] ^= gf::mul(d, x_sigma_rho[i]);
        }

        let deg_x_sigma_rho = (mu as u16).wrapping_sub(rho).wrapping_add(deg_sigma_rho);
        let would_grow = (deg_sigma_mu.wrapping_sub(deg_x_sigma_rho) >> 15).wrapping_neg();
        let promote: u16 = core::hint::black_box(d_nonzero_mask & would_grow);
        let promote8 = promote as u8;

        deg_sigma ^= promote & (deg_x_sigma_rho ^ deg_sigma);
        for i in (1..=t).rev() {
            x_sigma_rho[i] = (promote8 & sigma_mu[i - 1]) ^ (!promote8 & x_sigma_rho[i - 1]);
        }
        deg_sigma_rho ^= promote & (deg_sigma_mu ^ deg_sigma_rho);
        rho ^= promote & ((mu as u16) ^ rho);
        d_rho ^= promote8 & (d_mu ^ d_rho);

        if mu + 1 < 2 * t {
            let mut d_next = syn[mu + 1];
            for i in 1..=core::cmp::min(mu + 1, t) {
                d_next ^= gf::mul(sigma[i], syn[mu + 1 - i]);
            }
            d_mu = d_next;
        }
    }

    sigma_mu.zeroize();
    x_sigma_rho.zeroize();
}

#[cfg(test)]
mod tests {
    use super::super::params::{Hqc1Params, Hqc3Params, Hqc5Params};
    use super::*;

    fn correct_up_to_t<P: Params>() {
        let mut msg = [0u8; MAX_K];
        for (i, m) in msg[..P::K].iter_mut().enumerate() {
            *m = (i as u8).wrapping_mul(29).wrapping_add(3);
        }
        let mut cw = [0u8; MAX_N1];
        encode::<P>(&mut cw, &msg);
        assert_eq!(&cw[P::N1 - P::K..P::N1], &msg[..P::K]);

        // Clean codeword decodes.
        let mut out = [0u8; MAX_K];
        decode::<P>(&mut out, &cw);
        assert_eq!(&out[..P::K], &msg[..P::K]);

        // Every error count up to t, spread over parity and message symbols.
        for nerr in 1..=P::T {
            let mut bad = cw;
            for e in 0..nerr {
                let pos = (e * 11 + nerr) % P::N1;
                bad[pos] ^= (e as u8).wrapping_mul(13) | 1;
            }
            let mut out = [0u8; MAX_K];
            decode::<P>(&mut out, &bad);
            assert_eq!(&out[..P::K], &msg[..P::K], "nerr = {nerr}");
        }
    }

    #[test]
    fn corrects_up_to_t_errors() {
        correct_up_to_t::<Hqc1Params>();
        correct_up_to_t::<Hqc3Params>();
        correct_up_to_t::<Hqc5Params>();
    }
}
