//! Niederreiter decryption with the Berlekamp–Massey decoder (Decode,
//! §2.3 / §3.8 of the round-4 specification), constant time.

use super::controlbits::apply_network;
use super::gf::{self, Gf};
use super::params::{MAX_N, MAX_Q, MAX_T, Params};
use crate::zeroize::Zeroize;

/// `f(a)` for a polynomial `f` given by its coefficients (lowest first).
#[inline]
pub(crate) fn eval<P: Params>(f: &[Gf], a: Gf) -> Gf {
    let mut r = f[f.len() - 1];
    for &c in f[..f.len() - 1].iter().rev() {
        r = gf::mul::<P>(r, a) ^ c;
    }
    r
}

/// The support `(α_0, ..., α_{n-1})` from the control bits: the Beneš
/// network applied to `(bitrev(0), ..., bitrev(q - 1))`.
pub(crate) fn support_gen<P: Params>(l: &mut [Gf; MAX_Q], cb: &[u8]) {
    let q = P::Q;
    for (i, x) in l[..q].iter_mut().enumerate() {
        *x = gf::bitrev::<P>(i as u16);
    }
    apply_network(&mut l[..q], cb, P::M);
}

/// The `2t` syndrome values `Σ r_i α_i^j / g(α_i)^2`.
fn synd<P: Params>(out: &mut [Gf], g: &[Gf], l: &[Gf], r: &[u8]) {
    let t2 = 2 * P::T;
    out[..t2].fill(0);
    for i in 0..P::N {
        let c = 0u16.wrapping_sub(((r[i / 8] >> (i % 8)) & 1) as u16);
        let e = eval::<P>(g, l[i]);
        let mut e_inv = gf::inv::<P>(gf::sq::<P>(e)) & c;
        for o in out[..t2].iter_mut() {
            *o ^= e_inv;
            e_inv = gf::mul::<P>(e_inv, l[i]);
        }
    }
}

/// Berlekamp–Massey: the error-locator polynomial (reversed, `t + 1`
/// coefficients) of the syndrome sequence `s`.
fn bm<P: Params>(out: &mut [Gf], s: &[Gf]) {
    let t = P::T;
    let mut big_t = [0 as Gf; MAX_T + 1];
    let mut c = [0 as Gf; MAX_T + 1];
    let mut b = [0 as Gf; MAX_T + 1];
    let mut bb: Gf = 1;
    let mut l: u16 = 0;
    b[1] = 1;
    c[0] = 1;

    for n in 0..2 * t {
        let mut d: Gf = 0;
        for i in 0..=n.min(t) {
            d ^= gf::mul::<P>(c[i], s[n - i]);
        }
        let mne = ((d as u16).wrapping_sub(1) >> 15).wrapping_sub(1);
        let mut mle = ((n as u16).wrapping_sub(2 * l) >> 15).wrapping_sub(1);
        mle &= mne;

        big_t[..=t].copy_from_slice(&c[..=t]);
        let f = gf::frac::<P>(bb, d);
        for i in 0..=t {
            c[i] ^= gf::mul::<P>(f, b[i]) & mne;
        }
        l = (l & !mle) | (((n as u16) + 1 - l) & mle);
        for i in 0..=t {
            b[i] = (b[i] & !mle) | (big_t[i] & mle);
        }
        bb = (bb & !mle) | (d & mle);
        for i in (1..=t).rev() {
            b[i] = b[i - 1];
        }
        b[0] = 0;
    }
    for i in 0..=t {
        out[i] = c[t - i];
    }
    big_t.zeroize();
    c.zeroize();
    b.zeroize();
}

/// Decodes the syndrome `c` with the secret key part `sk = g ‖ α` (the key
/// minus its first 40 bytes) into the weight-`t` vector `e`. Returns `0` on
/// success and `1` on failure (no valid weight-`t` preimage found); `e` is
/// filled either way.
pub(crate) fn decrypt<P: Params>(e: &mut [u8], sk: &[u8], c: &[u8]) -> u8 {
    let (n, t) = (P::N, P::T);
    let mut r = [0u8; MAX_N / 8];
    r[..P::SYND_BYTES].copy_from_slice(&c[..P::SYND_BYTES]);

    let mut g = [0 as Gf; MAX_T + 1];
    for i in 0..t {
        g[i] = u16::from_le_bytes([sk[2 * i], sk[2 * i + 1]]) & P::GFMASK;
    }
    g[t] = 1;

    let mut l = [0 as Gf; MAX_Q];
    support_gen::<P>(&mut l, &sk[P::IRR_BYTES..P::IRR_BYTES + P::COND_BYTES]);

    let mut s = [0 as Gf; 2 * MAX_T];
    let mut s_cmp = [0 as Gf; 2 * MAX_T];
    let mut locator = [0 as Gf; MAX_T + 1];
    synd::<P>(&mut s, &g[..=t], &l[..n], &r);
    bm::<P>(&mut locator, &s[..2 * t]);

    e[..n / 8].fill(0);
    let mut w: u16 = 0;
    for i in 0..n {
        let bit = (gf::is_zero_mask(eval::<P>(&locator[..=t], l[i])) & 1) as u8;
        e[i / 8] |= bit << (i % 8);
        w += bit as u16;
    }

    synd::<P>(&mut s_cmp, &g[..=t], &l[..n], e);

    let mut check = w ^ t as u16;
    for i in 0..2 * t {
        check |= s[i] ^ s_cmp[i];
    }
    check = check.wrapping_sub(1) >> 15;

    r.zeroize();
    g.zeroize();
    l.zeroize();
    s.zeroize();
    s_cmp.zeroize();
    locator.zeroize();
    (check ^ 1) as u8
}
