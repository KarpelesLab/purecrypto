//! Niederreiter decryption with the Berlekamp–Massey decoder (Decode,
//! §2.3 / §3.8 of the round-4 specification), constant time.
//!
//! [`decrypt`] evaluates polynomials with the additive FFT over the whole
//! field and moves between field-element order and support order with the
//! secret key's Beneš network (masked swaps), as in the reference "vec"
//! implementation. The straightforward reference decoder (Horner evaluation
//! at each support element) is kept for tests as an oracle.

use super::controlbits::{apply_network, apply_network_inverse};
use super::fft::{fft, fft_tr};
use super::gf::{self, Gf};
use super::params::{MAX_Q, MAX_T, Params};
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
#[cfg(test)]
pub(crate) fn support_gen<P: Params>(l: &mut [Gf; MAX_Q], cb: &[u8]) {
    let q = P::Q;
    for (i, x) in l[..q].iter_mut().enumerate() {
        *x = gf::bitrev::<P>(i as u16);
    }
    apply_network(&mut l[..q], cb, P::M);
}

/// The `2t` syndrome values `Σ r_i α_i^j / g(α_i)^2`.
#[cfg(test)]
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
        // Both masks are secret and opaque: LLVM turned the masked update
        // of `b` below into a branch on `mle` (found by the Valgrind
        // harness).
        let mne = core::hint::black_box(((d as u16).wrapping_sub(1) >> 15).wrapping_sub(1));
        let mle = core::hint::black_box(((n as u16).wrapping_sub(2 * l) >> 15).wrapping_sub(1));
        let mle = core::hint::black_box(mle & mne);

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

/// The reference decoder: same contract as [`decrypt`].
#[cfg(test)]
pub(crate) fn decrypt_ref<P: Params>(e: &mut [u8], sk: &[u8], c: &[u8]) -> u8 {
    let (n, t) = (P::N, P::T);
    let mut r = [0u8; super::params::MAX_N / 8];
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

/// Smallest power of two `>= x`.
const fn pow2_at_least(x: usize) -> usize {
    x.next_power_of_two()
}

/// `x[a] <- x[a]^(-2)` for every element of `x`, by Montgomery's
/// batch-inversion trick (one field inversion in all). A zero input (which a
/// well-formed key never produces: `g` has no roots in `GF(2^m)`) zeroes the
/// whole batch.
fn batch_inv_sq<P: Params>(x: &mut [Gf], prefix: &mut [Gf]) {
    let n = x.len();
    let mut acc: Gf = 1;
    for i in 0..n {
        x[i] = gf::sq::<P>(x[i]);
        prefix[i] = acc;
        acc = gf::mul::<P>(acc, x[i]);
    }
    let mut inv = gf::inv::<P>(acc);
    for i in (0..n).rev() {
        let xi = x[i];
        x[i] = gf::mul::<P>(inv, prefix[i]);
        inv = gf::mul::<P>(inv, xi);
    }
}

/// `out[a] = w[a] * src[bitrev(a)]`, with `src` holding 0/1 entries.
#[inline]
fn weights<P: Params>(out: &mut [Gf; MAX_Q], w: &[Gf; MAX_Q], src: &[Gf; MAX_Q]) {
    for a in 0..P::Q {
        let bit = src[gf::bitrev::<P>(a as Gf) as usize] & 1;
        out[a] = w[a] & 0u16.wrapping_sub(bit);
    }
}

/// Decodes the syndrome `c` with the secret key part `sk = g ‖ α` (the key
/// minus its first 40 bytes) into the weight-`t` vector `e`. Returns `0` on
/// success and `1` on failure (no valid weight-`t` preimage found); `e` is
/// filled either way.
pub(crate) fn decrypt<P: Params>(e: &mut [u8], sk: &[u8], c: &[u8]) -> u8 {
    let (n, t, q) = (P::N, P::T, P::Q);
    let lg = pow2_at_least(t + 1);
    let ls = pow2_at_least(2 * t);
    let cb = &sk[P::IRR_BYTES..P::IRR_BYTES + P::COND_BYTES];

    // inv_g2[a] = 1 / g(a)^2 for every field element a.
    let mut poly = [0 as Gf; 2 * MAX_T];
    for i in 0..t {
        poly[i] = u16::from_le_bytes([sk[2 * i], sk[2 * i + 1]]) & P::GFMASK;
    }
    poly[t] = 1;
    let mut inv_g2 = [0 as Gf; MAX_Q];
    fft::<P>(&mut poly[..lg], &mut inv_g2);
    let mut tmp = [0 as Gf; MAX_Q];
    batch_inv_sq::<P>(&mut inv_g2[..q], &mut tmp[..q]);

    // The received word in support order, then moved to field-element
    // order by the inverse network: element a sits at index bitrev(a).
    let mut bits = [0 as Gf; MAX_Q];
    for i in 0..P::PK_NROWS {
        bits[i] = ((c[i / 8] >> (i % 8)) & 1) as Gf;
    }
    apply_network_inverse(&mut bits[..q], cb, P::M);
    weights::<P>(&mut tmp, &inv_g2, &bits);

    // Syndrome s_j = Σ_a r_a a^j / g(a)^2, j < 2t.
    let mut s = [0 as Gf; 2 * MAX_T];
    fft_tr::<P>(&mut tmp, &mut s[..ls]);

    let mut locator = [0 as Gf; 2 * MAX_T];
    bm::<P>(&mut locator, &s[..2 * t]);
    let mut images = [0 as Gf; MAX_Q];
    fft::<P>(&mut locator[..lg], &mut images);

    // Error positions in field-element order (index bitrev(a) for element
    // a), ready for the forward network.
    for j in 0..q {
        bits[j] = gf::is_zero_mask(images[gf::bitrev::<P>(j as Gf) as usize]) & 1;
    }

    // Re-encode: syndrome of the decoded error vector.
    weights::<P>(&mut tmp, &inv_g2, &bits);
    let mut s_cmp = [0 as Gf; 2 * MAX_T];
    fft_tr::<P>(&mut tmp, &mut s_cmp[..ls]);

    // Back to support order.
    apply_network(&mut bits[..q], cb, P::M);
    e[..n / 8].fill(0);
    let mut w: u16 = 0;
    for i in 0..n {
        let bit = bits[i] as u8;
        e[i / 8] |= bit << (i % 8);
        w += bit as u16;
    }

    let mut check = w ^ t as u16;
    for i in 0..2 * t {
        check |= s[i] ^ s_cmp[i];
    }
    check = check.wrapping_sub(1) >> 15;

    poly.zeroize();
    inv_g2.zeroize();
    tmp.zeroize();
    bits.zeroize();
    s.zeroize();
    s_cmp.zeroize();
    locator.zeroize();
    images.zeroize();
    (check ^ 1) as u8
}
