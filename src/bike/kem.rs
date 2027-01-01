//! The BIKE KEM (v5.2 §2.2, Table 3; v5.1 §2.2) over byte encodings,
//! shared by the three parameter sets of both revisions.
//!
//! Encodings (identical to the reference implementations and the KAT
//! files): a ring element is `⌈r/8⌉` bytes, little-endian bit order with
//! the padding bits of the last byte zero; `pk = h`, `ct = c0 ‖ c1`,
//! `sk = h0 ‖ h1 ‖ μ ‖ σ` (v5.2, `μ` the first 32 bytes of `h`) or
//! `sk = h0 ‖ h1 ‖ σ` (v5.1).
//!
//! `H` is FY-CWW seeded by `m ‖ μ` (v5.2) or `m` (v5.1) (SHAKE256);
//! `L(e0, e1)` and `K(m, c0, c1)` are the first 32 bytes of SHA3-384 over
//! the concatenated encodings. Key generation samples `h0`, `h1` with the
//! uniform (rejection) `randint` under v5.2 and the fixed-time one under
//! v5.1, as the respective reference implementations do.

use super::decode::decode;
use super::gf2x::{self, Poly};
use super::sampling::{Prng, function_h, fy_cww, positions_to_poly};
use super::{MAX_QW, MAX_RB, Params, Version};
use crate::hash::{Digest, Sha3_384};
use crate::zeroize::Zeroize;

/// `L(e0, e1)`.
fn function_l(p: &Params, e0: &Poly, e1: &Poly) -> [u8; 32] {
    let mut buf = [0u8; MAX_RB];
    let mut h = Sha3_384::new();
    gf2x::to_bytes(p, e0, &mut buf[..p.rb]);
    h.update(&buf[..p.rb]);
    gf2x::to_bytes(p, e1, &mut buf[..p.rb]);
    h.update(&buf[..p.rb]);
    buf.zeroize();
    let mut d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    d.zeroize();
    out
}

/// `K(m, c0, c1)` over the ciphertext encoding `ct = c0 ‖ c1`.
fn function_k(m: &[u8; 32], ct: &[u8]) -> [u8; 32] {
    let mut h = Sha3_384::new();
    h.update(m);
    h.update(ct);
    let mut d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    d.zeroize();
    out
}

/// The support of `a` (weight exactly `out.len()` for a valid key) written
/// to `out`, without secret-dependent memory access. Returns the weight.
pub(crate) fn support(p: &Params, a: &Poly, out: &mut [u32]) -> u32 {
    out.fill(0);
    let mut count = 0u32;
    for i in 0..p.r {
        let bit = ((a[i / 64] >> (i % 64)) & 1) as u32;
        let bm = bit.wrapping_neg();
        for (k, o) in out.iter_mut().enumerate() {
            let x = count ^ k as u32;
            let eq = (((x | x.wrapping_neg()) >> 31) ^ 1).wrapping_neg();
            let m = core::hint::black_box(bm & eq);
            *o = (*o & !m) | (i as u32 & m);
        }
        count += bit;
    }
    count
}

/// KeyGen with the 32-byte secret-key seed and `σ`. Writes `pk`, `sk` and
/// the supports of `h0`, `h1` (each `d` entries).
pub(crate) fn keygen(
    p: &Params,
    seed: &[u8; 32],
    sigma: &[u8; 32],
    pk: &mut [u8],
    sk: &mut [u8],
    pos: [&mut [u32]; 2],
) {
    let rb = p.rb;
    let mut prng = Prng::new(&[seed]);
    let [pos0, pos1] = pos;
    let uniform = p.version == Version::V52;
    fy_cww(&mut prng, p.r as u32, p.d, uniform, pos0);
    fy_cww(&mut prng, p.r as u32, p.d, uniform, pos1);
    drop(prng);
    let mut h0 = positions_to_poly(p, pos0);
    let mut h1 = positions_to_poly(p, pos1);
    let mut h0inv = gf2x::inv(p, &h0);
    let h = gf2x::mul(p, &h1, &h0inv);
    gf2x::to_bytes(p, &h, pk);
    gf2x::to_bytes(p, &h0, &mut sk[..rb]);
    gf2x::to_bytes(p, &h1, &mut sk[rb..2 * rb]);
    let mu = p.mu_len();
    sk[2 * rb..2 * rb + mu].copy_from_slice(&pk[..mu]);
    sk[2 * rb + mu..2 * rb + mu + 32].copy_from_slice(sigma);
    h0.zeroize();
    h1.zeroize();
    h0inv.zeroize();
}

/// The public key `h = h1·h0^(−1)` recomputed from a secret key encoding.
pub(crate) fn public_from_secret(p: &Params, sk: &[u8], pk: &mut [u8]) {
    let rb = p.rb;
    let mut h0 = gf2x::from_bytes(p, &sk[..rb]);
    let mut h1 = gf2x::from_bytes(p, &sk[rb..2 * rb]);
    let mut h0inv = gf2x::inv(p, &h0);
    let h = gf2x::mul(p, &h1, &h0inv);
    gf2x::to_bytes(p, &h, pk);
    h0.zeroize();
    h1.zeroize();
    h0inv.zeroize();
}

/// Encaps with the message `m`: writes `ct`, returns the shared secret.
pub(crate) fn encaps(p: &Params, pk: &[u8], m: &[u8; 32], ct: &mut [u8]) -> [u8; 32] {
    let rb = p.rb;
    let mut e = [[0u64; MAX_QW]; 2];
    function_h(p, m, &pk[..p.mu_len()], &mut e);
    let h = gf2x::from_bytes(p, pk);
    let mut c0 = gf2x::mul(p, &e[1], &h);
    for i in 0..p.qw {
        c0[i] ^= e[0][i];
    }
    gf2x::to_bytes(p, &c0, &mut ct[..rb]);
    let mut l = function_l(p, &e[0], &e[1]);
    for (c, (x, y)) in ct[rb..rb + 32].iter_mut().zip(m.iter().zip(&l)) {
        *c = x ^ y;
    }
    e.zeroize();
    c0.zeroize();
    l.zeroize();
    function_k(m, ct)
}

/// Decaps, with the supports of `h0`, `h1` precomputed. Implicit rejection:
/// a ciphertext that does not re-encrypt yields `K(σ, c)`, selected in
/// constant time.
pub(crate) fn decaps(p: &Params, sk: &[u8], pos: [&[u32]; 2], ct: &[u8]) -> [u8; 32] {
    let rb = p.rb;
    let mut h0 = gf2x::from_bytes(p, &sk[..rb]);
    let mut h1 = gf2x::from_bytes(p, &sk[rb..2 * rb]);
    let mu = &sk[2 * rb..2 * rb + p.mu_len()];
    let sigma = &sk[2 * rb + p.mu_len()..2 * rb + p.mu_len() + 32];
    let c0 = gf2x::from_bytes(p, &ct[..rb]);
    let c1 = &ct[rb..rb + 32];

    let mut e = [[0u64; MAX_QW]; 2];
    decode(p, &c0, [&h0, &h1], pos, &mut e);
    h0.zeroize();
    h1.zeroize();

    let mut l = function_l(p, &e[0], &e[1]);
    let mut m = [0u8; 32];
    for (o, (x, y)) in m.iter_mut().zip(c1.iter().zip(&l)) {
        *o = x ^ y;
    }
    let mut f = [[0u64; MAX_QW]; 2];
    function_h(p, &m, mu, &mut f);
    let mut diff = 0u64;
    for i in 0..MAX_QW {
        diff |= (e[0][i] ^ f[0][i]) | (e[1][i] ^ f[1][i]);
    }
    // ok = all-ones iff e' = H(m', μ) (H(m') under v5.1).
    let ok = core::hint::black_box((((diff | diff.wrapping_neg()) >> 63) ^ 1) as u8).wrapping_neg();
    for (o, &s) in m.iter_mut().zip(sigma) {
        *o = (*o & ok) | (s & !ok);
    }
    let ss = function_k(&m, ct);
    e.zeroize();
    f.zeroize();
    l.zeroize();
    m.zeroize();
    ss
}
