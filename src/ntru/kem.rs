//! The NTRU OW-CPA scheme and the IND-CCA2 KEM built on it (reference
//! `owcpa.c` / `kem.c`), generic over the parameter set.
//!
//! `N` is the ring degree, `LOGQ` is `log2(q)` and `HPS` selects NTRU-HPS
//! (fixed-weight messages, `q/8 - 2` weight) over NTRU-HRSS.

use super::poly::{self, MAX_N};
use crate::ct::{Choice, ConditionallySelectable};
use crate::hash::{Digest, Sha3_256};
use crate::zeroize::Zeroize;

/// Secret PRF key length (implicit-rejection key).
pub(crate) const PRF_KEY_BYTES: usize = 32;

/// Packed trinary polynomial size.
pub(crate) const fn trinary_bytes(n: usize) -> usize {
    poly::pack_trinary_bytes(n)
}

/// Public-key (and ciphertext) size.
pub(crate) const fn pk_bytes(n: usize, logq: u32) -> usize {
    poly::pack_q_bytes(n, logq)
}

/// Ciphertext size.
pub(crate) const fn ct_bytes(n: usize, logq: u32) -> usize {
    poly::pack_q_bytes(n, logq)
}

/// OW-CPA secret-key size: `f`, `f^-1 mod 3`, `h^-1 mod q`.
const fn owcpa_sk_bytes(n: usize, logq: u32) -> usize {
    2 * trinary_bytes(n) + pk_bytes(n, logq)
}

/// KEM secret-key size: OW-CPA secret key followed by the PRF key.
pub(crate) const fn sk_bytes(n: usize, logq: u32) -> usize {
    owcpa_sk_bytes(n, logq) + PRF_KEY_BYTES
}

/// Packed `(r, m)` message size (the shared-key hash input).
const fn owcpa_msg_bytes(n: usize) -> usize {
    2 * trinary_bytes(n)
}

/// Bytes of randomness sampling `(f, g)` at key generation (equal to those
/// sampling `(r, m)` at encapsulation).
pub(crate) const fn sample_bytes(n: usize, hps: bool) -> usize {
    (n - 1) + if hps { poly::sample_ft_bytes(n) } else { n - 1 }
}

/// The NTRU-HPS weight `q/8 - 2`.
const fn hps_weight(logq: u32) -> usize {
    (1usize << logq) / 8 - 2
}

/// Largest packed `(r, m)` message of the supported sets.
const MAX_MSG_BYTES: usize = owcpa_msg_bytes(MAX_N);

/// `SHA3-256` over the concatenation of `parts`.
fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finalize().as_ref());
    out
}

/// Sample `(f, g)` from `seed` (reference `sample_fg`).
fn sample_fg<const N: usize, const HPS: bool>(
    f: &mut [u16; N],
    g: &mut [u16; N],
    seed: &[u8],
    weight: usize,
) {
    let (a, b) = seed.split_at(N - 1);
    if HPS {
        poly::sample_iid(f, a);
        poly::sample_fixed_type(g, b, weight);
    } else {
        poly::sample_iid_plus(f, a);
        poly::sample_iid_plus(g, b);
    }
}

/// Sample `(r, m)` from `seed` (reference `sample_rm`).
fn sample_rm<const N: usize, const HPS: bool>(
    r: &mut [u16; N],
    m: &mut [u16; N],
    seed: &[u8],
    weight: usize,
) {
    let (a, b) = seed.split_at(N - 1);
    poly::sample_iid(r, a);
    if HPS {
        poly::sample_fixed_type(m, b, weight);
    } else {
        poly::sample_iid(m, b);
    }
}

/// `crypto_kem_keypair` with explicit randomness: `seed` is the
/// `sample_bytes` buffer for `(f, g)` and `prf` the implicit-rejection key.
pub(crate) fn keypair<const N: usize, const LOGQ: u32, const HPS: bool>(
    pk: &mut [u8],
    sk: &mut [u8],
    seed: &[u8],
    prf: &[u8; PRF_KEY_BYTES],
) {
    debug_assert_eq!(seed.len(), sample_bytes(N, HPS));
    debug_assert_eq!(pk.len(), pk_bytes(N, LOGQ));
    debug_assert_eq!(sk.len(), sk_bytes(N, LOGQ));
    let tb = trinary_bytes(N);

    let mut f = [0u16; N];
    let mut g = [0u16; N];
    let mut t1 = [0u16; N];
    let mut t2 = [0u16; N];
    let mut t3 = [0u16; N];

    sample_fg::<N, HPS>(&mut f, &mut g, seed, hps_weight(LOGQ));

    // f^-1 mod 3.
    poly::s3_inv(&mut t1, &f);
    poly::s3_tobytes(&mut sk[..tb], &f);
    poly::s3_tobytes(&mut sk[tb..2 * tb], &t1);

    // Lift f and g from Z_3 to Z_q.
    poly::z3_to_zq::<N, LOGQ>(&mut f);
    poly::z3_to_zq::<N, LOGQ>(&mut g);

    if HPS {
        // g = 3*g
        for c in g.iter_mut() {
            *c = c.wrapping_mul(3);
        }
    } else {
        // g = 3*(x-1)*g
        for i in (1..N).rev() {
            g[i] = g[i - 1].wrapping_sub(g[i]).wrapping_mul(3);
        }
        g[0] = g[0].wrapping_mul(3).wrapping_neg();
    }

    poly::rq_mul(&mut t1, &g, &f); // gf
    poly::rq_inv(&mut t2, &t1); // invgf

    poly::rq_mul(&mut t3, &t2, &f); // tmp = invgf * f
    poly::sq_mul(&mut t1, &t3, &f); // invh = tmp * f
    poly::sq_tobytes::<N, LOGQ>(&mut sk[2 * tb..owcpa_sk_bytes(N, LOGQ)], &t1);

    poly::rq_mul(&mut t3, &t2, &g); // tmp = invgf * g
    poly::rq_mul(&mut t1, &t3, &g); // h = tmp * g
    poly::sq_tobytes::<N, LOGQ>(pk, &t1);

    sk[owcpa_sk_bytes(N, LOGQ)..].copy_from_slice(prf);

    f.zeroize();
    g.zeroize();
    t1.zeroize();
    t2.zeroize();
    t3.zeroize();
}

/// `crypto_kem_enc` with explicit randomness `seed` (`sample_bytes` long).
/// Writes the ciphertext and returns the shared secret.
pub(crate) fn encaps<const N: usize, const LOGQ: u32, const HPS: bool>(
    ct: &mut [u8],
    pk: &[u8],
    seed: &[u8],
) -> [u8; 32] {
    debug_assert_eq!(seed.len(), sample_bytes(N, HPS));
    debug_assert_eq!(pk.len(), pk_bytes(N, LOGQ));
    debug_assert_eq!(ct.len(), ct_bytes(N, LOGQ));
    let tb = trinary_bytes(N);

    let mut r = [0u16; N];
    let mut m = [0u16; N];
    sample_rm::<N, HPS>(&mut r, &mut m, seed, hps_weight(LOGQ));

    let mut rm = [0u8; MAX_MSG_BYTES];
    poly::s3_tobytes(&mut rm[..tb], &r);
    poly::s3_tobytes(&mut rm[tb..2 * tb], &m);
    let k = sha3_256(&[&rm[..2 * tb]]);

    poly::z3_to_zq::<N, LOGQ>(&mut r);

    // owcpa_enc: c = r*h + Lift(m).
    let mut h = [0u16; N];
    poly::rq_sum_zero_frombytes::<N, LOGQ>(&mut h, pk);
    let mut c = [0u16; N];
    poly::rq_mul(&mut c, &r, &h);
    let mut liftm = [0u16; N];
    poly::lift::<N, LOGQ, HPS>(&mut liftm, &m);
    for (ci, &li) in c.iter_mut().zip(&liftm) {
        *ci = ci.wrapping_add(li);
    }
    poly::sq_tobytes::<N, LOGQ>(ct, &c);

    r.zeroize();
    m.zeroize();
    rm.zeroize();
    liftm.zeroize();
    k
}

/// 1 if the unused bits of the final ciphertext byte are not all zero.
fn check_ciphertext<const N: usize, const LOGQ: u32>(ct: &[u8]) -> u32 {
    let rem = (LOGQ as usize * (N - 1)) & 7;
    let t = ct[ct.len() - 1] as u32 & ((0xffu32 << (8 - rem)) & 0xff);
    t.wrapping_neg() >> 31
}

/// 1 unless `r` has coefficients in `{0, 1, q-1}` and `r[N-1] = 0`.
fn check_r<const N: usize, const LOGQ: u32>(r: &[u16; N]) -> u32 {
    let q = 1u32 << LOGQ;
    let mut t: u32 = 0;
    for &c in &r[..N - 1] {
        let c = c as u32;
        t |= (c + 1) & (q - 4); // 0 iff c is in {-1,0,1,2}
        t |= (c + 2) & 4; // 1 if c = 2, 0 if c is in {-1,0,1}
    }
    t |= r[N - 1] as u32;
    t.wrapping_neg() >> 31
}

/// 1 unless `m` has `weight/2` coefficients equal to 1 and to 2 (NTRU-HPS).
fn check_m<const N: usize>(m: &[u16; N], weight: usize) -> u32 {
    let mut ps: u16 = 0;
    let mut ms: u16 = 0;
    for &c in m.iter() {
        ps = ps.wrapping_add(c & 1);
        ms = ms.wrapping_add(c & 2);
    }
    let mut t = (ps ^ (ms >> 1)) as u32;
    t |= (ms ^ weight as u16) as u32;
    t.wrapping_neg() >> 31
}

/// `crypto_kem_dec`: decapsulation with implicit rejection.
///
/// The OW-CPA decryption validates `(r, m)` through the constant-time checks
/// of the reference (`owcpa_check_*`), which by Proposition 1 of
/// [Sch18](https://eprint.iacr.org/2018/1174) are equivalent to re-encryption;
/// on failure the shared secret is replaced, by a masked select, with
/// `SHA3-256(prf_key || ct)`.
pub(crate) fn decaps<const N: usize, const LOGQ: u32, const HPS: bool>(
    sk: &[u8],
    ct: &[u8],
) -> [u8; 32] {
    debug_assert_eq!(sk.len(), sk_bytes(N, LOGQ));
    debug_assert_eq!(ct.len(), ct_bytes(N, LOGQ));
    let tb = trinary_bytes(N);

    // --- owcpa_dec ---
    let mut c = [0u16; N];
    let mut f = [0u16; N];
    let mut t = [0u16; N];
    let mut m = [0u16; N];
    poly::rq_sum_zero_frombytes::<N, LOGQ>(&mut c, ct);
    poly::s3_frombytes(&mut f, &sk[..tb]);
    poly::z3_to_zq::<N, LOGQ>(&mut f);

    let mut cf = [0u16; N];
    poly::rq_mul(&mut cf, &c, &f);
    poly::rq_to_s3::<N, LOGQ>(&mut f, &cf); // f now holds mf

    poly::s3_frombytes(&mut t, &sk[tb..2 * tb]); // finv3
    poly::s3_mul::<N, LOGQ>(&mut m, &f, &t);

    let mut rm = [0u8; MAX_MSG_BYTES];
    poly::s3_tobytes(&mut rm[tb..2 * tb], &m);

    let mut fail = check_ciphertext::<N, LOGQ>(ct);
    if HPS {
        fail |= check_m(&m, hps_weight(LOGQ));
    }

    // b = c - Lift(m) mod (q, x^N - 1)
    poly::lift::<N, LOGQ, HPS>(&mut f, &m);
    for (ci, &li) in c.iter_mut().zip(&f) {
        *ci = ci.wrapping_sub(li);
    }
    // r = b / h mod (q, Phi_N)
    poly::sq_frombytes::<N, LOGQ>(&mut t, &sk[2 * tb..owcpa_sk_bytes(N, LOGQ)]);
    poly::sq_mul(&mut m, &c, &t); // m now holds r
    fail |= check_r::<N, LOGQ>(&m);
    poly::trinary_zq_to_z3::<N, LOGQ>(&mut m);
    poly::s3_tobytes(&mut rm[..tb], &m);

    // --- kem ---
    let k = sha3_256(&[&rm[..2 * tb]]);
    let k_bar = sha3_256(&[&sk[owcpa_sk_bytes(N, LOGQ)..], ct]);
    let mut out = k;
    out.conditional_assign(&k_bar, Choice::from(fail as u8));

    c.zeroize();
    f.zeroize();
    t.zeroize();
    m.zeroize();
    cf.zeroize();
    rm.zeroize();
    let mut k = k;
    let mut k_bar = k_bar;
    k.zeroize();
    k_bar.zeroize();
    out
}
