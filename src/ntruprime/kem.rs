//! The two KEMs over the shared arithmetic: Streamlined NTRU Prime
//! (`sntrup*`) and NTRU LPRime (`ntrulpr*`), a port of the reference
//! `kem.c` (round-3 version, with the plaintext-confirmation hash).
//!
//! Randomness is drawn through [`RngCore::fill_bytes`] in exactly the
//! reference's `randombytes` call pattern (one 4-byte call per `urandom32`,
//! one call per seed / `rho` / LPR input), so the NIST `PQCgenKAT` DRBG
//! reproduces the official `.rsp` files byte-for-byte.

use super::arith::{
    MAX_P, decode, encode, encoded_len, fq_freeze, negative_mask, small_bytes, small_decode,
    small_encode, u32_mod_u14,
};
use super::poly::{
    r3_from_rq, r3_mult, r3_recip, round, rq_mult_small, rq_mult3, rq_recip3, short_fromlist,
    weightw_mask,
};
use crate::cipher::{Aes256, Ctr};
use crate::ct::{ConditionallySelectable, ConstantTimeEq};
use crate::hash::{Digest, Sha512};
use crate::rng::RngCore;
use crate::zeroize::Zeroize;

/// `Hash_bytes` / `Confirm_bytes` / session-key size.
pub(crate) const HASH_BYTES: usize = 32;
/// LPR `I`: bits of plaintext.
const I: usize = 256;
/// LPR `Inputs_bytes` / `Seeds_bytes`.
const I_BYTES: usize = I / 8;
/// LPR `Top_bytes`.
const TOP_BYTES: usize = I / 2;

/// Sizes of the Streamlined NTRU Prime encodings.
pub(crate) const fn sntrup_pk_bytes(p: usize, q: u32) -> usize {
    encoded_len(p, q)
}
pub(crate) const fn sntrup_sk_bytes(p: usize, q: u32) -> usize {
    3 * small_bytes(p) + sntrup_pk_bytes(p, q) + HASH_BYTES
}
pub(crate) const fn sntrup_ct_bytes(p: usize, q: u32) -> usize {
    encoded_len(p, q.div_ceil(3)) + HASH_BYTES
}
/// Sizes of the NTRU LPRime encodings.
pub(crate) const fn lpr_pk_bytes(p: usize, q: u32) -> usize {
    I_BYTES + encoded_len(p, q.div_ceil(3))
}
pub(crate) const fn lpr_sk_bytes(p: usize, q: u32) -> usize {
    small_bytes(p) + lpr_pk_bytes(p, q) + I_BYTES + HASH_BYTES
}
pub(crate) const fn lpr_ct_bytes(p: usize, q: u32) -> usize {
    encoded_len(p, q.div_ceil(3)) + TOP_BYTES + HASH_BYTES
}

// ------------------------------------------------------------ hashing

/// `Hash_prefix`: the first 32 bytes of `SHA-512(b ‖ parts…)`.
pub(crate) fn hash_prefix(b: u8, parts: &[&[u8]]) -> [u8; HASH_BYTES] {
    let mut h = Sha512::new();
    h.update(&[b]);
    for p in parts {
        h.update(p);
    }
    let mut d = h.finalize();
    let mut out = [0u8; HASH_BYTES];
    out.copy_from_slice(&d.as_ref()[..HASH_BYTES]);
    d.zeroize();
    out
}

/// `Hash4(pk)`, the public-key hash cached in the secret key.
pub(crate) fn pk_cache(pk: &[u8]) -> [u8; HASH_BYTES] {
    hash_prefix(4, &[pk])
}

// ----------------------------------------------------------- randomness

/// `urandom32`: one 4-byte `randombytes` call, little-endian.
fn urandom32<R: RngCore + ?Sized>(rng: &mut R) -> u32 {
    let mut c = [0u8; 4];
    rng.fill_bytes(&mut c);
    let v = u32::from_le_bytes(c);
    c.zeroize();
    v
}

/// `Short_random`: a uniformly random weight-`W` small polynomial.
fn short_random<const P: usize, const W: usize, R: RngCore + ?Sized>(
    rng: &mut R,
    out: &mut [i8; P],
) {
    let mut l = [0u32; P];
    for v in l.iter_mut() {
        *v = urandom32(rng);
    }
    short_fromlist::<P, W>(out, &l);
    l.zeroize();
}

/// `Small_random`: a uniformly random small polynomial.
fn small_random<const P: usize, R: RngCore + ?Sized>(rng: &mut R, out: &mut [i8; P]) {
    for c in out.iter_mut() {
        *c = ((((urandom32(rng) & 0x3fff_ffff) as u64 * 3) >> 30) as i32 - 1) as i8;
    }
}

// ---------------------------------------------------------- encodings

fn rq_encode<const P: usize, const Q: i32>(s: &mut [u8], r: &[i16; P]) {
    let q12 = (Q - 1) / 2;
    let mut rr = [0u32; P];
    for (o, &v) in rr.iter_mut().zip(r.iter()) {
        *o = (v as i32 + q12) as u32;
    }
    encode(s, &mut rr, Q as u32);
}

fn rq_decode<const P: usize, const Q: i32>(r: &mut [i16; P], s: &[u8]) {
    let q12 = (Q - 1) / 2;
    let mut rr = [0u32; P];
    decode(&mut rr, s, Q as u32);
    for (o, &v) in r.iter_mut().zip(rr.iter()) {
        *o = (v as i32 - q12) as i16;
    }
}

fn rounded_encode<const P: usize, const Q: i32>(s: &mut [u8], r: &[i16; P]) {
    let q12 = (Q - 1) / 2;
    let mut rr = [0u32; P];
    for (o, &v) in rr.iter_mut().zip(r.iter()) {
        *o = (((v as i32 + q12) * 10923) >> 15) as u32;
    }
    encode(s, &mut rr, (Q as u32).div_ceil(3));
    // Re-encryption during decapsulation runs this on a secret ciphertext.
    rr.zeroize();
}

fn rounded_decode<const P: usize, const Q: i32>(r: &mut [i16; P], s: &[u8]) {
    let q12 = (Q - 1) / 2;
    let mut rr = [0u32; P];
    decode(&mut rr, s, (Q as u32).div_ceil(3));
    for (o, &v) in r.iter_mut().zip(rr.iter()) {
        *o = (v as i32 * 3 - q12) as i16;
    }
}

/// Constant-time ciphertext comparison and implicit-rejection selection,
/// then `HashSession`: `r_enc` is replaced by `rho` unless `c == cnew`, and
/// the session hash is domain-separated `1` (accept) / `0` (reject).
fn finish_decap(
    hashed_input: impl Fn(&[u8]) -> [u8; HASH_BYTES],
    r_enc: &mut [u8],
    rho: &[u8],
    c: &[u8],
    cnew: &[u8],
) -> [u8; HASH_BYTES] {
    let ok = c.ct_eq(cnew);
    for (x, &y) in r_enc.iter_mut().zip(rho.iter()) {
        // Keep the decrypted input on a match, `rho` otherwise.
        *x = u8::conditional_select(x, &y, ok);
    }
    let b = u8::conditional_select(&1, &0, ok);
    let mut x = hashed_input(r_enc);
    let k = hash_prefix(b, &[&x, c]);
    x.zeroize();
    k
}

// ================================================ Streamlined NTRU Prime

/// `KEM_KeyGen` for `sntrupP`.
pub(crate) fn sntrup_keygen<const P: usize, const Q: i32, const W: usize, R: RngCore + ?Sized>(
    rng: &mut R,
    pk: &mut [u8],
    sk: &mut [u8],
) {
    let sb = small_bytes(P);
    let mut g = [0i8; P];
    let mut ginv = [0i8; P];
    loop {
        small_random(rng, &mut g);
        // Retry on a non-invertible g: reveals only that a discarded
        // candidate was rejected, so the verdict is declassified.
        if crate::ct::declassify_value(r3_recip::<P>(&mut ginv, &g)) == 0 {
            break;
        }
    }
    let mut f = [0i8; P];
    short_random::<P, W, R>(rng, &mut f);
    let mut finv = [0i16; P];
    // Always succeeds for a short f.
    let _ = rq_recip3::<P, Q>(&mut finv, &f);
    let mut h = [0i16; P];
    rq_mult_small::<P, Q>(&mut h, &finv, &g);
    rq_encode::<P, Q>(pk, &h);

    let pkl = pk.len();
    small_encode(&mut sk[..sb], &f);
    small_encode(&mut sk[sb..2 * sb], &ginv);
    sk[2 * sb..2 * sb + pkl].copy_from_slice(pk);
    rng.fill_bytes(&mut sk[2 * sb + pkl..3 * sb + pkl]);
    let cache = pk_cache(pk);
    sk[3 * sb + pkl..].copy_from_slice(&cache);

    g.zeroize();
    ginv.zeroize();
    f.zeroize();
    finv.zeroize();
}

/// `Hide` for `sntrupP`: `c = ZEncrypt(r, pk) ‖ HashConfirm(r_enc, cache)`;
/// returns `Hash3(r_enc)` (an input of both hashes) in `h3`.
fn sntrup_hide<const P: usize, const Q: i32>(
    c: &mut [u8],
    r_enc: &mut [u8],
    h3: &mut [u8; HASH_BYTES],
    r: &[i8; P],
    pk: &[u8],
    cache: &[u8],
) {
    small_encode(r_enc, r);
    let mut h = [0i16; P];
    rq_decode::<P, Q>(&mut h, pk);
    let mut hr = [0i16; P];
    rq_mult_small::<P, Q>(&mut hr, &h, r);
    let mut cpoly = [0i16; P];
    round::<P>(&mut cpoly, &hr);
    let n = c.len() - HASH_BYTES;
    rounded_encode::<P, Q>(&mut c[..n], &cpoly);
    *h3 = hash_prefix(3, &[r_enc]);
    let mut confirm = hash_prefix(2, &[h3, cache]);
    c[n..].copy_from_slice(&confirm);
    // `c` is public for an encapsulation but not for the re-encryption of a
    // decapsulation, so its parts are wiped as well as `h*r`.
    hr.zeroize();
    cpoly.zeroize();
    confirm.zeroize();
}

/// `Encap` for `sntrupP`.
pub(crate) fn sntrup_encap<const P: usize, const Q: i32, const W: usize, R: RngCore + ?Sized>(
    rng: &mut R,
    pk: &[u8],
    cache: &[u8; HASH_BYTES],
    c: &mut [u8],
) -> [u8; HASH_BYTES] {
    let mut r = [0i8; P];
    short_random::<P, W, R>(rng, &mut r);
    let mut r_enc = [0u8; MAX_P.div_ceil(4)];
    let r_enc = &mut r_enc[..small_bytes(P)];
    let mut h3 = [0u8; HASH_BYTES];
    sntrup_hide::<P, Q>(c, r_enc, &mut h3, &r, pk, cache);
    let k = hash_prefix(1, &[&h3, c]);
    r.zeroize();
    r_enc.zeroize();
    h3.zeroize();
    k
}

/// `Decap` for `sntrupP` (implicit rejection, constant time).
pub(crate) fn sntrup_decap<const P: usize, const Q: i32, const W: usize>(
    c: &[u8],
    sk: &[u8],
) -> [u8; HASH_BYTES] {
    let sb = small_bytes(P);
    let pkl = encoded_len(P, Q as u32);
    let pk = &sk[2 * sb..2 * sb + pkl];
    let rho = &sk[2 * sb + pkl..3 * sb + pkl];
    let cache = &sk[3 * sb + pkl..];

    // ZDecrypt.
    let mut f = [0i8; P];
    let mut v = [0i8; P];
    small_decode(&mut f, &sk[..sb]);
    small_decode(&mut v, &sk[sb..2 * sb]);
    let mut cpoly = [0i16; P];
    rounded_decode::<P, Q>(&mut cpoly, &c[..c.len() - HASH_BYTES]);
    let mut cf = [0i16; P];
    rq_mult_small::<P, Q>(&mut cf, &cpoly, &f);
    let mut cf3 = [0i16; P];
    rq_mult3::<P, Q>(&mut cf3, &cf);
    let mut e = [0i8; P];
    r3_from_rq::<P>(&mut e, &cf3);
    let mut ev = [0i8; P];
    r3_mult::<P>(&mut ev, &e, &v);
    // Decrypt: on a weight mismatch, substitute the fixed vector 1^W 0^(P-W).
    let mask = core::hint::black_box(weightw_mask::<P, W>(&ev)) as i8;
    let mut r = [0i8; P];
    for i in 0..W {
        r[i] = ((ev[i] ^ 1) & !mask) ^ 1;
    }
    for i in W..P {
        r[i] = ev[i] & !mask;
    }

    // Re-encrypt and compare.
    let mut cnew = [0u8; 2400];
    let cnew = &mut cnew[..c.len()];
    let mut r_enc = [0u8; MAX_P.div_ceil(4)];
    let r_enc = &mut r_enc[..sb];
    let mut h3 = [0u8; HASH_BYTES];
    sntrup_hide::<P, Q>(cnew, r_enc, &mut h3, &r, pk, cache);
    let k = finish_decap(|x| hash_prefix(3, &[x]), r_enc, rho, c, cnew);

    f.zeroize();
    v.zeroize();
    cf.zeroize();
    cf3.zeroize();
    e.zeroize();
    ev.zeroize();
    r.zeroize();
    r_enc.zeroize();
    h3.zeroize();
    cnew.zeroize();
    k
}

// ========================================================= NTRU LPRime

/// `Expand`: `P` little-endian words of AES-256-CTR keystream under `k`
/// with an all-zero initial counter block.
fn expand<const P: usize>(l: &mut [u32; P], k: &[u8; 32]) {
    let mut bytes = [0u8; 4 * MAX_P];
    let bytes = &mut bytes[..4 * P];
    let mut ctr = Ctr::new(Aes256::new(k), &[0u8; 16]);
    ctr.apply_keystream(bytes);
    for (o, w) in l.iter_mut().zip(bytes.chunks_exact(4)) {
        *o = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
    }
    bytes.zeroize();
}

/// `Generator(S)`: the public polynomial `G` expanded from the seed.
fn generator<const P: usize, const Q: i32>(g: &mut [i16; P], seed: &[u8; 32]) {
    let q12 = (Q - 1) / 2;
    let mut l = [0u32; P];
    expand::<P>(&mut l, seed);
    for (o, &v) in g.iter_mut().zip(l.iter()) {
        *o = (u32_mod_u14(v, Q as u16) as i32 - q12) as i16;
    }
}

/// `Inputs_encode`: 256 bits, little-endian within each byte.
fn inputs_encode(s: &mut [u8; I_BYTES], r: &[i8; I]) {
    s.fill(0);
    for i in 0..I {
        s[i >> 3] |= (r[i] as u8) << (i & 7);
    }
}

/// `HashShort(r)`: the encryption randomness `b` derived from the input.
fn hash_short<const P: usize, const W: usize>(out: &mut [i8; P], r_enc: &[u8; I_BYTES]) {
    let mut h = hash_prefix(5, &[r_enc]);
    let mut l = [0u32; P];
    expand::<P>(&mut l, &h);
    short_fromlist::<P, W>(out, &l);
    h.zeroize();
    l.zeroize();
}

/// `Top(C)`.
#[inline(always)]
fn top<const TAU0: i32, const TAU1: i32>(c: i16) -> i8 {
    ((TAU1 * (c as i32 + TAU0) + 16384) >> 15) as i8
}

/// `Right(T)`.
#[inline(always)]
fn right<const Q: i32, const TAU2: i32, const TAU3: i32>(t: i8) -> i16 {
    fq_freeze::<Q>(TAU3 * t as i32 - TAU2)
}

/// `KEM_KeyGen` for `ntrulprP`.
pub(crate) fn lpr_keygen<const P: usize, const Q: i32, const W: usize, R: RngCore + ?Sized>(
    rng: &mut R,
    pk: &mut [u8],
    sk: &mut [u8],
) {
    let sb = small_bytes(P);
    let pkl = pk.len();
    // XKeyGen: S, G = Generator(S), a short, A = Round(a G).
    let mut seed = [0u8; I_BYTES];
    rng.fill_bytes(&mut seed);
    let mut g = [0i16; P];
    generator::<P, Q>(&mut g, &seed);
    let mut a = [0i8; P];
    short_random::<P, W, R>(rng, &mut a);
    let mut ag = [0i16; P];
    rq_mult_small::<P, Q>(&mut ag, &g, &a);
    let mut big_a = [0i16; P];
    round::<P>(&mut big_a, &ag);
    pk[..I_BYTES].copy_from_slice(&seed);
    rounded_encode::<P, Q>(&mut pk[I_BYTES..], &big_a);

    small_encode(&mut sk[..sb], &a);
    sk[sb..sb + pkl].copy_from_slice(pk);
    rng.fill_bytes(&mut sk[sb + pkl..sb + pkl + I_BYTES]);
    let cache = pk_cache(pk);
    sk[sb + pkl + I_BYTES..].copy_from_slice(&cache);

    a.zeroize();
    ag.zeroize();
}

/// `Hide` for `ntrulprP`: `c = ZEncrypt(r, pk) ‖ HashConfirm(r_enc, cache)`.
fn lpr_hide<const P: usize, const Q: i32, const W: usize, const TAU0: i32, const TAU1: i32>(
    c: &mut [u8],
    r_enc: &mut [u8; I_BYTES],
    r: &[i8; I],
    pk: &[u8],
    cache: &[u8],
) {
    let q12 = (Q - 1) / 2;
    inputs_encode(r_enc, r);
    // ZEncrypt = XEncrypt + encodings.
    let mut big_a = [0i16; P];
    rounded_decode::<P, Q>(&mut big_a, &pk[I_BYTES..]);
    let mut seed = [0u8; I_BYTES];
    seed.copy_from_slice(&pk[..I_BYTES]);
    let mut g = [0i16; P];
    generator::<P, Q>(&mut g, &seed);
    let mut b = [0i8; P];
    hash_short::<P, W>(&mut b, r_enc);
    let mut bg = [0i16; P];
    rq_mult_small::<P, Q>(&mut bg, &g, &b);
    let mut big_b = [0i16; P];
    round::<P>(&mut big_b, &bg);
    let mut ba = [0i16; P];
    rq_mult_small::<P, Q>(&mut ba, &big_a, &b);
    let mut t = [0i8; I];
    for i in 0..I {
        t[i] = top::<TAU0, TAU1>(fq_freeze::<Q>(ba[i] as i32 + r[i] as i32 * q12));
    }
    let rb = c.len() - TOP_BYTES - HASH_BYTES;
    rounded_encode::<P, Q>(&mut c[..rb], &big_b);
    for i in 0..TOP_BYTES {
        c[rb + i] = (t[2 * i] + (t[2 * i + 1] << 4)) as u8;
    }
    let mut confirm = hash_prefix(2, &[r_enc, cache]);
    c[rb + TOP_BYTES..].copy_from_slice(&confirm);

    // As in `sntrup_hide`, `c` may be a secret re-encryption.
    b.zeroize();
    bg.zeroize();
    big_b.zeroize();
    ba.zeroize();
    t.zeroize();
    confirm.zeroize();
}

/// `Encap` for `ntrulprP`.
pub(crate) fn lpr_encap<
    const P: usize,
    const Q: i32,
    const W: usize,
    const TAU0: i32,
    const TAU1: i32,
    R: RngCore + ?Sized,
>(
    rng: &mut R,
    pk: &[u8],
    cache: &[u8; HASH_BYTES],
    c: &mut [u8],
) -> [u8; HASH_BYTES] {
    // Inputs_random: one 32-byte call.
    let mut s = [0u8; I_BYTES];
    rng.fill_bytes(&mut s);
    let mut r = [0i8; I];
    for i in 0..I {
        r[i] = (1 & (s[i >> 3] >> (i & 7))) as i8;
    }
    let mut r_enc = [0u8; I_BYTES];
    lpr_hide::<P, Q, W, TAU0, TAU1>(c, &mut r_enc, &r, pk, cache);
    let k = hash_prefix(1, &[&r_enc, c]);
    s.zeroize();
    r.zeroize();
    r_enc.zeroize();
    k
}

/// `Decap` for `ntrulprP` (implicit rejection, constant time).
pub(crate) fn lpr_decap<
    const P: usize,
    const Q: i32,
    const W: usize,
    const TAU0: i32,
    const TAU1: i32,
    const TAU2: i32,
    const TAU3: i32,
>(
    c: &[u8],
    sk: &[u8],
) -> [u8; HASH_BYTES] {
    let sb = small_bytes(P);
    let pkl = lpr_pk_bytes(P, Q as u32);
    let pk = &sk[sb..sb + pkl];
    let rho = &sk[sb + pkl..sb + pkl + I_BYTES];
    let cache = &sk[sb + pkl + I_BYTES..];
    let rb = c.len() - TOP_BYTES - HASH_BYTES;

    // ZDecrypt.
    let mut a = [0i8; P];
    small_decode(&mut a, &sk[..sb]);
    let mut big_b = [0i16; P];
    rounded_decode::<P, Q>(&mut big_b, &c[..rb]);
    let mut t = [0i8; I];
    for i in 0..TOP_BYTES {
        let x = c[rb + i];
        t[2 * i] = (x & 15) as i8;
        t[2 * i + 1] = (x >> 4) as i8;
    }
    let mut ab = [0i16; P];
    rq_mult_small::<P, Q>(&mut ab, &big_b, &a);
    let mut r = [0i8; I];
    for i in 0..I {
        let x =
            fq_freeze::<Q>(right::<Q, TAU2, TAU3>(t[i]) as i32 - ab[i] as i32 + 4 * W as i32 + 1);
        r[i] = -negative_mask(x) as i8;
    }

    // Re-encrypt and compare.
    let mut cnew = [0u8; 2400];
    let cnew = &mut cnew[..c.len()];
    let mut r_enc = [0u8; I_BYTES];
    lpr_hide::<P, Q, W, TAU0, TAU1>(cnew, &mut r_enc, &r, pk, cache);
    let k = finish_decap(
        |x| {
            let mut o = [0u8; HASH_BYTES];
            o.copy_from_slice(x);
            o
        },
        &mut r_enc,
        rho,
        c,
        cnew,
    );

    a.zeroize();
    ab.zeroize();
    r.zeroize();
    r_enc.zeroize();
    cnew.zeroize();
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_reference_api_h() {
        // (CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_CIPHERTEXTBYTES).
        let s = |p, q| {
            (
                sntrup_pk_bytes(p, q),
                sntrup_sk_bytes(p, q),
                sntrup_ct_bytes(p, q),
            )
        };
        let l = |p, q| (lpr_pk_bytes(p, q), lpr_sk_bytes(p, q), lpr_ct_bytes(p, q));
        assert_eq!(s(653, 4621), (994, 1518, 897));
        assert_eq!(s(761, 4591), (1158, 1763, 1039));
        assert_eq!(s(857, 5167), (1322, 1999, 1184));
        assert_eq!(s(953, 6343), (1505, 2254, 1349));
        assert_eq!(s(1013, 7177), (1623, 2417, 1455));
        assert_eq!(s(1277, 7879), (2067, 3059, 1847));
        assert_eq!(l(653, 4621), (897, 1125, 1025));
        assert_eq!(l(761, 4591), (1039, 1294, 1167));
        assert_eq!(l(857, 5167), (1184, 1463, 1312));
        assert_eq!(l(953, 6343), (1349, 1652, 1477));
        assert_eq!(l(1013, 7177), (1455, 1773, 1583));
        assert_eq!(l(1277, 7879), (1847, 2231, 1975));
    }
}
