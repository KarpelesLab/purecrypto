//! The KEM layer (round-4 specification §2.4 / §3.7–3.8): Encap and Decap
//! with implicit rejection, over byte slices of the official encodings.

use super::params::{MAX_N, Params};
use super::{decrypt, encrypt};
use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::zeroize::Zeroize;

/// `K = SHAKE256(prefix ‖ v ‖ C, 32)`.
fn hash_key<P: Params>(prefix: u8, v: &[u8], c: &[u8]) -> [u8; 32] {
    let mut xof = Shake256::new();
    xof.update(&[prefix]);
    xof.update(&v[..P::N / 8]);
    xof.update(&c[..P::CT_BYTES]);
    let mut k = [0u8; 32];
    xof.finalize_xof().read(&mut k);
    k
}

/// `true` if the unused high bits of the last byte of every public-key row
/// are zero (only relevant when `n - mt` is not a multiple of 8).
pub(crate) fn pk_padding_ok<P: Params>(pk: &[u8]) -> bool {
    if P::PK_NCOLS % 8 == 0 {
        return true;
    }
    let mut b = 0u8;
    for i in 0..P::PK_NROWS {
        b |= pk[i * P::PK_ROW_BYTES + P::PK_ROW_BYTES - 1];
    }
    (b >> (P::PK_NCOLS % 8)) == 0
}

/// `true` if the unused high bits of the ciphertext's last byte are zero
/// (only relevant when `mt` is not a multiple of 8).
pub(crate) fn ct_padding_ok<P: Params>(c: &[u8]) -> bool {
    if P::PK_NROWS % 8 == 0 {
        return true;
    }
    (c[P::SYND_BYTES - 1] >> (P::PK_NROWS % 8)) == 0
}

/// Encap given the error vector `e` (weight `t`, `n/8` bytes): writes the
/// ciphertext and returns the session key.
pub(crate) fn encap_with_e<P: Params>(c: &mut [u8], pk: &[u8], e: &[u8]) -> [u8; 32] {
    encrypt::syndrome::<P>(c, pk, e);
    hash_key::<P>(1, e, c)
}

/// Encap: samples `e` from `rng` (FixedWeight), writes the ciphertext and
/// returns the session key.
pub(crate) fn encap<P: Params, R: crate::rng::RngCore + ?Sized>(
    c: &mut [u8],
    pk: &[u8],
    rng: &mut R,
) -> [u8; 32] {
    let mut e = [0u8; MAX_N / 8];
    encrypt::gen_e::<P, R>(rng, &mut e);
    let k = encap_with_e::<P>(c, pk, &e);
    e.zeroize();
    k
}

/// Decap with implicit rejection: on decoding failure the key is derived
/// from the secret string `s` instead of `e`, selected in constant time.
pub(crate) fn decap<P: Params>(sk: &[u8], c: &[u8]) -> [u8; 32] {
    let mut e = [0u8; MAX_N / 8];
    let ret = decrypt::decrypt::<P>(&mut e, &sk[40..], c);
    // m = 0xFF on success (ret = 0), 0x00 on failure.
    let m = ((ret as u16).wrapping_sub(1) >> 8) as u8;
    let s = &sk[40 + P::IRR_BYTES + P::COND_BYTES..];
    for (x, &si) in e[..P::N / 8].iter_mut().zip(s) {
        *x = (!m & si) | (m & *x);
    }
    let k = hash_key::<P>(m & 1, &e, c);
    e.zeroize();
    k
}
