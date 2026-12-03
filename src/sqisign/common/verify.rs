//! Signature verification, challenge hashing and public encodings
//! (reference `verification/ref/lvlx/{verify,common,encode_public}.c`).

#![allow(dead_code)]

use super::ec::{
    EcBasis, EcCurve, ec_biscalar_mul_verif, ec_curve_init_from_a, ec_curve_to_basis_2f_from_hint,
    ec_curve_verify_a, ec_ladder3pt, iso_isogeny_2chain,
};
use super::fp2::Fp2;
use super::hd::{
    ThetaCoupleCurve, theta_chain_compute_and_eval_verify, theta_copy_bases_to_kernel,
};
use super::ibz::Ibz;
use super::params::{
    CHALLENGE_BITS, CHALLENGE_BYTES, EC_EXTRA_TORSION, FP2_ENCODED_BYTES, HD_EXTRA_TORSION,
    NWORDS_ORDER, PUBLICKEY_BYTES, RESPONSE_BITS, RESPONSE_BYTES, SIGNATURE_BYTES,
};
use crate::hash::{ExtendableOutput, Shake256, XofReader};

pub(crate) type Scalar = [u64; NWORDS_ORDER];

/// Decoded signature (reference `signature_t`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Signature {
    pub(crate) e_aux_a: Fp2,
    pub(crate) mat_bchall_can_to_b_chall: [[Scalar; 2]; 2],
    pub(crate) chall_coeff: Scalar,
    pub(crate) hint_aux: u8,
    pub(crate) hint_chall: u8,
}

/// Decoded public key (reference `public_key_t`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PublicKey {
    pub(crate) curve: EcCurve,
    pub(crate) hint_pk: u8,
}

fn encode_digits(enc: &mut [u8], x: &[u64], nbytes: usize) {
    for i in 0..nbytes {
        enc[i] = (x[i / 8] >> ((i % 8) * 8)) as u8;
    }
}

fn decode_digits(enc: &[u8], nbytes: usize) -> Scalar {
    let mut x = [0u64; NWORDS_ORDER];
    for i in 0..nbytes {
        x[i / 8] |= (enc[i] as u64) << ((i % 8) * 8);
    }
    x
}

/// Encodes the affine `x/z`.
fn proj_to_bytes(enc: &mut [u8], x: &Fp2, z: &Fp2) {
    let t = z.inv().mul(x);
    t.encode(enc);
}

pub(crate) fn public_key_to_bytes(enc: &mut [u8], pk: &PublicKey) {
    proj_to_bytes(&mut enc[..FP2_ENCODED_BYTES], &pk.curve.a, &pk.curve.c);
    enc[FP2_ENCODED_BYTES] = pk.hint_pk;
}

/// Decodes a public key; `None` if the coefficient is not canonical.
pub(crate) fn public_key_from_bytes(enc: &[u8]) -> Option<PublicKey> {
    let (a, ok) = Fp2::decode(&enc[..FP2_ENCODED_BYTES]);
    if ok == 0 {
        return None;
    }
    let mut curve = EcCurve::INIT;
    curve.a = a;
    curve.c = Fp2::ONE;
    curve.a24.x = Fp2::ZERO;
    curve.a24.z = Fp2::ZERO;
    Some(PublicKey {
        curve,
        hint_pk: enc[FP2_ENCODED_BYTES],
    })
}

pub(crate) fn signature_to_bytes(enc: &mut [u8], sig: &Signature) {
    let mut off = 0;
    sig.e_aux_a.encode(&mut enc[off..off + FP2_ENCODED_BYTES]);
    off += FP2_ENCODED_BYTES;
    for (i, j) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        encode_digits(
            &mut enc[off..],
            &sig.mat_bchall_can_to_b_chall[i][j],
            RESPONSE_BYTES,
        );
        off += RESPONSE_BYTES;
    }
    encode_digits(&mut enc[off..], &sig.chall_coeff, CHALLENGE_BYTES);
    off += CHALLENGE_BYTES;
    enc[off] = sig.hint_aux;
    enc[off + 1] = sig.hint_chall;
    debug_assert_eq!(off + 2, SIGNATURE_BYTES);
}

/// Decodes a signature; `None` if the curve coefficient is not canonical.
pub(crate) fn signature_from_bytes(enc: &[u8]) -> Option<Signature> {
    let mut off = 0;
    let (e_aux_a, ok) = Fp2::decode(&enc[..FP2_ENCODED_BYTES]);
    if ok == 0 {
        return None;
    }
    off += FP2_ENCODED_BYTES;
    let mut mat = [[[0u64; NWORDS_ORDER]; 2]; 2];
    for (i, j) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        mat[i][j] = decode_digits(&enc[off..], RESPONSE_BYTES);
        off += RESPONSE_BYTES;
    }
    let chall_coeff = decode_digits(&enc[off..], CHALLENGE_BYTES);
    off += CHALLENGE_BYTES;
    Some(Signature {
        e_aux_a,
        mat_bchall_can_to_b_chall: mat,
        chall_coeff,
        hint_aux: enc[off],
        hint_chall: enc[off + 1],
    })
}

/// `H("SQI" ‖ pk ‖ A(E_com) ‖ m)` truncated to the challenge length.
pub(crate) fn hash_to_challenge(pk: &PublicKey, com_curve: &EcCurve, message: &[u8]) -> Scalar {
    let mut buf = [0u8; PUBLICKEY_BYTES + FP2_ENCODED_BYTES];
    public_key_to_bytes(&mut buf[..PUBLICKEY_BYTES], pk);
    com_curve.a.encode(&mut buf[PUBLICKEY_BYTES..]);
    let mut x = Shake256::new();
    x.update(b"SQI");
    x.update(&buf);
    x.update(message);
    let mut r = x.finalize_xof();
    let mut out = [0u8; CHALLENGE_BYTES];
    r.read(&mut out);
    decode_digits(&out, CHALLENGE_BYTES)
}

/// The basis-change matrix entries must be canonical mod `2^(RESPONSE_BITS+2)`
/// and the matrix normalised (spec `NormalizeMatrix`).
fn check_canonical_basis_change_matrix(sig: &Signature) -> bool {
    let mid = Ibz::ONE.mul_2exp((RESPONSE_BITS + HD_EXTRA_TORSION - 1) as u32);
    let bound = mid.mul_2exp(1);
    let mut normal = false;
    for i in 0..2 {
        for j in 0..2 {
            let tmp = Ibz::copy_digits(&sig.mat_bchall_can_to_b_chall[i][j], NWORDS_ORDER);
            if !tmp.is_positive() || tmp.cmp(&bound) >= 0 {
                return false;
            }
            if normal {
                continue;
            }
            let r = tmp.cmp(&mid);
            if r > 0 {
                return false;
            }
            normal = r < 0 && !tmp.is_zero();
        }
    }
    true
}

fn compute_challenge_verify(sig: &Signature, epk: &EcCurve, hint_pk: u8) -> Option<EcCurve> {
    let mut curve = *epk;
    let length = CHALLENGE_BITS + EC_EXTRA_TORSION;
    let bas_ea = ec_curve_to_basis_2f_from_hint(&mut curve, length, hint_pk)?;
    let kernel = ec_ladder3pt(&sig.chall_coeff, &bas_ea.p, &bas_ea.q, &bas_ea.pmq, &curve)?;
    let mut e_chall = curve;
    if !iso_isogeny_2chain(&mut e_chall, &kernel, length) {
        return None;
    }
    Some(e_chall)
}

fn matrix_scalar_application_even_basis(
    bas: &mut EcBasis,
    e: &mut EcCurve,
    mat: &[[Scalar; 2]; 2],
    f: usize,
) -> bool {
    let tmp = *bas;
    match ec_biscalar_mul_verif(&mat[0][0], &mat[1][0], f, &tmp, e) {
        Some(p) => bas.p = p,
        None => return false,
    }
    match ec_biscalar_mul_verif(&mat[0][1], &mat[1][1], f, &tmp, e) {
        Some(q) => bas.q = q,
        None => return false,
    }
    true
}

/// SQIsign verification of a decoded signature.
pub(crate) fn protocols_verify(sig: &Signature, pk: &PublicKey, m: &[u8]) -> bool {
    if !check_canonical_basis_change_matrix(sig) {
        return false;
    }
    if !ec_curve_verify_a(&pk.curve.a) {
        return false;
    }
    let (mut e_aux, ok) = ec_curve_init_from_a(&sig.e_aux_a);
    if !ok {
        return false;
    }
    let mut e_chall = match compute_challenge_verify(sig, &pk.curve, pk.hint_pk) {
        Some(e) => e,
        None => return false,
    };
    let f = RESPONSE_BITS + HD_EXTRA_TORSION;
    let mut b_chall_can = match ec_curve_to_basis_2f_from_hint(&mut e_chall, f, sig.hint_chall) {
        Some(b) => b,
        None => return false,
    };
    let b_aux_can = match ec_curve_to_basis_2f_from_hint(&mut e_aux, f, sig.hint_aux) {
        Some(b) => b,
        None => return false,
    };
    if !matrix_scalar_application_even_basis(
        &mut b_chall_can,
        &mut e_chall,
        &sig.mat_bchall_can_to_b_chall,
        f,
    ) {
        return false;
    }
    let mut e12 = ThetaCoupleCurve {
        e1: e_chall,
        e2: e_aux,
    };
    let ker = theta_copy_bases_to_kernel(&b_chall_can, &b_aux_can);
    let codomain =
        match theta_chain_compute_and_eval_verify(RESPONSE_BITS as u16, &mut e12, &ker, &mut []) {
            Some(c) => c,
            None => return false,
        };
    let chk = hash_to_challenge(pk, &codomain.e1, m);
    chk == sig.chall_coeff
}
