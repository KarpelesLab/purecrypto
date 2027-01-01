//! Key generation, signing and the secret-key encoding (reference
//! `signature/ref/lvlx/{keygen,sign,encode_secret}.c`).

#![allow(dead_code)]

use super::consts::{COM_DEGREE, QUATALG_PINFTY_P, SEC_DEGREE};
use super::ec::{
    EcBasis, EcCurve, EcPoint, ec_curve_to_basis_2f_to_hint, ec_dbl_iter_basis, ec_mul,
    ec_normalize_curve, ec_normalize_published_curve,
};
use super::hd::{
    ThetaCoupleCurve, ThetaCouplePoint, theta_chain_compute_and_eval, theta_copy_bases_to_kernel,
};
use super::ibz::Ibz;
use super::id2iso::{
    dim2id2iso_arbitrary_isogeny_evaluation, dim2id2iso_ideal_to_isogeny_qlapoty,
    id2iso_change_of_basis_matrix_tate, id2iso_change_of_basis_matrix_tate_invert,
    id2iso_endomorphism_application_even_basis, id2iso_kernel_dlogs_to_ideal_even,
    id2iso_matrix_application_even_basis,
};
use super::ideal::{
    quat_ideal_intersect_o0, quat_ideal_small_equivalent_coprime,
    quat_random_ideal_o0_given_arbitrary_odd_norm, quat_random_ideal_o0_given_prime_norm,
    quat_response_element,
};
use super::params::{
    CHALLENGE_BITS, CHALLENGE_BYTES, EC_EXTRA_TORSION, FP_ENCODED_BYTES, FP2_ENCODED_BYTES,
    HD_EXTRA_TORSION, NWORDS_ORDER, PUBLICKEY_BYTES, RESPONSE_BITS, SECRETKEY_BYTES,
    SIGNATURE_BYTES, TORSION_EVEN_POWER,
};
use super::quat::*;
use super::verify::{
    PublicKey, Signature, hash_to_challenge, protocols_verify, public_key_from_bytes,
    public_key_to_bytes, signature_from_bytes, signature_to_bytes,
};
use crate::sqisign::prng::{
    DS_COMMITMENT_DOMAIN, DS_KEYGEN_DOMAIN, DS_RESPONSE_DOMAIN, PRNG_SEED_BYTES, Prng,
};
use crate::zeroize::Zeroize;

/// Decoded secret key (reference `secret_key_t`); wiped on drop. It is built
/// in place ([`SecretKey::empty`], then filled through a reference), as moving
/// it would leave a copy behind.
pub(crate) struct SecretKey {
    pub(crate) curve: EcCurve,
    pub(crate) secret_ideal: QuatIdeal,
    pub(crate) mat_bacan_to_ba0_two: IbzMat2x2,
}

impl SecretKey {
    pub(crate) fn empty() -> SecretKey {
        SecretKey {
            curve: EcCurve::INIT,
            secret_ideal: QuatIdeal::new(),
            mat_bacan_to_ba0_two: IbzMat2x2::new(),
        }
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.secret_ideal.zeroize();
        self.mat_bacan_to_ba0_two.zeroize();
    }
}

fn sig_ibz_to_bytes(enc: &mut [u8], x: &Ibz, nbytes: usize) {
    let mut d = [0u64; 16];
    x.to_digit_array(&mut d);
    for i in 0..nbytes {
        enc[i] = (d[i / 8] >> ((i % 8) * 8)) as u8;
    }
    d.zeroize();
}

fn sig_ibz_from_bytes(enc: &[u8], nbytes: usize) -> Ibz {
    let ndigits = nbytes.div_ceil(8);
    let mut d = [0u64; 16];
    for i in 0..nbytes {
        d[i / 8] |= (enc[i] as u64) << ((i % 8) * 8);
    }
    let x = Ibz::copy_digits(&d, ndigits);
    d.zeroize();
    x
}

/// `secret_key_to_bytes`.
pub(crate) fn secret_key_to_bytes(enc: &mut [u8], sk: &SecretKey, pk: &PublicKey) {
    public_key_to_bytes(&mut enc[..PUBLICKEY_BYTES], pk);
    let mut off = PUBLICKEY_BYTES;
    for x in [
        &sk.secret_ideal.norm,
        &sk.secret_ideal.x,
        &sk.secret_ideal.y,
    ] {
        sig_ibz_to_bytes(&mut enc[off..], x, FP_ENCODED_BYTES);
        off += FP_ENCODED_BYTES;
    }
    let m = &sk.mat_bacan_to_ba0_two.m;
    for x in [&m[0][0], &m[0][1], &m[1][0], &m[1][1]] {
        sig_ibz_to_bytes(&mut enc[off..], x, CHALLENGE_BYTES);
        off += CHALLENGE_BYTES;
    }
    debug_assert_eq!(off, SECRETKEY_BYTES);
}

/// Cheap structural checks on a decoded secret key (not in the reference,
/// which trusts its secret-key encoding).
///
/// The secret ideal must be a well-formed inert `O0`-ideal: odd norm
/// `N > 1`, coordinates `0 ≤ x, y < N`, and `N | nrd((2x + (2y+1)i + j)/2)`,
/// i.e. `4N | (2x)² + (2y+1)² + p`. The basis-change matrix must be
/// invertible modulo `2^CHALLENGE_BITS` (odd determinant). Every honestly
/// generated key passes; a corrupted key that fails would otherwise feed
/// zero moduli and degenerate ideals into the signing arithmetic.
///
/// The size of `N` is deliberately not checked beyond its encoding:
/// `2^QUAT_EQUIV_NORM_BITS` does not bound honest norms. In 80,000 sampled
/// level-I key ideals the share of norms above `2^t·√p` fell only as `4^−t`,
/// which puts several honest keys in a million above it.
///
/// Every check runs on every key and only the combined verdict is
/// declassified (it is the public outcome of the import).
fn secret_key_is_well_formed(sk: &SecretKey) -> bool {
    let id = &sk.secret_ideal;
    let n = &id.norm;
    let bit = |b: bool| (b as u64).wrapping_neg();
    let mut ok = bit(n.is_odd()) & bit(n.cmp(&Ibz::ONE) > 0);
    ok &= bit(id.x.is_positive()) & bit(id.y.is_positive());
    ok &= bit(id.x.cmp(n) < 0) & bit(id.y.cmp(n) < 0);
    // The divisibility test runs with n replaced by 1 when n is not a
    // usable modulus (masked, so that no zero divisor is ever used).
    let mut n_safe = *n;
    for (i, l) in n_safe.limbs.iter_mut().enumerate() {
        let one = (i == 0) as u64;
        *l = one ^ (ok & (*l ^ one));
    }
    let x2 = id.x.add(&id.x);
    let y2 = id.y.add(&id.y).add(&Ibz::ONE);
    let t = x2.mul(&x2).add(&y2.mul(&y2)).add(&QUATALG_PINFTY_P);
    ok &= Ibz::modulo(&t, &n_safe.mul_2exp(2)).zero_mask();
    let m = &sk.mat_bacan_to_ba0_two.m;
    let det_odd = (m[0][0].limbs[0] & m[1][1].limbs[0]) ^ (m[0][1].limbs[0] & m[1][0].limbs[0]);
    ok &= (det_odd & 1).wrapping_neg();
    // Declassified verdict: whether the key imports is public.
    crate::ct::declassify_value(ok) != 0
}

/// `secret_key_from_bytes`, into `sk`; returns the embedded public key.
/// `None` if that is malformed or the secret part fails
/// [`secret_key_is_well_formed`].
pub(crate) fn secret_key_from_bytes(enc: &[u8], sk: &mut SecretKey) -> Option<PublicKey> {
    let pk = public_key_from_bytes(&enc[..PUBLICKEY_BYTES])?;
    sk.curve = pk.curve;
    let mut off = PUBLICKEY_BYTES;
    let id = &mut sk.secret_ideal;
    for x in [&mut id.norm, &mut id.x, &mut id.y] {
        *x = sig_ibz_from_bytes(&enc[off..], FP_ENCODED_BYTES);
        off += FP_ENCODED_BYTES;
    }
    for x in sk.mat_bacan_to_ba0_two.m.iter_mut().flatten() {
        *x = sig_ibz_from_bytes(&enc[off..], CHALLENGE_BYTES);
        off += CHALLENGE_BYTES;
    }
    secret_key_is_well_formed(sk).then_some(pk)
}

/// `protocols_keygen` from the 48-byte `prng_seed()` draw; writes the
/// encoded public and secret keys.
pub(crate) fn keygen(seed: &[u8; PRNG_SEED_BYTES], pk_out: &mut [u8], sk_out: &mut [u8]) -> bool {
    let mut prng = Prng::new(seed);
    let mut keygen_domain = prng.domain(DS_KEYGEN_DOMAIN);
    let mut sk = SecretKey::empty();
    let hint_pk;
    loop {
        let ideal = quat_random_ideal_o0_given_prime_norm(
            &mut prng.default,
            &SEC_DEGREE,
            &mut keygen_domain,
        );
        let (found, _, mut ideal) = quat_ideal_small_equivalent_coprime(
            &mut prng.default,
            false,
            &ideal,
            &Ibz::ZERO,
            Some(&mut keygen_domain),
        );
        if !found {
            continue;
        }
        let Some((b_0_two, mut c)) =
            dim2id2iso_arbitrary_isogeny_evaluation(&mut prng.default, &ideal)
        else {
            continue;
        };
        // `c` is E_pk: its normalised A is the public key. Declassifying it
        // here makes the torsion-basis hint search below (whose loop count is
        // the published `hint_pk`) a computation on public data.
        ec_normalize_published_curve(&mut c);
        let Some((canonical_basis, hint)) =
            ec_curve_to_basis_2f_to_hint(&mut c, CHALLENGE_BITS + EC_EXTRA_TORSION, 0)
        else {
            continue;
        };
        if let Some(mut m) = id2iso_change_of_basis_matrix_tate(
            &canonical_basis,
            &b_0_two,
            &mut c,
            CHALLENGE_BITS + EC_EXTRA_TORSION,
        ) {
            sk.curve = c;
            sk.secret_ideal = ideal;
            sk.mat_bacan_to_ba0_two = m;
            ideal.zeroize();
            m.zeroize();
            hint_pk = hint;
            break;
        }
    }
    let mat = &mut sk.mat_bacan_to_ba0_two;
    for i in 0..2 {
        for j in 0..2 {
            mat.m[i][j] = mat.m[i][j].mod2exp(CHALLENGE_BITS as u32);
        }
    }
    ibz_mat_2x2_normalize(mat, CHALLENGE_BITS as i32);
    let mut pk_curve = sk.curve;
    pk_curve.is_a24_computed_and_normalized = false;
    let pk = PublicKey {
        curve: pk_curve,
        hint_pk,
    };
    let id = &mut sk.secret_ideal;
    for x in [&mut id.norm, &mut id.x, &mut id.y] {
        x.set_bound(8 * FP_ENCODED_BYTES as i32 + 1);
    }
    secret_key_to_bytes(sk_out, &sk, &pk);
    public_key_to_bytes(pk_out, &pk);
    true
}

fn commit(
    prng_default: &mut crate::sqisign::prng::PrngDomain,
    commit_domain: &mut crate::sqisign::prng::PrngDomain,
) -> Option<(EcCurve, EcBasis, QuatIdeal)> {
    let ideal = quat_random_ideal_o0_given_prime_norm(prng_default, &COM_DEGREE, commit_domain);
    let (found, _, ideal) = quat_ideal_small_equivalent_coprime(
        prng_default,
        false,
        &ideal,
        &Ibz::TWO,
        Some(commit_domain),
    );
    if !found {
        return None;
    }
    let (basis, curve) = dim2id2iso_arbitrary_isogeny_evaluation(prng_default, &ideal)?;
    Some((curve, basis, ideal))
}

fn compute_dim2_isogeny_challenge(
    domain: &ThetaCoupleCurveWithBasis,
    degree_resp_inv: &Ibz,
) -> Option<ThetaCoupleCurveWithBasis> {
    let reduced_order = RESPONSE_BITS + HD_EXTRA_TORSION;
    let mut ecom_x_eaux = ThetaCoupleCurve {
        e1: domain.e1,
        e2: domain.e2,
    };
    let mut ker = theta_copy_bases_to_kernel(&domain.b1, &domain.b2);
    let mut scalar = [0u64; NWORDS_ORDER];
    degree_resp_inv.to_digit_array(&mut scalar);
    ker.t1.p2 = ec_mul(&ker.t1.p2, &scalar, reduced_order, &mut ecom_x_eaux.e2);
    ker.t2.p2 = ec_mul(&ker.t2.p2, &scalar, reduced_order, &mut ecom_x_eaux.e2);
    let mut pushed = [
        ThetaCouplePoint {
            p1: domain.b1.p,
            p2: EcPoint::INF,
        },
        ThetaCouplePoint {
            p1: domain.b1.q,
            p2: EcPoint::INF,
        },
        ThetaCouplePoint {
            p1: domain.b1.pmq,
            p2: EcPoint::INF,
        },
    ];
    let codomain_product =
        theta_chain_compute_and_eval(RESPONSE_BITS as u16, &mut ecom_x_eaux, &ker, &mut pushed)?;
    Some(ThetaCoupleCurveWithBasis {
        e1: codomain_product.e2,
        e2: codomain_product.e1,
        b1: EcBasis {
            p: pushed[0].p2,
            q: pushed[1].p2,
            pmq: pushed[2].p2,
        },
        b2: EcBasis {
            p: pushed[0].p1,
            q: pushed[1].p1,
            pmq: pushed[2].p1,
        },
    })
}

#[derive(Clone, Copy)]
struct ThetaCoupleCurveWithBasis {
    e1: EcCurve,
    e2: EcCurve,
    b1: EcBasis,
    b2: EcBasis,
}

/// `false` if a torsion-basis hint search finds nothing (see
/// [`ec_curve_to_basis_2f_to_hint`]) or a basis turns out to be malformed.
#[must_use]
fn compute_and_set_basis_change_matrix(
    sig: &mut Signature,
    b_aux_2: &EcBasis,
    b_chall_2: &mut EcBasis,
    e_aux_2: &mut EcCurve,
    e_chall: &mut EcCurve,
    f: usize,
) -> bool {
    // E_chall is recomputed by the verifier from the public key and the
    // signature's challenge; E_aux's normalised A is the signature's
    // `e_aux_a`. Both are public, so the hint searches (whose loop counts
    // are the published hints) and the curve checks downstream run on public
    // data.
    ec_normalize_published_curve(e_chall);
    ec_normalize_published_curve(e_aux_2);
    let Some((b_can_chall, hint_chall)) =
        ec_curve_to_basis_2f_to_hint(e_chall, TORSION_EVEN_POWER, f)
    else {
        return false;
    };
    sig.hint_chall = hint_chall;
    let Some((b_aux_2_can, hint_aux)) =
        ec_curve_to_basis_2f_to_hint(e_aux_2, TORSION_EVEN_POWER, f)
    else {
        return false;
    };
    sig.hint_aux = hint_aux;
    let Some(mut mat_aux) =
        id2iso_change_of_basis_matrix_tate_invert(&b_aux_2_can, b_aux_2, e_aux_2, f)
    else {
        return false;
    };
    if !id2iso_matrix_application_even_basis(b_chall_2, e_chall, &mut mat_aux, f, true) {
        return false;
    }
    let Some(mut mat) = id2iso_change_of_basis_matrix_tate(b_chall_2, &b_can_chall, e_chall, f)
    else {
        return false;
    };
    ibz_mat_2x2_normalize(&mut mat, f as i32);
    for i in 0..2 {
        for j in 0..2 {
            mat.m[i][j].to_digit_array(&mut sig.mat_bchall_can_to_b_chall[i][j]);
        }
    }
    true
}

/// `protocols_sign` from the 48-byte `prng_seed()` draw.
///
/// The finished signature is verified under the key's own public part before
/// it is released (not in the reference): a fault, a defect in a rarely
/// taken branch, or a private key that does not match its public key gives
/// `false` and a zeroed `sig_out` instead of an invalid signature computed
/// from the secret.
pub(crate) fn sign(
    seed: &[u8; PRNG_SEED_BYTES],
    sk_bytes: &[u8],
    m: &[u8],
    sig_out: &mut [u8],
) -> bool {
    let sig_out = &mut sig_out[..SIGNATURE_BYTES];
    if !sign_unverified(seed, sk_bytes, m, sig_out) {
        sig_out.zeroize();
        return false;
    }
    // The finished signature is public: it is about to be published. One that
    // does not verify is discarded, and never arises from a well-formed key.
    crate::ct::declassify(sig_out);
    let ok = match (
        public_key_from_bytes(&sk_bytes[..PUBLICKEY_BYTES]),
        signature_from_bytes(sig_out),
    ) {
        (Some(pk), Some(sig)) => protocols_verify(&sig, &pk, m),
        _ => false,
    };
    if !ok {
        sig_out.zeroize();
    }
    ok
}

/// [`sign`] without the check of the result.
fn sign_unverified(
    seed: &[u8; PRNG_SEED_BYTES],
    sk_bytes: &[u8],
    m: &[u8],
    sig_out: &mut [u8],
) -> bool {
    let mut sk = SecretKey::empty();
    let pk = match secret_key_from_bytes(sk_bytes, &mut sk) {
        Some(pk) => pk,
        None => return false,
    };
    let mut prng = Prng::new(seed);
    let reduced_order = RESPONSE_BITS + HD_EXTRA_TORSION;
    let mut sig = Signature {
        e_aux_a: super::fp2::Fp2::ZERO,
        mat_bchall_can_to_b_chall: [[[0u64; NWORDS_ORDER]; 2]; 2],
        chall_coeff: [0u64; NWORDS_ORDER],
        hint_aux: 0,
        hint_chall: 0,
    };
    let mut commit_domain = prng.domain(DS_COMMITMENT_DOMAIN);
    let (e_com, b_com, ideal_commit) = match commit(&mut prng.default, &mut commit_domain) {
        Some(x) => x,
        None => return false,
    };
    drop(commit_domain);
    let mut ecom_eaux = ThetaCoupleCurveWithBasis {
        e1: e_com,
        e2: EcCurve::INIT,
        b1: b_com,
        b2: EcBasis::ZERO,
    };
    sig.chall_coeff = hash_to_challenge(&pk, &ecom_eaux.e1, m);

    // challenge ideal
    let mut vec = IbzVec2 {
        v: [
            Ibz::set(1, 2),
            Ibz::copy_digits(&sig.chall_coeff, NWORDS_ORDER),
        ],
    };
    vec = ibz_mat_2x2_eval(&sk.mat_bacan_to_ba0_two, &vec);
    let Some((ideal_chall_two, chall_split)) =
        id2iso_kernel_dlogs_to_ideal_even(&vec, CHALLENGE_BITS)
    else {
        return false;
    };

    let mut resp_domain = prng.domain(DS_RESPONSE_DOMAIN);
    let (ideal_skchall, resp_quat, deg_odd, sk_chall_quat) = match quat_response_element(
        &mut prng.default,
        &sk.secret_ideal,
        &ideal_chall_two,
        &chall_split,
        &ideal_commit,
        &mut resp_domain,
        RESPONSE_BITS as i32 - 1,
    ) {
        Some(x) => x,
        None => return false,
    };
    // Declassified verdicts here and below: the norms tested for being
    // coprime are a prime of about half of p's size and a public or random
    // norm of a different size; for a well-formed key they share a factor
    // only with negligible probability, and a failure aborts the signature.
    if !crate::ct::declassify_value(Ibz::gcd(&ideal_skchall.norm, &ideal_commit.norm).is_one()) {
        return false;
    }
    let mut remain = Ibz::ONE.mul_2exp(RESPONSE_BITS as u32);
    // The response norm is sampled below 2^(RESPONSE_BITS−1) (the ball
    // sampler rejects anything larger); anything else (only from a
    // corrupted secret key) would make the auxiliary norm non-positive or
    // huge and the representation search below run for practically ever.
    // The bound also keeps the auxiliary norm above 2^(RESPONSE_BITS−1),
    // which the representation search relies on for its public bounds.
    // Declassified verdict (masks, one decision): never true for a
    // well-formed key.
    let half = Ibz::ONE.mul_2exp(RESPONSE_BITS as u32 - 1);
    let bad = deg_odd.zero_mask()
        | deg_odd.sign_mask()
        | ((deg_odd.cmp(&half) >= 0) as u64).wrapping_neg();
    if crate::ct::declassify_value(bad) != 0 {
        return false;
    }
    let mut random_aux_norm = remain.sub(&deg_odd);
    random_aux_norm.set_bound(RESPONSE_BITS as i32 + 1);
    remain = remain.mul_2exp(HD_EXTRA_TORSION as u32);
    let (aux_ideal, mut aux_split) = match quat_random_ideal_o0_given_arbitrary_odd_norm(
        &mut prng.default,
        &random_aux_norm,
        &sk_chall_quat,
        &mut resp_domain,
    ) {
        Some(x) => x,
        None => return false,
    };
    drop(resp_domain);
    let coprime = Ibz::gcd(&aux_ideal.norm, &ideal_skchall.norm).is_one()
        & Ibz::gcd(&aux_ideal.norm, &sk.secret_ideal.norm).is_one();
    if !crate::ct::declassify_value(coprime) {
        return false;
    }
    let ideal_skchall_aux = quat_ideal_intersect_o0(&aux_ideal, &ideal_skchall, Some(&aux_split));

    let (_b1, _d1, e2, b2) =
        match dim2id2iso_ideal_to_isogeny_qlapoty(&mut prng.default, &ideal_skchall_aux) {
            Some(x) => x,
            None => return false,
        };
    ecom_eaux.e2 = e2;
    ecom_eaux.b2 = b2;
    // Declassified: always true here and for `deg_odd` below. Both norms are
    // odd (a prime, and one the ball sampler checked), the modulus is a power
    // of two; a failure aborts.
    let (degree_resp_inv, exists) = Ibz::invmod(&ideal_skchall.norm, &remain);
    if !crate::ct::declassify_value(exists) {
        return false;
    }
    aux_split.coord.v[0] = Ibz::modulo(&aux_split.coord.v[0].mul(&degree_resp_inv), &remain);
    aux_split.coord.v[1] = Ibz::modulo(&aux_split.coord.v[1].mul(&degree_resp_inv), &remain);
    aux_split.coord.v[2].set_bound(remain.get_bound());
    aux_split.coord.v[3].set_bound(remain.get_bound());
    let resp_aux_quat = quat_alg_mul(&aux_split, &resp_quat);
    if !id2iso_endomorphism_application_even_basis(
        &mut ecom_eaux.b2,
        &ecom_eaux.e2,
        &resp_aux_quat,
        TORSION_EVEN_POWER,
        false,
    ) {
        return false;
    }
    ecom_eaux.b1 = ec_dbl_iter_basis(
        &ecom_eaux.b1,
        TORSION_EVEN_POWER - reduced_order,
        &mut ecom_eaux.e1,
    );
    ecom_eaux.b2 = ec_dbl_iter_basis(
        &ecom_eaux.b2,
        TORSION_EVEN_POWER - reduced_order,
        &mut ecom_eaux.e2,
    );
    let (degree_resp_inv, exists) = Ibz::invmod(&deg_odd, &remain);
    if !crate::ct::declassify_value(exists) {
        return false;
    }
    let mut eaux2_echall2 = match compute_dim2_isogeny_challenge(&ecom_eaux, &degree_resp_inv) {
        Some(x) => x,
        None => return false,
    };
    // set_aux_curve_signature
    ec_normalize_curve(&mut eaux2_echall2.e1);
    sig.e_aux_a = eaux2_echall2.e1.a;
    let b_aux_2 = eaux2_echall2.b1;
    if !compute_and_set_basis_change_matrix(
        &mut sig,
        &b_aux_2,
        &mut eaux2_echall2.b2,
        &mut eaux2_echall2.e1,
        &mut eaux2_echall2.e2,
        reduced_order,
    ) {
        return false;
    }
    signature_to_bytes(&mut sig_out[..SIGNATURE_BYTES], &sig);
    let _ = FP2_ENCODED_BYTES;
    true
}
