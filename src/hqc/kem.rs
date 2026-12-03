//! HQC-PKE and the HQC-KEM salted Fujisaki–Okamoto transform with implicit
//! rejection (specification v5.1 §3.6–3.7), generic over the parameter set.
//!
//! Buffers are sized for the largest set (HQC-5) and sliced down, so the
//! whole flow is allocation-free; the deepest stack use (HQC-5
//! decapsulation, including the multiplier scratch) is about 90 KiB.

use super::params::{MAX_K, MAX_N1, MAX_N1N2_BYTES, MAX_OMEGA, MAX_W, Params};
use super::{SALT_BYTES, SEED_BYTES, SHARED_SECRET_BYTES, gf2x, rm, rs, vector};
use crate::ct::{ConditionallySelectable, ConstantTimeEq};
use crate::hash::{Digest, ExtendableOutput, KeccakReader, Sha3_256, Sha3_512, Shake256};
use crate::zeroize::Zeroize;

/// Domain separator of `G` (SHA3-512).
const G_DOMAIN: u8 = 0;
/// Domain separator of `H` (SHA3-256).
const H_DOMAIN: u8 = 1;
/// Domain separator of `I` (SHA3-512).
const I_DOMAIN: u8 = 2;
/// Domain separator of `J` (SHA3-256).
const J_DOMAIN: u8 = 3;

/// `XOF.Init` + `Absorb(data)` for every part of `parts`.
fn xof(parts: &[&[u8]]) -> KeccakReader {
    let mut x = Shake256::new();
    for p in parts {
        x.update(p);
    }
    x.finalize_xof()
}

/// `H(ek) = SHA3-256(ek ‖ 1)`.
pub(crate) fn hash_h(ek: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ek);
    h.update(&[H_DOMAIN]);
    h.finalize()
}

/// `(seed_dk, seed_ek) = I(seed_pke) = SHA3-512(seed_pke ‖ 2)`.
fn hash_i(seed_pke: &[u8; SEED_BYTES]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(seed_pke);
    h.update(&[I_DOMAIN]);
    h.finalize()
}

/// `(K, θ) = G(H(ek) ‖ m ‖ salt) = SHA3-512(H(ek) ‖ m ‖ salt ‖ 0)`.
fn hash_g(hek: &[u8; 32], m: &[u8], salt: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(hek);
    h.update(m);
    h.update(salt);
    h.update(&[G_DOMAIN]);
    h.finalize()
}

/// `K̄ = J(H(ek) ‖ σ ‖ c_kem) = SHA3-256(H(ek) ‖ σ ‖ u ‖ v ‖ salt ‖ 3)`.
fn hash_j(hek: &[u8; 32], sigma: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(hek);
    h.update(sigma);
    h.update(ct);
    h.update(&[J_DOMAIN]);
    h.finalize()
}

/// `y` (the secret vector needed to decrypt) from `seed_dk`, as a support.
fn sample_y<P: Params>(seed_dk: &[u8], y_support: &mut [u32]) {
    let mut ctx = xof(&[seed_dk]);
    vector::sample_fixed_weight1::<P, _>(&mut ctx, y_support, P::OMEGA);
}

/// `HQC-PKE.Keygen(seed_pke)`, writing `ek_pke = seed_ek ‖ s` to `ek`.
///
/// Returns `seed_dk` (= `dk_pke`).
fn pke_keygen<P: Params>(seed_pke: &[u8; SEED_BYTES], ek: &mut [u8]) -> [u8; SEED_BYTES] {
    let mut seeds = hash_i(seed_pke);
    let mut seed_dk = [0u8; SEED_BYTES];
    seed_dk.copy_from_slice(&seeds[..SEED_BYTES]);
    let seed_ek = &seeds[SEED_BYTES..];

    // y then x from the dk XOF.
    let mut y_sup = [0u32; MAX_OMEGA];
    let mut x_sup = [0u32; MAX_OMEGA];
    {
        let mut ctx = xof(&[&seed_dk]);
        vector::sample_fixed_weight1::<P, _>(&mut ctx, &mut y_sup, P::OMEGA);
        vector::sample_fixed_weight1::<P, _>(&mut ctx, &mut x_sup, P::OMEGA);
    }

    // h from the ek XOF; s = x + h·y.
    let mut h = [0u64; MAX_W];
    {
        let mut ctx = xof(&[seed_ek]);
        vector::sample_vect::<P, _>(&mut ctx, &mut h);
    }
    let mut y = [0u64; MAX_W];
    vector::xor_support::<P>(&mut y, &y_sup[..P::OMEGA]);
    let mut s = [0u64; MAX_W];
    gf2x::mul::<P>(&mut s, &h, &y);
    vector::xor_support::<P>(&mut s, &x_sup[..P::OMEGA]);

    ek[..SEED_BYTES].copy_from_slice(seed_ek);
    vector::store_bytes(&mut ek[SEED_BYTES..P::EK_BYTES], &s[..P::W]);

    seeds.zeroize();
    y_sup.zeroize();
    x_sup.zeroize();
    y.zeroize();
    // `s` is public (it is in ek), `h` too.
    seed_dk
}

/// `HQC-PKE.Encrypt(ek, m, θ)`, writing `u ‖ v` to `out`
/// (`N_BYTES + N1N2_BYTES` bytes).
fn pke_encrypt<P: Params>(out: &mut [u8], ek: &[u8], m: &[u8], theta: &[u8]) {
    // Randomness, in the specified order r₂, e, r₁.
    let mut r2_sup = [0u32; MAX_OMEGA];
    let mut e_sup = [0u32; MAX_OMEGA];
    let mut r1_sup = [0u32; MAX_OMEGA];
    {
        let mut ctx = xof(&[theta]);
        vector::sample_fixed_weight2::<P, _>(&mut ctx, &mut r2_sup, P::OMEGA_R);
        vector::sample_fixed_weight2::<P, _>(&mut ctx, &mut e_sup, P::OMEGA_E);
        vector::sample_fixed_weight2::<P, _>(&mut ctx, &mut r1_sup, P::OMEGA_R);
    }
    let mut r2 = [0u64; MAX_W];
    vector::xor_support::<P>(&mut r2, &r2_sup[..P::OMEGA_R]);

    // u = r₁ + h·r₂.
    let mut hs = [0u64; MAX_W];
    {
        let mut ctx = xof(&[&ek[..SEED_BYTES]]);
        vector::sample_vect::<P, _>(&mut ctx, &mut hs);
    }
    let mut t = [0u64; MAX_W];
    gf2x::mul::<P>(&mut t, &r2, &hs);
    vector::xor_support::<P>(&mut t, &r1_sup[..P::OMEGA_R]);
    let (u_out, v_out) = out.split_at_mut(P::N_BYTES);
    vector::store_bytes(u_out, &t[..P::W]);

    // v = C.Encode(m) + Truncate(s·r₂ + e).
    vector::load_bytes(&mut hs[..P::W], &ek[SEED_BYTES..P::EK_BYTES]);
    gf2x::mul::<P>(&mut t, &r2, &hs);
    vector::xor_support::<P>(&mut t, &e_sup[..P::OMEGA_E]);
    let mut rs_cw = [0u8; MAX_N1];
    rs::encode::<P>(&mut rs_cw, m);
    rm::encode::<P>(&mut v_out[..P::N1N2_BYTES], &rs_cw);
    // Truncation keeps the first n₁·n₂ bits (a whole number of words).
    for (i, chunk) in v_out[..P::N1N2_BYTES].chunks_exact_mut(8).enumerate() {
        let w = u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8])) ^ t[i];
        chunk.copy_from_slice(&w.to_le_bytes());
    }

    r2_sup.zeroize();
    e_sup.zeroize();
    r1_sup.zeroize();
    r2.zeroize();
    t.zeroize();
    rs_cw.zeroize();
}

/// `HQC-PKE.Decrypt`: `m = C.Decode(v − Truncate(u·y))` into `m`
/// (`K` bytes), with `y` given by its support.
fn pke_decrypt<P: Params>(m: &mut [u8], y_sup: &[u32], ct: &[u8]) {
    let mut y = [0u64; MAX_W];
    vector::xor_support::<P>(&mut y, y_sup);
    let mut u = [0u64; MAX_W];
    vector::load_bytes(&mut u[..P::W], &ct[..P::N_BYTES]);
    let mut t = [0u64; MAX_W];
    gf2x::mul::<P>(&mut t, &y, &u);

    let mut word = [0u8; MAX_N1N2_BYTES];
    let v = &ct[P::N_BYTES..P::N_BYTES + P::N1N2_BYTES];
    for (i, (o, c)) in word[..P::N1N2_BYTES]
        .chunks_exact_mut(8)
        .zip(v.chunks_exact(8))
        .enumerate()
    {
        let w = u64::from_le_bytes(c.try_into().unwrap_or([0; 8])) ^ t[i];
        o.copy_from_slice(&w.to_le_bytes());
    }
    let mut rs_cw = [0u8; MAX_N1];
    rm::decode::<P>(&mut rs_cw, &word[..P::N1N2_BYTES]);
    rs::decode::<P>(m, &rs_cw);

    y.zeroize();
    t.zeroize();
    word.zeroize();
    rs_cw.zeroize();
}

/// `seed_pke` (and `σ`, `K` bytes, when wanted) from the KEM seed:
/// `XOF(seed_kem ‖ k/8)`.
fn expand_kem_seed<P: Params>(
    seed_kem: &[u8; SEED_BYTES],
    sigma: Option<&mut [u8]>,
) -> [u8; SEED_BYTES] {
    use crate::hash::XofReader;
    let mut ctx = xof(&[seed_kem, &[P::K as u8]]);
    let mut seed_pke = [0u8; SEED_BYTES];
    ctx.read(&mut seed_pke);
    if let Some(sigma) = sigma {
        ctx.read(&mut sigma[..P::K]);
    }
    seed_pke
}

/// `HQC-KEM.Keygen_internal(seed_kem)`: writes `ek_kem` (`EK_BYTES`).
pub(crate) fn keygen<P: Params>(seed_kem: &[u8; SEED_BYTES], ek: &mut [u8]) {
    let mut seed_pke = expand_kem_seed::<P>(seed_kem, None);
    let mut seed_dk = pke_keygen::<P>(&seed_pke, ek);
    seed_pke.zeroize();
    seed_dk.zeroize();
}

/// `HQC-KEM.Encaps_internal(ek, m, salt)`: writes `c_kem` (`CT_BYTES`) and
/// returns `K`. `hek` is the cached `H(ek)`.
pub(crate) fn encaps<P: Params>(
    ek: &[u8],
    hek: &[u8; 32],
    m: &[u8],
    salt: &[u8; SALT_BYTES],
    ct: &mut [u8],
) -> [u8; SHARED_SECRET_BYTES] {
    let mut g = hash_g(hek, &m[..P::K], salt);
    pke_encrypt::<P>(&mut ct[..P::N_BYTES + P::N1N2_BYTES], ek, m, &g[32..]);
    ct[P::N_BYTES + P::N1N2_BYTES..P::CT_BYTES].copy_from_slice(salt);
    let mut k = [0u8; SHARED_SECRET_BYTES];
    k.copy_from_slice(&g[..32]);
    g.zeroize();
    k
}

/// `HQC-KEM.Decaps_internal(seed_kem, c_kem)`, given the (cached) `ek` and
/// `H(ek)` that `seed_kem` generates.
///
/// Implicit rejection in constant time: the re-encryption is compared to
/// the received ciphertext with a constant-time equality, and the result
/// selects between `K'` and `K̄` without a branch.
pub(crate) fn decaps<P: Params>(
    seed_kem: &[u8; SEED_BYTES],
    ek: &[u8],
    hek: &[u8; 32],
    ct: &[u8],
) -> [u8; SHARED_SECRET_BYTES] {
    let mut sigma = [0u8; MAX_K];
    let mut seed_pke = expand_kem_seed::<P>(seed_kem, Some(&mut sigma));
    let mut seeds = hash_i(&seed_pke);
    let mut y_sup = [0u32; MAX_OMEGA];
    sample_y::<P>(&seeds[..SEED_BYTES], &mut y_sup);

    let mut m = [0u8; MAX_K];
    pke_decrypt::<P>(&mut m, &y_sup[..P::OMEGA], ct);

    let salt_off = P::N_BYTES + P::N1N2_BYTES;
    let salt = &ct[salt_off..P::CT_BYTES];
    let mut g = hash_g(hek, &m[..P::K], salt);

    let mut re = [0u8; super::params::MAX_N_BYTES + MAX_N1N2_BYTES];
    pke_encrypt::<P>(&mut re[..salt_off], ek, &m, &g[32..]);

    let mut k_bar = hash_j(hek, &sigma[..P::K], &ct[..P::CT_BYTES]);
    // c'_kem = (c'_pke, salt): the salt is copied, so only c_pke is compared.
    let equal = re[..salt_off].ct_eq(&ct[..salt_off]);
    let mut out = k_bar;
    for (o, k) in out.iter_mut().zip(g[..32].iter()) {
        o.conditional_assign(k, equal);
    }

    sigma.zeroize();
    seed_pke.zeroize();
    seeds.zeroize();
    y_sup.zeroize();
    m.zeroize();
    g.zeroize();
    re.zeroize();
    k_bar.zeroize();
    out
}
