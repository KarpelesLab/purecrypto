//! `FAEST.Sign` and `FAEST.Verify` (spec §8.2, §8.3, Figures 8.1–8.2).

use alloc::vec;

use super::bavc;
use super::field::{Clmul, Field, Gf128, Gf192, Gf256};
use super::params::{D_ZK, IV_SIZE, MAX_LAMBDA_BYTES, N_MASK, Params};
use super::prims::{DS_H2_0, DS_H2_1, DS_H2_2, DS_H2_3, DS_H3, Xof, h4};
use super::uhash::vole_hash;
use super::vole::{self, decode_chall3};
use super::zk;
use crate::zeroize::Zeroize;

/// Byte offsets of the signature components.
struct Layout {
    c: usize,
    c_mult: usize,
    u_tilde: usize,
    d: usize,
    a1toi: usize,
    decom: usize,
    chall3: usize,
    iv_pre: usize,
    ctr: usize,
}

impl Layout {
    fn of(p: &Params) -> Self {
        let lb = p.lambda_bytes();
        let ellb = p.ell / 8;
        let c = 0;
        let c_mult = c + (p.tau - 1) * ellb;
        let u_tilde = c_mult + N_MASK * p.n_mult_bytes();
        let d = u_tilde + 4 * lb;
        let a1toi = d + ellb;
        let decom = a1toi + (D_ZK - 1) * lb;
        let ctr = p.sig_size - 4;
        let iv_pre = ctr - IV_SIZE;
        let chall3 = iv_pre - lb;
        debug_assert_eq!(decom + p.com_size() * p.tau + p.t_open * lb, chall3);
        Layout {
            c,
            c_mult,
            u_tilde,
            d,
            a1toi,
            decom,
            chall3,
            iv_pre,
            ctr,
        }
    }
}

/// `μ = H2_0(owf_in ‖ owf_out ‖ msg)`.
fn hash_mu(p: &Params, owf_in: &[u8], owf_out: &[u8], msg: &[u8]) -> [u8; 2 * MAX_LAMBDA_BYTES] {
    let mut x = Xof::new(p.lambda);
    x.update(&owf_in[..p.owf_input_size]);
    x.update(&owf_out[..p.owf_output_size]);
    x.update(msg);
    let mut mu = [0u8; 2 * MAX_LAMBDA_BYTES];
    x.finish_into(DS_H2_0, &mut mu[..2 * p.lambda_bytes()]);
    mu
}

/// `chall₁ = H2_1(μ ‖ h_com ‖ c ‖ c_mult ‖ iv_pre)` (`8λ/8 + 8` bytes).
fn hash_chall1(
    p: &Params,
    mu: &[u8],
    hcom: &[u8],
    sig: &[u8],
    l: &Layout,
) -> [u8; 8 * MAX_LAMBDA_BYTES + 8] {
    let lb = p.lambda_bytes();
    let mut x = Xof::new(p.lambda);
    x.update(&mu[..2 * lb]);
    x.update(&hcom[..2 * lb]);
    x.update(&sig[l.c..l.u_tilde]);
    x.update(&sig[l.iv_pre..l.iv_pre + IV_SIZE]);
    let mut out = [0u8; 8 * MAX_LAMBDA_BYTES + 8];
    x.finish_into(DS_H2_1, &mut out[..8 * lb + 8]);
    out
}

/// `chall₃ = H2_3(chall₂ ‖ ã₀ ‖ ã₁..ã₆ ‖ ctr)` with the prefix absorbed in
/// `pre`.
fn hash_chall3(p: &Params, pre: &Xof, ctr: u32, out: &mut [u8]) {
    let mut x = pre.clone();
    x.update(&ctr.to_le_bytes());
    x.finish_into(DS_H2_3, &mut out[..p.lambda_bytes()]);
}

/// Whether the top `w_grind` bits of `chall₃` are zero.
fn chall3_ground(p: &Params, chall3: &[u8]) -> bool {
    let start = p.n_delta();
    let lb = p.lambda_bytes();
    let mut acc = if !start.is_multiple_of(8) {
        chall3[start / 8] >> (start % 8)
    } else {
        0
    };
    for &b in &chall3[start.div_ceil(8)..lb] {
        acc |= b;
    }
    acc == 0
}

/// `D = Q̃ + Δ · ũ` on the four VOLE-hash outputs.
fn shift_q_tilde<F: Field>(q_tilde: &mut [u8], delta: &[u8], u_tilde: &[u8], cl: Clmul) {
    let lb = F::BYTES;
    let d = F::load(delta);
    for i in 0..4 {
        let v = F::load(&q_tilde[i * lb..]) + F::load(&u_tilde[i * lb..]).mul(&d, cl);
        v.store(&mut q_tilde[i * lb..]);
    }
}

fn vole_hash_dyn(p: &Params, h: &mut [u8], sd: &[u8], x: &[u8], cl: Clmul) {
    match p.lambda {
        128 => vole_hash::<Gf128>(h, sd, x, p.ell, cl),
        192 => vole_hash::<Gf192>(h, sd, x, p.ell, cl),
        _ => vole_hash::<Gf256>(h, sd, x, p.ell, cl),
    }
}

/// `FAEST.Sign`: writes the `p.sig_size`-byte signature into `sig`.
///
/// `owf_key`/`owf_in`/`owf_out` are the secret key and the public key
/// halves; `witness` is the extended witness (`ℓ/8` bytes); `rho` the
/// optional signing randomness.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign(
    p: &Params,
    sig: &mut [u8],
    msg: &[u8],
    owf_key: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    witness: &[u8],
    rho: &[u8],
) {
    let cl = Clmul::detect();
    let lb = p.lambda_bytes();
    let ell = p.ell;
    let ellb = ell / 8;
    let l = Layout::of(p);

    let mu = hash_mu(p, owf_in, owf_out, msg);

    // r ‖ iv_pre = H3(sk ‖ μ ‖ ρ); iv = H4(iv_pre ‖ μ).
    let mut root = [0u8; MAX_LAMBDA_BYTES];
    {
        let mut x = Xof::new(p.lambda);
        x.update(&owf_key[..lb]);
        x.update(&mu[..2 * lb]);
        x.update(rho);
        let mut rd = x.finish(DS_H3);
        rd.read(&mut root[..lb]);
        rd.read(&mut sig[l.iv_pre..l.iv_pre + IV_SIZE]);
    }
    let mut iv_pre = [0u8; IV_SIZE];
    iv_pre.copy_from_slice(&sig[l.iv_pre..l.iv_pre + IV_SIZE]);
    let iv = h4(p.lambda, &iv_pre, &mu);

    let (c_part, rest) = sig[l.c..].split_at_mut(l.c_mult - l.c);
    let vc = vole::commit(p, &root, &iv, c_part, &mut rest[..l.u_tilde - l.c_mult], cl);
    root.zeroize();

    let chall1 = hash_chall1(p, &mu, &vc.bavc.h, sig, &l);

    // ũ = VOLEHash(chall₁, u ‖ ū) with u's bits embedded as field elements.
    {
        let mut uh = vec![0u8; lb * (ell + D_ZK - 1) + 4 * lb];
        for i in 0..ell {
            uh[i * lb] = super::bits::get_bit(&vc.u, i);
        }
        uh[lb * ell..lb * ell + (D_ZK - 1 + 4) * lb]
            .copy_from_slice(&vc.v_rows[(ell + N_MASK) * lb..(ell + N_MASK + D_ZK - 1 + 4) * lb]);
        vole_hash_dyn(p, &mut sig[l.u_tilde..l.u_tilde + 4 * lb], &chall1, &uh, cl);
        uh.zeroize();
    }
    let mut v_tilde = [0u8; 4 * MAX_LAMBDA_BYTES];
    vole_hash_dyn(p, &mut v_tilde[..4 * lb], &chall1, &vc.v_rows, cl);

    // d = w ⊕ u.
    for i in 0..ellb {
        sig[l.d + i] = witness[i] ^ vc.u[i];
    }

    // chall₂ = H2_2(chall₁ ‖ ũ ‖ Ṽ ‖ d).
    let mut chall2 = [0u8; 3 * MAX_LAMBDA_BYTES + 8];
    {
        let mut x = Xof::new(p.lambda);
        x.update(&chall1[..8 * lb + 8]);
        x.update(&sig[l.u_tilde..l.u_tilde + 4 * lb]);
        x.update(&v_tilde[..4 * lb]);
        x.update(&sig[l.d..l.d + ellb]);
        x.finish_into(DS_H2_2, &mut chall2[..3 * lb + 8]);
    }
    v_tilde.zeroize();

    let mut a0 = [0u8; MAX_LAMBDA_BYTES];
    {
        let a1toi = &mut sig[l.a1toi..l.decom];
        match p.lambda {
            128 => zk::prove::<Gf128>(
                p, &mut a0, a1toi, witness, &vc.v_rows, owf_in, owf_out, &chall2, cl,
            ),
            192 => zk::prove::<Gf192>(
                p, &mut a0, a1toi, witness, &vc.v_rows, owf_in, owf_out, &chall2, cl,
            ),
            _ => zk::prove::<Gf256>(
                p, &mut a0, a1toi, witness, &vc.v_rows, owf_in, owf_out, &chall2, cl,
            ),
        }
    }

    // chall₃ = H2_3(chall₂ ‖ ã₀ ‖ ã₁..ã₆ ‖ ctr), grinding ctr until the top
    // w_grind bits vanish and the opening fits in T_open seeds.
    let mut pre = Xof::new(p.lambda);
    pre.update(&chall2[..3 * lb + 8]);
    pre.update(&a0[..lb]);
    pre.update(&sig[l.a1toi..l.decom]);
    let mut ctr: u32 = 0;
    loop {
        let mut chall3 = [0u8; MAX_LAMBDA_BYTES];
        hash_chall3(p, &pre, ctr, &mut chall3);
        // Public: the accepted `chall₃` and `ctr` are in the signature, and
        // every rejected candidate is the same public hash of the proof
        // transcript with a smaller `ctr`. Grinding and the opening below
        // branch and index on it.
        crate::ct::declassify(&chall3);
        if chall3_ground(p, &chall3) {
            let i_delta = decode_chall3(p, &chall3);
            if bavc::open(p, &vc.bavc, &i_delta[..p.tau], &mut sig[l.decom..l.chall3]) {
                sig[l.chall3..l.chall3 + lb].copy_from_slice(&chall3[..lb]);
                break;
            }
        }
        ctr = ctr.wrapping_add(1);
    }
    sig[l.ctr..l.ctr + 4].copy_from_slice(&ctr.to_le_bytes());
}

/// `FAEST.Verify`.
pub(crate) fn verify(p: &Params, msg: &[u8], sig: &[u8], owf_in: &[u8], owf_out: &[u8]) -> bool {
    if sig.len() != p.sig_size {
        return false;
    }
    let cl = Clmul::detect();
    let lb = p.lambda_bytes();
    let ell = p.ell;
    let ellb = ell / 8;
    let l = Layout::of(p);
    let chall3 = &sig[l.chall3..l.chall3 + lb];
    if !chall3_ground(p, chall3) {
        return false;
    }

    let mu = hash_mu(p, owf_in, owf_out, msg);
    let iv = h4(p.lambda, &sig[l.iv_pre..], &mu);

    let Some(rec) = vole::reconstruct(
        p,
        &iv,
        chall3,
        &sig[l.decom..l.chall3],
        &sig[l.c..l.c_mult],
        &sig[l.c_mult..l.u_tilde],
        cl,
    ) else {
        return false;
    };

    let chall1 = hash_chall1(p, &mu, &rec.hcom, sig, &l);
    let mut q_tilde = [0u8; 4 * MAX_LAMBDA_BYTES];
    vole_hash_dyn(p, &mut q_tilde[..4 * lb], &chall1, &rec.q_rows, cl);
    let u_tilde = &sig[l.u_tilde..l.u_tilde + 4 * lb];
    match p.lambda {
        128 => shift_q_tilde::<Gf128>(&mut q_tilde, &rec.delta, u_tilde, cl),
        192 => shift_q_tilde::<Gf192>(&mut q_tilde, &rec.delta, u_tilde, cl),
        _ => shift_q_tilde::<Gf256>(&mut q_tilde, &rec.delta, u_tilde, cl),
    }

    let mut chall2 = [0u8; 3 * MAX_LAMBDA_BYTES + 8];
    {
        let mut x = Xof::new(p.lambda);
        x.update(&chall1[..8 * lb + 8]);
        x.update(u_tilde);
        x.update(&q_tilde[..4 * lb]);
        x.update(&sig[l.d..l.d + ellb]);
        x.finish_into(DS_H2_2, &mut chall2[..3 * lb + 8]);
    }

    let mut a0 = [0u8; MAX_LAMBDA_BYTES];
    let d = &sig[l.d..l.d + ellb];
    let a1toi = &sig[l.a1toi..l.decom];
    match p.lambda {
        128 => zk::verify::<Gf128>(
            p,
            &mut a0,
            d,
            &rec.q_rows,
            owf_in,
            owf_out,
            &chall2,
            &rec.delta,
            a1toi,
            cl,
        ),
        192 => zk::verify::<Gf192>(
            p,
            &mut a0,
            d,
            &rec.q_rows,
            owf_in,
            owf_out,
            &chall2,
            &rec.delta,
            a1toi,
            cl,
        ),
        _ => zk::verify::<Gf256>(
            p,
            &mut a0,
            d,
            &rec.q_rows,
            owf_in,
            owf_out,
            &chall2,
            &rec.delta,
            a1toi,
            cl,
        ),
    }

    let mut pre = Xof::new(p.lambda);
    pre.update(&chall2[..3 * lb + 8]);
    pre.update(&a0[..lb]);
    pre.update(a1toi);
    let ctr = u32::from_le_bytes(sig[l.ctr..l.ctr + 4].try_into().expect("4 bytes"));
    let mut expect = [0u8; MAX_LAMBDA_BYTES];
    hash_chall3(p, &pre, ctr, &mut expect);
    crate::ct::ConstantTimeEq::ct_eq(&expect[..lb], chall3).into()
}
