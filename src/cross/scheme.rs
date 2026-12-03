//! CROSS key generation, signing and verification (specification v2.2
//! Algorithms 1–3), generic over the R-SDP / R-SDP(G) variant.
//!
//! Unlike the reference implementation, signing never holds all `t` rounds'
//! `(e', u', y)` vectors at once: the per-round randomness is re-expanded
//! from the round seed when `y` is needed (after `chall_1`), and the `cmt_1`
//! digests and packed `y` vectors are streamed straight into their hashes.
//! The outputs are byte-identical.

use alloc::vec;

use super::arith::{
    Variant, fp_vec_by_matrix, fz_inf_w_by_matrix, fz_sub, pack, red_p, restr_to_val, unpack,
};
use super::params::{MAX_HASH, MAX_M, MAX_N, MAX_NK, MAX_SYN, MAX_V, MAX_Y, Params, Problem};
use super::sampling::{
    CSPRNG_DSC, HASH_DSC, Xof, csprng, expand_fixed_weight, hash, sample_chall_1, sample_uniform,
};
use super::trees;
use crate::hash::XofReader;
use crate::zeroize::{Zeroize, Zeroizing};

/// The public matrices expanded from `seed_pk`.
pub(crate) struct PublicMatrices {
    /// `V^T`, `k × (n-k)` row-major.
    v_tr: Zeroizing<alloc::vec::Vec<u16>>,
    /// `W`, `m × (n-m)` row-major (R-SDP(G) only).
    w_mat: Zeroizing<alloc::vec::Vec<u8>>,
}

fn bits(x: u32) -> u32 {
    super::sampling::bits_to_represent(x)
}

/// `expand_pk`.
pub(crate) fn expand_pk<V: Variant>(p: &Params, seed_pk: &[u8]) -> PublicMatrices {
    let t = p.t as u16;
    let mut xof = csprng(p, &[seed_pk], CSPRNG_DSC + 3 * t + 2);
    let mut w_mat = Zeroizing::new(vec![0u8; p.m * (p.n - p.m)]);
    if V::PROBLEM == Problem::RsdpG {
        sample_uniform(&mut xof, &mut w_mat[..], V::Z, bits(V::Z - 1), p.bits_w);
    }
    let mut v_tr = Zeroizing::new(vec![0u16; p.k * (p.n - p.k)]);
    sample_uniform(&mut xof, &mut v_tr[..], V::P, bits(V::P - 1), p.bits_v);
    PublicMatrices { v_tr, w_mat }
}

/// The expanded secret: `e` (length `n`) and, for R-SDP(G), `e_G`
/// (length `m`).
pub(crate) struct SecretVectors {
    e: [u8; MAX_N],
    e_g: [u8; MAX_M],
}

impl Drop for SecretVectors {
    fn drop(&mut self) {
        self.e.zeroize();
        self.e_g.zeroize();
    }
}

/// `expand_sk` (and the shared half of key generation): returns
/// `(seed_pk, matrices, secret vectors)`.
fn expand_sk<V: Variant>(
    p: &Params,
    seed_sk: &[u8],
) -> ([u8; MAX_HASH], PublicMatrices, SecretVectors) {
    let hl = p.hash_len();
    let t = p.t as u16;
    let mut seeds = [0u8; 2 * MAX_HASH];
    csprng(p, &[seed_sk], CSPRNG_DSC + 3 * t + 1).read(&mut seeds[..2 * hl]);
    let mut seed_pk = [0u8; MAX_HASH];
    seed_pk[..hl].copy_from_slice(&seeds[hl..2 * hl]);
    // Public: `seed_pk` is the first half of the public key, and the public
    // matrices expanded from it are rejection-sampled.
    crate::ct::declassify(&seed_pk[..hl]);
    let mats = expand_pk::<V>(p, &seed_pk[..hl]);

    let mut sv = SecretVectors {
        e: [0; MAX_N],
        e_g: [0; MAX_M],
    };
    let mut xof = csprng(p, &[&seeds[..hl]], CSPRNG_DSC + 3 * t + 3);
    match V::PROBLEM {
        Problem::Rsdp => {
            sample_uniform(&mut xof, &mut sv.e[..p.n], V::Z, bits(V::Z - 1), p.bits_fz);
        }
        Problem::RsdpG => {
            sample_uniform(
                &mut xof,
                &mut sv.e_g[..p.m],
                V::Z,
                bits(V::Z - 1),
                p.bits_fz,
            );
            fz_inf_w_by_matrix::<V>(&mut sv.e, &sv.e_g[..p.m], &mats.w_mat, p.n);
        }
    }
    seeds.zeroize();
    (seed_pk, mats, sv)
}

/// `restr_vec_by_fp_matrix` + packing: the packed public syndrome of `e`.
fn syndrome_of_restricted<V: Variant>(p: &Params, e: &[u8], mats: &PublicMatrices, out: &mut [u8]) {
    let mut ge = [0u32; MAX_N];
    for (g, &x) in ge[..p.n].iter_mut().zip(e) {
        *g = restr_to_val::<V>(x);
    }
    let mut s = [0u32; MAX_NK];
    fp_vec_by_matrix::<V>(&mut s, &ge[..p.n], &mats.v_tr, p.n, p.k);
    pack(out, &s[..p.n - p.k], p.bits_p());
    ge.zeroize();
}

/// `CROSS_keygen` from the `2λ/8`-byte secret seed: writes the encoded
/// public key (`seed_pk ‖ pack(s)`) into `pk`.
pub(crate) fn keygen<V: Variant>(p: &Params, seed_sk: &[u8], pk: &mut [u8]) {
    let hl = p.hash_len();
    let (seed_pk, mats, sv) = expand_sk::<V>(p, seed_sk);
    pk[..hl].copy_from_slice(&seed_pk[..hl]);
    syndrome_of_restricted::<V>(p, &sv.e[..p.n], &mats, &mut pk[hl..p.pk_len()]);
}

/// The per-round randomness `(e'_G, e', u')` expanded from
/// `round_seed ‖ salt`.
struct Round {
    e_prime: [u8; MAX_N],
    e_g_prime: [u8; MAX_M],
    u_prime: [u16; MAX_N],
}

impl Round {
    fn new() -> Self {
        Round {
            e_prime: [0; MAX_N],
            e_g_prime: [0; MAX_M],
            u_prime: [0; MAX_N],
        }
    }

    fn expand<V: Variant>(
        &mut self,
        p: &Params,
        mats: &PublicMatrices,
        seed: &[u8],
        salt: &[u8],
        i: usize,
    ) {
        let dsc = CSPRNG_DSC + (i + 2 * p.t - 1) as u16;
        let mut xof = csprng(p, &[seed, salt], dsc);
        match V::PROBLEM {
            Problem::Rsdp => {
                sample_uniform(
                    &mut xof,
                    &mut self.e_prime[..p.n],
                    V::Z,
                    bits(V::Z - 1),
                    p.bits_fz,
                );
            }
            Problem::RsdpG => {
                sample_uniform(
                    &mut xof,
                    &mut self.e_g_prime[..p.m],
                    V::Z,
                    bits(V::Z - 1),
                    p.bits_fz,
                );
                fz_inf_w_by_matrix::<V>(
                    &mut self.e_prime,
                    &self.e_g_prime[..p.m],
                    &mats.w_mat,
                    p.n,
                );
            }
        }
        sample_uniform(
            &mut xof,
            &mut self.u_prime[..p.n],
            V::P,
            bits(V::P - 1),
            p.bits_n_fp,
        );
    }

    /// `y = u' + chall_1 · g^{e'}`, packed into `out`.
    fn packed_y<V: Variant>(&self, p: &Params, chall_1: u16, out: &mut [u8]) {
        let mut y = [0u16; MAX_N];
        for ((yi, &u), &e) in y[..p.n]
            .iter_mut()
            .zip(&self.u_prime[..p.n])
            .zip(&self.e_prime[..p.n])
        {
            *yi = red_p::<V>(u as u32 + restr_to_val::<V>(e) * chall_1 as u32) as u16;
        }
        pack(out, &y[..p.n], p.bits_p());
        y.zeroize();
    }
}

impl Drop for Round {
    fn drop(&mut self) {
        self.e_prime.zeroize();
        self.e_g_prime.zeroize();
        self.u_prime.zeroize();
    }
}

/// `chall_1`: `t` nonzero F_p scalars expanded from `digest_chall_1`.
fn expand_chall_1<V: Variant>(p: &Params, digest_chall_1: &[u8]) -> alloc::vec::Vec<u16> {
    let mut chall_1 = vec![0u16; p.t];
    let mut xof = csprng(p, &[digest_chall_1], CSPRNG_DSC + (3 * p.t - 1) as u16);
    sample_chall_1(&mut xof, &mut chall_1, V::P, p.bits_chall_1);
    chall_1
}

/// `digest_chall_1 = H(H(msg) ‖ digest_cmt ‖ salt)`.
fn digest_chall_1(p: &Params, msg: &[u8], digest_cmt: &[u8], salt: &[u8], out: &mut [u8]) {
    let hl = p.hash_len();
    let mut d_msg = [0u8; MAX_HASH];
    hash(p, &mut d_msg[..hl], &[msg], HASH_DSC);
    hash(p, out, &[&d_msg[..hl], digest_cmt, salt], HASH_DSC);
}

/// `CROSS_sign` with the two `randombytes` draws supplied by the caller:
/// `root_seed` (`λ/8` bytes) then `salt` (`2λ/8` bytes). `sig` must be
/// exactly `p.sig_len()` bytes.
pub(crate) fn sign<V: Variant>(
    p: &Params,
    seed_sk: &[u8],
    msg: &[u8],
    root_seed: &[u8],
    salt: &[u8],
    sig: &mut [u8],
) {
    let (n, t, hl, sl) = (p.n, p.t, p.hash_len(), p.seed_len());
    let (yl, vl, syl) = (p.y_len(), p.v_len(), p.syn_len());
    sig.fill(0);
    let (_seed_pk, mats, sv) = expand_sk::<V>(p, seed_sk);
    sig[..hl].copy_from_slice(salt);
    // Public: the salt is the first field of the signature.
    crate::ct::declassify(salt);
    crate::ct::declassify(&sig[..hl]);

    let mut round_seeds = Zeroizing::new(vec![0u8; t * sl]);
    let mut seed_tree = Zeroizing::new(vec![
        0u8;
        if p.tree.is_some() {
            p.tree_nodes() * sl
        } else {
            0
        }
    ]);
    trees::gen_round_seeds(p, &mut round_seeds, &mut seed_tree, root_seed, salt);

    // Pass 1: commitments. `cmt_0[i] = H(pack(s'_i) ‖ pack(v_i) ‖ salt)`,
    // `cmt_1[i] = H(seed_i ‖ salt)`; the packed `v` (secret: with an opened
    // seed it reveals `e`) and `cmt_1` are kept for the responses.
    let mut cmt_0 = vec![0u8; t * hl];
    let mut cmt_1 = vec![0u8; t * hl];
    let mut packed_v = Zeroizing::new(vec![0u8; t * vl]);
    let mut round = Round::new();
    let mut v = [0u8; MAX_N];
    let mut v_g = [0u8; MAX_M];
    let mut u = [0u32; MAX_N];
    let mut s_prime = [0u32; MAX_NK];
    let mut cmt_0_input = Zeroizing::new([0u8; MAX_SYN + MAX_V + MAX_HASH]);
    for i in 0..t {
        let seed = &round_seeds[i * sl..(i + 1) * sl];
        round.expand::<V>(p, &mats, seed, salt, i);
        fz_sub::<V>(&mut v[..n], &sv.e[..n], &round.e_prime[..n]);
        let pv = &mut packed_v[i * vl..(i + 1) * vl];
        match V::PROBLEM {
            Problem::Rsdp => pack(pv, &v[..n], p.bits_z()),
            Problem::RsdpG => {
                fz_sub::<V>(&mut v_g[..p.m], &sv.e_g[..p.m], &round.e_g_prime[..p.m]);
                pack(pv, &v_g[..p.m], p.bits_z());
            }
        }
        for ((ui, &vi), &up) in u[..n].iter_mut().zip(&v[..n]).zip(&round.u_prime[..n]) {
            *ui = red_p::<V>(restr_to_val::<V>(vi) * up as u32);
        }
        fp_vec_by_matrix::<V>(&mut s_prime, &u[..n], &mats.v_tr, n, p.k);
        pack(&mut cmt_0_input[..syl], &s_prime[..n - p.k], p.bits_p());
        cmt_0_input[syl..syl + vl].copy_from_slice(&packed_v[i * vl..(i + 1) * vl]);
        cmt_0_input[syl + vl..syl + vl + hl].copy_from_slice(salt);
        let dsc = HASH_DSC + (i + 2 * t - 1) as u16;
        hash(
            p,
            &mut cmt_0[i * hl..(i + 1) * hl],
            &[&cmt_0_input[..syl + vl + hl]],
            dsc,
        );
        hash(p, &mut cmt_1[i * hl..(i + 1) * hl], &[seed, salt], dsc);
    }
    v.zeroize();
    v_g.zeroize();
    u.zeroize();
    s_prime.zeroize();

    let mut merkle = vec![
        0u8;
        if p.tree.is_some() {
            p.tree_nodes() * hl
        } else {
            0
        }
    ];
    let mut d01 = [0u8; 2 * MAX_HASH];
    trees::merkle_root(p, &mut d01[..hl], &mut merkle, &cmt_0);
    hash(p, &mut d01[hl..2 * hl], &[&cmt_1], HASH_DSC);
    hash(p, &mut sig[hl..2 * hl], &[&d01[..2 * hl]], HASH_DSC);
    // Public: `digest_cmt` is published, and the first challenge (sampled
    // by rejection from its hash) drives the responses.
    crate::ct::declassify(&sig[hl..2 * hl]);

    // First challenge.
    let mut d_chall_1 = [0u8; MAX_HASH];
    digest_chall_1(p, msg, &sig[hl..2 * hl], salt, &mut d_chall_1[..hl]);
    let chall_1 = expand_chall_1::<V>(p, &d_chall_1[..hl]);

    // Pass 2: first responses `y_i`, streamed into `digest_chall_2`, the
    // packed ones kept for the rounds that turn out unopened.
    let mut packed_y = Zeroizing::new(vec![0u8; t * yl]);
    let mut h2 = Xof::new(p);
    for i in 0..t {
        round.expand::<V>(p, &mats, &round_seeds[i * sl..(i + 1) * sl], salt, i);
        let py = &mut packed_y[i * yl..(i + 1) * yl];
        round.packed_y::<V>(p, chall_1[i], py);
        h2.update(py);
    }
    h2.update(&d_chall_1[..hl]);
    h2.digest(HASH_DSC, &mut sig[2 * hl..3 * hl]);
    // Public: `digest_chall_2` is published; the second challenge expanded
    // from it selects which rounds are opened.
    crate::ct::declassify(&sig[2 * hl..3 * hl]);
    drop(round);

    // Second challenge and responses.
    let mut chall_2 = vec![0u8; t];
    expand_fixed_weight(p, &mut chall_2, &sig[2 * hl..3 * hl]);
    let stored = p.stored_nodes();
    trees::merkle_proof(
        p,
        &mut sig[p.off_proof()..p.off_proof() + stored * hl],
        &merkle,
        &cmt_0,
        &chall_2,
    );
    trees::seed_path(
        p,
        &mut sig[p.off_path()..p.off_path() + stored * sl],
        &round_seeds,
        &seed_tree,
        &chall_2,
    );

    let mut published = 0;
    for (i, &c) in chall_2.iter().enumerate() {
        if c == 0 {
            let r1 = p.off_resp1() + published * hl;
            sig[r1..r1 + hl].copy_from_slice(&cmt_1[i * hl..(i + 1) * hl]);
            let r0 = p.off_resp0() + published * (yl + vl);
            sig[r0..r0 + yl].copy_from_slice(&packed_y[i * yl..(i + 1) * yl]);
            sig[r0 + yl..r0 + yl + vl].copy_from_slice(&packed_v[i * vl..(i + 1) * vl]);
            published += 1;
        }
    }
    debug_assert_eq!(published, t - p.w);
}

/// `CROSS_verify`. `pk` and `sig` must already have the set's exact lengths.
pub(crate) fn verify<V: Variant>(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (n, k, t, hl, sl) = (p.n, p.k, p.t, p.hash_len(), p.seed_len());
    let (yl, vl, syl) = (p.y_len(), p.v_len(), p.syn_len());
    if pk.len() != p.pk_len() || sig.len() != p.sig_len() {
        return false;
    }
    let mut s = [0u32; MAX_NK];
    if !unpack(&mut s[..n - k], &pk[hl..], p.bits_p(), V::P) {
        return false;
    }
    let mats = expand_pk::<V>(p, &pk[..hl]);

    let salt = &sig[..hl];
    let digest_cmt = &sig[hl..2 * hl];
    let digest_chall_2 = &sig[2 * hl..3 * hl];
    let stored = p.stored_nodes();
    let path = &sig[p.off_path()..p.off_path() + stored * sl];
    let proof = &sig[p.off_proof()..p.off_proof() + stored * hl];

    let mut d_chall_1 = [0u8; MAX_HASH];
    digest_chall_1(p, msg, digest_cmt, salt, &mut d_chall_1[..hl]);
    let chall_1 = expand_chall_1::<V>(p, &d_chall_1[..hl]);
    let mut chall_2 = vec![0u8; t];
    expand_fixed_weight(p, &mut chall_2, digest_chall_2);

    let mut round_seeds = vec![0u8; t * sl];
    let mut seed_tree = vec![
        0u8;
        if p.tree.is_some() {
            p.tree_nodes() * sl
        } else {
            0
        }
    ];
    if !trees::rebuild_round_seeds(p, &mut round_seeds, &mut seed_tree, &chall_2, path, salt) {
        return false;
    }

    let mut cmt_0 = vec![0u8; t * hl];
    let mut h1 = Xof::new(p);
    let mut h2 = Xof::new(p);
    let mut round = Round::new();
    let mut cmt_0_input = [0u8; MAX_SYN + MAX_V + MAX_HASH];
    let mut py = [0u8; MAX_Y];
    let mut used = 0;
    for i in 0..t {
        let dsc = HASH_DSC + (i + 2 * t - 1) as u16;
        let mut c1 = [0u8; MAX_HASH];
        if chall_2[i] == 1 {
            let seed = &round_seeds[i * sl..(i + 1) * sl];
            hash(p, &mut c1[..hl], &[seed, salt], dsc);
            round.expand::<V>(p, &mats, seed, salt, i);
            round.packed_y::<V>(p, chall_1[i], &mut py[..yl]);
        } else {
            let r0 = p.off_resp0() + used * (yl + vl);
            let y_bytes = &sig[r0..r0 + yl];
            let v_bytes = &sig[r0 + yl..r0 + yl + vl];
            c1[..hl]
                .copy_from_slice(&sig[p.off_resp1() + used * hl..p.off_resp1() + (used + 1) * hl]);
            used += 1;

            let mut y = [0u32; MAX_N];
            if !unpack(&mut y[..n], y_bytes, p.bits_p(), V::P) {
                return false;
            }
            py[..yl].copy_from_slice(y_bytes);
            let mut v = [0u8; MAX_N];
            match V::PROBLEM {
                Problem::Rsdp => {
                    if !unpack(&mut v[..n], v_bytes, p.bits_z(), V::Z) {
                        return false;
                    }
                }
                Problem::RsdpG => {
                    let mut v_g = [0u8; MAX_M];
                    if !unpack(&mut v_g[..p.m], v_bytes, p.bits_z(), V::Z) {
                        return false;
                    }
                    fz_inf_w_by_matrix::<V>(&mut v, &v_g[..p.m], &mats.w_mat, n);
                }
            }
            // s' = (g^v ∘ y) · H^T - chall_1 · s
            for (yi, &vi) in y[..n].iter_mut().zip(&v[..n]) {
                *yi = red_p::<V>(restr_to_val::<V>(vi) * *yi);
            }
            let mut s_prime = [0u32; MAX_NK];
            fp_vec_by_matrix::<V>(&mut s_prime, &y[..n], &mats.v_tr, n, k);
            let c = chall_1[i] as u32;
            for (sp, &sj) in s_prime[..n - k].iter_mut().zip(&s[..n - k]) {
                *sp = red_p::<V>(*sp + V::P - red_p::<V>(sj * c));
            }
            pack(&mut cmt_0_input[..syl], &s_prime[..n - k], p.bits_p());
            cmt_0_input[syl..syl + vl].copy_from_slice(v_bytes);
            cmt_0_input[syl + vl..syl + vl + hl].copy_from_slice(salt);
            hash(
                p,
                &mut cmt_0[i * hl..(i + 1) * hl],
                &[&cmt_0_input[..syl + vl + hl]],
                dsc,
            );
        }
        h1.update(&c1[..hl]);
        h2.update(&py[..yl]);
    }

    let mut d01 = [0u8; 2 * MAX_HASH];
    let proof_ok = trees::recompute_root(p, &mut d01[..hl], &mut cmt_0, proof, &chall_2);
    h1.digest(HASH_DSC, &mut d01[hl..2 * hl]);
    let mut d_cmt = [0u8; MAX_HASH];
    hash(p, &mut d_cmt[..hl], &[&d01[..2 * hl]], HASH_DSC);
    h2.update(&d_chall_1[..hl]);
    let mut d_chall_2 = [0u8; MAX_HASH];
    h2.digest(HASH_DSC, &mut d_chall_2[..hl]);

    use crate::ct::ConstantTimeEq;
    let ok = d_cmt[..hl].ct_eq(digest_cmt) & d_chall_2[..hl].ct_eq(digest_chall_2);
    bool::from(ok) && proof_ok
}
