//! QR-UOV key generation, signing and verification (specification v3.0,
//! Algorithms 1-3), over ring elements of `L` coefficients.
//!
//! Matrices over `F_q^ℓ` are flat byte vectors of ring elements (`L`
//! coefficients each), row-major. `S` (`sd`) is `V × M`; `P1` is the packed
//! upper triangle of a symmetric `V × V` matrix; `P2` is `V × M`; `P3` the
//! packed upper triangle of a symmetric `M × M` matrix. Only coefficient
//! `fe - 1` of each ring-valued quadratic form is an equation of the public
//! map; with the involution `perm`, that coefficient of `a·b` is the plain
//! dot product `Σ_t a[t]·b[perm(t)]`, which is how verification evaluates
//! the map.

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use super::linsys::Echelon;
use super::params::{M_MAX, Params, SALT_MAX, SEED_PK_LEN, SEED_SK_LEN};
use super::prg::{Prg, shake256};
use super::ring::{ACC, Emi, LL_MAX, finish, mul, mul_acc};
use super::sample::{load_checked, reject_public, reject_secret, store};
use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::zeroize::Zeroize;

/// `seed_pk = SHAKE256(seed_sk ‖ 0x0001)[..16]`.
pub(super) fn seed_pk(seed_sk: &[u8; SEED_SK_LEN]) -> [u8; SEED_PK_LEN] {
    let mut out = [0u8; SEED_PK_LEN];
    shake256(&[seed_sk, &[0, 1]], &mut out);
    // Public: the first 16 bytes of the public key.
    crate::ct::declassify(&out);
    out
}

/// The secret matrix `S` (`V × M`, `n2` coefficients) from
/// `SHAKE256(seed_sk ‖ 0x0000)`.
fn expand_sd(p: &Params, seed_sk: &[u8; SEED_SK_LEN]) -> Vec<u8> {
    let mut sd = vec![0u8; p.tau_n2];
    shake256(&[seed_sk, &[0, 0]], &mut sd);
    reject_secret(p, &mut sd, p.n2());
    sd.truncate(p.n2());
    sd
}

/// Equation `eq`'s `P1` (`n1` coefficients, in `buf[..n1]`) and `P2`
/// (`n2`, in `buf2[..n2]`).
fn expand_public(p: &Params, prg: &Prg, eq: usize, p1: &mut [u8], p2: &mut [u8]) {
    prg.fill(2 * eq as u16, p1);
    reject_public(p, p1, p.n1());
    prg.fill(2 * eq as u16 + 1, p2);
    reject_public(p, p2, p.n2());
}

/// Dot product of two plane rows (`≤ 149` terms, `< 2^25`).
#[inline(always)]
fn dot(a: &[u8], b: &[u8]) -> u32 {
    a.iter().zip(b).map(|(&x, &y)| x as u32 * y as u32).sum()
}

/// `KeyGen`: writes `seed_pk ‖ Encode(P3)` into `pk`.
pub(super) fn keygen<const L: usize>(
    p: &Params,
    aes: bool,
    seed_sk: &[u8; SEED_SK_LEN],
    pk: &mut [u8],
) {
    let (vv, mm) = (p.vv(), p.mm());
    let spk = seed_pk(seed_sk);
    pk[..SEED_PK_LEN].copy_from_slice(&spk);
    let mut sd = expand_sd(p, seed_sk);

    // Everything below runs on lanes of the evaluation representation,
    // in planes: plane k of an R × C matrix is the R × C matrix over F_q of
    // the entries' k-th lanes.
    let emi = Emi::for_params(p);
    let ll = emi.ll;
    let mut lanes = [0u8; LL_MAX];
    // S^T: es[k][j][i] = lane k of S[i][j].
    let mut es = vec![0u8; ll * mm * vv];
    for i in 0..vv {
        for j in 0..mm {
            emi.eval::<L>(p, &sd[(i * mm + j) * L..], &mut lanes);
            for k in 0..ll {
                es[(k * mm + j) * vv + i] = lanes[k];
            }
        }
    }
    sd.zeroize();

    let prg = Prg::new(aes, &spk);
    let mut p1 = vec![0u8; p.tau_n1];
    let mut p2 = vec![0u8; p.tau_n2];
    let mut ep1 = vec![0u8; ll * vv * vv];
    let mut ep2 = vec![0u8; ll * mm * vv];
    // S^T·P1 (M × V) and S^T·P2 (M × M).
    let mut c = vec![0u8; ll * mm * vv];
    let mut d = vec![0u8; ll * mm * mm];
    let mut p3 = vec![0u8; p.m * p.p3_eq()];
    let mut elem = [0u8; L];
    for eq in 0..p.m {
        expand_public(p, &prg, eq, &mut p1, &mut p2);
        let mut idx = 0;
        for i in 0..vv {
            for j in i..vv {
                emi.eval::<L>(p, &p1[idx * L..], &mut lanes);
                for k in 0..ll {
                    ep1[(k * vv + i) * vv + j] = lanes[k];
                    ep1[(k * vv + j) * vv + i] = lanes[k];
                }
                idx += 1;
            }
        }
        for i in 0..vv {
            for j in 0..mm {
                emi.eval::<L>(p, &p2[(i * mm + j) * L..], &mut lanes);
                for k in 0..ll {
                    ep2[(k * mm + j) * vv + i] = lanes[k];
                }
            }
        }
        for k in 0..ll {
            let es_k = &es[k * mm * vv..(k + 1) * mm * vv];
            let ep1_k = &ep1[k * vv * vv..(k + 1) * vv * vv];
            let ep2_k = &ep2[k * mm * vv..(k + 1) * mm * vv];
            for (i, s_i) in es_k.chunks_exact(vv).enumerate() {
                for (j, p2_j) in ep2_k.chunks_exact(vv).enumerate() {
                    d[(k * mm + i) * mm + j] = p.red(dot(s_i, p2_j)) as u8;
                }
                for (j, p1_j) in ep1_k.chunks_exact(vv).enumerate() {
                    c[(k * mm + i) * vv + j] = p.red(dot(s_i, p1_j)) as u8;
                }
            }
        }
        // Reduce S^T·P1 mod f before multiplying it by S again.
        for e in 0..mm * vv {
            for k in 0..ll {
                lanes[k] = c[k * mm * vv + e];
            }
            emi.interp::<L>(p, &lanes, &mut elem);
            emi.eval::<L>(p, &elem, &mut lanes);
            for k in 0..ll {
                c[k * mm * vv + e] = lanes[k];
            }
        }
        // P3 = -S^T·P1·S + S^T·P2 + (S^T·P2)^T, upper triangle.
        let out = &mut p3[eq * p.p3_eq()..(eq + 1) * p.p3_eq()];
        let mut idx = 0;
        for i in 0..mm {
            for j in i..mm {
                for k in 0..ll {
                    let ci = &c[(k * mm + i) * vv..(k * mm + i + 1) * vv];
                    let sj = &es[(k * mm + j) * vv..(k * mm + j + 1) * vv];
                    let g = p.red(dot(ci, sj));
                    let dij = d[(k * mm + i) * mm + j] as u32;
                    let dji = d[(k * mm + j) * mm + i] as u32;
                    lanes[k] = p.red(p.q - g + dij + dji) as u8;
                }
                emi.interp::<L>(p, &lanes, &mut out[idx * L..(idx + 1) * L]);
                idx += 1;
            }
        }
    }
    store(p, &p3, &mut pk[SEED_PK_LEN..]);
    // The public key is public: release it to the constant-time harness.
    crate::ct::declassify(pk);
    es.zeroize();
    c.zeroize();
    d.zeroize();
    lanes.zeroize();
    elem.zeroize();
}

/// The `m` coefficients of `t = H(μ ‖ salt)`.
fn hash_target(p: &Params, mu: &[u8; 64], salt: &[u8], t: &mut [u8]) {
    let mut buf = [0u8; 512];
    let buf = &mut buf[..p.tau_m];
    shake256(&[mu, salt], buf);
    reject_public(p, buf, p.m);
    t[..p.m].copy_from_slice(&buf[..p.m]);
}

/// `μ = SHAKE256(seed_pk ‖ msg)[..64]`.
fn digest(seed_pk: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut mu = [0u8; 64];
    shake256(&[seed_pk, msg], &mut mu);
    mu
}

/// All-ones if `x != 0`, opaque to the optimizer.
#[inline(always)]
fn nz(x: u32) -> u32 {
    black_box(0u32.wrapping_sub((x | x.wrapping_neg()) >> 31))
}

/// The signing seeds drawn per attempt: `seed_y`, `seed_r`, `seed_sol`.
pub(super) struct SignSeeds {
    pub(super) y: [u8; SEED_SK_LEN],
    pub(super) r: [u8; SEED_SK_LEN],
    pub(super) sol: [u8; SEED_SK_LEN],
}

impl Drop for SignSeeds {
    fn drop(&mut self) {
        self.y.zeroize();
        self.r.zeroize();
        self.sol.zeroize();
    }
}

/// `Sign`: writes `salt ‖ Encode(s)` into `sig`; `false` when the linear
/// system of this vinegar assignment has rank below `m - Δ` (the reference
/// then reports failure; the caller retries with fresh seeds).
pub(super) fn sign<const L: usize>(
    p: &Params,
    aes: bool,
    seed_sk: &[u8; SEED_SK_LEN],
    seeds: &SignSeeds,
    msg: &[u8],
    sig: &mut [u8],
) -> bool {
    let (vv, mm, m) = (p.vv(), p.mm(), p.m);
    let spk = seed_pk(seed_sk);
    let mut sd = expand_sd(p, seed_sk);
    let mut y = vec![0u8; p.tau_v];
    shake256(&[&seeds.y], &mut y);
    reject_secret(p, &mut y, p.v);
    y.truncate(p.v);

    // The linear system: row eq is coefficient-permuted
    // 2·(P2^T·y - S^T·P1·y), and u[eq] the constant term y^T·P1·y.
    let prg = Prg::new(aes, &spk);
    let mut p1 = vec![0u8; p.tau_n1];
    let mut p2 = vec![0u8; p.tau_n2];
    let mut eqn = vec![0u8; m * m];
    let mut u = [0u8; M_MAX];
    let mut accs = vec![[0u32; ACC]; vv];
    let mut p1y = vec![0u8; vv * L];
    let mut e1 = [0u8; L];
    let mut e2 = [0u8; L];
    for eq in 0..m {
        expand_public(p, &prg, eq, &mut p1, &mut p2);
        // P1·y over the packed upper triangle (each lane gets ≤ V products).
        for a in accs.iter_mut() {
            *a = [0; ACC];
        }
        let mut idx = 0;
        for i in 0..vv {
            for j in i..vv {
                let e = &p1[idx * L..(idx + 1) * L];
                mul_acc::<L>(&mut accs[i], e, &y[j * L..]);
                if j != i {
                    mul_acc::<L>(&mut accs[j], e, &y[i * L..]);
                }
                idx += 1;
            }
        }
        for (i, a) in accs.iter_mut().enumerate() {
            finish::<L>(p, a, &mut p1y[i * L..(i + 1) * L]);
        }
        let mut acc = [0u32; ACC];
        for i in 0..vv {
            mul_acc::<L>(&mut acc, &y[i * L..], &p1y[i * L..]);
        }
        finish::<L>(p, &mut acc, &mut e1);
        acc.zeroize();
        u[eq] = e1[p.perm0()];
        for j in 0..mm {
            let mut a2 = [0u32; ACC];
            let mut a1 = [0u32; ACC];
            for k in 0..vv {
                mul_acc::<L>(&mut a2, &p2[(k * mm + j) * L..], &y[k * L..]);
                mul_acc::<L>(&mut a1, &sd[(k * mm + j) * L..], &p1y[k * L..]);
            }
            finish::<L>(p, &mut a2, &mut e2);
            finish::<L>(p, &mut a1, &mut e1);
            a2.zeroize();
            a1.zeroize();
            let row = &mut eqn[eq * m + j * L..eq * m + (j + 1) * L];
            for l in 0..L {
                row[p.perm(l)] = p.red(2 * (e2[l] as u32 + p.q - e1[l] as u32)) as u8;
            }
        }
    }
    for a in accs.iter_mut() {
        a.zeroize();
    }
    p1y.zeroize();
    e1.zeroize();
    e2.zeroize();

    let ech = Echelon::new(p, &eqn);
    eqn.zeroize();
    let ok = ech.rank + p.delta >= m;
    let mut oil = [0u8; M_MAX];
    if ok {
        let mu = digest(&spk, msg);
        let mut free = vec![0u8; p.tau_m];
        shake256(&[&seeds.sol], &mut free);
        reject_secret(p, &mut free, m);
        let mut salts = {
            let mut h = Shake256::new();
            h.update(&seeds.r);
            h.finalize_xof()
        };
        let salt_len = p.salt_len();
        let mut salt = [0u8; SALT_MAX];
        let mut t = [0u8; M_MAX];
        let mut b = [0u8; M_MAX];
        loop {
            salts.read(&mut salt[..salt_len]);
            // Public: the salt is published in the signature.
            crate::ct::declassify(&salt[..salt_len]);
            hash_target(p, &mu, &salt[..salt_len], &mut t);
            for i in 0..m {
                b[i] = p.red(t[i] as u32 + p.q - u[i] as u32) as u8;
            }
            if ech.consistent(p, &b[..m]) {
                break;
            }
        }
        ech.solve(p, &b[..m], &free[..m], &mut oil[..m]);
        b.zeroize();
        free.zeroize();

        // s = (y - S·o, o), then the sign convention: the first nonzero
        // coefficient must be at most (q - 1) / 2.
        let mut s = vec![0u8; p.n()];
        for i in 0..vv {
            let mut acc = [0u32; ACC];
            for j in 0..mm {
                mul_acc::<L>(&mut acc, &sd[(i * mm + j) * L..], &oil[j * L..]);
            }
            finish::<L>(p, &mut acc, &mut e1);
            acc.zeroize();
            for l in 0..L {
                s[i * L + l] = p.red(y[i * L + l] as u32 + p.q - e1[l] as u32) as u8;
            }
        }
        s[p.v..].copy_from_slice(&oil[..m]);
        let mut first = 0u32;
        let mut seen = 0u32;
        for &c in &s {
            let nzm = nz(c as u32);
            first |= c as u32 & nzm & !seen;
            seen |= nzm;
        }
        let neg = black_box(0u32.wrapping_sub(((p.q - 1) / 2).wrapping_sub(first) >> 31)) as u8;
        for c in s.iter_mut() {
            let m = neg & nz(*c as u32) as u8;
            *c = ((p.q as u8 - *c) & m) | (*c & !m);
        }
        sig[..salt_len].copy_from_slice(&salt[..salt_len]);
        store(p, &s, &mut sig[salt_len..]);
        // The signature is the public output.
        crate::ct::declassify(sig);
        s.zeroize();
        e1.zeroize();
    }
    oil.zeroize();
    u.zeroize();
    y.zeroize();
    sd.zeroize();
    ok
}

/// `Σ a[i]·b[i] mod q` for public vectors of any length.
fn dot_mod(p: &Params, a: &[u8], b: &[u8]) -> u32 {
    // 1024·126^2 < 2^24 per chunk.
    a.chunks(1024)
        .zip(b.chunks(1024))
        .map(|(x, y)| p.red(dot(x, y)))
        .sum::<u32>()
        % p.q
}

/// Coefficient-permuted products `v_i·w_j` for `i ≤ j` (doubled off the
/// diagonal) when `sym`, else for all `(i, j)`: the vector whose dot product
/// with a packed coefficient matrix is coefficient `fe - 1` of the form.
fn features<const L: usize>(p: &Params, v: &[u8], w: &[u8], sym: bool, out: &mut Vec<u8>) {
    let (nv, nw) = (v.len() / L, w.len() / L);
    let mut prod = [0u8; L];
    for i in 0..nv {
        for j in if sym { i } else { 0 }..nw {
            mul::<L>(p, &v[i * L..], &w[j * L..], &mut prod);
            let scale = if sym && i != j { 2 } else { 1 };
            let base = out.len();
            out.resize(base + L, 0);
            for t in 0..L {
                out[base + p.perm(t)] = p.red(scale * prod[t] as u32) as u8;
            }
        }
    }
}

/// `Verify` on a signature of the exact length.
pub(super) fn verify<const L: usize>(
    p: &Params,
    aes: bool,
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    let salt_len = p.salt_len();
    let mut s = vec![0u8; p.n()];
    if !load_checked(p, &sig[salt_len..], &mut s) {
        return false;
    }
    // Canonical sign: the first nonzero coefficient is at most (q - 1) / 2.
    if s.iter()
        .find(|&&c| c != 0)
        .is_some_and(|&c| c as u32 > (p.q - 1) / 2)
    {
        return false;
    }
    let mut p3 = vec![0u8; p.m * p.p3_eq()];
    if !load_checked(p, &pk[SEED_PK_LEN..], &mut p3) {
        return false;
    }
    let spk: [u8; SEED_PK_LEN] = pk[..SEED_PK_LEN].try_into().unwrap();
    let mu = digest(&spk, msg);
    let mut t = [0u8; M_MAX];
    hash_target(p, &mu, &sig[..salt_len], &mut t);

    let (vin, oil) = s.split_at(p.v);
    let mut s11 = Vec::with_capacity(p.n1());
    features::<L>(p, vin, vin, true, &mut s11);
    let mut s12 = Vec::with_capacity(p.n2());
    features::<L>(p, vin, oil, false, &mut s12);
    let mut s22 = Vec::with_capacity(p.p3_eq());
    features::<L>(p, oil, oil, true, &mut s22);

    let prg = Prg::new(aes, &spk);
    let mut p1 = vec![0u8; p.tau_n1];
    let mut p2 = vec![0u8; p.tau_n2];
    let mut ok = true;
    for eq in 0..p.m {
        expand_public(p, &prg, eq, &mut p1, &mut p2);
        let sum = dot_mod(p, &p1[..p.n1()], &s11)
            + 2 * dot_mod(p, &p2[..p.n2()], &s12)
            + dot_mod(p, &p3[eq * p.p3_eq()..(eq + 1) * p.p3_eq()], &s22);
        ok &= sum % p.q == t[eq] as u32;
    }
    ok
}
