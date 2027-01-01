//! The batched line commitment (spec §2.5.3): `BLC.Commit`, `BLC.Open` and
//! `BLC.Eval` for both variants, with the seed commitment and expansion
//! routines of §2.5.5.
//!
//! The τ "lines" `P_x(X) = x·X + x0`, `P_u(X) = u1·X + u0` are folded with
//! the Gray-code trick of §4.1: the evaluation point of leaf `i` is
//! `ω_i = K(i ⊕ (i ≫ 1))`, so `Σ_i ω_i · v_i = Σ_b e_b · (⊕_{i : bit b of
//! ω_i} v_i)` needs only XOR accumulators plus `log2 N` products by the
//! basis elements `e_b`. Which accumulators a leaf feeds depends on its
//! public index only.

use alloc::vec;
use alloc::vec::Vec;

use super::field::{get_base, get_ext, kmul, lift, mul_basis};
use super::ggm;
use super::params::{MAX_LDA, Params};
use super::piop::Lines;
use super::sym::{
    Enc, SEL_BLC_LEFT, SEL_BLC_RIGHT, SEL_SEED_EXPAND, Xof, index_id, tweaked_enc, xor_lin_ortho,
};

/// XOF domain separator of `com1`.
const DOM_COM1: u8 = 0x07;

/// Leaves processed per batch.
const BATCH: usize = 128;

/// Gray code of `i`: the repr of `ω_i`.
#[inline]
pub(crate) fn omega(i: usize) -> u16 {
    (i ^ (i >> 1)) as u16
}

/// Bytes of one expanded leaf `(x̄_i, ū_i)`.
#[inline]
fn bar_len(p: &Params) -> usize {
    p.x_bytes() + p.u_bytes()
}

/// The per-execution keys of `SeedCommit` and `SeedExpand`.
struct LeafKeys {
    left: Enc,
    right: Enc,
    expand: Vec<Enc>,
}

impl LeafKeys {
    fn new(p: &Params, salt: &[u8], e: usize) -> Self {
        let nblocks = bar_len(p).div_ceil(p.lda);
        LeafKeys {
            left: tweaked_enc(p, salt, SEL_BLC_LEFT, e as u32),
            right: tweaked_enc(p, salt, SEL_BLC_RIGHT, e as u32),
            expand: (0..nblocks)
                .map(|i| tweaked_enc(p, salt, SEL_SEED_EXPAND, index_id(e, i)))
                .collect(),
        }
    }
}

/// `SeedCommit` of a batch: `ls_com[i] = (Enc_L(s) ⊕ ψ(s)) ‖ (Enc_R(s) ⊕ ψ(s))`.
fn seed_commit(p: &Params, keys: &LeafKeys, seeds: &[u8], out: &mut [u8], tmp: &mut [u8]) {
    let lda = p.lda;
    let cnt = seeds.len() / lda;
    for (half, enc) in [&keys.left, &keys.right].into_iter().enumerate() {
        let t = &mut tmp[..cnt * lda];
        t.copy_from_slice(seeds);
        enc.encrypt(t);
        for i in 0..cnt {
            let s = &seeds[i * lda..(i + 1) * lda];
            let o = &mut out[i * 2 * lda + half * lda..i * 2 * lda + (half + 1) * lda];
            o.copy_from_slice(&t[i * lda..(i + 1) * lda]);
            xor_lin_ortho(s, o);
        }
    }
}

/// `SeedExpand` of a batch into `out` (`cnt × nblocks·λ` bytes, of which
/// the first `bar_len` of each leaf are used).
fn seed_expand(p: &Params, keys: &LeafKeys, seeds: &[u8], out: &mut [u8], tmp: &mut [u8]) {
    let lda = p.lda;
    let cnt = seeds.len() / lda;
    let nb = keys.expand.len();
    let stride = nb * lda;
    let mut mask = [0u8; BATCH * MAX_LDA];
    if p.ot {
        // Block i = Enc_i(s) ⊕ ψ(s).
        mask[..cnt * lda].fill(0);
        for i in 0..cnt {
            xor_lin_ortho(
                &seeds[i * lda..(i + 1) * lda],
                &mut mask[i * lda..(i + 1) * lda],
            );
        }
    }
    for (bi, enc) in keys.expand.iter().enumerate() {
        let t = &mut tmp[..cnt * lda];
        t.copy_from_slice(seeds);
        enc.encrypt(t);
        if !p.ot && bi == 0 {
            // Block 0 is the seed itself; Enc_0(s) masks the others.
            mask[..cnt * lda].copy_from_slice(t);
            for i in 0..cnt {
                out[i * stride..i * stride + lda].copy_from_slice(&seeds[i * lda..(i + 1) * lda]);
            }
            continue;
        }
        for i in 0..cnt {
            let o = &mut out[i * stride + bi * lda..i * stride + (bi + 1) * lda];
            for k in 0..lda {
                o[k] = t[i * lda + k] ^ mask[i * lda + k];
            }
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut mask[..]);
}

/// Accumulators of one execution: the plain sum and, for every bit `b`
/// of the Gray code, the sum over the leaves whose `ω_i` has bit `b` set.
struct Acc {
    len: usize,
    /// `(1 + log2 N) × bar_len`: `[total, gray_0, gray_1, …]`.
    data: Vec<u8>,
}

impl Acc {
    fn total(&self) -> &[u8] {
        &self.data[..self.len]
    }
    fn gray(&self, b: usize) -> &[u8] {
        &self.data[(1 + b) * self.len..(2 + b) * self.len]
    }
}

impl Drop for Acc {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.data);
    }
}

/// Commits and expands execution `e`'s `N` leaf seeds (`N × λ` bytes):
/// absorbs `com1`'s `ls_com` part into `h` (substituting `hidden_com` for
/// the commitment of leaf `hidden`, whose seed is unknown) and returns the
/// accumulators over all leaves but `hidden`.
fn process_leaves(
    p: &Params,
    keys: &LeafKeys,
    leaves: &[u8],
    hidden: Option<(usize, &[u8])>,
    h: &mut Xof,
) -> Acc {
    let lda = p.lda;
    let len = bar_len(p);
    let stride = keys.expand.len() * lda;
    let mut acc = Acc {
        len,
        data: vec![0u8; (1 + p.log2_nn) * len],
    };
    let mut coms = vec![0u8; BATCH * 2 * lda];
    let mut bars = vec![0u8; BATCH * stride];
    let mut tmp = vec![0u8; BATCH * lda];
    for (c, chunk) in leaves.chunks(BATCH * lda).enumerate() {
        let cnt = chunk.len() / lda;
        let base = c * BATCH;
        seed_commit(p, keys, chunk, &mut coms, &mut tmp);
        seed_expand(p, keys, chunk, &mut bars, &mut tmp);
        for i in 0..cnt {
            let idx = base + i;
            if let Some((hi, hcom)) = hidden
                && hi == idx
            {
                h.update(&hcom[..2 * lda]);
                continue;
            }
            h.update(&coms[i * 2 * lda..(i + 1) * 2 * lda]);
            let bar = &bars[i * stride..i * stride + len];
            for (a, b) in acc.data[..len].iter_mut().zip(bar) {
                *a ^= b;
            }
            let g = omega(idx) as usize;
            for b in 0..p.log2_nn {
                if (g >> b) & 1 == 1 {
                    let dst = &mut acc.data[(1 + b) * len..(2 + b) * len];
                    for (a, v) in dst.iter_mut().zip(bar) {
                        *a ^= v;
                    }
                }
            }
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut bars);
    crate::zeroize::Zeroize::zeroize(&mut tmp);
    acc
}

/// `Σ_b e_b · lift(acc_b.x[j])` and `Σ_b e_b · acc_b.u[k]`: the
/// ω-weighted sums, into `x_out` (n) and `u_out` (η).
fn weighted(p: &Params, acc: &Acc, x_out: &mut [u16], u_out: &mut [u16]) {
    let xb = p.x_bytes();
    for (j, xo) in x_out.iter_mut().enumerate().take(p.n) {
        let mut s = 0u16;
        for b in 0..p.log2_nn {
            s ^= mul_basis(
                p.kbits,
                b,
                lift(p.base_bits, get_base(p.base_bits, acc.gray(b), j)),
            );
        }
        *xo = s;
    }
    for (k, uo) in u_out.iter_mut().enumerate().take(p.eta()) {
        let mut s = 0u16;
        for b in 0..p.log2_nn {
            s ^= mul_basis(p.kbits, b, get_ext(p.kbits, &acc.gray(b)[xb..], k));
        }
        *uo = s;
    }
}

/// The opened `Δx` bytes of execution `e` as hashed into `com1`: without
/// the (zero) first λ bytes for `-ct`.
#[inline]
fn hashed_delta<'a>(p: &Params, delta: &'a [u8]) -> &'a [u8] {
    if p.ot { delta } else { &delta[p.lda..] }
}

/// A BLC commitment with its opening key.
pub(crate) struct Committed {
    /// `com1[e]`, `τ × 2λ` bytes.
    pub(crate) com1: Vec<u8>,
    /// `x0`, `u0`, `u1`.
    pub(crate) lines: Lines,
    /// `Δx[e]`, `τ × x_bytes`.
    delta_x: Vec<u8>,
    /// The GGM tree(s).
    tree: Vec<u8>,
}

impl Drop for Committed {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.tree);
        crate::zeroize::Zeroize::zeroize(&mut self.delta_x);
    }
}

/// Leaf seeds of execution `e` gathered from the one-tree (`lseed[τ·i + e]`).
fn ot_gather(p: &Params, tree: &[u8], e: usize, out: &mut [u8]) {
    let lda = p.lda;
    for (i, o) in out.chunks_exact_mut(lda).enumerate() {
        let node = ggm::ot_leaf_node(p, p.tau * i + e);
        o.copy_from_slice(&tree[node * lda..(node + 1) * lda]);
    }
}

/// `BLC.Commit(mseed, salt, x)` for the serialized witness `x`.
pub(crate) fn commit(p: &Params, salt: &[u8], mseed: &[u8], x: &[u8]) -> Committed {
    let (lda, nn, tau, n, eta) = (p.lda, p.nn(), p.tau, p.n, p.eta());
    let xb = p.x_bytes();
    let tree = if p.ot {
        let mut t = vec![0u8; 2 * tau * nn * lda];
        ggm::ot_expand(p, salt, mseed, &mut t);
        t
    } else {
        let mut t = vec![0u8; tau * 2 * nn * lda];
        for (e, te) in t.chunks_exact_mut(2 * nn * lda).enumerate() {
            ggm::ct_expand(p, salt, mseed, e, &x[..lda], te);
        }
        t
    };
    let mut com1 = vec![0u8; tau * 2 * lda];
    let mut lines = Lines {
        x: vec![0u16; tau * n],
        u0: vec![0u16; tau * eta],
        u1: vec![0u16; tau * eta],
    };
    let mut delta_x = vec![0u8; tau * xb];
    let mut gathered = if p.ot {
        vec![0u8; nn * lda]
    } else {
        Vec::new()
    };
    for e in 0..tau {
        let keys = LeafKeys::new(p, salt, e);
        let leaves: &[u8] = if p.ot {
            ot_gather(p, &tree, e, &mut gathered);
            &gathered
        } else {
            &tree[e * 2 * nn * lda + nn * lda..(e + 1) * 2 * nn * lda]
        };
        let mut h = Xof::new(p, DOM_COM1);
        h.update(&[e as u8]);
        h.update(&salt[..lda]);
        let acc = process_leaves(p, &keys, leaves, None, &mut h);
        let d = &mut delta_x[e * xb..(e + 1) * xb];
        for (dk, (xk, sk)) in d.iter_mut().zip(x.iter().zip(acc.total())) {
            *dk = xk ^ sk;
        }
        debug_assert!(p.ot || d[..lda].iter().all(|&b| b == 0));
        h.update(hashed_delta(p, d));
        h.finish_into(&mut com1[e * 2 * lda..(e + 1) * 2 * lda]);
        weighted(
            p,
            &acc,
            &mut lines.x[e * n..(e + 1) * n],
            &mut lines.u0[e * eta..(e + 1) * eta],
        );
        for k in 0..eta {
            lines.u1[e * eta + k] = get_ext(p.kbits, &acc.total()[xb..], k);
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut gathered);
    Committed {
        com1,
        lines,
        delta_x,
        tree,
    }
}

/// The hidden leaves of the one-tree for challenge `i_star`.
pub(crate) fn ot_hidden(p: &Params, i_star: &[u16]) -> Vec<usize> {
    (0..p.tau).map(|e| i_star[e] as usize * p.tau + e).collect()
}

/// `BLC.IsValidChallenge`.
pub(crate) fn is_valid_challenge(p: &Params, i_star: &[u16]) -> bool {
    !p.ot || ggm::ot_valid(p, &ot_hidden(p, i_star))
}

/// `SeedCommit` of the single leaf `seed` of execution `e`.
fn commit_one(p: &Params, salt: &[u8], e: usize, seed: &[u8], out: &mut [u8]) {
    let keys = LeafKeys::new(p, salt, e);
    let mut tmp = [0u8; MAX_LDA];
    seed_commit(p, &keys, &seed[..p.lda], out, &mut tmp);
    // `tmp` and the published commitment together give the hidden seed.
    crate::zeroize::Zeroize::zeroize(&mut tmp);
}

/// `BLC.Open(key, i*, α1)`: writes the opening (`opening_size` bytes).
/// `alpha` holds `α0[e] ‖ α1[e]` per execution. Returns `false` if the
/// (one-tree) challenge is invalid.
pub(crate) fn open(
    p: &Params,
    salt: &[u8],
    c: &Committed,
    i_star: &[u16],
    alpha: &[u8],
    out: &mut [u8],
) -> bool {
    let (lda, nn, tau, xb, ub) = (p.lda, p.nn(), p.tau, p.x_bytes(), p.u_bytes());
    if p.ot {
        let hidden = ot_hidden(p, i_star);
        let (path, rest) = out.split_at_mut(p.topen * lda);
        if !ggm::ot_open(p, &c.tree, &hidden, path) {
            return false;
        }
        let (coms, rest) = rest.split_at_mut(tau * 2 * lda);
        let (deltas, alphas) = rest.split_at_mut(tau * xb);
        for e in 0..tau {
            let node = ggm::ot_leaf_node(p, hidden[e]);
            commit_one(
                p,
                salt,
                e,
                &c.tree[node * lda..(node + 1) * lda],
                &mut coms[e * 2 * lda..(e + 1) * 2 * lda],
            );
            alphas[e * ub..(e + 1) * ub].copy_from_slice(&alpha[e * 2 * ub + ub..(e + 1) * 2 * ub]);
        }
        deltas.copy_from_slice(&c.delta_x);
    } else {
        let rep = p.ct_rep_open_size();
        for (e, o) in out.chunks_exact_mut(rep).enumerate().take(tau) {
            let tree = &c.tree[e * 2 * nn * lda..(e + 1) * 2 * nn * lda];
            let hid = i_star[e] as usize;
            let (path, rest) = o.split_at_mut(p.log2_nn * lda);
            ggm::ct_open(p, tree, hid, path);
            let (com, rest) = rest.split_at_mut(2 * lda);
            let leaf = nn + hid;
            commit_one(p, salt, e, &tree[leaf * lda..(leaf + 1) * lda], com);
            let (delta, a1) = rest.split_at_mut(xb - lda);
            delta.copy_from_slice(&c.delta_x[e * xb + lda..(e + 1) * xb]);
            a1.copy_from_slice(&alpha[e * 2 * ub + ub..(e + 1) * 2 * ub]);
        }
    }
    true
}

/// The result of `BLC.Eval`.
pub(crate) struct Evaluated<'a> {
    pub(crate) com1: Vec<u8>,
    /// `x_eval`, `u_eval` (and an empty `u1`).
    pub(crate) lines: Lines,
    /// `α1[e]` slices of the opening.
    pub(crate) alpha1: Vec<&'a [u8]>,
    /// `r[e] = ω_{i*[e]}`.
    pub(crate) r: Vec<u16>,
}

/// `BLC.Eval(salt, opening, i*)`. `None` for an invalid (one-tree)
/// challenge.
pub(crate) fn eval<'a>(
    p: &Params,
    salt: &[u8],
    opening: &'a [u8],
    i_star: &[u16],
) -> Option<Evaluated<'a>> {
    let (lda, nn, tau, n, eta, xb, ub) =
        (p.lda, p.nn(), p.tau, p.n, p.eta(), p.x_bytes(), p.u_bytes());
    let mut com1 = vec![0u8; tau * 2 * lda];
    let mut lines = Lines {
        x: vec![0u16; tau * n],
        u0: vec![0u16; tau * eta],
        u1: Vec::new(),
    };
    let mut alpha1 = Vec::with_capacity(tau);
    let r: Vec<u16> = i_star.iter().map(|&i| omega(i as usize)).collect();

    // Per execution: (leaves, hidden index, hidden commitment, Δx).
    let mut leaves = vec![0u8; nn * lda];
    let mut tree;
    let mut delta = vec![0u8; xb];
    let ot_parts = if p.ot {
        let hidden = ot_hidden(p, i_star);
        let (path, rest) = opening.split_at(p.topen * lda);
        tree = vec![0u8; 2 * tau * nn * lda];
        if !ggm::ot_partial(p, salt, path, &hidden, &mut tree) {
            return None;
        }
        let (coms, rest) = rest.split_at(tau * 2 * lda);
        let (deltas, alphas) = rest.split_at(tau * xb);
        Some((coms, deltas, alphas))
    } else {
        tree = vec![0u8; 2 * nn * lda];
        None
    };
    for e in 0..tau {
        let hid = i_star[e] as usize;
        let hcom: &[u8];
        if let Some((coms, deltas, alphas)) = ot_parts {
            ot_gather(p, &tree, e, &mut leaves);
            hcom = &coms[e * 2 * lda..(e + 1) * 2 * lda];
            delta.copy_from_slice(&deltas[e * xb..(e + 1) * xb]);
            alpha1.push(&alphas[e * ub..(e + 1) * ub]);
        } else {
            let rep = p.ct_rep_open_size();
            let o = &opening[e * rep..(e + 1) * rep];
            let (path, rest) = o.split_at(p.log2_nn * lda);
            ggm::ct_partial(p, salt, path, e, hid, &mut tree);
            leaves.copy_from_slice(&tree[nn * lda..2 * nn * lda]);
            let (com, rest) = rest.split_at(2 * lda);
            hcom = com;
            let (d, a1) = rest.split_at(xb - lda);
            delta[..lda].fill(0);
            delta[lda..].copy_from_slice(d);
            alpha1.push(a1);
        }
        let keys = LeafKeys::new(p, salt, e);
        let mut h = Xof::new(p, DOM_COM1);
        h.update(&[e as u8]);
        h.update(&salt[..lda]);
        let acc = process_leaves(p, &keys, &leaves, Some((hid, hcom)), &mut h);
        h.update(hashed_delta(p, &delta));
        h.finish_into(&mut com1[e * 2 * lda..(e + 1) * 2 * lda]);

        // x_eval = r · lift(Δx + Σ x̄) + Σ ω_i x̄_i ; u_eval = r · Σ ū + Σ ω_i ū_i.
        let xo = &mut lines.x[e * n..(e + 1) * n];
        let uo = &mut lines.u0[e * eta..(e + 1) * eta];
        weighted(p, &acc, xo, uo);
        let tot = acc.total();
        for (j, xj) in xo.iter_mut().enumerate() {
            let v = get_base(p.base_bits, &delta, j) ^ get_base(p.base_bits, tot, j);
            *xj ^= kmul(p.kbits, r[e], lift(p.base_bits, v));
        }
        for (k, uk) in uo.iter_mut().enumerate() {
            *uk ^= kmul(p.kbits, r[e], get_ext(p.kbits, &tot[xb..], k));
        }
    }
    Some(Evaluated {
        com1,
        lines,
        alpha1,
        r,
    })
}
