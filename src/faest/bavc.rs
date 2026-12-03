//! Batch all-but-one vector commitments (spec §5.1–5.3): the GGM forest,
//! the leaf commitments, and `Open` / `Reconstruct`.

use alloc::vec;
use alloc::vec::Vec;

use super::bits::{get_bit, set_bit};
use super::field::{Clmul, leaf_hash};
use super::params::{IV_SIZE, MAX_LAMBDA_BYTES, MAX_TAU, Params};
use super::prims::{DS_H0, DS_H1, Xof, prg};
use crate::zeroize::Zeroize;

/// The signer's side of a BAVC commitment.
pub(crate) struct Bavc {
    /// `h_com`, `2λ/8` bytes.
    pub(crate) h: [u8; 2 * MAX_LAMBDA_BYTES],
    /// All `2L − 1` GGM nodes (secret).
    nodes: Vec<u8>,
    /// The `L` leaf commitments `com_{i,j}`, tree-major.
    com: Vec<u8>,
    /// The `L` leaf seeds `sd_{i,j}`, tree-major (secret).
    pub(crate) sd: Vec<u8>,
}

impl Drop for Bavc {
    fn drop(&mut self) {
        self.nodes.zeroize();
        self.sd.zeroize();
    }
}

/// `PosInTree(i, j)`: the node index of leaf `j` of tree `i` (the forest's
/// leaves are interleaved across trees).
#[inline]
fn pos_in_tree(p: &Params, i: usize, j: usize) -> usize {
    let tmp = 1usize << (p.k() - 1);
    if j < tmp {
        p.l() - 1 + p.tau * j + i
    } else {
        p.l() - 1 + p.tau * tmp + p.tau1() * (j & (tmp - 1)) + i
    }
}

/// The universal-hash key of the FAEST leaf commitments, `H0(iv)`.
fn uhash_key(p: &Params, iv: &[u8; IV_SIZE]) -> [u8; 3 * MAX_LAMBDA_BYTES] {
    let mut x = Xof::new(p.lambda);
    x.update(iv);
    let mut u = [0u8; 3 * MAX_LAMBDA_BYTES];
    x.finish_into(DS_H0, &mut u[..3 * p.lambda_bytes()]);
    u
}

/// `LeafCommit(key, iv, tweak)` → `(sd, com)`.
///
/// * FAEST: `x = PRG(key, iv, tweak)` of `4λ` bits, `sd = x₀`,
///   `com = LeafHash(uhash, x)`.
/// * FAEST-EM: `sd = key`, `com = PRG(key, iv, tweak)` of `2λ` bits.
#[allow(clippy::too_many_arguments)]
fn leaf_commit(
    p: &Params,
    sd: &mut [u8],
    com: &mut [u8],
    key: &[u8],
    iv: &[u8; IV_SIZE],
    tweak: u32,
    uhash: &[u8],
    cl: Clmul,
) {
    let lb = p.lambda_bytes();
    if p.em {
        sd[..lb].copy_from_slice(&key[..lb]);
        prg(p.lambda, key, iv, tweak, &mut com[..2 * lb]);
    } else {
        let mut buf = [0u8; 4 * MAX_LAMBDA_BYTES];
        prg(p.lambda, key, iv, tweak, &mut buf[..4 * lb]);
        leaf_hash(p.lambda, uhash, &buf, &mut com[..3 * lb], cl);
        sd[..lb].copy_from_slice(&buf[..lb]);
        buf.zeroize();
    }
}

/// Expands every interior node `α < L − 1` whose bit in `skip` is clear (all
/// of them when `skip` is `None`) into its two children `2α + 1`, `2α + 2`.
fn expand_nodes(p: &Params, nodes: &mut [u8], iv: &[u8; IV_SIZE], skip: Option<&[u8]>) {
    let lb = p.lambda_bytes();
    let mut parent = [0u8; MAX_LAMBDA_BYTES];
    for alpha in 0..p.l() - 1 {
        if let Some(s) = skip
            && get_bit(s, alpha) == 1
        {
            continue;
        }
        parent[..lb].copy_from_slice(&nodes[alpha * lb..(alpha + 1) * lb]);
        // The two children are adjacent: one 2λ-bit PRG call fills both.
        let child = (2 * alpha + 1) * lb;
        prg(
            p.lambda,
            &parent,
            iv,
            alpha as u32,
            &mut nodes[child..child + 2 * lb],
        );
    }
    parent.zeroize();
}

/// `BAVC.Commit(r, iv)`.
pub(crate) fn commit(p: &Params, root: &[u8], iv: &[u8; IV_SIZE], cl: Clmul) -> Bavc {
    let lb = p.lambda_bytes();
    let l = p.l();
    let com_size = p.com_size();
    let mut nodes = vec![0u8; (2 * l - 1) * lb];
    nodes[..lb].copy_from_slice(&root[..lb]);
    expand_nodes(p, &mut nodes, iv, None);

    let uhash = if p.em {
        [0u8; 3 * MAX_LAMBDA_BYTES]
    } else {
        uhash_key(p, iv)
    };
    let mut com = vec![0u8; l * com_size];
    let mut sd = vec![0u8; l * lb];
    let mut h_all = Xof::new(p.lambda);
    let mut offset = 0;
    for i in 0..p.tau {
        let mut h_i = Xof::new(p.lambda);
        for j in 0..p.leaves(i) {
            let alpha = pos_in_tree(p, i, j);
            let c = &mut com[offset * com_size..(offset + 1) * com_size];
            leaf_commit(
                p,
                &mut sd[offset * lb..(offset + 1) * lb],
                c,
                &nodes[alpha * lb..(alpha + 1) * lb],
                iv,
                (i + l - 1) as u32,
                &uhash,
                cl,
            );
            h_i.update(c);
            offset += 1;
        }
        let mut hi = [0u8; 2 * MAX_LAMBDA_BYTES];
        h_i.finish_into(DS_H1, &mut hi[..2 * lb]);
        h_all.update(&hi[..2 * lb]);
    }
    let mut h = [0u8; 2 * MAX_LAMBDA_BYTES];
    h_all.finish_into(DS_H1, &mut h[..2 * lb]);
    Bavc { h, nodes, com, sd }
}

/// Marks the hidden leaves `i_delta` and their ancestors in the
/// `(2L − 1)`-bit vector `s` (spec `BAVC.Open` lines 5–15); returns the
/// number of marked nodes.
fn mark_paths(p: &Params, s: &mut [u8], i_delta: &[u16]) -> usize {
    let mut nh = 0;
    for i in 0..p.tau {
        let mut alpha = pos_in_tree(p, i, i_delta[i] as usize);
        set_bit(s, alpha, 1);
        nh += 1;
        while alpha > 0 && get_bit(s, (alpha - 1) / 2) == 0 {
            alpha = (alpha - 1) / 2;
            set_bit(s, alpha, 1);
            nh += 1;
        }
    }
    nh
}

/// `BAVC.Open(decom, Δ)`: writes `decom_i` (the hidden leaves' commitments,
/// then the co-path seeds, zero-padded to `T_open` seeds) into `out`.
/// Returns `false` if the co-path needs more than `T_open` seeds (the signer
/// then retries with the next grinding counter).
pub(crate) fn open(p: &Params, vc: &Bavc, i_delta: &[u16], out: &mut [u8]) -> bool {
    let lb = p.lambda_bytes();
    let l = p.l();
    let com_size = p.com_size();
    let mut s = vec![0u8; (2 * l - 1).div_ceil(8)];
    let nh = mark_paths(p, &mut s, i_delta);
    if nh + 1 > p.t_open + 2 * p.tau {
        return false;
    }
    let mut pos = 0;
    let mut com_off = 0;
    for i in 0..p.tau {
        let src = (com_off + i_delta[i] as usize) * com_size;
        out[pos..pos + com_size].copy_from_slice(&vc.com[src..src + com_size]);
        pos += com_size;
        com_off += p.leaves(i);
    }
    for i in (0..l - 1).rev() {
        let a = get_bit(&s, 2 * i + 1);
        let b = get_bit(&s, 2 * i + 2);
        set_bit(&mut s, i, a | b);
        if a ^ b == 1 {
            let alpha = 2 * i + 1 + a as usize;
            out[pos..pos + lb].copy_from_slice(&vc.nodes[alpha * lb..(alpha + 1) * lb]);
            pos += lb;
        }
    }
    let end = com_size * p.tau + p.t_open * lb;
    out[pos..end].fill(0);
    true
}

/// The verifier's reconstruction: `h_com` and the `L − τ` revealed leaf
/// seeds (tree-major, skipping each tree's hidden leaf).
pub(crate) struct BavcRec {
    pub(crate) h: [u8; 2 * MAX_LAMBDA_BYTES],
    pub(crate) s: Vec<u8>,
}

impl Drop for BavcRec {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

/// `BAVC.Reconstruct(decom_i, Δ)`; `None` if the decommitment is malformed
/// (too few seeds, or non-zero padding).
pub(crate) fn reconstruct(
    p: &Params,
    decom: &[u8],
    i_delta: &[u16; MAX_TAU],
    iv: &[u8; IV_SIZE],
    cl: Clmul,
) -> Option<BavcRec> {
    let lb = p.lambda_bytes();
    let l = p.l();
    let com_size = p.com_size();
    let mut s = vec![0u8; (2 * l - 1).div_ceil(8)];
    let mut keys = vec![0u8; (2 * l - 1) * lb];

    // Leaves hidden by the challenge.
    for i in 0..p.tau {
        set_bit(&mut s, pos_in_tree(p, i, i_delta[i] as usize), 1);
    }
    let nodes_start = com_size * p.tau;
    let end = nodes_start + p.t_open * lb;
    let mut pos = nodes_start;
    for i in (0..l - 1).rev() {
        let a = get_bit(&s, 2 * i + 1);
        let b = get_bit(&s, 2 * i + 2);
        set_bit(&mut s, i, a | b);
        if a ^ b == 1 {
            if pos == end {
                return None;
            }
            let alpha = 2 * i + 1 + a as usize;
            keys[alpha * lb..(alpha + 1) * lb].copy_from_slice(&decom[pos..pos + lb]);
            pos += lb;
        }
    }
    if decom[pos..end].iter().any(|&b| b != 0) {
        return None;
    }
    expand_nodes(p, &mut keys, iv, Some(&s));

    let uhash = if p.em {
        [0u8; 3 * MAX_LAMBDA_BYTES]
    } else {
        uhash_key(p, iv)
    };
    let mut seeds = vec![0u8; (l - p.tau) * lb];
    let mut h_all = Xof::new(p.lambda);
    let mut offset = 0;
    let mut com = [0u8; 3 * MAX_LAMBDA_BYTES];
    for i in 0..p.tau {
        let mut h_i = Xof::new(p.lambda);
        for j in 0..p.leaves(i) {
            let alpha = pos_in_tree(p, i, j);
            if get_bit(&s, alpha) == 1 {
                h_i.update(&decom[i * com_size..(i + 1) * com_size]);
            } else {
                leaf_commit(
                    p,
                    &mut seeds[offset * lb..(offset + 1) * lb],
                    &mut com,
                    &keys[alpha * lb..(alpha + 1) * lb],
                    iv,
                    (i + l - 1) as u32,
                    &uhash,
                    cl,
                );
                offset += 1;
                h_i.update(&com[..com_size]);
            }
        }
        let mut hi = [0u8; 2 * MAX_LAMBDA_BYTES];
        h_i.finish_into(DS_H1, &mut hi[..2 * lb]);
        h_all.update(&hi[..2 * lb]);
    }
    let mut h = [0u8; 2 * MAX_LAMBDA_BYTES];
    h_all.finish_into(DS_H1, &mut h[..2 * lb]);
    Some(BavcRec { h, s: seeds })
}
