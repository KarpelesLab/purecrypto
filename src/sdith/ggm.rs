//! The GGM seed tree (spec §3.2.4): one binary tree over all `τ · 2^κ`
//! leaves in heap layout (node 1 is the root, node `i` has children `2i`
//! and `2i + 1`, leaves are nodes `τN .. 2τN − 1`), leaf `ℓ` of repetition
//! `e` being leaf index `ℓ τ + e`.
//!
//! `ExpandSeed(salt, seed, i)` = the two blocks `Enc(seed, salt ‖ 2i)` and
//! `Enc(seed, salt ‖ 2i + 1)` (truncated to λ bits), `CommitSeed` the same
//! with the tweak `2 · node`; the tweak overwrites the (cleared) low bits of
//! the tweaked salt. The prover keeps the whole tree; the verifier rebuilds
//! every node except those on the paths to the `τ` hidden leaves from the
//! revealed sibling seeds.

use alloc::vec::Vec;

use super::params::Params;
use super::prg::{Bc, MULTI, encrypt_multi};

/// The tweaked salt block with `tweak` (< 2^24) in its cleared low bits.
#[inline(always)]
pub(crate) fn tweaked(salt: &[u8; 32], tweak: u32) -> [u8; 32] {
    let mut b = *salt;
    for (x, y) in b[..4].iter_mut().zip(tweak.to_le_bytes()) {
        *x ^= y;
    }
    b
}

/// `ExpandSeed` for up to [`MULTI`] nodes at once: writes the two children
/// of every node of `batch` into `nodes` (heap layout, `λ/8` bytes per
/// node). The children must not be in `batch`.
fn expand_batch(p: &Params, salt: &[u8; 32], nodes: &mut [u8], batch: &[usize]) {
    let lb = p.lb();
    let bs = if lb == 16 { 16 } else { 32 };
    let mut keys = [0u8; MULTI * 32];
    let mut buf = [0u8; MULTI * 2 * 32];
    for (j, &i) in batch.iter().enumerate() {
        keys[j * lb..(j + 1) * lb].copy_from_slice(&nodes[i * lb..(i + 1) * lb]);
        let t = tweaked(salt, 2 * i as u32);
        buf[2 * j * bs..(2 * j + 1) * bs].copy_from_slice(&t[..bs]);
        buf[(2 * j + 1) * bs..(2 * j + 2) * bs].copy_from_slice(&t[..bs]);
        buf[(2 * j + 1) * bs] ^= 1;
    }
    let n = batch.len();
    encrypt_multi(lb, &keys, n, &mut buf[..2 * n * bs], 2);
    for (j, &i) in batch.iter().enumerate() {
        for c in 0..2 {
            let dst = (2 * i + c) * lb;
            nodes[dst..dst + lb].copy_from_slice(&buf[(2 * j + c) * bs..(2 * j + c) * bs + lb]);
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut keys);
    crate::zeroize::Zeroize::zeroize(&mut buf);
}

/// `CommitSeed`: the `2λ`-bit commitment of leaf node `node`.
#[inline]
pub(crate) fn commit_with(p: &Params, bc: &Bc, salt: &[u8; 32], node: usize, out: &mut [u8]) {
    let lb = p.lb();
    bc.ctr(&tweaked(salt, 2 * node as u32), 0, lb, &mut out[..2 * lb]);
}

/// The full seed tree.
pub(crate) struct Tree {
    /// `2 · num_leaves` node seeds of `λ/8` bytes (node 0 unused).
    nodes: Vec<u8>,
    lb: usize,
}

impl Drop for Tree {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.nodes[..]);
    }
}

impl Tree {
    /// The seed of node `i`.
    #[inline(always)]
    pub(crate) fn seed(&self, i: usize) -> &[u8] {
        &self.nodes[i * self.lb..(i + 1) * self.lb]
    }

    /// Expands the whole tree from the root seed (prover).
    pub(crate) fn expand_full(p: &Params, salt: &[u8; 32], root: &[u8]) -> Tree {
        let lb = p.lb();
        let mut nodes = alloc::vec![0u8; 2 * p.num_leaves * lb];
        nodes[lb..2 * lb].copy_from_slice(&root[..lb]);
        // Level by level, so that a batch never contains its own children.
        let mut lo = 1;
        while lo < p.num_leaves {
            let hi = (2 * lo).min(p.num_leaves);
            let mut batch = [0usize; MULTI];
            let mut i = lo;
            while i < hi {
                let n = (hi - i).min(MULTI);
                for (j, b) in batch[..n].iter_mut().enumerate() {
                    *b = i + j;
                }
                expand_batch(p, salt, &mut nodes, &batch[..n]);
                i += n;
            }
            lo *= 2;
        }
        Tree { nodes, lb }
    }

    /// Rebuilds the tree from the sibling seeds of `hidden` (verifier):
    /// returns the tree and which nodes are known.
    pub(crate) fn from_path(
        p: &Params,
        salt: &[u8; 32],
        hidden: &[usize],
        siblings: &[u8],
    ) -> (Tree, Vec<bool>) {
        let lb = p.lb();
        let mut nodes = alloc::vec![0u8; 2 * p.num_leaves * lb];
        let mut known = alloc::vec![false; 2 * p.num_leaves];
        let mut k = 0;
        walk(hidden, |node| {
            let s = node ^ 1;
            nodes[s * lb..(s + 1) * lb].copy_from_slice(&siblings[k * lb..(k + 1) * lb]);
            known[s] = true;
            k += 1;
        });
        let mut lo = 1;
        while lo < p.num_leaves {
            let hi = (2 * lo).min(p.num_leaves);
            let mut batch = [0usize; MULTI];
            let mut n = 0;
            for i in lo..hi {
                if known[i] {
                    batch[n] = i;
                    n += 1;
                    known[2 * i] = true;
                    known[2 * i + 1] = true;
                }
                if n == MULTI || (i + 1 == hi && n > 0) {
                    expand_batch(p, salt, &mut nodes, &batch[..n]);
                    n = 0;
                }
            }
            lo *= 2;
        }
        (Tree { nodes, lb }, known)
    }
}

/// Walks up from the sorted hidden leaves, calling `on_unpaired(node)` for
/// every hidden-path node whose sibling is *not* hidden (its sibling seed is
/// revealed), in the reference's order.
pub(crate) fn walk(hidden: &[usize], mut on_unpaired: impl FnMut(usize)) {
    let mut queue: Vec<usize> = hidden.iter().rev().copied().collect();
    let mut rp = 0;
    while queue.len() - rp >= 2 {
        let cur = queue[rp];
        rp += 1;
        if cur ^ queue[rp] == 1 {
            rp += 1;
        } else {
            on_unpaired(cur);
        }
        queue.push(cur / 2);
    }
    while queue[rp] != 1 {
        on_unpaired(queue[rp]);
        queue[rp] /= 2;
    }
}

/// The number of sibling seeds needed to open all but `hidden`.
pub(crate) fn count_topen(hidden: &[usize]) -> usize {
    let mut n = 0;
    walk(hidden, |_| n += 1);
    n
}

/// Reads `kappa` bits of `data` at bit offset `off` (little-endian).
#[inline]
pub(crate) fn bits(data: &[u8], off: usize, kappa: usize) -> usize {
    let mut v = 0usize;
    for i in 0..kappa {
        let b = off + i;
        v |= (((data[b / 8] >> (b % 8)) & 1) as usize) << i;
    }
    v
}

/// The sorted hidden leaf node indices selected by `delta0`: repetition
/// `k` hides leaf `pos_k τ + k`.
pub(crate) fn hidden_indices(p: &Params, delta0: &[u8]) -> Vec<usize> {
    let mut v: Vec<usize> = (0..p.tau)
        .map(|k| bits(delta0, k * p.kappa, p.kappa) * p.tau + k + p.num_leaves)
        .collect();
    v.sort_unstable();
    v
}
