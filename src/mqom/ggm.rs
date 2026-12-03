//! GGM seed trees (spec §2.5.4): the τ small correlated trees of the `-ct`
//! variant and the single large tree of the `-ot` variant.
//!
//! Trees are stored heap-style (`node k` has children `2k`, `2k + 1`) as a
//! flat array of λ-byte seeds. Every child pair satisfies
//! `left ⊕ right = parent`, with `left = SeedDerive(parent)`.
//!
//! Index computations depend only on the public challenge.

use alloc::vec;
use alloc::vec::Vec;

use super::params::Params;
use super::sym::{SEL_GGM, index_id, seed_derive_batch, tweaked_enc};

// ---------------------------------------------------------------------------
// Correlated trees (-ct)
// ---------------------------------------------------------------------------

/// Expands execution `e`'s tree into `tree` (`2N` nodes): the root's
/// children are `SeedDerive(mseed)` and that XOR `delta`. The leaves are
/// nodes `N..2N`.
pub(crate) fn ct_expand(
    p: &Params,
    salt: &[u8],
    mseed: &[u8],
    e: usize,
    delta: &[u8],
    tree: &mut [u8],
) {
    let lda = p.lda;
    let enc = tweaked_enc(p, salt, SEL_GGM, index_id(e, 0));
    let (lo, hi) = tree.split_at_mut(3 * lda);
    seed_derive_batch(p, &enc, &mseed[..lda], &mut lo[2 * lda..3 * lda]);
    for i in 0..lda {
        hi[i] = lo[2 * lda + i] ^ delta[i];
    }
    let mut buf = vec![0u8; p.nn() / 2 * lda];
    for j in 1..p.log2_nn {
        let enc = tweaked_enc(p, salt, SEL_GGM, index_id(e, j));
        derive_level(p, &enc, tree, j, &mut buf, None);
    }
    crate::zeroize::Zeroize::zeroize(&mut buf);
}

/// Derives the children of the `2^j` nodes of level `j` (nodes
/// `2^j..2^(j+1)`), all under the one key `enc`. With `known`, only the
/// children of known parents are written (and marked known).
fn derive_level(
    p: &Params,
    enc: &super::sym::Enc,
    tree: &mut [u8],
    j: usize,
    buf: &mut [u8],
    known: Option<&mut [bool]>,
) {
    let lda = p.lda;
    let w = 1usize << j;
    let (parents, children) = tree.split_at_mut(2 * w * lda);
    let parents = &parents[w * lda..];
    let left = &mut buf[..w * lda];
    seed_derive_batch(p, enc, parents, left);
    let children = &mut children[..2 * w * lda];
    match known {
        None => {
            for k in 0..w {
                let (pk, lk) = (
                    &parents[k * lda..(k + 1) * lda],
                    &left[k * lda..(k + 1) * lda],
                );
                let c = &mut children[2 * k * lda..(2 * k + 2) * lda];
                c[..lda].copy_from_slice(lk);
                for i in 0..lda {
                    c[lda + i] = lk[i] ^ pk[i];
                }
            }
        }
        Some(kn) => {
            for k in 0..w {
                if !kn[w + k] {
                    continue;
                }
                let (pk, lk) = (
                    &parents[k * lda..(k + 1) * lda],
                    &left[k * lda..(k + 1) * lda],
                );
                let c = &mut children[2 * k * lda..(2 * k + 2) * lda];
                c[..lda].copy_from_slice(lk);
                for i in 0..lda {
                    c[lda + i] = lk[i] ^ pk[i];
                }
                kn[2 * (w + k)] = true;
                kn[2 * (w + k) + 1] = true;
            }
        }
    }
}

/// The sibling path hiding leaf `hidden`: `log2 N` seeds, bottom-up.
pub(crate) fn ct_open(p: &Params, tree: &[u8], hidden: usize, out: &mut [u8]) {
    let lda = p.lda;
    let mut node = p.nn() + hidden;
    for o in out.chunks_exact_mut(lda).take(p.log2_nn) {
        let s = node ^ 1;
        o.copy_from_slice(&tree[s * lda..(s + 1) * lda]);
        node >>= 1;
    }
}

/// Re-expands every leaf but `hidden` from its sibling path. Returns
/// `tree` with the known leaves in place (the hidden leaf is zero).
pub(crate) fn ct_partial(
    p: &Params,
    salt: &[u8],
    path: &[u8],
    e: usize,
    hidden: usize,
    tree: &mut [u8],
) {
    let lda = p.lda;
    let nn = p.nn();
    tree.fill(0);
    let mut known = vec![false; 2 * nn];
    let mut node = nn + hidden;
    for s in path.chunks_exact(lda).take(p.log2_nn) {
        let sib = node ^ 1;
        tree[sib * lda..(sib + 1) * lda].copy_from_slice(s);
        known[sib] = true;
        node >>= 1;
    }
    let mut buf = vec![0u8; nn / 2 * lda];
    for j in 1..p.log2_nn {
        let enc = tweaked_enc(p, salt, SEL_GGM, index_id(e, j));
        derive_level(p, &enc, tree, j, &mut buf, Some(&mut known));
    }
    tree[(nn + hidden) * lda..(nn + hidden + 1) * lda].fill(0);
}

// ---------------------------------------------------------------------------
// One large tree (-ot)
// ---------------------------------------------------------------------------

/// Number of leaves `τ·N`.
#[inline]
fn ot_leaves(p: &Params) -> usize {
    p.tau * p.nn()
}

/// The node holding leaf `leaf` (spec `LeafPosition`): the first
/// `2τN − 2^h` leaves sit at depth `h`, the others at depth `h − 1`.
#[inline]
pub(crate) fn ot_leaf_node(p: &Params, leaf: usize) -> usize {
    let h = p.ot_height();
    let deeper = 2 * ot_leaves(p) - (1 << h);
    if leaf < deeper {
        (1 << h) + leaf
    } else {
        ot_leaves(p) + (leaf - deeper)
    }
}

/// Depth of leaf `leaf`.
#[inline]
fn ot_leaf_depth(p: &Params, leaf: usize) -> usize {
    let h = p.ot_height();
    if leaf < 2 * ot_leaves(p) - (1 << h) {
        h
    } else {
        h - 1
    }
}

/// Expands the whole tree from the root `mseed` into `tree`
/// (`2τN` nodes). Every internal node `k` has its own key
/// `TweakSalt(salt, GGM, k)`.
pub(crate) fn ot_expand(p: &Params, salt: &[u8], mseed: &[u8], tree: &mut [u8]) {
    let lda = p.lda;
    tree[lda..2 * lda].copy_from_slice(&mseed[..lda]);
    for k in 1..ot_leaves(p) {
        derive_node(p, salt, tree, k);
    }
}

#[inline]
fn derive_node(p: &Params, salt: &[u8], tree: &mut [u8], k: usize) {
    let lda = p.lda;
    let enc = tweaked_enc(p, salt, SEL_GGM, k as u32);
    let (head, tail) = tree.split_at_mut(2 * k * lda);
    let parent = &head[k * lda..(k + 1) * lda];
    let (l, r) = tail[..2 * lda].split_at_mut(lda);
    seed_derive_batch(p, &enc, parent, l);
    for i in 0..lda {
        r[i] = l[i] ^ parent[i];
    }
}

/// The nodes on the paths from the root to the hidden leaves (spec
/// `GetSensitiveNodeIndexes`), in depth-first pre-order.
fn sensitive_nodes(p: &Params, hidden_leaves: &[usize]) -> Vec<usize> {
    let mut sorted = hidden_leaves.to_vec();
    sorted.sort_unstable();
    let h = p.ot_height();
    let mut out = Vec::new();
    let mut leaf_path = vec![0usize; h + 1];
    for &leaf in &sorted {
        let mut node = ot_leaf_node(p, leaf);
        let depth = ot_leaf_depth(p, leaf);
        let mut merge = depth as isize;
        while merge >= 0 && leaf_path[merge as usize] != node {
            leaf_path[merge as usize] = node;
            node /= 2;
            merge -= 1;
        }
        for j in (merge + 1) as usize..=depth {
            out.push(leaf_path[j]);
        }
    }
    out
}

/// The `T_open` revealed nodes for the hidden leaves (spec
/// `GetNodeIndexesInPath`), or `None` if more than `T_open` are needed
/// (an invalid challenge).
fn path_nodes(p: &Params, hidden_leaves: &[usize]) -> Option<Vec<usize>> {
    let hidden = sensitive_nodes(p, hidden_leaves);
    let mut size = (hidden.len() + 1).checked_sub(2 * p.tau)?;
    if size > p.topen {
        return None;
    }
    let is_leaf = |k: usize| k >= ot_leaves(p);
    let mut hpos = 0;
    let mut stack = vec![1usize];
    let mut out = Vec::with_capacity(p.topen);
    while let Some(k) = stack.pop() {
        if hpos < hidden.len() && k == hidden[hpos] {
            hpos += 1;
        } else if size < p.topen && !is_leaf(k) {
            // Pad to exactly T_open nodes by opening a lower level.
            size += 1;
        } else {
            out.push(k);
            continue;
        }
        if !is_leaf(k) {
            stack.push(2 * k + 1);
            stack.push(2 * k);
        }
    }
    if out.len() != p.topen {
        return None;
    }
    Some(out)
}

/// Whether the challenge's hidden leaves can be opened with `T_open` nodes.
pub(crate) fn ot_valid(p: &Params, hidden_leaves: &[usize]) -> bool {
    let hidden = sensitive_nodes(p, hidden_leaves);
    hidden.len() + 1 >= 2 * p.tau && hidden.len() + 1 - 2 * p.tau <= p.topen
}

/// Writes the `T_open` revealed seeds into `out`. Returns `false` for an
/// invalid challenge.
pub(crate) fn ot_open(p: &Params, tree: &[u8], hidden_leaves: &[usize], out: &mut [u8]) -> bool {
    let lda = p.lda;
    let Some(nodes) = path_nodes(p, hidden_leaves) else {
        return false;
    };
    for (o, &k) in out.chunks_exact_mut(lda).zip(nodes.iter()) {
        o.copy_from_slice(&tree[k * lda..(k + 1) * lda]);
    }
    true
}

/// Re-expands every non-hidden leaf from the revealed seeds into `tree`.
/// Returns `false` for an invalid challenge.
pub(crate) fn ot_partial(
    p: &Params,
    salt: &[u8],
    path: &[u8],
    hidden_leaves: &[usize],
    tree: &mut [u8],
) -> bool {
    let lda = p.lda;
    let Some(nodes) = path_nodes(p, hidden_leaves) else {
        return false;
    };
    tree.fill(0);
    let mut known = vec![false; 2 * ot_leaves(p)];
    for (s, &k) in path.chunks_exact(lda).zip(nodes.iter()) {
        tree[k * lda..(k + 1) * lda].copy_from_slice(s);
        known[k] = true;
    }
    for k in 1..ot_leaves(p) {
        if known[k] {
            derive_node(p, salt, tree, k);
            known[2 * k] = true;
            known[2 * k + 1] = true;
        }
    }
    true
}
