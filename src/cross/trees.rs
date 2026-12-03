//! Seed trees and Merkle trees (reference `seedtree.c` / `merkle.c`).
//!
//! The balanced and small corners use the truncated binary trees of
//! specification §3 (node layout from the `TREE_*` tables); the fast corner
//! (`NO_TREES`) derives the `t` round seeds from four sub-seeds and commits
//! to `cmt_0` with a four-way split hash, publishing `w` seeds and `w`
//! digests verbatim.
//!
//! All branching here depends only on the public `chall_2` string.

use super::params::{Params, Tree};
use super::sampling::{CSPRNG_DSC, HASH_DSC, csprng, hash};
use crate::hash::XofReader;

const fn parent(i: usize) -> usize {
    if i % 2 == 1 { (i - 1) / 2 } else { (i - 2) / 2 }
}

const fn sibling(i: usize) -> usize {
    if i % 2 == 1 { i + 1 } else { i - 1 }
}

/// `log2(t)` rounded up: the index of the deepest tree level.
fn depth(tr: &Tree) -> usize {
    tr.npl.len() - 1
}

/// Tree node holding the leaf of round `r`, for each `r` in `0..t`.
fn for_each_leaf(tr: &Tree, mut f: impl FnMut(usize, usize)) {
    let mut cnt = 0;
    for (&start, &cons) in tr.leaves_start.iter().zip(tr.cons_leaves) {
        for j in 0..cons as usize {
            f(cnt, start as usize + j);
            cnt += 1;
        }
    }
}

/// Fills `round_seeds` (`t · λ/8` bytes) from `root_seed`, using `tree`
/// (`(2t-1) · λ/8` bytes, unused for the fast corner) as scratch.
pub(crate) fn gen_round_seeds(
    p: &Params,
    round_seeds: &mut [u8],
    tree: &mut [u8],
    root_seed: &[u8],
    salt: &[u8],
) {
    let sl = p.seed_len();
    match p.tree {
        None => {
            let t = p.t;
            let mut quad = [0u8; 4 * super::params::MAX_SEED];
            csprng(p, &[root_seed, salt], CSPRNG_DSC).read(&mut quad[..4 * sl]);
            let mut offset = 0;
            for i in 0..4 {
                let rem = usize::from(t % 4 > i);
                let start = (t / 4) * i + offset;
                let count = t / 4 + rem;
                csprng(
                    p,
                    &[&quad[i * sl..(i + 1) * sl], salt],
                    CSPRNG_DSC + 1 + i as u16,
                )
                .read(&mut round_seeds[start * sl..(start + count) * sl]);
                offset += rem;
            }
            crate::zeroize::Zeroize::zeroize(&mut quad);
        }
        Some(tr) => {
            tree[..sl].copy_from_slice(root_seed);
            let mut start = 0usize;
            for level in 0..depth(tr) {
                for nil in 0..(tr.npl[level] - tr.lpl[level]) as usize {
                    let father = start + nil;
                    let left = 2 * father + 1 - tr.off[level] as usize;
                    let (lo, hi) = tree.split_at_mut(left * sl);
                    csprng(
                        p,
                        &[&lo[father * sl..(father + 1) * sl], salt],
                        CSPRNG_DSC + father as u16,
                    )
                    .read(&mut hi[..2 * sl]);
                }
                start += tr.npl[level] as usize;
            }
            for_each_leaf(tr, |r, node| {
                round_seeds[r * sl..(r + 1) * sl]
                    .copy_from_slice(&tree[node * sl..(node + 1) * sl]);
            });
        }
    }
}

/// `compute_seeds_to_publish`: flags (1 = derivable from the published
/// seeds) for every node.
fn publish_flags(tr: &Tree, chall_2: &[u8], flags: &mut [u8]) {
    flags.fill(0);
    for_each_leaf(tr, |r, node| flags[node] = chall_2[r]);
    let mut start = tr.leaves_start[0] as usize;
    for level in (1..=depth(tr)).rev() {
        let mut i = tr.npl[level] as isize - 2;
        while i >= 0 {
            let cur = start + i as usize;
            let par = parent(cur) + (tr.off[level - 1] >> 1) as usize;
            flags[par] = u8::from(flags[cur] == 1 && flags[sibling(cur)] == 1);
            i -= 2;
        }
        start -= tr.npl[level - 1] as usize;
    }
}

/// Writes the seed path into `path` (`stored_nodes · λ/8` bytes, zeroed by
/// the caller).
pub(crate) fn seed_path(
    p: &Params,
    path: &mut [u8],
    round_seeds: &[u8],
    tree: &[u8],
    chall_2: &[u8],
) {
    let sl = p.seed_len();
    match p.tree {
        None => {
            let mut published = 0;
            for (r, &c) in chall_2.iter().enumerate() {
                if c == 1 {
                    path[published * sl..(published + 1) * sl]
                        .copy_from_slice(&round_seeds[r * sl..(r + 1) * sl]);
                    published += 1;
                }
            }
        }
        Some(tr) => {
            let mut flags = alloc::vec![0u8; p.tree_nodes()];
            publish_flags(tr, chall_2, &mut flags);
            let mut start = 1usize;
            let mut published = 0;
            for level in 1..=depth(tr) {
                for nil in 0..tr.npl[level] as usize {
                    let cur = start + nil;
                    let father = parent(cur) + (tr.off[level - 1] >> 1) as usize;
                    if flags[cur] == 1 && flags[father] == 0 {
                        path[published * sl..(published + 1) * sl]
                            .copy_from_slice(&tree[cur * sl..(cur + 1) * sl]);
                        published += 1;
                    }
                }
                start += tr.npl[level] as usize;
            }
        }
    }
}

/// Verifier side: recovers the seeds of the rounds with `chall_2 = 1` into
/// `round_seeds` from the published `path`. Returns `false` if the unused
/// tail of the path is not zero (or the path is inconsistent).
pub(crate) fn rebuild_round_seeds(
    p: &Params,
    round_seeds: &mut [u8],
    tree: &mut [u8],
    chall_2: &[u8],
    path: &[u8],
    salt: &[u8],
) -> bool {
    let sl = p.seed_len();
    match p.tree {
        None => {
            let mut published = 0;
            for (r, &c) in chall_2.iter().enumerate() {
                if c == 1 {
                    round_seeds[r * sl..(r + 1) * sl]
                        .copy_from_slice(&path[published * sl..(published + 1) * sl]);
                    published += 1;
                }
            }
            true
        }
        Some(tr) => {
            let mut flags = alloc::vec![0u8; p.tree_nodes()];
            publish_flags(tr, chall_2, &mut flags);
            let stored = tr.nodes_to_store;
            let mut used = 0usize;
            let mut start = 1usize;
            for level in 1..=depth(tr) {
                for nil in 0..tr.npl[level] as usize {
                    let cur = start + nil;
                    let father = parent(cur) + (tr.off[level - 1] >> 1) as usize;
                    if flags[cur] == 1 && flags[father] == 0 {
                        if used >= stored {
                            return false;
                        }
                        tree[cur * sl..(cur + 1) * sl]
                            .copy_from_slice(&path[used * sl..(used + 1) * sl]);
                        used += 1;
                    }
                    if flags[cur] == 1 && nil < (tr.npl[level] - tr.lpl[level]) as usize {
                        let left = 2 * cur + 1 - tr.off[level] as usize;
                        let (lo, hi) = tree.split_at_mut(left * sl);
                        csprng(
                            p,
                            &[&lo[cur * sl..(cur + 1) * sl], salt],
                            CSPRNG_DSC + cur as u16,
                        )
                        .read(&mut hi[..2 * sl]);
                    }
                }
                start += tr.npl[level] as usize;
            }
            for_each_leaf(tr, |r, node| {
                round_seeds[r * sl..(r + 1) * sl]
                    .copy_from_slice(&tree[node * sl..(node + 1) * sl]);
            });
            path[used * sl..stored * sl].iter().all(|&b| b == 0)
        }
    }
}

/// Merkle root over the `t` leaves `cmt_0` (`t · 2λ/8` bytes). For the tree
/// corners `tree` (`(2t-1) · 2λ/8` bytes) receives every node.
pub(crate) fn merkle_root(p: &Params, root: &mut [u8], tree: &mut [u8], cmt_0: &[u8]) {
    let hl = p.hash_len();
    match p.tree {
        None => four_way_root(p, root, cmt_0),
        Some(tr) => {
            for_each_leaf(tr, |r, node| {
                tree[node * hl..(node + 1) * hl].copy_from_slice(&cmt_0[r * hl..(r + 1) * hl]);
            });
            let mut start = tr.leaves_start[0] as usize;
            for level in (1..=depth(tr)).rev() {
                let mut i = tr.npl[level] as isize - 2;
                while i >= 0 {
                    let cur = start + i as usize;
                    let par = parent(cur) + (tr.off[level - 1] >> 1) as usize;
                    let mut d = [0u8; super::params::MAX_HASH];
                    hash(
                        p,
                        &mut d[..hl],
                        &[&tree[cur * hl..(cur + 2) * hl]],
                        HASH_DSC,
                    );
                    tree[par * hl..(par + 1) * hl].copy_from_slice(&d[..hl]);
                    i -= 2;
                }
                start -= tr.npl[level - 1] as usize;
            }
            root.copy_from_slice(&tree[..hl]);
        }
    }
}

fn four_way_root(p: &Params, root: &mut [u8], cmt_0: &[u8]) {
    let hl = p.hash_len();
    let t = p.t;
    let mut quad = [0u8; 4 * super::params::MAX_HASH];
    let mut offset = 0;
    for i in 0..4 {
        let rem = usize::from(t % 4 > i);
        let start = (t / 4) * i + offset;
        let count = t / 4 + rem;
        hash(
            p,
            &mut quad[i * hl..(i + 1) * hl],
            &[&cmt_0[start * hl..(start + count) * hl]],
            HASH_DSC,
        );
        offset += rem;
    }
    hash(p, root, &[&quad[..4 * hl]], HASH_DSC);
}

/// Writes the Merkle proof for the rounds with `chall_2 = 1` into `proof`
/// (`stored_nodes · 2λ/8` bytes, zeroed by the caller).
pub(crate) fn merkle_proof(
    p: &Params,
    proof: &mut [u8],
    tree: &[u8],
    cmt_0: &[u8],
    chall_2: &[u8],
) {
    let hl = p.hash_len();
    match p.tree {
        None => {
            let mut published = 0;
            for (r, &c) in chall_2.iter().enumerate() {
                if c == 1 {
                    proof[published * hl..(published + 1) * hl]
                        .copy_from_slice(&cmt_0[r * hl..(r + 1) * hl]);
                    published += 1;
                }
            }
        }
        Some(tr) => {
            // flag = 1: computable by the verifier (round with chall_2 = 0).
            let mut flags = alloc::vec![0u8; p.tree_nodes()];
            for_each_leaf(tr, |r, node| flags[node] = u8::from(chall_2[r] == 0));
            let mut published = 0;
            let mut start = tr.leaves_start[0] as usize;
            for level in (1..=depth(tr)).rev() {
                let mut i = tr.npl[level] as isize - 2;
                while i >= 0 {
                    let cur = start + i as usize;
                    let sib = sibling(cur);
                    let par = parent(cur) + (tr.off[level - 1] >> 1) as usize;
                    flags[par] = u8::from(flags[cur] == 1 || flags[sib] == 1);
                    if flags[cur] == 0 && flags[sib] == 1 {
                        proof[published * hl..(published + 1) * hl]
                            .copy_from_slice(&tree[cur * hl..(cur + 1) * hl]);
                        published += 1;
                    }
                    if flags[cur] == 1 && flags[sib] == 0 {
                        proof[published * hl..(published + 1) * hl]
                            .copy_from_slice(&tree[sib * hl..(sib + 1) * hl]);
                        published += 1;
                    }
                    i -= 2;
                }
                start -= tr.npl[level - 1] as usize;
            }
        }
    }
}

/// Verifier side: recomputes the Merkle root from the `cmt_0` of the rounds
/// with `chall_2 = 0` (the others are filled from `proof`). Returns `false`
/// if the unused tail of the proof is not zero.
pub(crate) fn recompute_root(
    p: &Params,
    root: &mut [u8],
    cmt_0: &mut [u8],
    proof: &[u8],
    chall_2: &[u8],
) -> bool {
    let hl = p.hash_len();
    match p.tree {
        None => {
            let mut published = 0;
            for (r, &c) in chall_2.iter().enumerate() {
                if c == 1 {
                    cmt_0[r * hl..(r + 1) * hl]
                        .copy_from_slice(&proof[published * hl..(published + 1) * hl]);
                    published += 1;
                }
            }
            four_way_root(p, root, cmt_0);
            true
        }
        Some(tr) => {
            let stored = tr.nodes_to_store;
            let mut tree = alloc::vec![0u8; p.tree_nodes() * hl];
            let mut flags = alloc::vec![0u8; p.tree_nodes()];
            for_each_leaf(tr, |r, node| {
                tree[node * hl..(node + 1) * hl].copy_from_slice(&cmt_0[r * hl..(r + 1) * hl]);
                flags[node] = u8::from(chall_2[r] == 0);
            });
            let mut published = 0usize;
            let mut start = tr.leaves_start[0] as usize;
            let mut input = [0u8; 2 * super::params::MAX_HASH];
            for level in (1..=depth(tr)).rev() {
                let mut i = tr.npl[level] as isize - 2;
                while i >= 0 {
                    let cur = start + i as usize;
                    let sib = sibling(cur);
                    let par = parent(cur) + (tr.off[level - 1] >> 1) as usize;
                    i -= 2;
                    if flags[cur] == 0 && flags[sib] == 0 {
                        continue;
                    }
                    for (half, node) in [(0usize, cur), (1, sib)] {
                        let dst = &mut input[half * hl..(half + 1) * hl];
                        if flags[node] == 1 {
                            dst.copy_from_slice(&tree[node * hl..(node + 1) * hl]);
                        } else {
                            if published >= stored {
                                return false;
                            }
                            dst.copy_from_slice(&proof[published * hl..(published + 1) * hl]);
                            published += 1;
                        }
                    }
                    hash(
                        p,
                        &mut tree[par * hl..(par + 1) * hl],
                        &[&input[..2 * hl]],
                        HASH_DSC,
                    );
                    flags[par] = 1;
                }
                start -= tr.npl[level - 1] as usize;
            }
            root.copy_from_slice(&tree[..hl]);
            proof[published * hl..stored * hl].iter().all(|&b| b == 0)
        }
    }
}
