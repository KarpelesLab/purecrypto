//! VOLE generation from the seed tree (spec §3.2.4, "Grey-code" midsize
//! VOLE), the conversion to full-size VOLE (transposition), and the VOLE
//! consistency check (§3.2.7).
//!
//! Prover: for every leaf `ℓ` of repetition `e`, the keystream
//! `r = PRG(seed, vole_salt ‖ e)` (L bits) is accumulated into `u_e`, and
//! the running `u_e` into row `e κ + g(ℓ)` of `v`, `g(ℓ)` being the
//! position of the lowest set bit of `ℓ + 1` (Grey-code order). The seed
//! commitments are hashed per repetition, then the τ digests together with
//! the salt (`h_com`).
//!
//! Verifier: the same walk with the hidden leaves skipped, starting each
//! accumulator from the transmitted correction `u_e ⊕ u_0`; the rows whose
//! bit is set in `Δ1` then receive the final accumulator.

use alloc::vec::Vec;

use super::field::Gf;
use super::ggm::{Tree, bits, tweaked};
use super::params::Params;
use super::prg::{MULTI, encrypt_multi};
use crate::hash::{ExtendableOutput, Shake128, Shake256, XofReader};

/// SHAKE128 (λ = 128) or SHAKE256.
#[derive(Clone)]
pub(crate) enum Xof {
    S128(Shake128),
    S256(Shake256),
}

/// The squeezing half of [`Xof`].
pub(crate) enum XofOut {
    S128(<Shake128 as ExtendableOutput>::Reader),
    S256(<Shake256 as ExtendableOutput>::Reader),
}

impl Xof {
    pub(crate) fn new(p: &Params) -> Self {
        if p.lambda == 128 {
            Xof::S128(Shake128::new())
        } else {
            Xof::S256(Shake256::new())
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Xof::S128(x) => x.update(data),
            Xof::S256(x) => x.update(data),
        }
    }

    pub(crate) fn finish(self) -> XofOut {
        match self {
            Xof::S128(x) => XofOut::S128(x.finalize_xof()),
            Xof::S256(x) => XofOut::S256(x.finalize_xof()),
        }
    }

    /// Finalizes and squeezes `out.len()` bytes.
    pub(crate) fn finish_into(self, out: &mut [u8]) {
        self.finish().read(out);
    }
}

impl XofOut {
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        match self {
            XofOut::S128(r) => r.read(out),
            XofOut::S256(r) => r.read(out),
        }
    }
}

/// Domain-separation prefixes of the hashes (§3.2.1).
pub(crate) const HASH_BAVC: u8 = 1;
pub(crate) const HASH_AUX: u8 = 2;
pub(crate) const HASH_LINES: u8 = 3;
pub(crate) const HASH_PIOP: u8 = 4;

/// The Grey-code row of leaf `leaf`.
#[inline]
fn grey_level(p: &Params, leaf: usize) -> usize {
    let n = 1usize << p.kappa;
    if leaf + 1 < n {
        (leaf + 1).trailing_zeros() as usize
    } else {
        p.kappa - 1
    }
}

/// `h_com = H(1 ‖ salt ‖ H(1 ‖ com_0,·) ‖ … ‖ H(1 ‖ com_{τ−1},·))`.
fn finish_hcom(p: &Params, subs: Vec<Xof>, salt: &[u8]) -> [u8; 64] {
    let dl = 2 * p.lb();
    let mut g = Xof::new(p);
    g.update(&[HASH_BAVC]);
    g.update(&salt[..p.lb()]);
    let mut d = [0u8; 64];
    for x in subs {
        x.finish_into(&mut d[..dl]);
        g.update(&d[..dl]);
    }
    let mut h = [0u8; 64];
    g.finish_into(&mut h[..dl]);
    h
}

fn new_subs(p: &Params) -> Vec<Xof> {
    (0..p.tau)
        .map(|_| {
            let mut x = Xof::new(p);
            x.update(&[HASH_BAVC]);
            x
        })
        .collect()
}

/// Commits and expands the leaves of `leaf` for the repetitions `reps`
/// (batched [`MULTI`] keys at a time): the commitment of repetition `e`
/// goes to `coms[e]` (`2λ/8` bytes), its VOLE keystream to `streams[e]`
/// (`L/8` bytes).
#[allow(clippy::too_many_arguments)]
fn leaf_batch(
    p: &Params,
    tree: &Tree,
    ggm_salt: &[u8; 32],
    vole_salt: &[u8; 32],
    leaf: usize,
    reps: &[usize],
    coms: &mut [u8],
    streams: &mut [u8],
) {
    let lb = p.lb();
    let ly = p.l_bytes;
    let bs = if lb == 16 { 16 } else { 32 };
    let nbv = ly.div_ceil(bs);
    let nblk = 2 + nbv;
    let mut keys = [0u8; MULTI * 32];
    let mut buf = [0u8; MULTI * 11 * 32];
    for batch in reps.chunks(MULTI) {
        for (j, &rep) in batch.iter().enumerate() {
            let node = p.num_leaves + leaf * p.tau + rep;
            keys[j * lb..(j + 1) * lb].copy_from_slice(tree.seed(node));
            let blk = &mut buf[j * nblk * bs..(j + 1) * nblk * bs];
            let t = tweaked(ggm_salt, 2 * node as u32);
            blk[..bs].copy_from_slice(&t[..bs]);
            blk[bs..2 * bs].copy_from_slice(&t[..bs]);
            blk[bs] ^= 1;
            let v = tweaked(vole_salt, (rep as u32) << 16);
            for k in 0..nbv {
                let b = &mut blk[(2 + k) * bs..(3 + k) * bs];
                b.copy_from_slice(&v[..bs]);
                b[..2].copy_from_slice(&(k as u16).to_le_bytes());
            }
        }
        let n = batch.len();
        encrypt_multi(lb, &keys, n, &mut buf[..n * nblk * bs], nblk);
        for (j, &rep) in batch.iter().enumerate() {
            let blk = &buf[j * nblk * bs..(j + 1) * nblk * bs];
            let c = &mut coms[rep * 2 * lb..(rep + 1) * 2 * lb];
            c[..lb].copy_from_slice(&blk[..lb]);
            c[lb..].copy_from_slice(&blk[bs..bs + lb]);
            streams[rep * ly..(rep + 1) * ly].copy_from_slice(&blk[2 * bs..2 * bs + ly]);
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut keys);
    crate::zeroize::Zeroize::zeroize(&mut buf);
}

#[inline(always)]
fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// The prover's midsize VOLE: `u` (τ rows) and `v` (λ rows, the last
/// `λ − τκ` zero), each of `L/8` bytes, and `h_com`.
pub(crate) fn prover_vole(
    p: &Params,
    tree: &Tree,
    salt: &[u8],
    ggm_salt: &[u8; 32],
    vole_salt: &[u8; 32],
) -> (Vec<u8>, Vec<u8>, [u8; 64]) {
    let lb = p.lb();
    let ly = p.l_bytes;
    let mut u = alloc::vec![0u8; p.tau * ly];
    let mut v = alloc::vec![0u8; p.lambda * ly];
    let mut subs = new_subs(p);
    let mut coms = alloc::vec![0u8; p.tau * 2 * lb];
    let mut streams = alloc::vec![0u8; p.tau * ly];
    let all: Vec<usize> = (0..p.tau).collect();
    for leaf in 0..(1usize << p.kappa) {
        let g = grey_level(p, leaf);
        leaf_batch(
            p,
            tree,
            ggm_salt,
            vole_salt,
            leaf,
            &all,
            &mut coms,
            &mut streams,
        );
        for rep in 0..p.tau {
            subs[rep].update(&coms[rep * 2 * lb..(rep + 1) * 2 * lb]);
            let ur = &mut u[rep * ly..(rep + 1) * ly];
            xor_into(ur, &streams[rep * ly..(rep + 1) * ly]);
            let row = rep * p.kappa + g;
            xor_into(&mut v[row * ly..(row + 1) * ly], ur);
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut streams[..]);
    let h = finish_hcom(p, subs, salt);
    (u, v, h)
}

/// The verifier's midsize VOLE `q` (λ rows of `L/8` bytes) and `h_com`, or
/// `None` if a needed seed is missing (never for a well-formed opening).
#[allow(clippy::too_many_arguments)]
pub(crate) fn verifier_vole(
    p: &Params,
    tree: &Tree,
    known: &[bool],
    hidden: &[usize],
    hidden_coms: &[u8],
    corr: &[u8],
    delta1: &[u8],
    salt: &[u8],
    ggm_salt: &[u8; 32],
    vole_salt: &[u8; 32],
) -> Option<(Vec<u8>, [u8; 64])> {
    let lb = p.lb();
    let ly = p.l_bytes;
    let mut acc = alloc::vec![0u8; p.tau * ly];
    acc[ly..].copy_from_slice(&corr[..(p.tau - 1) * ly]);
    let mut q = alloc::vec![0u8; p.lambda * ly];
    let mut subs = new_subs(p);
    let mut coms = alloc::vec![0u8; p.tau * 2 * lb];
    let mut streams = alloc::vec![0u8; p.tau * ly];
    let mut reps: Vec<usize> = Vec::with_capacity(p.tau);
    let mut hi = 0;
    for leaf in 0..(1usize << p.kappa) {
        let g = grey_level(p, leaf);
        // The hidden leaves of this row take their commitment from the
        // signature; every other leaf must be known.
        reps.clear();
        let mut hidden_here = [usize::MAX; 64];
        for rep in 0..p.tau {
            let node = p.num_leaves + leaf * p.tau + rep;
            if hi < hidden.len() && hidden[hi] == node {
                hidden_here[rep] = hi;
                hi += 1;
            } else if !known[node] {
                return None;
            } else {
                reps.push(rep);
            }
        }
        leaf_batch(
            p,
            tree,
            ggm_salt,
            vole_salt,
            leaf,
            &reps,
            &mut coms,
            &mut streams,
        );
        for rep in 0..p.tau {
            let ar = &mut acc[rep * ly..(rep + 1) * ly];
            let h = hidden_here[rep];
            if h != usize::MAX {
                subs[rep].update(&hidden_coms[h * 2 * lb..(h + 1) * 2 * lb]);
            } else {
                subs[rep].update(&coms[rep * 2 * lb..(rep + 1) * 2 * lb]);
                xor_into(ar, &streams[rep * ly..(rep + 1) * ly]);
            }
            let row = rep * p.kappa + g;
            xor_into(&mut q[row * ly..(row + 1) * ly], ar);
        }
    }
    for rep in 0..p.tau {
        let d = bits(delta1, rep * p.kappa, p.kappa);
        for b in 0..p.kappa {
            if (d >> b) & 1 == 1 {
                let row = rep * p.kappa + b;
                let (a, qq) = (
                    &acc[rep * ly..(rep + 1) * ly],
                    &mut q[row * ly..(row + 1) * ly],
                );
                xor_into(qq, a);
            }
        }
    }
    Some((q, finish_hcom(p, subs, salt)))
}

/// In-place transpose of a 64×64 bit matrix (`a[r]` bit `c` ↔ `a[c]` bit `r`).
#[inline]
fn transpose64(a: &mut [u64; 64]) {
    let mut j = 32;
    let mut m: u64 = 0x0000_0000_FFFF_FFFF;
    while j != 0 {
        let mut k = 0;
        while k < 64 {
            let t = ((a[k] >> j) ^ a[k | j]) & m;
            a[k] ^= t << j;
            a[k | j] ^= t;
            k = (k + j + 1) & !j;
        }
        j >>= 1;
        m ^= m << j;
    }
}

/// Transposes the λ × L bit matrix `rows` (λ rows of `L/8` bytes) into L
/// field elements (element `c` has bit `r` = row `r`, column `c`).
pub(crate) fn transpose<const N: usize>(p: &Params, rows: &[u8]) -> Vec<Gf<N>> {
    let ly = p.l_bytes;
    let mut out = alloc::vec![Gf::<N>::zero(); p.l_bits];
    let mut blk = [0u64; 64];
    for rb in 0..N {
        for cb in 0..p.l_bits.div_ceil(64) {
            let c0 = cb * 8;
            let nbytes = (ly - c0).min(8);
            for r in 0..64 {
                let row = &rows[(rb * 64 + r) * ly..];
                let mut w = [0u8; 8];
                w[..nbytes].copy_from_slice(&row[c0..c0 + nbytes]);
                blk[r] = u64::from_le_bytes(w);
            }
            transpose64(&mut blk);
            for c in 0..(8 * nbytes) {
                out[cb * 64 + c].0[rb] = blk[c];
            }
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut blk);
    out
}

/// Reads row after row of the consistency-check matrix
/// (`n_cchk × (L − n_cchk)` bits, from `XOF(h_aux)`).
pub(crate) struct CchkRows {
    xof: XofOut,
    pub(crate) col_bytes: usize,
}

impl CchkRows {
    pub(crate) fn new(p: &Params, h_aux: &[u8]) -> Self {
        let mut x = Xof::new(p);
        x.update(&h_aux[..2 * p.lb()]);
        CchkRows {
            xof: x.finish(),
            col_bytes: (p.l_bits - p.n_cchk).div_ceil(8),
        }
    }

    pub(crate) fn next(&mut self, row: &mut [u8]) {
        self.xof.read(&mut row[..self.col_bytes]);
    }
}

/// Prover consistency check: `ũ = M u[cchk..] ⊕ u[..cchk]` (bits) and
/// `ṽ = M v[cchk..] ⊕ v[..cchk]`.
pub(crate) fn prover_cchk<const N: usize>(
    p: &Params,
    h_aux: &[u8],
    u: &[u8],
    v: &[Gf<N>],
    cu: &mut [u8],
    cv: &mut [Gf<N>],
) {
    let mut m = CchkRows::new(p, h_aux);
    let mut row = alloc::vec![0u8; m.col_bytes];
    let ub = &u[p.n_cchk / 8..];
    cu[..p.n_cchk / 8].fill(0);
    for r in 0..p.n_cchk {
        m.next(&mut row);
        let mut par = 0u32;
        let mut acc = v[r];
        for (i, &mb) in row.iter().enumerate() {
            par ^= (mb & ub[i]).count_ones();
            for b in 0..8 {
                if (mb >> b) & 1 == 1 {
                    acc.add_assign(&v[p.n_cchk + 8 * i + b]);
                }
            }
        }
        let bit = (par as u8 & 1) ^ ((u[r / 8] >> (r % 8)) & 1);
        cu[r / 8] |= bit << (r % 8);
        cv[r] = acc;
    }
}

/// Verifier consistency check: `q̃ = M q[cchk..] ⊕ q[..cchk] ⊕ ũ · Δ`.
pub(crate) fn verifier_cchk<const N: usize>(
    p: &Params,
    h_aux: &[u8],
    q: &[Gf<N>],
    cu: &[u8],
    d1: &Gf<N>,
    cq: &mut [Gf<N>],
) {
    let mut m = CchkRows::new(p, h_aux);
    let mut row = alloc::vec![0u8; m.col_bytes];
    for r in 0..p.n_cchk {
        m.next(&mut row);
        let mut acc = q[r];
        for (i, &mb) in row.iter().enumerate() {
            for b in 0..8 {
                if (mb >> b) & 1 == 1 {
                    acc.add_assign(&q[p.n_cchk + 8 * i + b]);
                }
            }
        }
        if (cu[r / 8] >> (r % 8)) & 1 == 1 {
            acc.add_assign(d1);
        }
        cq[r] = acc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpose64_is_transpose() {
        let mut a = [0u64; 64];
        let mut s = 0x1234_5678_9abc_def1u64;
        for x in a.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *x = s;
        }
        let orig = a;
        transpose64(&mut a);
        for r in 0..64 {
            for c in 0..64 {
                assert_eq!((a[c] >> r) & 1, (orig[r] >> c) & 1);
            }
        }
    }
}
