//! SNOVA key generation, signing and verification.
//!
//! The computation follows the reference implementation (`snova_ref.c` of
//! the v3.1 package) but never materialises the expanded public map nor
//! `F₁₂ = P₁₁·T₁₂ + P₁₂` / `F₂₁ = T₁₂·P₁₁ + P₂₁`: every pass streams `P₁₁`
//! row by row from the random-access expander and folds the row into small
//! accumulators. In signing, with `W_b = Sᵇ·X` the whipped vinegar blocks
//! and `t₀[b][i] = Σⱼ P₁₁[i][j]·W_b[j]` (row `i` of the evaluation),
//!
//! * `Σᵢ Wₐ[i]ᵀ·t₀[b][i]` is the whipped central map (`sum_t1`),
//! * `Σⱼ F₂₁[k][j]·W_b[j] = Σᵢ T₁₂[i][k]·t₀[b][i] + Σⱼ P₂₁[k][j]·W_b[j]`,
//! * `Σᵢ F₁₂[i][k]ᵀ·W_b[i]` uses row `i` of `F₁₂`, itself `P₁₁` row `i`
//!   times `T₁₂` plus `P₁₂` row `i`,
//!
//! all field identities, so the outputs are those of the reference byte for
//! byte. A row times a stack of nibble vectors is computed with sixteen
//! buckets indexed by the (public) entries of `P`: one XOR per entry and
//! limb, then one combination per output row.

// Index loops mirror the reference's matrix notation.
#![allow(clippy::needless_range_loop)]

use super::Error;
use super::gf16::{
    combine_buckets, inv, madd, madd_pub, mul, mul_u64, mul_u64_pub, multiples, nib, xor_at,
    xor_nib, zero_mask,
};
use super::params::{
    DIGEST, L_MAX, L2_MAX, LR_MAX, M1_MAX, N_MAX, O_MAX, OA_MAX, OLR_MAX, PK_HASH, Params, R_MAX,
    R2_MAX, SALT, SEED_PK, SEED_SK, V_MAX,
};
use super::stream::Expander;
use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::zeroize::Zeroize;

/// Limbs of a nibble vector over `(b, j)`, `b < l`, `j < r` (`l·r ≤ 48`).
const WL: usize = 3;
/// Limbs of a nibble vector over `(k, j)`, `k < o`, `j < l` (`o·l ≤ 32`).
const TL: usize = 2;
/// Limbs of an `r × r` matrix (`r² ≤ 64`).
const RL: usize = 4;
/// Limbs of one row `(A | y)` of the signing system (`o·l·r + 1 ≤ 161`).
const GL: usize = (OLR_MAX + 1).div_ceil(16);

/// Powers `S⁰ … S^(l-1)` of the fixed symmetric matrix `S` (`l × l` each).
type Spow = [[u8; L2_MAX]; L_MAX];

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof().read(out);
}

/// Nibble `i` of a packed byte string (low nibble first).
#[inline(always)]
fn byte_nib(b: &[u8], i: usize) -> u8 {
    (b[i / 2] >> ((i % 2) * 4)) & 0xf
}

/// `out (ar × bc) += a (ar × ac) · b (ac × bc)`, all row-major.
fn mat_mul_add(out: &mut [u8], a: &[u8], b: &[u8], ar: usize, ac: usize, bc: usize) {
    for i in 0..ar {
        for j in 0..bc {
            let mut s = 0;
            for k in 0..ac {
                s ^= mul(a[i * ac + k], b[k * bc + j]);
            }
            out[i * bc + j] ^= s;
        }
    }
}

/// `S¹[i][j] = 8 − (i + j)` (with `S¹[l−1][l−1] = 9` for `l = 5`), and its
/// powers.
fn s_powers(l: usize) -> Spow {
    let mut s = [[0u8; L2_MAX]; L_MAX];
    for i in 0..l {
        s[0][i * l + i] = 1;
        for j in 0..l {
            s[1][i * l + j] = (8 - (i + j)) as u8;
        }
    }
    if l == 5 {
        s[1][l * l - 1] = 9;
    }
    for k in 2..l {
        let (lo, hi) = s.split_at_mut(k);
        mat_mul_add(&mut hi[0], &lo[1], &lo[k - 1], l, l, l);
    }
    s
}

/// `Σⱼ qⱼ·Sʲ`, an element of `GF(16)[S]`.
fn fqs(q: &[u8], s: &Spow, l: usize, out: &mut [u8]) {
    let mut acc = [0u64; 2];
    for (j, &qj) in q.iter().enumerate().take(l) {
        let mut sj = [0u64; 2];
        for (i, &e) in s[j][..l * l].iter().enumerate() {
            xor_nib(&mut sj, i, e);
        }
        for t in 0..2 {
            acc[t] ^= mul_u64(sj[t], qj);
        }
    }
    for (i, o) in out.iter_mut().enumerate().take(l * l) {
        *o = nib(&acc, i);
    }
    acc.zeroize();
}

/// Whether the public `l × l` matrix `m` is singular.
fn singular(m: &[u8], l: usize) -> bool {
    let mut a = [0u8; L2_MAX];
    a[..l * l].copy_from_slice(&m[..l * l]);
    for col in 0..l {
        let Some(p) = (col..l).find(|&r| a[r * l + col] != 0) else {
            return true;
        };
        for c in 0..l {
            a.swap(col * l + c, p * l + c);
        }
        let iv = inv(a[col * l + col]);
        for r in col + 1..l {
            let f = mul(a[r * l + col], iv);
            for c in 0..l {
                a[r * l + c] ^= mul(f, a[col * l + c]);
            }
        }
    }
    false
}

/// `be_invertible_by_add_aS`: adds `1·S, 2·S, …` (cumulatively) to a
/// singular square matrix until it is invertible.
fn make_invertible(m: &mut [u8], s: &Spow, l: usize) {
    if singular(m, l) {
        for f in 1..16u8 {
            for (e, &sv) in m.iter_mut().zip(&s[1][..l * l]) {
                *e ^= mul(f, sv);
            }
            if !singular(m, l) {
                break;
            }
        }
    }
}

/// The fixed, public `(A, B, q₁, q₂)` quadruples: `SHAKE256("SNOVA_ABQ")`,
/// with `A` and `B` made invertible when they are square (`r = l`). `A` and
/// `B` stay nibble-packed (the SHAKE output itself) to keep stack frames
/// small; [`Abq::a`] and [`Abq::b`] unpack one block.
struct Abq {
    /// All `A` blocks (`r²` nibbles each), then all `B` blocks (`l·r`).
    ab: [u8; OA_MAX * (R2_MAX + LR_MAX) / 2],
    q1: [u8; OA_MAX * L_MAX],
    q2: [u8; OA_MAX * L_MAX],
    r2: usize,
    lr: usize,
    b_off: usize,
}

impl Abq {
    fn new(p: &Params, s: &Spow) -> Self {
        let (oa, r2, lr, l) = (p.oa(), p.r2(), p.lr(), p.l);
        let mut abq = Abq {
            ab: [0; OA_MAX * (R2_MAX + LR_MAX) / 2],
            q1: [0; OA_MAX * L_MAX],
            q2: [0; OA_MAX * L_MAX],
            r2,
            lr,
            b_off: oa * r2,
        };
        let mut h = Shake256::new();
        h.update(b"SNOVA_ABQ");
        let mut rd = h.finalize_xof();
        // `o·α·(r² + l·r)` is even for every set, so the q's start on a
        // byte boundary of the stream.
        let ab_nibs = oa * (r2 + lr);
        rd.read(&mut abq.ab[..ab_nibs / 2]);
        let mut qb = [0u8; OA_MAX * L_MAX];
        rd.read(&mut qb[..oa * l]);
        for i in 0..oa * l {
            abq.q1[i] = byte_nib(&qb, i);
            abq.q2[i] = byte_nib(&qb, oa * l + i);
        }
        if p.r == p.l {
            let mut m = [0u8; R2_MAX];
            for k in 0..oa {
                for (off, n) in [(k * r2, r2), (abq.b_off + k * lr, lr)] {
                    abq.unpack(off, &mut m[..n]);
                    make_invertible(&mut m[..n], s, l);
                    for (i, &e) in m.iter().enumerate().take(n) {
                        let at = off + i;
                        let sh = (at % 2) * 4;
                        abq.ab[at / 2] = (abq.ab[at / 2] & !(0xf << sh)) | (e << sh);
                    }
                }
            }
        }
        abq
    }

    fn unpack(&self, off: usize, out: &mut [u8]) {
        for (i, e) in out.iter_mut().enumerate() {
            *e = byte_nib(&self.ab, off + i);
        }
    }

    /// Block `k` of `A` (`r × r`, row-major).
    fn a(&self, k: usize) -> [u8; R2_MAX] {
        let mut m = [0u8; R2_MAX];
        self.unpack(k * self.r2, &mut m[..self.r2]);
        m
    }

    /// Block `k` of `B` (`r × l`, row-major).
    fn b(&self, k: usize) -> [u8; LR_MAX] {
        let mut m = [0u8; LR_MAX];
        self.unpack(self.b_off + k * self.lr, &mut m[..self.lr]);
        m
    }
}

/// `T₁₂` (`v × o` blocks of `l × l`, block `(i, k)` at `i·o + k`): the
/// coefficients `SHAKE256(seed_sk)` taken as nibbles, `l` per block.
fn expand_t12(p: &Params, sk_seed: &[u8], s: &Spow, t12: &mut [u8; O_MAX * V_MAX * L2_MAX]) {
    let (l, l2) = (p.l, p.l2());
    let cnt = p.o * p.v * l;
    let mut bytes = [0u8; O_MAX * V_MAX * L_MAX / 2];
    shake256(&[sk_seed], &mut bytes[..cnt.div_ceil(2)]);
    let mut coef = [0u8; L_MAX];
    for blk in 0..p.o * p.v {
        for (j, c) in coef.iter_mut().enumerate().take(l) {
            *c = byte_nib(&bytes, blk * l + j);
        }
        fqs(&coef[..l], s, l, &mut t12[blk * l2..(blk + 1) * l2]);
    }
    bytes.zeroize();
    coef.zeroize();
}

/// Nibble vectors of `T₁₂`: entry `i·l + kk` holds `T₁₂[i][k][kk][j]` at
/// nibble `k·l + j`.
fn t_vectors(p: &Params, t12: &[u8], tv: &mut [[u64; TL]; V_MAX * L_MAX]) {
    let (l, l2, o) = (p.l, p.l2(), p.o);
    *tv = [[0; TL]; V_MAX * L_MAX];
    for i in 0..p.v {
        for k in 0..o {
            for kk in 0..l {
                for j in 0..l {
                    xor_nib(
                        &mut tv[i * l + kk],
                        k * l + j,
                        t12[(i * o + k) * l2 + kk * l + j],
                    );
                }
            }
        }
    }
}

/// The whipped blocks `W_b[j] = Sᵇ·X[j]` of the first `nvars` signature
/// blocks `x` (`l × r` each): entry `j·l + k` holds `W_b[j][k][c]` at nibble
/// `b·r + c`.
fn whip(p: &Params, s: &Spow, x: &[u8], nvars: usize, wv: &mut [[u64; WL]; N_MAX * L_MAX]) {
    let (l, r, lr) = (p.l, p.r, p.lr());
    *wv = [[0; WL]; N_MAX * L_MAX];
    let mut xm = [[[0u64; 1]; 4]; L_MAX];
    for j in 0..nvars {
        for (kk, m) in xm.iter_mut().enumerate().take(l) {
            *m = multiples(&[pack_strided(&x[j * lr + kk * r..], r, 1)]);
        }
        for b in 0..l {
            for k in 0..l {
                let mut row = [0u64; 1];
                for (kk, m) in xm.iter().enumerate().take(l) {
                    madd_pub(&mut row, m, s[b][k * l + kk]);
                }
                xor_at(&mut wv[j * l + k], b * r, row[0]);
            }
        }
    }
    xm.zeroize();
}

/// One row of a public block matrix times a stack of nibble vectors:
/// `out[i] = Σ_{c,k} P[c][i][k]·vecs[c·l + k]` for the `ncols` blocks
/// (`l × l`) of `prow`. The entries of `P` select buckets; they are public.
fn row_mul<const NL: usize>(
    l: usize,
    prow: &[u8],
    ncols: usize,
    vecs: &[[u64; NL]],
    out: &mut [[u64; NL]; L_MAX],
) {
    let l2 = l * l;
    for (i, o) in out.iter_mut().enumerate().take(l) {
        let mut b = [[0u64; NL]; 16];
        for c in 0..ncols {
            let row = &prow[c * l2 + i * l..c * l2 + i * l + l];
            for (k, &e) in row.iter().enumerate() {
                let v = &vecs[c * l + k];
                let bk = &mut b[usize::from(e & 0xf)];
                for t in 0..NL {
                    bk[t] ^= v[t];
                }
            }
        }
        *o = combine_buckets(&b);
        b.zeroize();
    }
}

/// `sum_t1[a][b] += Wₐ[i]ᵀ·t₀[b][i]` for row `i` of the evaluation: entry
/// `a·r + c` of `acc` holds `sum_t1[a][b][c][d]` at nibble `b·r + d`.
fn acc_t1(p: &Params, wv: &[[u64; WL]], i: usize, t0: &[[u64; WL]; L_MAX], acc: &mut [[u64; WL]]) {
    let (l, r) = (p.l, p.r);
    let mut mt = [[[0u64; WL]; 4]; L_MAX];
    for k in 0..l {
        mt[k] = multiples(&t0[k]);
    }
    for a in 0..l {
        for c in 0..r {
            for k in 0..l {
                madd(&mut acc[a * r + c], &mt[k], nib(&wv[i * l + k], a * r + c));
            }
        }
    }
    mt.zeroize();
}

/// Re-packs the accumulated `sum_t1` as one `r × r` nibble vector per
/// `(mi, a, b)`, entry `mi·l² + a·l + b`.
fn transpose_t1(p: &Params, acc: &[[u64; WL]], st1: &mut [[u64; RL]; M1_MAX * L2_MAX]) {
    let (l, r) = (p.l, p.r);
    *st1 = [[0; RL]; M1_MAX * L2_MAX];
    for mi in 0..p.m1 {
        for a in 0..l {
            for c in 0..r {
                let v = &acc[(mi * l + a) * r + c];
                for b in 0..l {
                    for d in 0..r {
                        xor_nib(
                            &mut st1[mi * l * l + a * l + b],
                            c * r + d,
                            nib(v, b * r + d),
                        );
                    }
                }
            }
        }
    }
}

/// Nibbles `off .. off + n` (`n ≤ 16`) of a nibble vector, packed.
#[inline(always)]
fn get_bits(v: &[u64], off: usize, n: usize) -> u64 {
    let sh = (off % 16) * 4;
    let mut x = v[off / 16] >> sh;
    if sh != 0 && off / 16 + 1 < v.len() {
        x |= v[off / 16 + 1] << (64 - sh);
    }
    if n < 16 {
        x & ((1u64 << (4 * n)) - 1)
    } else {
        x
    }
}

/// Packs `n ≤ 16` field elements of `src` read with stride `stride`.
#[inline(always)]
fn pack_strided(src: &[u8], n: usize, stride: usize) -> u64 {
    let mut v = 0u64;
    for j in 0..n {
        v |= u64::from(src[j * stride]) << (4 * j);
    }
    v
}

/// The four multiples of a one-limb packed row.
#[inline(always)]
fn mult1(x: u64) -> [[u64; 1]; 4] {
    multiples(&[x])
}

/// `out[i] = Σ_k s(i, k)·rows[k]` for packed one-limb rows; `PUB` when the
/// scalars are public.
#[inline(always)]
fn comb_rows<const PUB: bool>(
    ni: usize,
    nk: usize,
    s: impl Fn(usize, usize) -> u8,
    rows: &[[[u64; 1]; 4]],
    out: &mut [u64],
) {
    for (i, o) in out.iter_mut().enumerate().take(ni) {
        let mut acc = [0u64; 1];
        for (k, row) in rows.iter().enumerate().take(nk) {
            if PUB {
                madd_pub(&mut acc, row, s(i, k));
            } else {
                madd(&mut acc, row, s(i, k));
            }
        }
        *o = acc[0];
    }
}

/// Per-quadruple public data in the forms the evaluation uses.
struct Quad {
    /// Multiples of the rows of `B` (`r` rows of `l`).
    b_rows: [[[u64; 1]; 4]; R_MAX],
    /// Multiples of the columns of `A` (`r` columns of `r`).
    a_cols: [[[u64; 1]; 4]; R_MAX],
    /// Multiples of `A`, packed row-major (`r²` nibbles).
    a_all: [[u64; RL]; 4],
    /// Multiples of `Bᵀ`, packed row-major (`l·r` nibbles).
    bt_all: [[u64; WL]; 4],
    q1m: [u8; L2_MAX],
    q2m: [u8; L2_MAX],
}

impl Quad {
    fn new(p: &Params, abq: &Abq, s: &Spow, k: usize) -> Self {
        let (l, r) = (p.l, p.r);
        let am = &abq.a(k);
        let bm = &abq.b(k);
        let mut q = Quad {
            b_rows: [[[0; 1]; 4]; R_MAX],
            a_cols: [[[0; 1]; 4]; R_MAX],
            a_all: [[0; RL]; 4],
            bt_all: [[0; WL]; 4],
            q1m: [0; L2_MAX],
            q2m: [0; L2_MAX],
        };
        let mut a_all = [0u64; RL];
        let mut bt_all = [0u64; WL];
        for j in 0..r {
            q.b_rows[j] = mult1(pack_strided(&bm[j * l..], l, 1));
            q.a_cols[j] = mult1(pack_strided(&am[j..], r, r));
            for c in 0..r {
                xor_nib(&mut a_all, j * r + c, am[j * r + c]);
            }
            for c in 0..l {
                xor_nib(&mut bt_all, c * r + j, bm[j * l + c]);
            }
        }
        q.a_all = multiples(&a_all);
        q.bt_all = multiples(&bt_all);
        fqs(&abq.q1[k * l..(k + 1) * l], s, l, &mut q.q1m);
        fqs(&abq.q2[k * l..(k + 1) * l], s, l, &mut q.q2m);
        q
    }
}

/// The public map's value for equation `mi` (an `r × l` block, row-major):
/// `Σ_α A_α·(Σ_{a,b} q₁[a]q₂[b]·sum_t1[mi'][a][b])·B_α`, `mi' = (mi + α) mod m₁`.
fn eval_equation(p: &Params, abq: &Abq, st1: &[[u64; RL]], mi: usize, out: &mut [u8; LR_MAX]) {
    let (l, r) = (p.l, p.r);
    let mut rows = [0u64; R_MAX];
    for alpha in 0..p.alpha() {
        let mp = (mi + alpha) % p.m1;
        let k = mi * p.alpha() + alpha;
        let mut acc = [0u64; RL];
        for a in 0..l {
            for b in 0..l {
                let c = mul(abq.q1[k * l + a], abq.q2[k * l + b]);
                let v = &st1[mp * l * l + a * l + b];
                for t in 0..RL {
                    acc[t] ^= mul_u64_pub(v[t], c);
                }
            }
        }
        let bm = &abq.b(k);
        let am = &abq.a(k);
        let mut b_rows = [[[0u64; 1]; 4]; R_MAX];
        for (j, br) in b_rows.iter_mut().enumerate().take(r) {
            *br = mult1(pack_strided(&bm[j * l..], l, 1));
        }
        // t₂ = t₁·B, then out += A·t₂, row by row.
        let mut t2 = [0u64; R_MAX];
        comb_rows::<false>(r, r, |i, j| nib(&acc, i * r + j), &b_rows, &mut t2);
        let mut t2m = [[[0u64; 1]; 4]; R_MAX];
        for j in 0..r {
            t2m[j] = mult1(t2[j]);
        }
        let mut o = [0u64; R_MAX];
        comb_rows::<true>(r, r, |i, j| am[i * r + j], &t2m, &mut o);
        for i in 0..r {
            rows[i] ^= o[i];
        }
        acc.zeroize();
        t2.zeroize();
        t2m.zeroize();
        o.zeroize();
    }
    for i in 0..r {
        for c in 0..l {
            out[i * l + c] = nib(&rows[i..], c);
        }
    }
    rows.zeroize();
}

/// `SHAKE256(pk_hash ‖ digest ‖ salt)` as `o·l·r` field elements.
fn hash_target(p: &Params, pk_hash: &[u8], digest: &[u8], salt: &[u8], out: &mut [u8; OLR_MAX]) {
    let mut h = [0u8; OLR_MAX / 2];
    shake256(&[pk_hash, digest, salt], &mut h[..p.hash_len()]);
    for (i, o) in out.iter_mut().enumerate().take(p.olr()) {
        *o = byte_nib(&h, i);
    }
}

/// Packs `gf.len()` field elements two per byte, low nibble first.
fn pack_gf(gf: &[u8], out: &mut [u8]) {
    for (i, pair) in gf.chunks(2).enumerate() {
        out[i] = pair[0] | pair.get(1).map_or(0, |h| h << 4);
    }
}

/// Key generation from `seed = seed_pk ‖ seed_sk`: writes the public key
/// `seed_pk ‖ pack(P₂₂)` and the secret key `seed ‖ SHAKE256(pk)[..48]`.
pub(super) fn keygen(p: &Params, seed: &[u8], pk: &mut [u8], sk: &mut [u8]) {
    let (l, l2, o, v) = (p.l, p.l2(), p.o, p.v);
    let mut seed_pk = [0u8; SEED_PK];
    seed_pk.copy_from_slice(&seed[..SEED_PK]);
    crate::ct::declassify(&seed_pk);
    let s = s_powers(l);
    let mut t12 = [0u8; O_MAX * V_MAX * L2_MAX];
    expand_t12(p, &seed[SEED_PK..SEED_PK + SEED_SK], &s, &mut t12);
    let mut tv = [[0u64; TL]; V_MAX * L_MAX];
    t_vectors(p, &t12, &mut tv);
    let mut ex = Expander::new(&seed_pk, p.aes);

    let pk = &mut pk[..p.pk_len()];
    pk.fill(0);
    pk[..SEED_PK].copy_from_slice(&seed_pk);
    let mut row = [0u8; V_MAX * L2_MAX];
    let mut f = [[0u64; TL]; L_MAX];
    let mut mf = [[[0u64; TL]; 4]; L_MAX];
    let mut p22 = [[0u64; TL]; O_MAX * L_MAX];
    for mi in 0..p.m1 {
        p22 = [[0; TL]; O_MAX * L_MAX];
        for ni in 0..v {
            // Row `ni` of F₁₂ = P₁₁·T₁₂ + P₁₂.
            ex.read_gf((mi * v + ni) * v * l2, &mut row[..v * l2]);
            row_mul(l, &row, v, &tv[..v * l], &mut f);
            ex.read_gf(p.p12_off() + (mi * v + ni) * o * l2, &mut row[..o * l2]);
            for k in 0..o {
                for i in 0..l {
                    for j in 0..l {
                        xor_nib(&mut f[i], k * l + j, row[k * l2 + i * l + j]);
                    }
                }
            }
            // P₂₂[j][k] += T₁₂[ni][j]·F₁₂[ni][k].
            for kk in 0..l {
                mf[kk] = multiples(&f[kk]);
            }
            for j in 0..o {
                for i in 0..l {
                    for kk in 0..l {
                        madd(
                            &mut p22[j * l + i],
                            &mf[kk],
                            t12[(ni * o + j) * l2 + i * l + kk],
                        );
                    }
                }
            }
        }
        // P₂₂[j][k] += Σ P₂₁[j][i]·T₁₂[i][k].
        for j in 0..o {
            ex.read_gf(p.p21_off() + (mi * o + j) * v * l2, &mut row[..v * l2]);
            row_mul(l, &row, v, &tv[..v * l], &mut f);
            for i in 0..l {
                for t in 0..TL {
                    p22[j * l + i][t] ^= f[i][t];
                }
            }
        }
        for j in 0..o {
            for k in 0..o {
                for i in 0..l {
                    for jj in 0..l {
                        let at = ((mi * o + j) * o + k) * l2 + i * l + jj;
                        let e = nib(&p22[j * l + i], k * l + jj);
                        pk[SEED_PK + at / 2] |= e << ((at % 2) * 4);
                    }
                }
            }
        }
    }
    crate::ct::declassify(pk);

    sk[..SEED_PK + SEED_SK].copy_from_slice(&seed[..SEED_PK + SEED_SK]);
    shake256(
        &[pk],
        &mut sk[SEED_PK + SEED_SK..SEED_PK + SEED_SK + PK_HASH],
    );

    t12.zeroize();
    tv.zeroize();
    f.zeroize();
    mf.zeroize();
    p22.zeroize();
}

/// Signing scratch: the evaluation accumulators of one attempt.
struct Accs {
    /// `sum_t1`, entry `(mi·l + a)·r + c` (see [`acc_t1`]).
    t1: [[u64; WL]; M1_MAX * L_MAX * R_MAX],
    /// `Σⱼ F₂₁[mi][k][j]·W_b[j]`, entry `(mi·o + k)·l + i`, nibble `b·r + c`.
    f21: [[u64; WL]; M1_MAX * O_MAX * L_MAX],
    /// `Σⱼ F₁₂[mi][j][k]ᵀ·W_b[j]`, entry `(mi·o + k)·l + i`, nibble `b·r + c`.
    f12: [[u64; WL]; M1_MAX * O_MAX * L_MAX],
}

impl Zeroize for Accs {
    fn zeroize(&mut self) {
        self.t1.zeroize();
        self.f21.zeroize();
        self.f12.zeroize();
    }
}

/// Streams `P₁₁`, `P₁₂` and `P₂₁` once for one signing attempt.
fn accumulate_sign(
    p: &Params,
    ex: &mut Expander,
    t12: &[u8],
    tv: &[[u64; TL]],
    wv: &[[u64; WL]],
    acc: &mut Accs,
) {
    let (l, l2, o, v, r) = (p.l, p.l2(), p.o, p.v, p.r);
    acc.t1 = [[0; WL]; M1_MAX * L_MAX * R_MAX];
    acc.f21 = [[0; WL]; M1_MAX * O_MAX * L_MAX];
    acc.f12 = [[0; WL]; M1_MAX * O_MAX * L_MAX];
    let mut row = [0u8; V_MAX * L2_MAX];
    let mut t0 = [[0u64; WL]; L_MAX];
    let mut f = [[0u64; TL]; L_MAX];
    let mut mt = [[[0u64; WL]; 4]; L_MAX];
    let mut mw = [[[0u64; WL]; 4]; L_MAX];
    for mi in 0..p.m1 {
        for ni in 0..v {
            ex.read_gf((mi * v + ni) * v * l2, &mut row[..v * l2]);
            row_mul(l, &row, v, &wv[..v * l], &mut t0);
            row_mul(l, &row, v, &tv[..v * l], &mut f);
            ex.read_gf(p.p12_off() + (mi * v + ni) * o * l2, &mut row[..o * l2]);
            for k in 0..o {
                for i in 0..l {
                    for j in 0..l {
                        xor_nib(&mut f[i], k * l + j, row[k * l2 + i * l + j]);
                    }
                }
            }
            acc_t1(p, wv, ni, &t0, &mut acc.t1[mi * l * r..(mi + 1) * l * r]);
            for k in 0..l {
                mt[k] = multiples(&t0[k]);
                mw[k] = multiples(&wv[ni * l + k]);
            }
            for k in 0..o {
                let at = (mi * o + k) * l;
                for i in 0..l {
                    for kk in 0..l {
                        madd(
                            &mut acc.f21[at + i],
                            &mt[kk],
                            t12[(ni * o + k) * l2 + i * l + kk],
                        );
                        madd(&mut acc.f12[at + i], &mw[kk], nib(&f[kk], k * l + i));
                    }
                }
            }
        }
        for k in 0..o {
            ex.read_gf(p.p21_off() + (mi * o + k) * v * l2, &mut row[..v * l2]);
            row_mul(l, &row, v, &wv[..v * l], &mut t0);
            for i in 0..l {
                for t in 0..WL {
                    acc.f21[(mi * o + k) * l + i][t] ^= t0[i][t];
                }
            }
        }
    }
    t0.zeroize();
    f.zeroize();
    mt.zeroize();
    mw.zeroize();
}

/// Fills the linear system `(A | y)` of one signing attempt.
///
/// Equation block `mi` gets, for every `α` and oil block `idx`, the
/// coefficients of `A·X_idx·Q₁…B` and `A·X_idxᵀ·Q₂…B` (reference
/// `snova_ref.c`, "compute the coefficients of Xo"): two Kronecker-shaped
/// `lr × lr` blocks, built row by row from packed products.
#[allow(clippy::too_many_arguments)]
fn build_system(
    p: &Params,
    abq: &Abq,
    s: &Spow,
    acc: &Accs,
    st1: &[[u64; RL]],
    target: &[u8],
    g: &mut [[u64; GL]; OLR_MAX],
) {
    let (l, r, lr, o, olr) = (p.l, p.r, p.lr(), p.o, p.olr());
    *g = [[0; GL]; OLR_MAX];
    let mut fvv = [0u8; LR_MAX];
    let mut t1 = [0u64; L_MAX];
    let mut t0 = [0u64; L_MAX];
    let mut t0m = [[[0u64; 1]; 4]; L_MAX];
    let mut x = [0u64; L_MAX];
    let mut prod_a = [0u64; RL];
    let mut prod_b = [0u64; WL];
    for mi in 0..o {
        eval_equation(p, abq, st1, mi, &mut fvv);
        for i in 0..lr {
            xor_nib(&mut g[mi * lr + i], olr, target[mi * lr + i] ^ fvv[i]);
        }
        for alpha in 0..p.alpha() {
            let mp = (mi + alpha) % p.m1;
            let k = mi * p.alpha() + alpha;
            let q = Quad::new(p, abq, s, k);
            let q1 = &abq.q1[k * l..(k + 1) * l];
            let q2 = &abq.q2[k * l..(k + 1) * l];
            for idx in 0..o {
                let at = (mp * o + idx) * l;
                // X = Q₁·(Σ_b q₂[b]·F₂₁W_b)·B (l × l, packed rows).
                for i in 0..l {
                    let mut e = 0;
                    for b in 0..l {
                        e ^= mul_u64_pub(get_bits(&acc.f21[at + i], b * r, r), q2[b]);
                    }
                    t1[i] = e;
                }
                comb_rows::<false>(l, r, |i, j| nib(&t1[i..], j), &q.b_rows, &mut t0);
                for kk in 0..l {
                    t0m[kk] = mult1(t0[kk]);
                }
                comb_rows::<true>(l, l, |i, kk| q.q1m[i * l + kk], &t0m, &mut x);
                // gauss[(ti1, ti2)][(idx, tj1, ·)] += X[tj1][ti2]·A[ti1][·].
                for tj1 in 0..l {
                    for ti2 in 0..l {
                        prod_a = [0; RL];
                        madd(&mut prod_a, &q.a_all, nib(&x[tj1..], ti2));
                        for ti1 in 0..r {
                            xor_at(
                                &mut g[mi * lr + ti1 * l + ti2],
                                idx * lr + tj1 * r,
                                get_bits(&prod_a, ti1 * r, r),
                            );
                        }
                    }
                }
                // X₂ᵀ = Q₂ᵀ·(A·(Σ_b q₁[b]·(F₁₂W_b)ᵀ))ᵀ (l × r, packed rows).
                for i in 0..l {
                    let mut e = 0;
                    for b in 0..l {
                        e ^= mul_u64_pub(get_bits(&acc.f12[at + i], b * r, r), q1[b]);
                    }
                    t1[i] = e;
                }
                comb_rows::<false>(l, r, |i, j| nib(&t1[i..], j), &q.a_cols, &mut t0);
                for kk in 0..l {
                    t0m[kk] = mult1(t0[kk]);
                }
                comb_rows::<true>(l, l, |c, kk| q.q2m[kk * l + c], &t0m, &mut x);
                // gauss[(ti1, ti2)][(idx, tj1, tj2)] += X₂[ti1][tj1]·B[tj2][ti2].
                for ti1 in 0..r {
                    for tj1 in 0..l {
                        prod_b = [0; WL];
                        madd(&mut prod_b, &q.bt_all, nib(&x[tj1..], ti1));
                        for ti2 in 0..l {
                            xor_at(
                                &mut g[mi * lr + ti1 * l + ti2],
                                idx * lr + tj1 * r,
                                get_bits(&prod_b, ti2 * r, r),
                            );
                        }
                    }
                }
            }
        }
    }
    fvv.zeroize();
    t1.zeroize();
    t0.zeroize();
    t0m.zeroize();
    x.zeroize();
    prod_a.zeroize();
    prod_b.zeroize();
}

/// Constant-time Gaussian elimination of the `n × (n + 1)` system `g`;
/// writes the solution and returns `true`, or returns `false` when the
/// system is singular (that verdict, a property of a random system that
/// leads to a fresh attempt, is the only declassified value).
fn solve(n: usize, g: &mut [[u64; GL]; OLR_MAX], sol: &mut [u8; OLR_MAX]) -> bool {
    let nl = (n + 1).div_ceil(16);
    let mut bad = 0u64;
    let mut m = [[0u64; GL]; 4];
    for i in 0..n {
        let li = i / 16;
        let (top, rest) = g.split_at_mut(i + 1);
        let gi = &mut top[i];
        let rest = &mut rest[..n - i - 1];
        // A zero pivot gets every later row added in (masked), which is a
        // row operation like any other: the solution is unchanged.
        for gj in rest.iter() {
            let z = zero_mask(nib(gi, i));
            for t in li..nl {
                gi[t] ^= z & gj[t];
            }
        }
        let piv = nib(gi, i);
        bad |= zero_mask(piv);
        let iv = inv(piv);
        for t in li..nl {
            gi[t] = mul_u64(gi[t], iv);
        }
        m = multiples(gi);
        for gj in rest.iter_mut() {
            let fct = nib(gj, i);
            madd(gj, &m, fct);
        }
    }
    m.zeroize();
    if crate::ct::declassify_value(bad) != 0 {
        return false;
    }
    for i in (0..n).rev() {
        let mut e = nib(&g[i], n);
        for k in i + 1..n {
            e ^= mul(nib(&g[i], k), sol[k]);
        }
        sol[i] = e;
    }
    true
}

/// Signing with an explicit salt: writes `pack(sig) ‖ salt` into `sig`.
pub(super) fn sign(
    p: &Params,
    sk: &[u8],
    msg: &[u8],
    salt: &[u8; SALT],
    sig: &mut [u8],
) -> Result<(), Error> {
    let (l, l2, lr, o, v, n) = (p.l, p.l2(), p.lr(), p.o, p.v, p.n());
    let mut seed_pk = [0u8; SEED_PK];
    seed_pk.copy_from_slice(&sk[..SEED_PK]);
    crate::ct::declassify(&seed_pk);
    let sk_seed = &sk[SEED_PK..SEED_PK + SEED_SK];
    let mut pk_hash = [0u8; PK_HASH];
    pk_hash.copy_from_slice(&sk[SEED_PK + SEED_SK..SEED_PK + SEED_SK + PK_HASH]);
    crate::ct::declassify(&pk_hash);
    crate::ct::declassify(salt);

    let mut digest = [0u8; DIGEST];
    shake256(&[msg], &mut digest);
    let mut target = [0u8; OLR_MAX];
    hash_target(p, &pk_hash, &digest, salt, &mut target);

    let s = s_powers(l);
    let mut t12 = [0u8; O_MAX * V_MAX * L2_MAX];
    expand_t12(p, sk_seed, &s, &mut t12);
    let mut tv = [[0u64; TL]; V_MAX * L_MAX];
    t_vectors(p, &t12, &mut tv);
    let abq = Abq::new(p, &s);
    let mut ex = Expander::new(&seed_pk, p.aes);

    let mut vin = [0u8; N_MAX * LR_MAX];
    let mut vb = [0u8; V_MAX * LR_MAX / 2];
    let mut wv = [[0u64; WL]; N_MAX * L_MAX];
    let mut acc = Accs {
        t1: [[0; WL]; M1_MAX * L_MAX * R_MAX],
        f21: [[0; WL]; M1_MAX * O_MAX * L_MAX],
        f12: [[0; WL]; M1_MAX * O_MAX * L_MAX],
    };
    let mut st1 = [[0u64; RL]; M1_MAX * L2_MAX];
    let mut g = [[0u64; GL]; OLR_MAX];
    let mut sol = [0u8; OLR_MAX];

    let mut result = Err(Error::SigningFailed);
    for ctr in 1u8..=254 {
        // Vinegar: SHAKE256(seed_sk ‖ digest ‖ salt ‖ ctr).
        shake256(
            &[sk_seed, &digest, salt, &[ctr]],
            &mut vb[..(v * lr).div_ceil(2)],
        );
        for (i, x) in vin.iter_mut().enumerate().take(v * lr) {
            *x = byte_nib(&vb, i);
        }
        whip(p, &s, &vin, v, &mut wv);
        accumulate_sign(p, &mut ex, &t12, &tv, &wv, &mut acc);
        transpose_t1(p, &acc.t1, &mut st1);
        build_system(p, &abq, &s, &acc, &st1, &target, &mut g);
        if !solve(p.olr(), &mut g, &mut sol) {
            continue;
        }
        // Vinegar blocks += T₁₂·X; oil blocks = X.
        for ni in 0..v {
            for mi in 0..o {
                mat_mul_add(
                    &mut vin[ni * lr..(ni + 1) * lr],
                    &t12[(ni * o + mi) * l2..(ni * o + mi + 1) * l2],
                    &sol[mi * lr..(mi + 1) * lr],
                    l,
                    l,
                    p.r,
                );
            }
        }
        vin[v * lr..n * lr].copy_from_slice(&sol[..o * lr]);
        let body = (n * lr).div_ceil(2);
        pack_gf(&vin[..n * lr], &mut sig[..body]);
        crate::ct::declassify(&sig[..body]);
        sig[body..body + SALT].copy_from_slice(salt);
        result = Ok(());
        break;
    }
    if result.is_err() {
        sig[..p.sig_len()].fill(0);
    }

    t12.zeroize();
    tv.zeroize();
    vin.zeroize();
    vb.zeroize();
    wv.zeroize();
    acc.zeroize();
    st1.zeroize();
    g.zeroize();
    sol.zeroize();
    result
}

/// Verification of `sig` over `msg` under the public key `pk`.
pub(super) fn verify(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != p.sig_len() || pk.len() != p.pk_len() {
        return false;
    }
    let (l, l2, lr, o, v, n, r) = (p.l, p.l2(), p.lr(), p.o, p.v, p.n(), p.r);
    let cnt = n * lr;
    let body = cnt.div_ceil(2);
    if cnt % 2 == 1 && sig[body - 1] & 0xf0 != 0 {
        return false;
    }
    let mut x = [0u8; N_MAX * LR_MAX];
    for (i, e) in x.iter_mut().enumerate().take(cnt) {
        *e = byte_nib(sig, i);
    }
    let salt = &sig[body..body + SALT];

    let mut pk_hash = [0u8; PK_HASH];
    shake256(&[pk], &mut pk_hash);
    let mut digest = [0u8; DIGEST];
    shake256(&[msg], &mut digest);
    let mut target = [0u8; OLR_MAX];
    hash_target(p, &pk_hash, &digest, salt, &mut target);

    let s = s_powers(l);
    let abq = Abq::new(p, &s);
    let mut seed_pk = [0u8; SEED_PK];
    seed_pk.copy_from_slice(&pk[..SEED_PK]);
    let mut ex = Expander::new(&seed_pk, p.aes);
    let p22 = &pk[SEED_PK..];

    let mut wv = [[0u64; WL]; N_MAX * L_MAX];
    whip(p, &s, &x, n, &mut wv);
    let mut acc = [[0u64; WL]; M1_MAX * L_MAX * R_MAX];
    let mut row = [0u8; N_MAX * L2_MAX];
    let mut t0 = [[0u64; WL]; L_MAX];
    for mi in 0..p.m1 {
        for ni in 0..n {
            if ni < v {
                ex.read_gf((mi * v + ni) * v * l2, &mut row[..v * l2]);
                ex.read_gf(
                    p.p12_off() + (mi * v + ni) * o * l2,
                    &mut row[v * l2..n * l2],
                );
            } else {
                let oi = ni - v;
                ex.read_gf(p.p21_off() + (mi * o + oi) * v * l2, &mut row[..v * l2]);
                let base = (mi * o + oi) * o * l2;
                for (e, dst) in row[v * l2..n * l2].iter_mut().enumerate() {
                    *dst = byte_nib(p22, base + e);
                }
            }
            row_mul(l, &row, n, &wv[..n * l], &mut t0);
            acc_t1(p, &wv, ni, &t0, &mut acc[mi * l * r..(mi + 1) * l * r]);
        }
    }
    let mut st1 = [[0u64; RL]; M1_MAX * L2_MAX];
    transpose_t1(p, &acc, &mut st1);
    let mut ok = true;
    let mut out = [0u8; LR_MAX];
    for mi in 0..o {
        eval_equation(p, &abq, &st1, mi, &mut out);
        ok &= out[..lr] == target[mi * lr..(mi + 1) * lr];
    }
    ok
}
