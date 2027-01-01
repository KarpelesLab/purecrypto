//! MAYO key generation, signing and verification (Round 3 specification,
//! Algorithms 1–8), generic over the m-vector limb count `NL = ⌈m/16⌉`.
//!
//! The expanded maps are never stored. `P⁽¹⁾`/`P⁽²⁾` are regenerated row by
//! row from the random-access AES-128-CTR stream (see [`super::prf`]) and
//! folded straight into the small accumulators each algorithm actually
//! needs:
//!
//! * key generation computes `P⁽³⁾ = Upper(Oᵀ(P⁽¹⁾O + P⁽²⁾))` one row of
//!   `P⁽¹⁾O + P⁽²⁾` at a time (an `o × o` accumulator);
//! * signing never forms `L = (P⁽¹⁾ + P⁽¹⁾ᵀ)O + P⁽²⁾`: row `t` of `vᵢᵀL` needs
//!   row `t` *and* column `t` of `P⁽¹⁾`, and columns are gathered sixteen at a
//!   time from contiguous row segments;
//! * verification accumulates `sᵢᵀ P sⱼ` row by row of `P`.
//!
//! Secret-dependent work (everything touching `O`, the `vᵢ`, `r` and the
//! linear system) is branch-free and table-free; the only data-dependent
//! control flow is the public restart decision of the signing loop.

use super::gf16::{
    add, decode_vec, encode_vec, inv, madd, mul, mul_u64, mul_z, multiples, nibble, pack, unpack,
};
use super::prf::AesPrf;
use super::{Error, Params};
use crate::zeroize::Zeroize;

pub(super) const N_MAX: usize = 154;
pub(super) const M_MAX: usize = 142;
pub(super) const O_MAX: usize = 13;
pub(super) const K_MAX: usize = 12;
pub(super) const V_MAX: usize = 142;
/// Largest `k·o` (MAYO_5).
const KO_MAX: usize = 144;
/// Largest `k(k+1)/2` (MAYO_5).
const KK_MAX: usize = 78;
/// Largest `(n-o)·o` (MAYO_5).
const VO_MAX: usize = 1704;
const M_BYTES_MAX: usize = M_MAX / 2;
const O_BYTES_MAX: usize = VO_MAX / 2;
const DIGEST_MAX: usize = 64;
pub(super) const SALT_MAX: usize = 40;
const SEED_MAX: usize = 40;
/// Largest `k·⌈v/2⌉ + ⌈ko/2⌉` (MAYO_5).
const VR_BYTES_MAX: usize = 12 * 71 + 72;
/// Columns of the augmented system `(A | y)`.
const A_COLS_MAX: usize = KO_MAX + 1;
/// Limbs of one nibble-packed row of `(A | y)`.
const ROW_LEN_MAX: usize = A_COLS_MAX.div_ceil(16);
/// `seed_pk` length, the same for every parameter set.
const PK_SEED: usize = 16;

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    use crate::hash::{ExtendableOutput, Shake256};
    let mut h = Shake256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize_into(out);
}

/// Index of `(r, c)`, `r ≤ c`, in a row-major upper-triangular `dim × dim`
/// sequence.
#[inline]
const fn tri_index(dim: usize, r: usize, c: usize) -> usize {
    r * (2 * dim + 1 - r) / 2 + (c - r)
}

/// For each power `l` of `z`, the pair `(i, j)`, `i ≤ j`, with `Z[i][j] = zˡ`.
fn label_pos(p: &Params) -> [(u8, u8); KK_MAX] {
    let mut pos = [(0u8, 0u8); KK_MAX];
    for i in 0..p.k {
        for j in i..p.k {
            pos[p.z[i * p.k + j] as usize] = (i as u8, j as u8);
        }
    }
    pos
}

/// The tail of `f(z)` packed one coefficient per nibble.
fn ftail(p: &Params) -> u64 {
    p.f_tail
        .iter()
        .enumerate()
        .fold(0, |acc, (i, &c)| acc | (u64::from(c) << (4 * i)))
}

/// Calls `f(i, mvec)` for the `count` m-vectors stored back to back at byte
/// `off` of `prf`'s stream.
#[inline(always)]
fn for_each_mvec<const NL: usize>(
    prf: &AesPrf,
    mb: usize,
    off: usize,
    count: usize,
    mut f: impl FnMut(usize, &[u64; NL]),
) {
    const CHUNK: usize = 16;
    let mut buf = [0u8; CHUNK * M_BYTES_MAX];
    let mut i = 0;
    while i < count {
        let c = (count - i).min(CHUNK);
        prf.read(off + i * mb, &mut buf[..c * mb]);
        for e in 0..c {
            f(i + e, &unpack::<NL>(&buf[e * mb..(e + 1) * mb]));
        }
        i += c;
    }
}

/// `S ← SHAKE256(seed_sk)`: `seed_pk` and the decoded oil matrix `O`
/// (row-major `(n-o) × o`).
fn expand_seed(p: &Params, seed_sk: &[u8], seed_pk: &mut [u8; PK_SEED], om: &mut [u8; VO_MAX]) {
    let mut s = [0u8; PK_SEED + O_BYTES_MAX];
    let len = PK_SEED + p.o_bytes();
    shake256(&[seed_sk], &mut s[..len]);
    seed_pk.copy_from_slice(&s[..PK_SEED]);
    decode_vec(&s[PK_SEED..len], &mut om[..p.v() * p.o]);
    s.zeroize();
}

/// `MAYO.CompactKeyGen` from a given `seed_sk` (Algorithm 4, lines 5–19):
/// writes `cpk = seed_pk ‖ Encode_P3(P⁽³⁾)`.
pub(super) fn keygen<const NL: usize>(p: &Params, seed_sk: &[u8], cpk: &mut [u8]) {
    let (v, o, mb) = (p.v(), p.o, p.m_bytes());
    let mut seed_pk = [0u8; PK_SEED];
    let mut om = [0u8; VO_MAX];
    expand_seed(p, seed_sk, &mut seed_pk, &mut om);
    let prf = AesPrf::new(&seed_pk, &[0; 16]);

    // q = Oᵀ (P⁽¹⁾ O + P⁽²⁾), accumulated over the rows r of P⁽¹⁾O + P⁽²⁾.
    let mut q = [[0u64; NL]; O_MAX * O_MAX];
    let mut row = [[0u64; NL]; O_MAX];
    let mut mu = [[0u64; NL]; 4];
    for r in 0..v {
        for_each_mvec(&prf, mb, p.p1_bytes() + r * o * mb, o, |c, e| {
            row[c] = *e;
        });
        for_each_mvec(
            &prf,
            mb,
            tri_index(v, r, r) * mb,
            v - r,
            |i, e: &[u64; NL]| {
                let t = r + i;
                let mu = multiples(e);
                for (c, acc) in row[..o].iter_mut().enumerate() {
                    madd(acc, &mu, om[t * o + c]);
                }
            },
        );
        for b in 0..o {
            mu = multiples(&row[b]);
            for a in 0..o {
                madd(&mut q[a * o + b], &mu, om[r * o + a]);
            }
        }
    }

    cpk[..PK_SEED].copy_from_slice(&seed_pk);
    let mut idx = 0;
    for a in 0..o {
        for b in a..o {
            let mut e = q[a * o + b];
            if a != b {
                add(&mut e, &q[b * o + a]);
            }
            let at = PK_SEED + idx * mb;
            pack(&e, &mut cpk[at..at + mb]);
            idx += 1;
        }
    }
    crate::ct::declassify(cpk);

    om.zeroize();
    q.zeroize();
    row.zeroize();
    mu.zeroize();
}

/// All-ones iff `a == b`.
#[inline(always)]
fn ct_eq_mask(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    ((d | d.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// All-ones iff `a > b` (both below 2⁶³).
#[inline(always)]
fn ct_gt_mask(a: u64, b: u64) -> u64 {
    (b.wrapping_sub(a) >> 63).wrapping_neg()
}

/// `EF` (Algorithm 1) in constant time, on the row-major byte matrix `a`
/// (`nrows × ncols`, one element per byte).
///
/// This is the reference implementation's constant-time formulation, kept
/// operation for operation: the pivot is searched for between the rows a
/// full-rank matrix allows (`max(0, col + nrows - ncols) ..= col`, plus a
/// 32-row window), so the outputs are identical to the reference in every
/// case, including the rank-deficient ones the signer then rejects.
fn ef(a: &mut [u8], nrows: usize, ncols: usize) {
    let row_len = ncols.div_ceil(16);
    let mut packed = [0u64; M_MAX * ROW_LEN_MAX];
    for i in 0..nrows {
        for j in 0..ncols {
            packed[i * row_len + j / 16] |= u64::from(a[i * ncols + j]) << ((j % 16) * 4);
        }
    }

    // The pivot row is secret; the pivot column is not.
    let mut pivot_row: u64 = 0;
    let mut prow = [0u64; ROW_LEN_MAX];
    let mut prow2 = [0u64; ROW_LEN_MAX];
    let mut mu = [[0u64; ROW_LEN_MAX]; 4];
    for pivot_col in 0..ncols {
        let lower = (pivot_col + nrows).saturating_sub(ncols);
        let upper = (nrows - 1).min(pivot_col);

        prow = [0; ROW_LEN_MAX];
        let mut pivot = 0u8;
        let mut pivot_is_zero = u64::MAX;
        for row in lower..=(nrows - 1).min(upper + 32) {
            let is_pivot_row = ct_eq_mask(row as u64, pivot_row);
            let below = ct_gt_mask(row as u64, pivot_row);
            // Opaque, so LLVM cannot turn the masked accumulation below
            // into a branch on the (secret) pivot row; it did.
            let sel = core::hint::black_box(is_pivot_row | (below & pivot_is_zero));
            for j in 0..row_len {
                prow[j] ^= sel & packed[row * row_len + j];
            }
            pivot = nibble(&prow, pivot_col);
            pivot_is_zero = ct_eq_mask(u64::from(pivot), 0);
        }

        // Normalise the pivot row to a leading one.
        let inverse = inv(pivot);
        for j in 0..row_len {
            prow2[j] = mul_u64(prow[j], inverse);
        }

        // Write it to the pivot row, if a pivot was found.
        for row in lower..=upper {
            let do_copy = core::hint::black_box(ct_eq_mask(row as u64, pivot_row) & !pivot_is_zero);
            for j in 0..row_len {
                let cell = &mut packed[row * row_len + j];
                *cell = (!do_copy & *cell) | (do_copy & prow2[j]);
            }
        }

        // Eliminate below the pivot row.
        for j in 0..row_len {
            let m1 = super::gf16::mul_x(prow2[j]);
            let m2 = super::gf16::mul_x(m1);
            mu[0][j] = prow2[j];
            mu[1][j] = m1;
            mu[2][j] = m2;
            mu[3][j] = super::gf16::mul_x(m2);
        }
        for row in lower..nrows {
            let below = ct_gt_mask(row as u64, pivot_row) as u8;
            let s = below & nibble(&packed[row * row_len..], pivot_col);
            let (m0, m1, m2, m3) = (
                super::gf16::bit_mask(s, 0),
                super::gf16::bit_mask(s, 1),
                super::gf16::bit_mask(s, 2),
                super::gf16::bit_mask(s, 3),
            );
            for j in 0..row_len {
                packed[row * row_len + j] ^=
                    (mu[0][j] & m0) ^ (mu[1][j] & m1) ^ (mu[2][j] & m2) ^ (mu[3][j] & m3);
            }
        }

        pivot_row += !pivot_is_zero & 1;
    }

    for i in 0..nrows {
        for j in 0..ncols {
            a[i * ncols + j] = nibble(&packed[i * row_len..], j);
        }
    }
    packed.zeroize();
    prow.zeroize();
    prow2.zeroize();
    mu.zeroize();
}

/// `SampleSolution(A, y, r)` (Algorithm 2). `a` is the row-major `m × (ko+1)`
/// augmented matrix (its last column is overwritten); `x` receives the
/// solution. Returns whether `A` had full rank.
fn sample_solution(p: &Params, a: &mut [u8], y: &[u8], r: &[u8], x: &mut [u8; KO_MAX + 1]) -> bool {
    let (m, ko) = (p.m, p.k * p.o);
    let cols = ko + 1;
    x[..ko].copy_from_slice(&r[..ko]);

    // y - A r into the last column.
    for i in 0..m {
        let mut ar = 0u8;
        for q in 0..ko {
            ar ^= mul(a[i * cols + q], r[q]);
        }
        a[i * cols + ko] = y[i] ^ ar;
    }

    ef(a, m, cols);

    // Restarting is public: the rank of A is not a secret worth keeping.
    let full_rank = a[(m - 1) * cols..(m - 1) * cols + ko]
        .iter()
        .fold(0u8, |acc, &e| acc | e);
    if crate::ct::declassify_value(full_rank) == 0 {
        return false;
    }

    // Constant-time back substitution: the pivot of each row is the first
    // nonzero entry, searched for in the same window as the reference.
    for row in (0..m).rev() {
        let mut finished = 0u8;
        let upper = (row + 32 / (m - row)).min(ko);
        for col in row..=upper {
            let e = a[row * cols + col];
            let correct = ((e | e.wrapping_neg()) >> 7).wrapping_neg() & !finished;
            let u = correct & a[row * cols + cols - 1];
            x[col] ^= u;
            for i in 0..row {
                a[i * cols + cols - 1] ^= mul(u, a[i * cols + col]);
            }
            finished |= correct;
        }
    }
    true
}

/// Per-attempt signing state for row/column passes over `P⁽¹⁾`:
/// `mm[j][c]` = column `c` of `Mⱼ = vⱼᵀL` (with `L` implicit) and
/// `vpv[i][j] = vᵢᵀ P⁽¹⁾ vⱼ`.
#[allow(clippy::type_complexity, clippy::needless_range_loop)]
fn compute_m_vpv<const NL: usize>(
    p: &Params,
    prf: &AesPrf,
    om: &[u8; VO_MAX],
    vd: &[[u8; V_MAX]; K_MAX],
    mm: &mut [[[u64; NL]; O_MAX]; K_MAX],
    vpv: &mut [[[u64; NL]; K_MAX]; K_MAX],
) {
    const B: usize = 16;
    let (v, o, k, mb) = (p.v(), p.o, p.k, p.m_bytes());
    *mm = [[[0; NL]; O_MAX]; K_MAX];
    *vpv = [[[0; NL]; K_MAX]; K_MAX];

    // vp[t - t0][j] = Σ_{r<t} vⱼ[r] P⁽¹⁾[r][t] for a block of B columns t.
    let mut vp = [[[0u64; NL]; K_MAX]; B];
    let mut ofd = [[0u64; NL]; K_MAX];
    let mut wm = [[0u64; NL]; 4];
    let mut fm = [[0u64; NL]; 4];
    let mut t0 = 0;
    while t0 < v {
        let t1 = (t0 + B).min(v);
        vp = [[[0; NL]; K_MAX]; B];
        for r in 0..t1 {
            let start = (r + 1).max(t0);
            if start >= t1 {
                continue;
            }
            for_each_mvec(prf, mb, tri_index(v, r, start) * mb, t1 - start, |i, e| {
                let mu = multiples(e);
                for (j, acc) in vp[start + i - t0][..k].iter_mut().enumerate() {
                    madd(acc, &mu, vd[j][r]);
                }
            });
        }
        for t in t0..t1 {
            // Row t: ofd[j] = Σ_{c>t} P⁽¹⁾[t][c] vⱼ[c], and the diagonal entry.
            ofd = [[0; NL]; K_MAX];
            let mut diag = [0u64; NL];
            for_each_mvec(prf, mb, tri_index(v, t, t) * mb, v - t, |i, e| {
                if i == 0 {
                    diag = *e;
                    return;
                }
                let mu = multiples(e);
                for (j, acc) in ofd[..k].iter_mut().enumerate() {
                    madd(acc, &mu, vd[j][t + i]);
                }
            });
            let dmu = multiples(&diag);
            for j in 0..k {
                // Row t of vⱼᵀ(P⁽¹⁾ + P⁽¹⁾ᵀ): the diagonal cancels.
                let mut w = vp[t - t0][j];
                add(&mut w, &ofd[j]);
                wm = multiples(&w);
                for (c, acc) in mm[j][..o].iter_mut().enumerate() {
                    madd(acc, &wm, om[t * o + c]);
                }
                // (P⁽¹⁾ vⱼ)[t], diagonal included, for vᵢᵀ P⁽¹⁾ vⱼ.
                let mut full = ofd[j];
                madd(&mut full, &dmu, vd[j][t]);
                fm = multiples(&full);
                for (i, row) in vpv[..k].iter_mut().enumerate() {
                    madd(&mut row[j], &fm, vd[i][t]);
                }
                w.zeroize();
                full.zeroize();
            }
        }
        t0 = t1;
    }

    // + vⱼᵀ P⁽²⁾.
    for_each_mvec(prf, mb, p.p1_bytes(), v * o, |idx, e| {
        let (r, c) = (idx / o, idx % o);
        let mu = multiples(e);
        for j in 0..k {
            madd(&mut mm[j][c], &mu, vd[j][r]);
        }
    });
    vp.zeroize();
    ofd.zeroize();
    wm.zeroize();
    fm.zeroize();
}

/// The SHAKE256 output `t ‖ seed_Λ ‖ iv_Λ` (Algorithm 7, line 11).
fn hash_target(p: &Params, digest: &[u8], salt: &[u8], h: &mut [u8; M_BYTES_MAX + 32]) {
    shake256(&[digest, salt], &mut h[..p.m_bytes() + 32]);
}

fn lambda_prf(p: &Params, h: &[u8; M_BYTES_MAX + 32]) -> AesPrf {
    let mb = p.m_bytes();
    let key: &[u8; 16] = h[mb..mb + 16].try_into().expect("16 bytes");
    let iv: &[u8; 16] = h[mb + 16..mb + 32].try_into().expect("16 bytes");
    AesPrf::new(key, iv)
}

/// `MAYO.API.sign` without the message copy: `MAYO.ExpandSK` + `MAYO.Sign`
/// (Algorithms 5 and 7) with the randomiser `rnd` (`salt_bytes` long; all
/// zero for deterministic signing). Writes `sig_bytes` into `sig`.
pub(super) fn sign<const NL: usize>(
    p: &Params,
    csk: &[u8],
    msg: &[u8],
    rnd: &[u8],
    sig: &mut [u8],
) -> Result<(), Error> {
    let (n, m, o, k, v, mb) = (p.n, p.m, p.o, p.k, p.v(), p.m_bytes());
    let ko = k * o;
    let kk = k * (k + 1) / 2;
    let (dl, sl, kl) = (p.digest, p.salt, p.sk_seed);
    let (vbytes, rbytes) = (p.v_bytes(), p.r_bytes());

    let mut seed_pk = [0u8; PK_SEED];
    let mut om = [0u8; VO_MAX];
    expand_seed(p, csk, &mut seed_pk, &mut om);

    // tmp = M_digest ‖ salt ‖ seed_sk ‖ ctr
    let mut tmp = [0u8; DIGEST_MAX + SALT_MAX + SEED_MAX + 1];
    shake256(&[msg], &mut tmp[..dl]);
    let mut salt = [0u8; SALT_MAX];
    shake256(&[&tmp[..dl], rnd, csk], &mut salt[..sl]);
    crate::ct::declassify(&salt[..sl]);
    tmp[dl..dl + sl].copy_from_slice(&salt[..sl]);
    tmp[dl + sl..dl + sl + kl].copy_from_slice(csk);
    let mut h = [0u8; M_BYTES_MAX + 32];
    hash_target(p, &tmp[..dl], &salt[..sl], &mut h);
    let t = unpack::<NL>(&h[..mb]);
    let prf_p = AesPrf::new(&seed_pk, &[0; 16]);
    let prf_l = lambda_prf(p, &h);
    let ftail = ftail(p);
    let pos = label_pos(p);

    let mut vr = [0u8; VR_BYTES_MAX];
    let mut vd = [[0u8; V_MAX]; K_MAX];
    let mut rr = [0u8; KO_MAX];
    let mut mm = [[[0u64; NL]; O_MAX]; K_MAX];
    let mut vpv = [[[0u64; NL]; K_MAX]; K_MAX];
    let mut lv = [[0u64; NL]; K_MAX];
    let mut acc = [[0u64; NL]; KO_MAX];
    let mut a = [0u8; M_MAX * A_COLS_MAX];
    let mut x = [0u8; KO_MAX + 1];
    let mut y = [0u8; M_MAX];
    let mut yv = [0u64; NL];
    let cols = ko + 1;
    let mut found = false;

    for ctr in 0..=255u8 {
        tmp[dl + sl + kl] = ctr;
        let vlen = k * vbytes + rbytes;
        shake256(&[&tmp[..dl + sl + kl + 1]], &mut vr[..vlen]);
        for (i, vi) in vd[..k].iter_mut().enumerate() {
            decode_vec(&vr[i * vbytes..(i + 1) * vbytes], &mut vi[..v]);
        }
        decode_vec(&vr[k * vbytes..vlen], &mut rr[..ko]);

        compute_m_vpv::<NL>(p, &prf_p, &om, &vd, &mut mm, &mut vpv);

        // Λ: M₀ += Λ_v O + Λ_o, and lv[i] = Λ_v vᵢ.
        lv = [[0; NL]; K_MAX];
        for_each_mvec(&prf_l, mb, 0, n, |r, e| {
            if r < v {
                let mu = multiples(e);
                for (c, acc) in mm[0][..o].iter_mut().enumerate() {
                    madd(acc, &mu, om[r * o + c]);
                }
                for (i, acc) in lv[..k].iter_mut().enumerate() {
                    madd(acc, &mu, vd[i][r]);
                }
            } else {
                add(&mut mm[0][r - v], e);
            }
        });

        // y = t - Σ E_ij u_ij - Σ E_i0 Λ_v vᵢ, by Horner in z.
        yv = [0; NL];
        for &(i, j) in pos[..kk].iter().rev() {
            let (i, j) = (i as usize, j as usize);
            mul_z(&mut yv, m, ftail);
            add(&mut yv, &vpv[i][j]);
            if i != j {
                add(&mut yv, &vpv[j][i]);
            }
            if i == 0 {
                add(&mut yv, &lv[j]);
            }
        }
        add(&mut yv, &t);
        for (e, ye) in y[..m].iter_mut().enumerate() {
            *ye = nibble(&yv, e);
        }

        // A: block i gets E_ij Mⱼ, block j gets E_ij Mᵢ, by Horner in z.
        acc = [[0; NL]; KO_MAX];
        for &(i, j) in pos[..kk].iter().rev() {
            let (i, j) = (i as usize, j as usize);
            for col in acc[..ko].iter_mut() {
                mul_z(col, m, ftail);
            }
            for c in 0..o {
                add(&mut acc[i * o + c], &mm[j][c]);
                if i != j {
                    add(&mut acc[j * o + c], &mm[i][c]);
                }
            }
        }
        for row in 0..m {
            for (q, col) in acc[..ko].iter().enumerate() {
                a[row * cols + q] = nibble(col, row);
            }
            a[row * cols + ko] = 0;
        }

        if sample_solution(p, &mut a[..m * cols], &y, &rr, &mut x) {
            // Defensive: accept x only if it really solves A x = y (it
            // always does when A has full rank; the check costs ko
            // m-vector operations and guards against ever releasing a
            // signature that does not verify).
            let mut ax = [0u64; NL];
            let mut mu = [[0u64; NL]; 4];
            for (q, col) in acc[..ko].iter().enumerate() {
                mu = multiples(col);
                madd(&mut ax, &mu, x[q]);
            }
            let mut diff = 0u64;
            for l in 0..NL {
                diff |= ax[l] ^ yv[l];
            }
            ax.zeroize();
            mu.zeroize();
            if crate::ct::declassify_value(diff) == 0 {
                found = true;
                break;
            }
        }
    }

    let result = if found {
        // sᵢ = (vᵢ + O xᵢ) ‖ xᵢ
        let mut s = [0u8; K_MAX * N_MAX];
        for i in 0..k {
            for r in 0..v {
                let mut e = vd[i][r];
                for c in 0..o {
                    e ^= mul(om[r * o + c], x[i * o + c]);
                }
                s[i * n + r] = e;
            }
            s[i * n + v..i * n + n].copy_from_slice(&x[i * o..i * o + o]);
        }
        let sb = (k * n).div_ceil(2);
        encode_vec(&s[..k * n], &mut sig[..sb]);
        crate::ct::declassify(&sig[..sb]);
        sig[p.sig_bytes() - sl..p.sig_bytes()].copy_from_slice(&salt[..sl]);
        s.zeroize();
        Ok(())
    } else {
        sig.fill(0);
        Err(Error::SigningFailed)
    };

    om.zeroize();
    tmp.zeroize();
    vr.zeroize();
    vd.zeroize();
    rr.zeroize();
    mm.zeroize();
    vpv.zeroize();
    lv.zeroize();
    acc.zeroize();
    a.zeroize();
    x.zeroize();
    y.zeroize();
    yv.zeroize();
    result
}

/// `MAYO.ExpandPK` + `MAYO.Verify` (Algorithms 6 and 8). Lengths of `cpk`
/// and `sig` are checked by the caller.
pub(super) fn verify<const NL: usize>(p: &Params, cpk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (n, o, k, v, mb) = (p.n, p.o, p.k, p.v(), p.m_bytes());
    let kk = k * (k + 1) / 2;
    let sl = p.salt;
    let salt = &sig[p.sig_bytes() - sl..p.sig_bytes()];
    let mut s = [0u8; K_MAX * N_MAX];
    decode_vec(&sig[..(k * n).div_ceil(2)], &mut s[..k * n]);

    let mut digest = [0u8; DIGEST_MAX];
    shake256(&[msg], &mut digest[..p.digest]);
    let mut h = [0u8; M_BYTES_MAX + 32];
    hash_target(p, &digest[..p.digest], salt, &mut h);
    let t = unpack::<NL>(&h[..mb]);
    let seed_pk: &[u8; PK_SEED] = cpk[..PK_SEED].try_into().expect("16 bytes");
    let prf_p = AesPrf::new(seed_pk, &[0; 16]);
    let prf_l = lambda_prf(p, &h);

    // sps[i][j] = sᵢᵀ P sⱼ, accumulated over the rows r of P.
    let mut sps = [[[0u64; NL]; K_MAX]; K_MAX];
    for r in 0..n {
        let mut ps = [[0u64; NL]; K_MAX];
        if r < v {
            for_each_mvec(&prf_p, mb, tri_index(v, r, r) * mb, v - r, |i, e| {
                let mu = multiples(e);
                for (j, acc) in ps[..k].iter_mut().enumerate() {
                    madd(acc, &mu, s[j * n + r + i]);
                }
            });
            for_each_mvec(&prf_p, mb, p.p1_bytes() + r * o * mb, o, |c, e| {
                let mu = multiples(e);
                for (j, acc) in ps[..k].iter_mut().enumerate() {
                    madd(acc, &mu, s[j * n + v + c]);
                }
            });
        } else {
            let a = r - v;
            for b in a..o {
                let at = PK_SEED + tri_index(o, a, b) * mb;
                let mu = multiples(&unpack::<NL>(&cpk[at..at + mb]));
                for (j, acc) in ps[..k].iter_mut().enumerate() {
                    madd(acc, &mu, s[j * n + v + b]);
                }
            }
        }
        for (j, psj) in ps[..k].iter().enumerate() {
            let mu = multiples(psj);
            for (i, row) in sps[..k].iter_mut().enumerate() {
                madd(&mut row[j], &mu, s[i * n + r]);
            }
        }
    }

    // ls[i] = Λ sᵢ
    let mut ls = [[0u64; NL]; K_MAX];
    for_each_mvec(&prf_l, mb, 0, n, |r, e| {
        let mu = multiples(e);
        for (i, acc) in ls[..k].iter_mut().enumerate() {
            madd(acc, &mu, s[i * n + r]);
        }
    });

    let ftail = ftail(p);
    let mut y = [0u64; NL];
    for &(i, j) in label_pos(p)[..kk].iter().rev() {
        let (i, j) = (i as usize, j as usize);
        mul_z(&mut y, p.m, ftail);
        add(&mut y, &sps[i][j]);
        if i != j {
            add(&mut y, &sps[j][i]);
        }
        if i == 0 {
            add(&mut y, &ls[j]);
        }
    }
    y == t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triangular_index() {
        for dim in [1usize, 5, 13, 142] {
            let mut idx = 0;
            for r in 0..dim {
                for c in r..dim {
                    assert_eq!(tri_index(dim, r, c), idx);
                    idx += 1;
                }
            }
        }
    }
}
