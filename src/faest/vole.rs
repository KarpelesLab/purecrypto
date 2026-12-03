//! `ConvertToVOLE`, `VOLECommit` and `VOLEReconstruct` (spec §5.4, §6.3):
//! the witness VOLE correlations and the CRT-generated field masks.

use alloc::vec;
use alloc::vec::Vec;

use super::bavc::{self, Bavc};
use super::bits::{
    extract_bits, insert_bits, load_word, matrix_mul, parity, poly_mul, poly_reduce, transpose,
    word_mask,
};
use super::field::Clmul;
use super::params::{IV_SIZE, MAX_LAMBDA_BYTES, MAX_TAU, N_MASK, N_MASK_BYTES, Params};
use super::prims::{h5, prg};
use crate::zeroize::Zeroize;

/// The `2^31` tweak offset of the VOLE PRG calls.
const TWEAK_OFFSET: u32 = 0x8000_0000;

/// `ConvertToVOLE` for tree `i`: from the `N_i` leaf seeds `sd`
/// (consecutive `λ/8`-byte strings; seed 0 is ignored and taken as ⊥ when
/// `sd0_bot`) produces `u` (if requested) and the `depth(i)` rows of `v`,
/// each `outlen` bytes. `r` is scratch of at least `N_i · outlen` bytes.
#[allow(clippy::too_many_arguments)]
fn convert_to_vole(
    p: &Params,
    iv: &[u8; IV_SIZE],
    sd: &[u8],
    sd0_bot: bool,
    i: usize,
    outlen: usize,
    u: Option<&mut [u8]>,
    v: &mut [u8],
    r: &mut [u8],
) -> usize {
    let lb = p.lambda_bytes();
    let n = p.leaves(i);
    let depth = p.depth(i);
    let tweak = (i as u32) ^ TWEAK_OFFSET;
    let r = &mut r[..n * outlen];
    if sd0_bot {
        r[..outlen].fill(0);
    } else {
        prg(p.lambda, &sd[..lb], iv, tweak, &mut r[..outlen]);
    }
    for j in 1..n {
        prg(
            p.lambda,
            &sd[j * lb..(j + 1) * lb],
            iv,
            tweak,
            &mut r[j * outlen..(j + 1) * outlen],
        );
    }
    v[..depth * outlen].fill(0);
    // Level by level, in place: r'[idx] = r[2·idx] ⊕ r[2·idx + 1], and
    // v_j accumulates the odd entries of level j.
    for j in 0..depth {
        let count = n >> (j + 1);
        let vj = &mut v[j * outlen..(j + 1) * outlen];
        for idx in 0..count {
            let (a, b) = (2 * idx * outlen, (2 * idx + 1) * outlen);
            for t in 0..outlen {
                let odd = r[b + t];
                vj[t] ^= odd;
                r[idx * outlen + t] = r[a + t] ^ odd;
            }
        }
    }
    if let Some(u) = u
        && !sd0_bot
    {
        u[..outlen].copy_from_slice(&r[..outlen]);
    }
    depth
}

/// The residues `r̃` of the `N_mask` mask polynomials: for mask `m`, tree
/// `t` contributes `(Σ_d cols[ℓ_m + d][bits of t] · x^d) mod M_t`.
fn tree_residues(p: &Params, cols: &[u8], col_stride: usize, out: &mut [u8]) {
    let ndb = p.n_delta().div_ceil(8);
    for m in 0..N_MASK {
        let ell_m = p.ell + m * p.depth(0);
        let mut bit_idx = 0;
        for t in 0..p.tau {
            let deg = p.depth(t);
            let mut acc: u32 = 0;
            for d in 0..deg {
                let col = &cols[(ell_m + d) * col_stride..(ell_m + d + 1) * col_stride];
                acc ^= (extract_bits(col, bit_idx, deg) as u32) << d;
            }
            let mut buf = [0u8; 4];
            buf.copy_from_slice(&acc.to_le_bytes());
            poly_reduce(&mut buf, 2 * deg, p.tree_modulus(t), deg + 1);
            insert_bits(
                &mut out[m * ndb..(m + 1) * ndb],
                bit_idx,
                extract_bits(&buf, 0, deg),
                deg,
            );
            bit_idx += deg;
            buf.zeroize();
        }
    }
}

/// `v̄_m / q̄_m = W_tree · r̃_m ⊕ W_gate · gate_m` for every mask.
fn assemble_masks(p: &Params, r_tilde: &[u8], gates: &[u8], out: &mut [u8]) {
    let lb = p.lambda_bytes();
    let ndb = p.n_delta().div_ceil(8);
    let nmb = p.n_mult_bytes();
    for m in 0..N_MASK {
        let mut a = [0u8; MAX_LAMBDA_BYTES];
        let mut b = [0u8; MAX_LAMBDA_BYTES];
        matrix_mul(
            &mut a,
            &r_tilde[m * ndb..],
            p.w_tree(),
            p.n_delta(),
            p.lambda,
        );
        matrix_mul(&mut b, &gates[m * nmb..], p.w_gate(), p.n_mult, p.lambda);
        for i in 0..lb {
            out[m * lb + i] = a[i] ^ b[i];
        }
    }
}

/// `L_e = ⊕_{b ∈ G[e]} rows[b][0..λ)`: the `e`-th linear combination of the
/// first `n_Δ` VOLE rows selected by the public table `G`.
fn l_e(p: &Params, e: usize, rows: &[u8], stride: usize, out: &mut [u8; MAX_LAMBDA_BYTES]) {
    let lb = p.lambda_bytes();
    let g = p.g();
    out.fill(0);
    for w in 0..g.words {
        let base = 64 * w;
        let mut coeffs = g.word(e, w) & word_mask(p.n_delta() - base);
        let mut bit = 0;
        while coeffs != 0 {
            if coeffs & 1 == 1 {
                let row = &rows[(base + bit) * stride..];
                for i in 0..lb {
                    out[i] ^= row[i];
                }
            }
            coeffs >>= 1;
            bit += 1;
        }
    }
}

/// Output of [`commit`]: the BAVC state plus the VOLE values the prover
/// keeps.
pub(crate) struct VoleCommit {
    pub(crate) bavc: Bavc,
    /// `u`: `ℓ` random witness-mask bits.
    pub(crate) u: Vec<u8>,
    /// `V` as `ℓ` rows of `λ/8` bytes, then `v̄` (`N_mask` rows), then `ū`
    /// (`N_mask` rows): the layout `VOLEHash` and the ZK prover read.
    pub(crate) v_rows: Vec<u8>,
}

impl Drop for VoleCommit {
    fn drop(&mut self) {
        self.u.zeroize();
        self.v_rows.zeroize();
    }
}

/// `VOLECommit(r, iv)`: fills the correction strings `c` (`(τ − 1) · ℓ/8`
/// bytes) and `c_mult` (`N_mask` rows of `⌈n_mult/8⌉` bytes) of the
/// signature and returns the prover's secret VOLE values.
pub(crate) fn commit(
    p: &Params,
    root: &[u8],
    iv: &[u8; IV_SIZE],
    c: &mut [u8],
    c_mult: &mut [u8],
    cl: Clmul,
) -> VoleCommit {
    let lb = p.lambda_bytes();
    let ell = p.ell;
    let ellb = ell / 8;
    let ell_hat = p.ell_hat();
    let ehb = ell_hat.div_ceil(8);
    let nd = p.n_delta();
    let ndb = nd.div_ceil(8);
    let nmb = p.n_mult_bytes();
    let w = p.w_grind;

    let bavc = bavc::commit(p, root, iv, cl);

    // Lines 2–5: per-tree VOLEs. V has n_Δ rows of ℓ̂ bits.
    let mut ui = vec![0u8; p.tau * ehb];
    let mut v = vec![0u8; nd * ehb];
    let mut scratch = vec![0u8; (1 << p.k()) * ehb];
    let mut v_idx = 0;
    let mut sd_off = 0;
    for i in 0..p.tau {
        let n = p.leaves(i);
        v_idx += convert_to_vole(
            p,
            iv,
            &bavc.sd[sd_off * lb..(sd_off + n) * lb],
            false,
            i,
            ehb,
            Some(&mut ui[i * ehb..(i + 1) * ehb]),
            &mut v[v_idx * ehb..],
            &mut scratch,
        );
        sd_off += n;
    }
    scratch.zeroize();
    debug_assert_eq!(v_idx, nd);

    // V's columns: ℓ̂ rows of n_Δ bits.
    let mut v_cols = vec![0u8; ell_hat * ndb];
    transpose(&mut v_cols, ndb, &v, ehb, nd, ell_hat);

    // Lines 6–8: u and the corrections c_i = u ⊕ u_i.
    let mut u = vec![0u8; ellb];
    u.copy_from_slice(&ui[..ellb]);
    for i in 1..p.tau {
        for j in 0..ellb {
            c[(i - 1) * ellb + j] = u[j] ^ ui[i * ehb + j];
        }
    }

    // Line 10: u_hi, the w_grind top quotient bits of each mask.
    let mut u_hi_all = [0u8; (N_MASK * 12).div_ceil(8)];
    let u_hi_len = (N_MASK * w).div_ceil(8);
    prg(
        p.lambda,
        root,
        iv,
        TWEAK_OFFSET - 1,
        &mut u_hi_all[..u_hi_len],
    );

    // Lines 11–17: ū_m = W_crt · u_low ⊕ u_hi · M_tree, and the residues r̃.
    let mut v_rows = vec![0u8; (ell + 2 * N_MASK) * lb];
    let mut m_tree = [0u64; 4];
    let mt = p.m_tree();
    for (i, x) in m_tree[..mt.words].iter_mut().enumerate() {
        *x = mt.word(0, i);
    }
    for m in 0..N_MASK {
        let ell_m = ell + m * p.depth(0);
        let mut u_low = [0u8; MAX_LAMBDA_BYTES];
        let mut bit_idx = 0;
        for t in 0..p.tau {
            let depth = p.depth(t);
            insert_bits(
                &mut u_low,
                bit_idx,
                extract_bits(&ui[t * ehb..], ell_m, depth),
                depth,
            );
            bit_idx += depth;
        }
        let mut first = [0u8; MAX_LAMBDA_BYTES];
        matrix_mul(&mut first, &u_low, p.w_crt(), nd, p.lambda);
        let mut u_hi = [0u8; 2];
        insert_bits(&mut u_hi, 0, extract_bits(&u_hi_all, m * w, w), w);
        let mut second = [0u8; MAX_LAMBDA_BYTES];
        poly_mul(&mut second, &u_hi, w, &m_tree, nd + 1);
        let ubar = &mut v_rows[(ell + N_MASK + m) * lb..(ell + N_MASK + m + 1) * lb];
        for i in 0..lb {
            ubar[i] = first[i] ^ second[i];
        }
        u_low.zeroize();
        first.zeroize();
        second.zeroize();
        u_hi.zeroize();
    }
    u_hi_all.zeroize();
    let mut r_tilde = vec![0u8; N_MASK * ndb];
    tree_residues(p, &v_cols, ndb, &mut r_tilde);
    ui.zeroize();

    // Line 21: c_mult[m] = F · ū_m (corrected below).
    for m in 0..N_MASK {
        let ubar = &v_rows[(ell + N_MASK + m) * lb..(ell + N_MASK + m + 1) * lb];
        let row = &mut c_mult[m * nmb..(m + 1) * nmb];
        row.fill(0);
        matrix_mul(row, ubar, p.f(), p.lambda, p.n_mult);
    }

    // Lines 22–26: the gate shares from H5 of the G-selected VOLE rows.
    let mut v_tilde = vec![0u8; p.n_mult * N_MASK_BYTES];
    let mut diff = vec![0u8; p.n_mult * N_MASK_BYTES];
    let mut le = [0u8; MAX_LAMBDA_BYTES];
    for e in 0..p.n_mult {
        l_e(p, e, &v, ehb, &mut le);
        let h0 = h5(p.lambda, iv, e as u32, &le);
        for i in 0..lb {
            le[i] ^= u[i];
        }
        let h1 = h5(p.lambda, iv, e as u32, &le);
        v_tilde[e * 2..e * 2 + 2].copy_from_slice(&h0);
        diff[e * 2] = h0[0] ^ h1[0];
        diff[e * 2 + 1] = h0[1] ^ h1[1];
    }
    le.zeroize();
    v.zeroize();
    let mut gates = vec![0u8; N_MASK * nmb];
    transpose(&mut gates, nmb, &diff, N_MASK_BYTES, p.n_mult, N_MASK);
    for (cm, g) in c_mult[..N_MASK * nmb].iter_mut().zip(gates.iter()) {
        *cm ^= g;
    }
    diff.zeroize();
    gates.fill(0);
    transpose(&mut gates, nmb, &v_tilde, N_MASK_BYTES, p.n_mult, N_MASK);
    v_tilde.zeroize();

    // Line 29: v̄_m.
    let (head, _ubar) = v_rows.split_at_mut((ell + N_MASK) * lb);
    assemble_masks(p, &r_tilde, &gates, &mut head[ell * lb..]);
    r_tilde.zeroize();
    gates.zeroize();

    // Line 30: the witness rows V_j = W_crt · (column j of V).
    for j in 0..ell {
        matrix_mul(
            &mut head[j * lb..(j + 1) * lb],
            &v_cols[j * ndb..(j + 1) * ndb],
            p.w_crt(),
            nd,
            nd,
        );
    }
    v_cols.zeroize();

    VoleCommit { bavc, u, v_rows }
}

/// Output of [`reconstruct`].
pub(crate) struct VoleRec {
    /// `h_com`.
    pub(crate) hcom: [u8; 2 * MAX_LAMBDA_BYTES],
    /// `Δ` (`λ/8` bytes).
    pub(crate) delta: [u8; MAX_LAMBDA_BYTES],
    /// `Q` as `ℓ` rows of `λ/8` bytes, then `q̄` (`N_mask` rows).
    pub(crate) q_rows: Vec<u8>,
}

/// Decodes `chall₃` into the τ hidden leaf indices.
pub(crate) fn decode_chall3(p: &Params, chall3: &[u8]) -> [u16; MAX_TAU] {
    let mut out = [0u16; MAX_TAU];
    let k = p.k();
    let t1 = p.tau1();
    for (i, o) in out[..p.tau].iter_mut().enumerate() {
        let (lo, bits) = if i < t1 {
            (i * k, k)
        } else {
            (t1 * k + (i - t1) * (k - 1), k - 1)
        };
        *o = extract_bits(chall3, lo, bits);
    }
    out
}

/// `VOLEReconstruct(chall₃, decom_i, c, c_mult)`; `None` on a malformed
/// decommitment.
pub(crate) fn reconstruct(
    p: &Params,
    iv: &[u8; IV_SIZE],
    chall3: &[u8],
    decom: &[u8],
    c: &[u8],
    c_mult: &[u8],
    cl: Clmul,
) -> Option<VoleRec> {
    let lb = p.lambda_bytes();
    let ell = p.ell;
    let ellb = ell / 8;
    let ell_hat = p.ell_hat();
    let ehb = ell_hat.div_ceil(8);
    let nd = p.n_delta();
    let ndb = nd.div_ceil(8);
    let nmb = p.n_mult_bytes();

    let i_delta = decode_chall3(p, chall3);
    let mut delta = [0u8; MAX_LAMBDA_BYTES];
    matrix_mul(&mut delta, chall3, p.w_crt(), nd, p.lambda);

    let rec = bavc::reconstruct(p, decom, &i_delta, iv, cl)?;

    let mut q = vec![0u8; nd * ehb];
    let mut sd = vec![0u8; (1 << p.k()) * lb];
    let mut qtmp = vec![0u8; p.k() * ehb];
    let mut scratch = vec![0u8; (1 << p.k()) * ehb];
    let mut q_idx = 0;
    let mut s_off = 0;
    for i in 0..p.tau {
        let n = p.leaves(i);
        let di = i_delta[i] as usize;
        // Seeds re-indexed by j ⊕ Δ_i, the hidden leaf landing on slot 0.
        for j in 0..n {
            let dst = (j ^ di) * lb;
            if j < di {
                sd[dst..dst + lb].copy_from_slice(&rec.s[(s_off + j) * lb..(s_off + j + 1) * lb]);
            } else if j > di {
                sd[dst..dst + lb].copy_from_slice(&rec.s[(s_off + j - 1) * lb..(s_off + j) * lb]);
            }
        }
        let ki = convert_to_vole(p, iv, &sd, true, i, ehb, None, &mut qtmp, &mut scratch);
        for d in 0..ki {
            let row = &mut q[q_idx * ehb..(q_idx + 1) * ehb];
            row.copy_from_slice(&qtmp[d * ehb..(d + 1) * ehb]);
            if i > 0 && (di >> d) & 1 == 1 {
                for t in 0..ellb {
                    row[t] ^= c[(i - 1) * ellb + t];
                }
            }
            q_idx += 1;
        }
        s_off += n - 1;
    }
    let hcom = rec.h;
    drop(rec);
    drop(sd);
    drop(qtmp);
    drop(scratch);
    debug_assert_eq!(q_idx, nd);

    let mut q_cols = vec![0u8; ell_hat * ndb];
    transpose(&mut q_cols, ndb, &q, ehb, nd, ell_hat);

    // Line 19: residues of the verifier's mask shares.
    let mut r_tilde = vec![0u8; N_MASK * ndb];
    tree_residues(p, &q_cols, ndb, &mut r_tilde);

    // Lines 21–27: gate shares q̃_e = H5(L'_e) ⊕ γ_e · c_mult[·, e], with
    // γ_e = ⟨G[e], Δ'⟩.
    let mut c_by_e = vec![0u8; p.n_mult * N_MASK_BYTES];
    transpose(&mut c_by_e, N_MASK_BYTES, c_mult, nmb, N_MASK, p.n_mult);
    let mut q_tilde = vec![0u8; p.n_mult * N_MASK_BYTES];
    let g = p.g();
    let mut le = [0u8; MAX_LAMBDA_BYTES];
    for e in 0..p.n_mult {
        let mut gamma = 0u8;
        for w in 0..g.words {
            gamma ^= parity(g.word(e, w) & load_word(chall3, w, nd));
        }
        l_e(p, e, &q, ehb, &mut le);
        let h = h5(p.lambda, iv, e as u32, &le);
        let mask = gamma.wrapping_neg();
        q_tilde[2 * e] = h[0] ^ (c_by_e[2 * e] & mask);
        q_tilde[2 * e + 1] = h[1] ^ (c_by_e[2 * e + 1] & mask);
    }
    drop(q);

    let mut gates = vec![0u8; N_MASK * nmb];
    transpose(&mut gates, nmb, &q_tilde, N_MASK_BYTES, p.n_mult, N_MASK);

    // Line 30: q̄_m; line 31: Q_j = W_crt · (column j of Q).
    let mut q_rows = vec![0u8; (ell + N_MASK) * lb];
    assemble_masks(p, &r_tilde, &gates, &mut q_rows[ell * lb..]);
    for j in 0..ell {
        matrix_mul(
            &mut q_rows[j * lb..(j + 1) * lb],
            &q_cols[j * ndb..(j + 1) * ndb],
            p.w_crt(),
            nd,
            nd,
        );
    }
    Some(VoleRec {
        hcom,
        delta,
        q_rows,
    })
}
