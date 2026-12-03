//! Key generation (round-4 specification §2.4 / §3.4 SeededKeyGen):
//! Goppa-polynomial generation by minimal polynomial, field ordering by a
//! constant-time sort, constant-time Gaussian elimination of the
//! parity-check matrix to (semi-)systematic form, and the Beneš control
//! bits of the support permutation.

use alloc::vec;
use alloc::vec::Vec;

use super::controlbits::controlbits_from_permutation;
use super::gf::{self, Gf};
use super::params::{MAX_T, Params};
use super::sort::uint64_sort;
use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::zeroize::Zeroize;

#[inline(always)]
fn load_gf<P: Params>(b: &[u8]) -> Gf {
    u16::from_le_bytes([b[0], b[1]]) & P::GFMASK
}

/// Computes the minimal polynomial `g` (monic, degree `t`; `out` holds the
/// `t` low coefficients) of `f ∈ GF(2^(mt))`. Returns `false` if `f` does
/// not generate the field (its powers are linearly dependent).
pub(crate) fn genpoly_gen<P: Params>(out: &mut [Gf], f: &[Gf]) -> bool {
    let t = P::T;
    // mat[j] = f^j, j = 0..=t; the system is solved column-wise as in the
    // reference (`mat[c][k]` is coefficient k of f^c).
    let mut mat = [[0 as Gf; MAX_T]; MAX_T + 1];
    mat[0][0] = 1;
    mat[1][..t].copy_from_slice(&f[..t]);
    for j in 2..=t {
        let (lo, hi) = mat.split_at_mut(j);
        gf::poly_mul_mod::<P>(&mut hi[0][..t], &lo[j - 1][..t], &f[..t]);
    }

    let mut ok = true;
    for j in 0..t {
        for k in j + 1..t {
            let mask = gf::is_zero_mask(mat[j][j]);
            for row in mat.iter_mut().take(t + 1).skip(j) {
                row[j] ^= row[k] & mask;
            }
        }
        // Rejection is public: the caller resamples.
        if crate::ct::ConstantTimeEq::ct_eq(&mat[j][j], &0).declassify() {
            ok = false;
            break;
        }
        let inv = gf::inv::<P>(mat[j][j]);
        for row in mat.iter_mut().take(t + 1).skip(j) {
            row[j] = gf::mul::<P>(row[j], inv);
        }
        for k in 0..t {
            if k != j {
                let tk = mat[j][k];
                for row in mat.iter_mut().take(t + 1).skip(j) {
                    row[k] ^= gf::mul::<P>(row[j], tk);
                }
            }
        }
    }
    if ok {
        out[..t].copy_from_slice(&mat[t][..t]);
    }
    mat.zeroize();
    ok
}

/// Number of trailing zeros of a non-zero `x`, in constant time.
#[inline]
fn ctz(x: u64) -> u64 {
    let mut m = 0u64;
    let mut r = 0u64;
    for i in 0..64 {
        let b = (x >> i) & 1;
        m |= b;
        r += (m ^ 1) & (b ^ 1);
    }
    r
}

/// All-ones if `x == y`, else zero.
#[inline(always)]
fn same_mask(x: u64, y: u64) -> u64 {
    let d = (x ^ y).wrapping_sub(1) >> 63;
    0u64.wrapping_sub(d)
}

/// The bit matrix: `rows` rows of `words` little-endian `u64`s, bit `c` of
/// a row being column `c`.
struct Matrix {
    data: Vec<u64>,
    words: usize,
}

impl Matrix {
    #[inline(always)]
    fn row(&self, r: usize) -> &[u64] {
        &self.data[r * self.words..(r + 1) * self.words]
    }

    #[inline(always)]
    fn row_mut(&mut self, r: usize) -> &mut [u64] {
        &mut self.data[r * self.words..(r + 1) * self.words]
    }

    /// The 64 bits of row `r` starting at column `col`.
    #[inline(always)]
    fn get64(&self, r: usize, col: usize) -> u64 {
        let row = self.row(r);
        let (w, b) = (col / 64, col % 64);
        if b == 0 {
            row[w]
        } else if w + 1 < row.len() {
            (row[w] >> b) | (row[w + 1] << (64 - b))
        } else {
            row[w] >> b
        }
    }

    /// Stores `v` into the 64 bits of row `r` starting at column `col`.
    #[inline(always)]
    fn set64(&mut self, r: usize, col: usize, v: u64) {
        let row = self.row_mut(r);
        let (w, b) = (col / 64, col % 64);
        if b == 0 {
            row[w] = v;
        } else {
            row[w] = (row[w] & ((1u64 << b) - 1)) | (v << b);
            row[w + 1] = (row[w + 1] & !((1u64 << b) - 1)) | (v >> (64 - b));
        }
    }

    /// `rows[dst][from..] ^= rows[src][from..] & mask`.
    #[inline(always)]
    fn xor_row(&mut self, dst: usize, src: usize, from: usize, mask: u64) {
        // Opaque, or LLVM skips the whole row when the (secret) mask is
        // zero — it did, in the elimination of `pk_gen`.
        let mask = core::hint::black_box(mask);
        let w = self.words;
        let (d, s) = if dst < src {
            let (lo, hi) = self.data.split_at_mut(src * w);
            (&mut lo[dst * w..(dst + 1) * w], &hi[..w])
        } else {
            let (lo, hi) = self.data.split_at_mut(dst * w);
            (&mut hi[..w], &lo[src * w..(src + 1) * w])
        };
        for (x, y) in d[from..].iter_mut().zip(&s[from..]) {
            *x ^= *y & mask;
        }
    }
}

/// The `(μ, ν) = (32, 64)` pivot search of the `f` variants: finds the
/// pivot columns of the 32 remaining rows inside the 64 columns starting at
/// `row = mt - 32`, records them in `pivots`, and swaps them (in `pi` and in
/// the matrix) into columns `row .. row + 32`. Returns `false` if that 32×64
/// block is rank-deficient.
fn mov_columns<P: Params>(mat: &mut Matrix, pi: &mut [i16], pivots: &mut u64) -> bool {
    let row = P::PK_NROWS - 32;
    let mut buf = [0u64; 32];
    let mut ctz_list = [0u64; 32];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = mat.get64(row + i, row);
    }

    *pivots = 0;
    let mut ok = true;
    for i in 0..32 {
        let mut t = buf[i];
        for b in &buf[i + 1..] {
            t |= *b;
        }
        // Rank deficiency rejects the whole key (public outcome).
        if crate::ct::ConstantTimeEq::ct_eq(&t, &0).declassify() {
            ok = false;
            break;
        }
        let s = ctz(t);
        ctz_list[i] = s;
        *pivots |= 1u64 << s;
        for j in i + 1..32 {
            let mask = ((buf[i] >> s) & 1).wrapping_sub(1);
            buf[i] ^= buf[j] & mask;
        }
        for j in i + 1..32 {
            let mask = 0u64.wrapping_sub((buf[j] >> s) & 1);
            buf[j] ^= buf[i] & mask;
        }
    }
    if ok {
        // Update the permutation.
        for j in 0..32 {
            for k in j + 1..64 {
                let d = (pi[row + j] ^ pi[row + k]) as u64 & same_mask(k as u64, ctz_list[j]);
                pi[row + j] ^= d as i16;
                pi[row + k] ^= d as i16;
            }
        }
        // Move the matrix columns accordingly.
        for i in 0..P::PK_NROWS {
            let mut t = mat.get64(i, row);
            for (j, &c) in ctz_list.iter().enumerate() {
                let d = ((t >> j) ^ (t >> c)) & 1;
                t ^= d << c;
                t ^= d << j;
            }
            mat.set64(i, row, t);
        }
    }
    buf.zeroize();
    ctz_list.zeroize();
    ok
}

/// Builds the public key from the Goppa polynomial `g` (low `t`
/// coefficients) and the random 32-bit values `perm` (one per field
/// element). On success fills `pk`, the support permutation `pi` and (for
/// the `f` variants) the pivot word.
pub(crate) fn pk_gen<P: Params>(
    pk: &mut [u8],
    g_low: &[Gf],
    perm: &[u32],
    pi: &mut [i16],
    pivots: &mut u64,
) -> bool {
    let (n, t, m, q) = (P::N, P::T, P::M, P::Q);
    let rows = P::PK_NROWS;

    // Field ordering: sort (perm[i], i) and reject repeated values.
    let mut buf: Vec<u64> = (0..q)
        .map(|i| ((perm[i] as u64) << 31) | i as u64)
        .collect();
    uint64_sort(&mut buf);
    let mut dup = 0u64;
    for i in 1..q {
        dup |= same_mask(buf[i - 1] >> 31, buf[i] >> 31);
    }
    // A repeat rejects the key (public outcome).
    if crate::ct::ConstantTimeEq::ct_eq(&dup, &0).declassify() {
        for i in 0..q {
            pi[i] = (buf[i] & P::GFMASK as u64) as i16;
        }
    } else {
        buf.zeroize();
        return false;
    }
    buf.zeroize();

    let mut g = [0 as Gf; MAX_T + 1];
    g[..t].copy_from_slice(&g_low[..t]);
    g[t] = 1;

    let mut l: Vec<Gf> = (0..n).map(|i| gf::bitrev::<P>(pi[i] as u16)).collect();
    // inv[j] = 1 / g(L_j)
    let mut inv: Vec<Gf> = l
        .iter()
        .map(|&a| gf::inv::<P>(super::decrypt::eval::<P>(&g[..=t], a)))
        .collect();

    let words = n.div_ceil(64);
    let mut mat = Matrix {
        data: vec![0u64; rows * words],
        words,
    };
    for i in 0..t {
        for k in 0..m {
            let row = mat.row_mut(i * m + k);
            for (w, chunk) in inv.chunks(64).enumerate() {
                let mut v = 0u64;
                for (b, &x) in chunk.iter().enumerate() {
                    v |= (((x >> k) & 1) as u64) << b;
                }
                row[w] = v;
            }
        }
        for (x, &a) in inv.iter_mut().zip(l.iter()) {
            *x = gf::mul::<P>(*x, a);
        }
    }

    // Constant-time Gauss–Jordan elimination to [I | T].
    let mut ok = true;
    for r in 0..rows {
        if P::SEMI && r == rows - 32 && !mov_columns::<P>(&mut mat, pi, pivots) {
            ok = false;
            break;
        }
        let (wi, bj) = (r / 64, r % 64);
        for k in r + 1..rows {
            let mask = 0u64.wrapping_sub(((mat.row(r)[wi] ^ mat.row(k)[wi]) >> bj) & 1);
            mat.xor_row(r, k, wi, mask);
        }
        // A missing pivot rejects the key (public outcome).
        if crate::ct::ConstantTimeEq::ct_eq(&((mat.row(r)[wi] >> bj) & 1), &0).declassify() {
            ok = false;
            break;
        }
        for k in 0..rows {
            if k != r {
                let mask = 0u64.wrapping_sub((mat.row(k)[wi] >> bj) & 1);
                mat.xor_row(k, r, wi, mask);
            }
        }
    }

    if ok {
        // pk row i = columns mt .. n of row i, packed little-endian.
        let rb = P::PK_ROW_BYTES;
        for i in 0..rows {
            let out = &mut pk[i * rb..(i + 1) * rb];
            for (j, o) in out.chunks_mut(8).enumerate() {
                let col = rows + 64 * j;
                let v = mat.get64(i, col);
                let left = n - col;
                let v = if left < 64 {
                    v & ((1u64 << left) - 1)
                } else {
                    v
                };
                o.copy_from_slice(&v.to_le_bytes()[..o.len()]);
            }
        }
    }
    mat.data.zeroize();
    l.zeroize();
    inv.zeroize();
    g.zeroize();
    ok
}

/// SeededKeyGen: deterministic key generation from the 32-byte seed `δ`.
/// Fills `pk` (`PK_BYTES`) and `sk` (`SK_BYTES`).
pub(crate) fn keypair<P: Params>(pk: &mut [u8], sk: &mut [u8], seed: &[u8; 32]) {
    let (n, t, q) = (P::N, P::T, P::Q);
    let r_len = n / 8 + q * 4 + t * 2 + 32;
    let mut r = vec![0u8; r_len];
    let mut delta = *seed;
    let mut f = [0 as Gf; MAX_T];
    let mut irr = [0 as Gf; MAX_T];
    let mut perm = vec![0u32; q];
    let mut pi = vec![0i16; q];

    loop {
        // r = SHAKE256(64 ‖ δ), δ' = last 32 bytes of r.
        let mut xof = Shake256::new();
        xof.update(&[64]);
        xof.update(&delta);
        xof.finalize_xof().read(&mut r);
        sk[..32].copy_from_slice(&delta);
        delta.copy_from_slice(&r[r_len - 32..]);

        // Irreducible polynomial.
        let off_f = r_len - 32 - 2 * t;
        for i in 0..t {
            f[i] = load_gf::<P>(&r[off_f + 2 * i..]);
        }
        if !genpoly_gen::<P>(&mut irr, &f[..t]) {
            continue;
        }
        for i in 0..t {
            sk[40 + 2 * i..42 + 2 * i].copy_from_slice(&irr[i].to_le_bytes());
        }

        // Field ordering and public key.
        let off_perm = off_f - 4 * q;
        for i in 0..q {
            let b = &r[off_perm + 4 * i..off_perm + 4 * i + 4];
            perm[i] = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        }
        let mut pivots = 0xFFFF_FFFFu64;
        if !pk_gen::<P>(pk, &irr[..t], &perm, &mut pi, &mut pivots) {
            continue;
        }

        let off_cb = 40 + P::IRR_BYTES;
        if !controlbits_from_permutation(&mut sk[off_cb..off_cb + P::COND_BYTES], &pi, P::M) {
            continue;
        }

        // The random string s.
        let off_s = off_cb + P::COND_BYTES;
        sk[off_s..off_s + n / 8].copy_from_slice(&r[..n / 8]);

        // Pivot positions c.
        sk[32..40].copy_from_slice(&pivots.to_le_bytes());
        break;
    }

    r.zeroize();
    delta.zeroize();
    f.zeroize();
    irr.zeroize();
    perm.zeroize();
    pi.zeroize();
}
