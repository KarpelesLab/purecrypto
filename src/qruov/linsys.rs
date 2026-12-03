//! Constant-time solution of the signing system `L·x = t - u` over `F_q`.
//!
//! `L` (`m × m`) depends on the secret key and the vinegar values. It is
//! brought to reduced row-echelon form once per vinegar assignment, tracking
//! the row operations `T` (`T·L = R`), so each salt trial only costs a few
//! matrix-vector products. Following Appendix A of the specification, the
//! *rank* of `L` is treated as public (it drives the number of salt trials,
//! which is observable anyway; §A.2 argues it does not help an attacker),
//! and so is each trial's yes/no consistency verdict; everything else — the
//! pivot positions, the entries, the solution — is handled with masks and
//! fixed loop bounds: the pivot search scans every row, elimination runs over
//! every row, and the free variables are assigned by masked table scans.
//!
//! The solution is the reference implementation's: the variables of the
//! non-pivot columns (the greedy left-to-right echelon pivots) take the
//! values `free[0], free[1], …` from the highest column down, and the pivot
//! variables are the unique values that then satisfy the system.

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use super::params::Params;
use super::ring::inv;

/// All-ones if `x != 0`, opaque to the optimizer.
#[inline(always)]
fn nz(x: u32) -> u32 {
    black_box(0u32.wrapping_sub((x | x.wrapping_neg()) >> 31))
}

/// All-ones if `a == b`.
#[inline(always)]
fn eq(a: u32, b: u32) -> u32 {
    !nz(a ^ b)
}

/// All-ones if `a > b` (both `< 2^31`).
#[inline(always)]
fn gt(a: u32, b: u32) -> u32 {
    black_box(0u32.wrapping_sub(b.wrapping_sub(a) >> 31))
}

/// The reduced row-echelon form of `[L | I]`.
pub(super) struct Echelon {
    m: usize,
    /// `m × 2m`: `R` in the left half, `T` in the right.
    a: Vec<u8>,
    /// Number of pivots (public by design, see the module docs).
    pub(super) rank: usize,
    /// Per column: all-ones if it holds a pivot.
    pivot_col: Vec<u32>,
    /// Per pivot column: the row of its pivot.
    pivot_row: Vec<u32>,
}

impl Echelon {
    /// Gauss-Jordan elimination of `eqn` (`m × m`, row-major).
    pub(super) fn new(p: &Params, eqn: &[u8]) -> Echelon {
        let m = p.m;
        let w = 2 * m;
        let q = p.q;
        let mut a = vec![0u8; m * w];
        for i in 0..m {
            a[i * w..i * w + m].copy_from_slice(&eqn[i * m..(i + 1) * m]);
            a[i * w + m + i] = 1;
        }
        let mut pivot_col = vec![0u32; m];
        let mut pivot_row = vec![0u32; m];
        let mut prow = vec![0u8; w];
        let mut r = 0u32;
        for c in 0..m {
            // The candidate pivot row: row r, plus every row below it while
            // the running sum is still zero in column c.
            prow.fill(0);
            for j in 0..m {
                let mk = eq(j as u32, r) as u8;
                for (d, &s) in prow.iter_mut().zip(&a[j * w..(j + 1) * w]) {
                    *d |= s & mk;
                }
            }
            for j in 0..m {
                let mk = (gt(j as u32, r) & !nz(prow[c] as u32)) as u8;
                for (d, &s) in prow.iter_mut().zip(&a[j * w..(j + 1) * w]) {
                    *d = p.red(*d as u32 + (s & mk) as u32) as u8;
                }
            }
            let found = nz(prow[c] as u32);
            // Normalise (an all-zero row when there is no pivot).
            let iv = inv(p, prow[c]) as u32;
            for d in prow.iter_mut() {
                *d = p.red(*d as u32 * iv) as u8;
            }
            // Install it as row r and clear column c everywhere else.
            for j in 0..m {
                let here = (eq(j as u32, r) & found) as u8;
                let row = &mut a[j * w..(j + 1) * w];
                let f = (q - row[c] as u32) & !(here as u32);
                for (d, &s) in row.iter_mut().zip(&prow) {
                    let e = p.red(*d as u32 + f * s as u32) as u8;
                    *d = (s & here) | (e & !here);
                }
            }
            pivot_col[c] = found;
            pivot_row[c] = r;
            r += found & 1;
        }
        crate::zeroize::Zeroize::zeroize(&mut prow[..]);
        // Public by design: the rank decides whether signing retries.
        let rank = crate::ct::declassify_value(r) as usize;
        Echelon {
            m,
            a,
            rank,
            pivot_col,
            pivot_row,
        }
    }

    /// `T·b` (all `m` rows) into `out`.
    fn transform(&self, p: &Params, b: &[u8], out: &mut [u8]) {
        let (m, w) = (self.m, 2 * self.m);
        for (i, o) in out.iter_mut().enumerate().take(m) {
            let t = &self.a[i * w + m..(i + 1) * w];
            // ≤ m·(q-1)^2 < 2^25.
            let s: u32 = t.iter().zip(b).map(|(&x, &y)| x as u32 * y as u32).sum();
            *o = p.red(s) as u8;
        }
    }

    /// Whether `L·x = b` is solvable. The verdict is public by design (it
    /// decides whether another salt is tried).
    pub(super) fn consistent(&self, p: &Params, b: &[u8]) -> bool {
        let (m, w) = (self.m, 2 * self.m);
        let mut acc = 0u32;
        for i in self.rank..m {
            let t = &self.a[i * w + m..(i + 1) * w];
            let s: u32 = t.iter().zip(b).map(|(&x, &y)| x as u32 * y as u32).sum();
            acc |= p.red(s);
        }
        crate::ct::declassify_value(acc) == 0
    }

    /// The solution of a consistent `L·x = b` with the free variables
    /// taken from `free`.
    pub(super) fn solve(&self, p: &Params, b: &[u8], free: &[u8], x: &mut [u8]) {
        let (m, w) = (self.m, 2 * self.m);
        let q = p.q;
        let mut c = vec![0u8; m];
        self.transform(p, b, &mut c);
        // Free variables, highest column first.
        let mut x0 = vec![0u8; m];
        let mut fp = 0u32;
        for col in (0..m).rev() {
            let is_free = !self.pivot_col[col];
            let mut v = 0u8;
            for (k, &f) in free.iter().enumerate().take(m) {
                v |= f & eq(k as u32, fp) as u8;
            }
            x0[col] = v & is_free as u8;
            fp += is_free & 1;
        }
        // Row i: its pivot variable is c_i - Σ_{free j} R[i][j]·x_j.
        let mut val = vec![0u8; m];
        for i in 0..m {
            let row = &self.a[i * w..i * w + m];
            // ≤ q + m·q·(q-1) < 2^25.
            let s: u32 = row
                .iter()
                .zip(&x0)
                .map(|(&r, &v)| (q - r as u32) * v as u32)
                .sum();
            val[i] = p.red(c[i] as u32 + s) as u8;
        }
        for col in 0..m {
            let mut v = 0u8;
            for (i, &vi) in val.iter().enumerate() {
                v |= vi & eq(i as u32, self.pivot_row[col]) as u8;
            }
            let pm = self.pivot_col[col] as u8;
            x[col] = (v & pm) | (x0[col] & !pm);
        }
        crate::zeroize::Zeroize::zeroize(&mut c[..]);
        crate::zeroize::Zeroize::zeroize(&mut x0[..]);
        crate::zeroize::Zeroize::zeroize(&mut val[..]);
    }
}

impl Drop for Echelon {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.a[..]);
        crate::zeroize::Zeroize::zeroize(&mut self.pivot_col[..]);
        crate::zeroize::Zeroize::zeroize(&mut self.pivot_row[..]);
    }
}
