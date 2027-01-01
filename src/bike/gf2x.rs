//! Constant-time arithmetic in the cyclic ring `R = GF(2)[X]/(X^r − 1)`.
//!
//! A ring element is a [`Poly`]: `r` bits packed little-endian into 64-bit
//! words (coefficient `i` is bit `i % 64` of word `i / 64`), the bits at
//! and above `r` always zero. Every routine here runs in time that depends
//! only on the public block length `r`:
//!
//! - [`mul`]: a recursive Karatsuba product over 64×64-bit carry-less
//!   multiplications (PCLMULQDQ when the CPU has it, otherwise BearSSL's
//!   integer-multiply `bmul64` emulation), then one fold modulo `X^r − 1`.
//! - [`sqr_k`]: `a^(2^k)`. Squaring is linear over GF(2) and, modulo
//!   `X^r − 1`, maps `X^i` to `X^(2^k·i mod r)` — a fixed (public)
//!   permutation of the coefficients, applied bit by bit.
//! - [`inv`]: Itoh–Tsujii inversion. `r` is prime with 2 primitive modulo
//!   `r`, so `R ≅ GF(2) × GF(2^(r−1))` and an invertible `a` (odd weight)
//!   satisfies `a^(2^(r−1) − 2) = a^(−1)`; the exponent is reached through
//!   an addition chain on `r − 2` that costs `O(log r)` multiplications and
//!   `k`-squarings.

use super::{MAX_QW, Params};

/// One element of `R`, sized for the largest parameter set; only the first
/// [`Params::qw`] words are meaningful, the rest stay zero.
pub(crate) type Poly = [u64; MAX_QW];

/// Words of Karatsuba scratch for a `MAX_QW`-word product (the recursion
/// takes `4·⌈n/2⌉` words per level, a geometric series below `8n`).
const KARATSUBA_SCRATCH: usize = 8 * MAX_QW;

/// Below this many words a product is computed by schoolbook.
const KARATSUBA_CUTOFF: usize = 12;

/// The low 64 bits of the carry-less product `x · y`, from integer
/// multiplications (BearSSL's `bmul64`): each operand is split into four
/// words holding every fourth bit, so in each of the sixteen integer
/// products a column receives at most 16 partial products and the carries
/// never reach the next kept column.
#[inline(always)]
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// Software 64×64 → 128 carry-less product `(lo, hi)`: the low word from
/// [`bmul64`], the high word from the product of the bit-reversed operands.
#[inline(always)]
fn clmul64_soft(a: u64, b: u64) -> (u64, u64) {
    let lo = bmul64(a, b);
    let hi = bmul64(a.reverse_bits(), b.reverse_bits()).reverse_bits() >> 1;
    (lo, hi)
}

/// Schoolbook product `out = a · b` (`out.len() == a.len() + b.len()`).
fn schoolbook_soft(out: &mut [u64], a: &[u64], b: &[u64]) {
    out.fill(0);
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            let (lo, hi) = clmul64_soft(x, y);
            out[i + j] ^= lo;
            out[i + j + 1] ^= hi;
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod hw {
    #![allow(unsafe_code)]
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_storeu_si128};

    /// Whether the PCLMULQDQ kernel may run (the constant-time harness can
    /// force the portable one).
    #[inline]
    pub(super) fn supported() -> bool {
        crate::cpu::pclmulqdq() && !crate::ct::force_portable()
    }

    /// Schoolbook product `out = a · b` with PCLMULQDQ.
    ///
    /// # Safety
    /// The CPU must support PCLMULQDQ (see [`supported`]).
    #[target_feature(enable = "pclmulqdq,sse2")]
    pub(super) unsafe fn schoolbook(out: &mut [u64], a: &[u64], b: &[u64]) {
        out.fill(0);
        for (i, &x) in a.iter().enumerate() {
            let xv = _mm_set_epi64x(0, x as i64);
            for (j, &y) in b.iter().enumerate() {
                let yv = _mm_set_epi64x(0, y as i64);
                let p = _mm_clmulepi64_si128(xv, yv, 0x00);
                let mut w = [0u64; 2];
                // SAFETY: `w` is 16 writable bytes; the store is unaligned.
                unsafe { _mm_storeu_si128(w.as_mut_ptr().cast::<__m128i>(), p) };
                out[i + j] ^= w[0];
                out[i + j + 1] ^= w[1];
            }
        }
    }
}

/// Schoolbook product, through the hardware kernel when `hw` is set.
#[inline]
fn schoolbook(out: &mut [u64], a: &[u64], b: &[u64], hw: bool) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if hw {
        // SAFETY: `hw` is only set after `hw::supported()` returned true.
        #[allow(unsafe_code)]
        unsafe {
            hw::schoolbook(out, a, b)
        };
        return;
    }
    let _ = hw;
    schoolbook_soft(out, a, b);
}

/// Karatsuba product `out = a · b` of two `n`-word operands
/// (`out.len() == 2n`), using `scratch` (at least `8n` words).
fn karatsuba(out: &mut [u64], a: &[u64], b: &[u64], scratch: &mut [u64], hw: bool) {
    let n = a.len();
    debug_assert_eq!(b.len(), n);
    debug_assert_eq!(out.len(), 2 * n);
    if n <= KARATSUBA_CUTOFF {
        schoolbook(out, a, b, hw);
        return;
    }
    let h = n.div_ceil(2);
    let l = n - h;
    let (a0, a1) = a.split_at(h);
    let (b0, b1) = b.split_at(h);
    {
        let (z0, z2) = out.split_at_mut(2 * h);
        karatsuba(z0, a0, b0, scratch, hw);
        karatsuba(&mut z2[..2 * l], a1, b1, scratch, hw);
    }
    let (sa, rest) = scratch.split_at_mut(h);
    let (sb, rest) = rest.split_at_mut(h);
    let (z1, rest) = rest.split_at_mut(2 * h);
    sa.copy_from_slice(a0);
    sb.copy_from_slice(b0);
    for i in 0..l {
        sa[i] ^= a1[i];
        sb[i] ^= b1[i];
    }
    karatsuba(z1, sa, sb, rest, hw);
    // z1 ← (a0 + a1)(b0 + b1) − z0 − z2, added in at word offset h.
    for i in 0..2 * h {
        z1[i] ^= out[i];
    }
    for i in 0..2 * l {
        z1[i] ^= out[2 * h + i];
    }
    for i in 0..2 * h {
        out[h + i] ^= z1[i];
    }
}

/// `a · b` in `R`.
pub(crate) fn mul(p: &Params, a: &Poly, b: &Poly) -> Poly {
    let qw = p.qw;
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let hw = hw::supported();
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let hw = false;

    let mut prod = [0u64; 2 * MAX_QW];
    let mut scratch = [0u64; KARATSUBA_SCRATCH];
    karatsuba(&mut prod[..2 * qw], &a[..qw], &b[..qw], &mut scratch, hw);

    // Fold: coefficient j of the result is prod_j + prod_(j+r). The product
    // has degree ≤ 2r − 2, so one fold reduces it completely.
    let mut out = [0u64; MAX_QW];
    let (ws, bs) = (p.r / 64, p.r % 64);
    // r is an odd prime, so bs != 0 and both shifts are in range.
    for (i, o) in out[..qw].iter_mut().enumerate() {
        let lo = prod[ws + i] >> bs;
        let hi = prod[ws + i + 1] << (64 - bs);
        *o = prod[i] ^ lo ^ hi;
    }
    out[qw - 1] &= p.last_mask();
    crate::zeroize::Zeroize::zeroize(&mut prod);
    crate::zeroize::Zeroize::zeroize(&mut scratch);
    out
}

/// `2^k mod r`, for the public exponent `k`.
fn pow2_mod(k: usize, r: usize) -> usize {
    let mut acc = 1usize;
    let mut base = 2 % r;
    let mut e = k;
    while e != 0 {
        if e & 1 == 1 {
            acc = acc * base % r;
        }
        base = base * base % r;
        e >>= 1;
    }
    acc
}

/// `a^(2^k)` in `R`: the coefficient permutation `X^i ↦ X^(2^k·i mod r)`.
/// The positions visited depend only on the public `(r, k)`.
pub(crate) fn sqr_k(p: &Params, a: &Poly, k: usize) -> Poly {
    let r = p.r;
    let step = pow2_mod(k, r);
    let mut out = [0u64; MAX_QW];
    let mut j = 0usize;
    for i in 0..r {
        let bit = (a[i / 64] >> (i % 64)) & 1;
        out[j / 64] |= bit << (j % 64);
        j += step;
        if j >= r {
            j -= r;
        }
    }
    out
}

/// `a^(−1)` in `R` for an invertible `a` (odd Hamming weight and coprime
/// to `X^r − 1`; every BIKE secret `h0` qualifies).
pub(crate) fn inv(p: &Params, a: &Poly) -> Poly {
    // β holds a^(2^c − 1); the chain walks c up to r − 2 bit by bit.
    let e = p.r - 2;
    let top = usize::BITS - 1 - e.leading_zeros();
    let mut beta = *a;
    let mut c = 1usize;
    for bit in (0..top).rev() {
        // β_{2c} = β_c^(2^c) · β_c
        let mut t = sqr_k(p, &beta, c);
        let mut nb = mul(p, &t, &beta);
        crate::zeroize::Zeroize::zeroize(&mut t);
        beta = nb;
        crate::zeroize::Zeroize::zeroize(&mut nb);
        c *= 2;
        if (e >> bit) & 1 == 1 {
            // β_{c+1} = β_c² · a
            let mut t = sqr_k(p, &beta, 1);
            let mut nb = mul(p, &t, a);
            crate::zeroize::Zeroize::zeroize(&mut t);
            beta = nb;
            crate::zeroize::Zeroize::zeroize(&mut nb);
            c += 1;
        }
    }
    debug_assert_eq!(c, e);
    // a^(2^(r−1) − 2) = (a^(2^(r−2) − 1))²
    let out = sqr_k(p, &beta, 1);
    crate::zeroize::Zeroize::zeroize(&mut beta);
    out
}

/// Loads an `r`-bit little-endian byte encoding (`p.rb` bytes).
pub(crate) fn from_bytes(p: &Params, bytes: &[u8]) -> Poly {
    debug_assert_eq!(bytes.len(), p.rb);
    let mut out = [0u64; MAX_QW];
    for (i, &b) in bytes.iter().enumerate() {
        out[i / 8] |= (b as u64) << (8 * (i % 8));
    }
    out[p.qw - 1] &= p.last_mask();
    out
}

/// Stores the `p.rb`-byte little-endian encoding of `a`.
pub(crate) fn to_bytes(p: &Params, a: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), p.rb);
    for (i, o) in out.iter_mut().enumerate() {
        *o = (a[i / 8] >> (8 * (i % 8))) as u8;
    }
}

/// Whether the padding bits above `r` in the last byte of an encoding are
/// zero (public data only).
pub(crate) fn padding_is_zero(p: &Params, bytes: &[u8]) -> bool {
    let lead = p.r % 8;
    lead == 0 || bytes[p.rb - 1] >> lead == 0
}

#[cfg(test)]
mod tests {
    use super::super::{L1, L3, L5};
    use super::*;

    /// Bit-serial carry-less product, as a reference.
    fn clmul_serial(a: u64, b: u64) -> (u64, u64) {
        let (mut lo, mut hi) = (0u64, 0u64);
        for i in 0..64 {
            if (b >> i) & 1 == 1 {
                lo ^= a << i;
                if i != 0 {
                    hi ^= a >> (64 - i);
                }
            }
        }
        (lo, hi)
    }

    fn rand_poly(p: &Params, seed: &mut u64) -> Poly {
        let mut out = [0u64; MAX_QW];
        for w in out[..p.qw].iter_mut() {
            *seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *w = *seed ^ (*seed >> 29);
        }
        out[p.qw - 1] &= p.last_mask();
        out
    }

    /// Reference ring product, bit by bit (sparse `b` keeps it fast).
    fn mul_ref(p: &Params, a: &Poly, b: &Poly) -> Poly {
        let mut out = [0u64; MAX_QW];
        for j in 0..p.r {
            if (b[j / 64] >> (j % 64)) & 1 == 1 {
                for i in 0..p.r {
                    let k = (i + j) % p.r;
                    out[k / 64] ^= ((a[i / 64] >> (i % 64)) & 1) << (k % 64);
                }
            }
        }
        out
    }

    #[test]
    fn soft_clmul_matches_serial() {
        let mut s = 0x1234_5678_9abc_def0u64;
        for _ in 0..1000 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let a = s;
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let b = s;
            assert_eq!(clmul64_soft(a, b), clmul_serial(a, b));
        }
    }

    #[test]
    fn mul_matches_reference() {
        let mut seed = 7u64;
        for p in [&L1, &L3, &L5] {
            let a = rand_poly(p, &mut seed);
            // Sparse b so the reference stays quick.
            let mut b = [0u64; MAX_QW];
            for k in [0usize, 1, 63, 64, 65, p.r / 2, p.r - 2, p.r - 1] {
                b[k / 64] |= 1 << (k % 64);
            }
            assert_eq!(mul(p, &a, &b), mul_ref(p, &a, &b));
        }
    }

    #[test]
    fn hw_and_soft_products_agree() {
        let mut seed = 99u64;
        let p = &L1;
        let a = rand_poly(p, &mut seed);
        let b = rand_poly(p, &mut seed);
        let mut x = [0u64; 2 * MAX_QW];
        let mut y = [0u64; 2 * MAX_QW];
        let mut scratch = [0u64; KARATSUBA_SCRATCH];
        karatsuba(
            &mut x[..2 * p.qw],
            &a[..p.qw],
            &b[..p.qw],
            &mut scratch,
            false,
        );
        schoolbook_soft(&mut y[..2 * p.qw], &a[..p.qw], &b[..p.qw]);
        assert_eq!(x, y);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if hw::supported() {
            let mut z = [0u64; 2 * MAX_QW];
            karatsuba(
                &mut z[..2 * p.qw],
                &a[..p.qw],
                &b[..p.qw],
                &mut scratch,
                true,
            );
            assert_eq!(x, z);
        }
    }

    #[test]
    fn sqr_k_is_repeated_squaring() {
        let mut seed = 3u64;
        let p = &L1;
        let a = rand_poly(p, &mut seed);
        let sq = mul(p, &a, &a);
        assert_eq!(sqr_k(p, &a, 1), sq);
        assert_eq!(sqr_k(p, &a, 2), mul(p, &sq, &sq));
    }

    #[test]
    fn inverse_round_trips() {
        let mut seed = 11u64;
        for p in [&L1, &L3, &L5] {
            let mut a = rand_poly(p, &mut seed);
            // Force odd weight.
            let w: u32 = a[..p.qw].iter().map(|x| x.count_ones()).sum();
            if w.is_multiple_of(2) {
                a[0] ^= 1;
            }
            let ai = inv(p, &a);
            let mut one = [0u64; MAX_QW];
            one[0] = 1;
            assert_eq!(mul(p, &a, &ai), one);
        }
    }
}
