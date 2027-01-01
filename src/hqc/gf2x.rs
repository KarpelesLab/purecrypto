//! Multiplication in GF(2)[X]/(Xⁿ − 1) on little-endian `u64` words.
//!
//! A recursive Karatsuba over words computes the full (unreduced) product,
//! bottoming out in a schoolbook of constant-time 64×64 → 128 carry-less
//! multiplies; the product is then folded mod `Xⁿ − 1` exactly as the
//! reference `reduce()` does. Every step is data-independent: the operand
//! lengths and the recursion shape depend only on the parameter set, and the
//! word multiply is built from integer multiplications on masked operands
//! (no secret-indexed table, no secret branch). On x86_64 and aarch64 the
//! base case uses the carry-less multiply instructions when present.
//!
//! The reference implementation feeds ciphertext/key words straight from
//! the wire, so the operands may carry stray bits above `n` in their last
//! word. This module computes the *exact* product of the given words, which
//! is what the reference's own Karatsuba computes too, so the reduced result
//! is identical even for such non-canonical inputs.

use super::params::{MAX_W, Params};

/// Below this many words, multiply by schoolbook.
const KARATSUBA_THRESHOLD: usize = 16;

/// Scratch words the Karatsuba recursion needs for an `n`-word product
/// (`4·⌈n/2⌉` per level, a geometric series bounded by `4n + 64`).
const SCRATCH_WORDS: usize = 4 * MAX_W + 64;

/// The low 64 bits of the carry-less product `x · y` from integer
/// multiplications (BearSSL's `bmul64`): each operand is split into four
/// words holding every fourth bit, so a column of each integer product
/// gathers at most 16 partial products and carries never reach the next
/// column of the same residue that the final masks keep (the one 16-term
/// column overflows past bit 63, which is discarded).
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

/// Constant-time 64×64 → 128 carry-less product `(lo, hi)`: the low word
/// from [`bmul64`], the high word from the same product on the bit-reversed
/// operands (`rev(x)·rev(y)` is the degree-126 product reversed, so its low
/// word, reversed and shifted down one bit, is the top word of `x · y`).
#[inline(always)]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    let lo = bmul64(a, b);
    let hi = bmul64(a.reverse_bits(), b.reverse_bits()).reverse_bits() >> 1;
    (lo, hi)
}

/// A base-case multiplier for the Karatsuba recursion.
trait BaseMul {
    /// `r[..2n] = a[..n] · b[..n]` by schoolbook.
    fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]);
}

/// The portable base case ([`clmul64`]).
struct Soft;

impl BaseMul for Soft {
    fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]) {
        let n = a.len();
        r[..2 * n].fill(0);
        for (i, &ai) in a.iter().enumerate() {
            for (j, &bj) in b.iter().enumerate() {
                let (lo, hi) = clmul64(ai, bj);
                r[i + j] ^= lo;
                r[i + j + 1] ^= hi;
            }
        }
    }
}

/// The carry-less multiply instructions (PCLMULQDQ on x86_64, PMULL on
/// aarch64) as the base case. Both are data-independent in latency, like
/// the portable kernel. Detection honours the constant-time harness's
/// `force_portable` switch.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon")
))]
mod hw {
    #![allow(unsafe_code)]

    /// Whether the instructions are available.
    #[inline]
    pub(super) fn supported() -> bool {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            !crate::ct::force_portable() && crate::cpu::pclmulqdq() && crate::cpu::sse2()
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            !crate::ct::force_portable() && crate::cpu::aes() && crate::cpu::neon()
        }
    }

    /// Schoolbook product `r[..2n] = a · b`. The caller has checked
    /// [`supported`].
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "pclmulqdq,sse2")]
    unsafe fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]) {
        use core::arch::x86_64::*;
        let n = a.len();
        r[..2 * n].fill(0);
        for (i, &ai) in a.iter().enumerate() {
            let va = _mm_set_epi64x(0, ai as i64);
            for (j, &bj) in b.iter().enumerate() {
                let p = _mm_clmulepi64_si128(va, _mm_set_epi64x(0, bj as i64), 0x00);
                r[i + j] ^= _mm_cvtsi128_si64(p) as u64;
                r[i + j + 1] ^= _mm_cvtsi128_si64(_mm_unpackhi_epi64(p, p)) as u64;
            }
        }
    }

    /// Schoolbook product `r[..2n] = a · b`. The caller has checked
    /// [`supported`].
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    #[target_feature(enable = "aes,neon")]
    unsafe fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]) {
        use core::arch::aarch64::vmull_p64;
        let n = a.len();
        r[..2 * n].fill(0);
        for (i, &ai) in a.iter().enumerate() {
            for (j, &bj) in b.iter().enumerate() {
                let p = vmull_p64(ai, bj);
                r[i + j] ^= p as u64;
                r[i + j + 1] ^= (p >> 64) as u64;
            }
        }
    }

    /// The hardware base case.
    pub(super) struct Hw;

    impl super::BaseMul for Hw {
        #[inline]
        fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]) {
            // SAFETY: `Hw` is only selected after `supported()` returned
            // true, which established the target features.
            unsafe { schoolbook(r, a, b) }
        }
    }
}

/// `r[..2n] = a[..n] · b[..n]` by Karatsuba, `n = a.len() = b.len()`, with
/// `scratch` for the middle product and the recursion.
fn karatsuba<B: BaseMul>(r: &mut [u64], a: &[u64], b: &[u64], scratch: &mut [u64]) {
    let n = a.len();
    if n <= KARATSUBA_THRESHOLD {
        B::schoolbook(r, a, b);
        return;
    }
    let m = n / 2; // low half length n0 = m
    let n1 = n - m; // high half length (n1 >= m)
    let (a0, a1) = a.split_at(m);
    let (b0, b1) = b.split_at(m);

    // Low and high products land directly in r (disjoint: [0, 2m) and
    // [2m, 2n)).
    {
        let (r_lo, r_hi) = r[..2 * n].split_at_mut(2 * m);
        karatsuba::<B>(r_lo, a0, b0, scratch);
        karatsuba::<B>(r_hi, a1, b1, scratch);
    }

    // Middle product (a0 + a1)(b0 + b1) on n1 words.
    let (ta, rest) = scratch.split_at_mut(n1);
    let (tb, rest) = rest.split_at_mut(n1);
    let (mid, child) = rest.split_at_mut(2 * n1);
    for i in 0..n1 {
        let lo_a = if i < m { a0[i] } else { 0 };
        let lo_b = if i < m { b0[i] } else { 0 };
        ta[i] = lo_a ^ a1[i];
        tb[i] = lo_b ^ b1[i];
    }
    karatsuba::<B>(mid, ta, tb, child);

    // mid ^= z0 ^ z2, then r[m..] ^= mid.
    for i in 0..2 * n1 {
        let z0 = if i < 2 * m { r[i] } else { 0 };
        let z2 = r[2 * m + i];
        mid[i] ^= z0 ^ z2;
    }
    for i in 0..2 * n1 {
        r[m + i] ^= mid[i];
    }
}

/// `o = a · b mod (Xⁿ − 1)` for `P::W`-word operands; `o` is `P::W` words
/// with the bits above `n` cleared.
pub(crate) fn mul<P: Params>(o: &mut [u64], a: &[u64], b: &[u64]) {
    let w = P::W;
    let mut unreduced = [0u64; 2 * MAX_W];
    let mut scratch = [0u64; SCRATCH_WORDS];
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", target_feature = "neon")
    ))]
    if hw::supported() {
        karatsuba::<hw::Hw>(&mut unreduced[..2 * w], &a[..w], &b[..w], &mut scratch);
    } else {
        karatsuba::<Soft>(&mut unreduced[..2 * w], &a[..w], &b[..w], &mut scratch);
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    karatsuba::<Soft>(&mut unreduced[..2 * w], &a[..w], &b[..w], &mut scratch);

    let shift = P::N % 64;
    for i in 0..w {
        let r = unreduced[i + w - 1] >> shift;
        let carry = unreduced[i + w] << (64 - shift);
        o[i] = unreduced[i] ^ r ^ carry;
    }
    o[w - 1] &= P::LAST_WORD_MASK;

    crate::zeroize::Zeroize::zeroize(&mut unreduced[..2 * w]);
    crate::zeroize::Zeroize::zeroize(&mut scratch[..]);
}

#[cfg(test)]
mod tests {
    use super::super::params::{Hqc1Params, Hqc5Params};
    use super::*;

    /// Bit-serial carry-less product, the reference for the fast kernels.
    fn clmul_slow(a: u64, b: u64) -> (u64, u64) {
        let mut r: u128 = 0;
        for i in 0..64 {
            if (b >> i) & 1 == 1 {
                r ^= (a as u128) << i;
            }
        }
        (r as u64, (r >> 64) as u64)
    }

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn clmul64_matches_bit_serial() {
        let mut rng = XorShift(0x0123_4567_89ab_cdef);
        for &(a, b) in &[
            (0, 0),
            (u64::MAX, u64::MAX),
            (1, u64::MAX),
            (1 << 63, 1 << 63),
        ] {
            assert_eq!(clmul64(a, b), clmul_slow(a, b));
        }
        for _ in 0..2000 {
            let (a, b) = (rng.next(), rng.next());
            assert_eq!(clmul64(a, b), clmul_slow(a, b));
        }
    }

    #[test]
    fn karatsuba_matches_schoolbook() {
        let mut rng = XorShift(42);
        for n in [1usize, 2, 15, 16, 17, 33, 64, 101, 277] {
            let a: [u64; 277] = core::array::from_fn(|_| rng.next());
            let b: [u64; 277] = core::array::from_fn(|_| rng.next());
            let mut r1 = [0u64; 554];
            let mut r2 = [0u64; 554];
            let mut scratch = [0u64; SCRATCH_WORDS];
            Soft::schoolbook(&mut r1, &a[..n], &b[..n]);
            karatsuba::<Soft>(&mut r2, &a[..n], &b[..n], &mut scratch);
            assert_eq!(&r1[..2 * n], &r2[..2 * n], "n = {n}");
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(target_arch = "aarch64", target_feature = "neon")
            ))]
            if hw::supported() {
                let mut r3 = [0u64; 554];
                hw::Hw::schoolbook(&mut r3, &a[..n], &b[..n]);
                assert_eq!(&r1[..2 * n], &r3[..2 * n], "hw schoolbook, n = {n}");
                karatsuba::<hw::Hw>(&mut r3, &a[..n], &b[..n], &mut scratch);
                assert_eq!(&r1[..2 * n], &r3[..2 * n], "hw karatsuba, n = {n}");
            }
        }
    }

    /// `X^i · X^j = X^((i + j) mod n)` for single-bit operands.
    fn monomial_check<P: Params>() {
        let w = P::W;
        for &(i, j) in &[
            (0usize, 0usize),
            (P::N - 1, 1),
            (P::N - 1, P::N - 1),
            (12_345, 9_876),
        ] {
            let mut a = [0u64; MAX_W];
            let mut b = [0u64; MAX_W];
            a[i / 64] = 1 << (i % 64);
            b[j / 64] = 1 << (j % 64);
            let mut o = [0u64; MAX_W];
            mul::<P>(&mut o, &a[..w], &b[..w]);
            let k = (i + j) % P::N;
            let mut expect = [0u64; MAX_W];
            expect[k / 64] = 1 << (k % 64);
            assert_eq!(&o[..w], &expect[..w], "i = {i}, j = {j}");
        }
    }

    #[test]
    fn reduction_is_cyclic() {
        monomial_check::<Hqc1Params>();
        monomial_check::<Hqc5Params>();
    }
}
