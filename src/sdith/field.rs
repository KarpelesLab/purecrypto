//! The extension fields GF(2^λ) of SDitH v3 (spec §3.2.3): GF(2^128) and
//! GF(2^192) modulo `x^λ + x^7 + x^2 + x + 1`, GF(2^256) modulo
//! `x^256 + x^10 + x^5 + x^2 + 1`.
//!
//! An element is `N = λ/64` little-endian `u64` limbs (bit `i` of limb `j` is
//! the coefficient of `x^(64j + i)`), which is the byte order of the
//! specification's field encoding.
//!
//! **Constant time.** Products are schoolbook carry-less limb products —
//! PCLMULQDQ / PMULL when present, else BearSSL's integer-multiply `bmul64` —
//! followed by a fold of the high half through the public reduction
//! polynomial. No branch or memory index depends on an element.

/// The low part `r(x)` of the modulus `x^(64N) + r(x)`.
#[cfg(test)]
const fn modulus_low(n: usize) -> u64 {
    if n == 4 { 0x425 } else { 0x87 }
}

// ---------------------------------------------------------------------------
// Carry-less 64×64 → 128 products
// ---------------------------------------------------------------------------

/// The low 64 bits of the carry-less product of `x` and `y` from ordinary
/// integer multiplications (BearSSL's `bmul64`): each operand is split into
/// four words keeping every fourth bit, so the carries of the integer
/// products never reach the bits kept by the final masks.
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

/// Software carry-less product `(lo, hi)`.
// On 32-bit Arm the final shift uses the carry flag (RRX). Inlining it
// into mul_wide lets LLVM follow it with TST on the public loop counter.
// TST preserves carry here, and Valgrind 3.22 then attributes the loop's
// BNE to the product even though it reads only the zero flag. Keep the
// product separate so Memcheck can track the loop condition precisely.
#[cfg_attr(target_arch = "arm", inline(never))]
#[cfg_attr(not(target_arch = "arm"), inline(always))]
fn clmul_soft(a: u64, b: u64) -> (u64, u64) {
    let lo = bmul64(a, b);
    let hi = bmul64(a.reverse_bits(), b.reverse_bits()).reverse_bits() >> 1;
    (lo, hi)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod hw {
    #![allow(unsafe_code)]

    #[inline]
    pub(super) fn available() -> bool {
        crate::cpu::pclmulqdq() && crate::cpu::sse2() && !crate::ct::force_portable()
    }

    /// `N×N`-limb carry-less product into `t` (`2N` limbs), PCLMULQDQ.
    #[target_feature(enable = "pclmulqdq,sse2")]
    unsafe fn mul_wide_pclmul<const N: usize>(a: &[u64; N], b: &[u64; N], t: &mut [u64; 8]) {
        use core::arch::x86_64::*;
        for i in 0..N {
            let ai = _mm_set_epi64x(0, a[i] as i64);
            for j in 0..N {
                let p = _mm_clmulepi64_si128(ai, _mm_set_epi64x(0, b[j] as i64), 0);
                t[i + j] ^= _mm_cvtsi128_si64(p) as u64;
                t[i + j + 1] ^= _mm_cvtsi128_si64(_mm_unpackhi_epi64(p, p)) as u64;
            }
        }
    }

    /// PCLMULQDQ wide product; requires [`available`].
    #[inline]
    pub(super) fn mul_wide<const N: usize>(a: &[u64; N], b: &[u64; N], t: &mut [u64; 8]) {
        // SAFETY: only reached when `available()` returned true, i.e. the CPU
        // supports PCLMULQDQ and SSE2.
        unsafe { mul_wide_pclmul(a, b, t) }
    }
}

#[cfg(all(target_arch = "aarch64", feature = "std"))]
mod hw {
    #![allow(unsafe_code)]

    #[inline]
    pub(super) fn available() -> bool {
        crate::cpu::aes() && crate::cpu::neon() && !crate::ct::force_portable()
    }

    #[target_feature(enable = "aes,neon")]
    unsafe fn mul_wide_pmull<const N: usize>(a: &[u64; N], b: &[u64; N], t: &mut [u64; 8]) {
        for i in 0..N {
            for j in 0..N {
                let p = core::arch::aarch64::vmull_p64(a[i], b[j]);
                t[i + j] ^= p as u64;
                t[i + j + 1] ^= (p >> 64) as u64;
            }
        }
    }

    /// PMULL wide product; requires [`available`].
    #[inline]
    pub(super) fn mul_wide<const N: usize>(a: &[u64; N], b: &[u64; N], t: &mut [u64; 8]) {
        // SAFETY: only reached when `available()` returned true, i.e. the CPU
        // supports PMULL (FEAT_PMULL, reported under "aes").
        unsafe { mul_wide_pmull(a, b, t) }
    }
}

/// `t ^= a · b` (carry-less, `2N` limbs).
#[inline]
fn mul_wide<const N: usize>(a: &[u64; N], b: &[u64; N], t: &mut [u64; 8]) {
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", feature = "std")
    ))]
    if hw::available() {
        hw::mul_wide(a, b, t);
        return;
    }
    for i in 0..N {
        for j in 0..N {
            let (lo, hi) = clmul_soft(a[i], b[j]);
            t[i + j] ^= lo;
            t[i + j + 1] ^= hi;
        }
    }
}

/// `h · r(x)` for the public `r` (degree ≤ 10) by shifts: `(lo, hi)`.
#[inline(always)]
fn mul_r<const N: usize>(h: u64) -> (u64, u64) {
    if N == 4 {
        // x^10 + x^5 + x^2 + 1
        (
            h ^ (h << 2) ^ (h << 5) ^ (h << 10),
            (h >> 62) ^ (h >> 59) ^ (h >> 54),
        )
    } else {
        // x^7 + x^2 + x + 1
        (
            h ^ (h << 1) ^ (h << 2) ^ (h << 7),
            (h >> 63) ^ (h >> 62) ^ (h >> 57),
        )
    }
}

/// Reduces the `2N`-limb polynomial `t` modulo `x^(64N) + r(x)`.
#[inline(always)]
fn reduce<const N: usize>(t: &mut [u64; 8]) -> Gf<N> {
    for i in (N..2 * N).rev() {
        let h = t[i];
        t[i] = 0;
        let (lo, hi) = mul_r::<N>(h);
        t[i - N] ^= lo;
        t[i - N + 1] ^= hi;
    }
    let mut out = [0u64; N];
    out.copy_from_slice(&t[..N]);
    Gf(out)
}

/// `t ^= e · x^shift` for a public `shift < 64N` (into `2N` limbs).
#[inline(always)]
fn xor_shifted<const N: usize>(t: &mut [u64; 8], e: &Gf<N>, shift: usize) {
    let (off, b) = (shift / 64, shift % 64);
    if b == 0 {
        for k in 0..N {
            t[k + off] ^= e.0[k];
        }
    } else {
        for k in 0..N {
            t[k + off] ^= e.0[k] << b;
            t[k + off + 1] ^= e.0[k] >> (64 - b);
        }
    }
}

// ---------------------------------------------------------------------------
// GF(2^λ)
// ---------------------------------------------------------------------------

/// An element of GF(2^(64·N)), N ∈ {2, 3, 4}.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Gf<const N: usize>(pub(crate) [u64; N]);

impl<const N: usize> Default for Gf<N> {
    #[inline]
    fn default() -> Self {
        Gf([0; N])
    }
}

impl<const N: usize> crate::zeroize::DefaultIsZeroes for Gf<N> {}

impl<const N: usize> Gf<N> {
    /// Zero.
    #[inline(always)]
    pub(crate) fn zero() -> Self {
        Gf([0; N])
    }

    /// `bit ∈ {0, 1}` (only the low bit is used) as a field element.
    #[inline(always)]
    pub(crate) fn from_bit(bit: u8) -> Self {
        let mut v = [0u64; N];
        v[0] = (bit & 1) as u64;
        Gf(v)
    }

    /// The monomial `x^k`, `k < 64N`.
    #[inline]
    pub(crate) fn monomial(k: usize) -> Self {
        let mut v = [0u64; N];
        v[k / 64] = 1 << (k % 64);
        Gf(v)
    }

    /// Little-endian load of `8N` bytes.
    #[inline(always)]
    pub(crate) fn load(src: &[u8]) -> Self {
        let mut v = [0u64; N];
        for (limb, chunk) in v.iter_mut().zip(src[..8 * N].chunks_exact(8)) {
            *limb = u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
        }
        Gf(v)
    }

    /// Little-endian store of `8N` bytes.
    #[inline(always)]
    pub(crate) fn store(&self, dst: &mut [u8]) {
        for (limb, chunk) in self.0.iter().zip(dst[..8 * N].chunks_exact_mut(8)) {
            chunk.copy_from_slice(&limb.to_le_bytes());
        }
    }

    /// Sum (XOR).
    #[inline(always)]
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut v = self.0;
        for (a, b) in v.iter_mut().zip(rhs.0.iter()) {
            *a ^= b;
        }
        Gf(v)
    }

    /// `self += rhs`.
    #[inline(always)]
    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for (a, b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a ^= b;
        }
    }

    /// `self` masked by an all-zeros / all-ones `mask` (branch-free select).
    #[inline(always)]
    pub(crate) fn and_mask(&self, mask: u64) -> Self {
        let mut v = self.0;
        for x in v.iter_mut() {
            *x &= mask;
        }
        Gf(v)
    }

    /// Product.
    #[inline]
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let mut t = [0u64; 8];
        mul_wide(&self.0, &rhs.0, &mut t);
        reduce::<N>(&mut t)
    }

    /// `self · x`.
    #[cfg(test)]
    pub(crate) fn mul_x(&self) -> Self {
        let mut v = [0u64; N];
        let carry = self.0[N - 1] >> 63;
        let mut prev = 0;
        for i in 0..N {
            v[i] = (self.0[i] << 1) | prev;
            prev = self.0[i] >> 63;
        }
        v[0] ^= carry.wrapping_neg() & modulus_low(N);
        Gf(v)
    }

    /// Multiplicative inverse `self^(2^λ − 2)` (zero maps to zero). Fixed
    /// sequence of products, so constant time too.
    pub(crate) fn inv(&self) -> Self {
        // a^(2^λ − 2) = (a^(2^(λ−1) − 1))^2, with a^(2^k − 1) built by
        // square-and-multiply over the λ − 1 one-bits.
        let mut r = *self;
        for _ in 0..64 * N - 2 {
            r = r.mul(&r);
            r = r.mul(self);
        }
        r.mul(&r)
    }

    /// `self^e` for a public exponent.
    pub(crate) fn pow(&self, mut e: u32) -> Self {
        let mut r = Self::monomial(0);
        let mut b = *self;
        while e != 0 {
            if e & 1 == 1 {
                r = r.mul(&b);
            }
            b = b.mul(&b);
            e >>= 1;
        }
        r
    }

    /// The inner product `Σ xs[i] · ys[i]`, reduced once.
    pub(crate) fn dot(xs: &[Self], ys: &[Self]) -> Self {
        let mut t = [0u64; 8];
        for (x, y) in xs.iter().zip(ys) {
            mul_wide(&x.0, &y.0, &mut t);
        }
        reduce::<N>(&mut t)
    }

    /// `Σ_i elems[i] · x^i` for `elems.len() ≤ 64N` (spec `ToField` of a
    /// vector of λ field elements — the F2 → F_λ embedding of VOLE pairs).
    pub(crate) fn sum_pow2(elems: &[Self]) -> Self {
        Self::echelon_pow2(1, elems)
    }

    /// `Σ_i elems[i] · x^(stride·i)` for a public `stride`, with
    /// `stride · (elems.len() − 1) < 64N`.
    pub(crate) fn echelon_pow2(stride: usize, elems: &[Self]) -> Self {
        let mut t = [0u64; 8];
        for (i, e) in elems.iter().enumerate() {
            xor_shifted(&mut t, e, stride * i);
        }
        let r = reduce::<N>(&mut t);
        crate::zeroize::Zeroize::zeroize(&mut t);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bit-serial reference product (the Python reference's `GF.mul`).
    fn mul_ref<const N: usize>(a: Gf<N>, b: Gf<N>) -> Gf<N> {
        let mut res = Gf::<N>::zero();
        let mut a = a;
        for i in 0..64 * N {
            if (b.0[i / 64] >> (i % 64)) & 1 == 1 {
                res.add_assign(&a);
            }
            a = a.mul_x();
        }
        res
    }

    fn sample<const N: usize>(seed: u64) -> Gf<N> {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut v = [0u64; N];
        for x in v.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *x = s;
        }
        Gf(v)
    }

    fn check<const N: usize>() {
        for i in 0..20 {
            let a = sample::<N>(i);
            let b = sample::<N>(i + 100);
            assert_eq!(a.mul(&b), mul_ref(a, b));
            assert_eq!(a.mul(&a.inv()), Gf::<N>::monomial(0));
            let soft = {
                let mut t = [0u64; 8];
                for x in 0..N {
                    for y in 0..N {
                        let (lo, hi) = clmul_soft(a.0[x], b.0[y]);
                        t[x + y] ^= lo;
                        t[x + y + 1] ^= hi;
                    }
                }
                reduce::<N>(&mut t)
            };
            assert_eq!(soft, a.mul(&b));
        }
    }

    #[test]
    fn field_products() {
        check::<2>();
        check::<3>();
        check::<4>();
    }
}
