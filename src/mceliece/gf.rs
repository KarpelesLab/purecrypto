//! Scalar arithmetic in `GF(2^m)` and in `GF(2^m)[y]/F(y)`, constant time.
//!
//! `GF(2^12)` is defined by `z^12 + z^3 + 1` and `GF(2^13)` by
//! `z^13 + z^4 + z^3 + z + 1` (round-4 specification, §2 / Table 1).
//! Elements are `u16`s holding `m` bits. Every routine is branch-free and
//! table-free: multiplication is a carry-less product built from integer
//! multiplications followed by a fixed reduction.

use super::params::{MAX_T, Params};
use crate::zeroize::Zeroize;

/// A field element of `GF(2^m)`, low `m` bits used.
pub(crate) type Gf = u16;

/// All-ones (`0xFFFF`) if `a == 0`, else `0`.
#[inline(always)]
pub(crate) fn is_zero_mask(a: Gf) -> u16 {
    // `a < 2^16`, so `a - 1` has its top bit set exactly when `a == 0`.
    let t = (a as u32).wrapping_sub(1);
    0u16.wrapping_sub((t >> 31) as u16)
}

/// Carry-less product of two `m`-bit values, reduced mod the field
/// polynomial.
///
/// The carry-less product is computed with integer multiplications "with
/// holes" (as BearSSL's `bmul`): each operand is split into three
/// interleaved classes of bits, `i ≡ 0, 1, 2 (mod 3)`, so every coefficient
/// of a class product is a count of at most 5 terms and fits in the 3-bit
/// gap before the next coefficient of the same class; its low bit is the
/// GF(2) coefficient. The masked shift-and-xor loop of the reference was
/// compiled by LLVM into a branch per bit of `b` (found by the Valgrind
/// harness), which a multiplication cannot be.
#[inline(always)]
pub(crate) fn mul<P: Params>(a: Gf, b: Gf) -> Gf {
    // Bits 0, 3, 6, ..., 27: covers the product's 2m − 1 ≤ 25 bits.
    const M0: u32 = 0x0924_9249;
    const M1: u32 = M0 << 1;
    const M2: u32 = M0 << 2;
    let (a, b) = (u32::from(a), u32::from(b));
    let (a0, a1, a2) = (a & M0, a & M1, a & M2);
    let (b0, b1, b2) = (b & M0, b & M1, b & M2);
    let c0 = (a0.wrapping_mul(b0) ^ a1.wrapping_mul(b2) ^ a2.wrapping_mul(b1)) & M0;
    let c1 = (a0.wrapping_mul(b1) ^ a1.wrapping_mul(b0) ^ a2.wrapping_mul(b2)) & M1;
    let c2 = (a0.wrapping_mul(b2) ^ a1.wrapping_mul(b1) ^ a2.wrapping_mul(b0)) & M2;
    reduce::<P>(u64::from(c0 | c1 | c2))
}

/// Reduces a product of degree `< 2m - 1` modulo the field polynomial.
#[inline(always)]
fn reduce<P: Params>(mut tmp: u64) -> Gf {
    if P::M == 12 {
        // z^12 = z^3 + 1
        let t = tmp & 0x7F_C000;
        tmp ^= t >> 9;
        tmp ^= t >> 12;
        let t = tmp & 0x3000;
        tmp ^= t >> 9;
        tmp ^= t >> 12;
    } else {
        // z^13 = z^4 + z^3 + z + 1
        let t = tmp & 0x1FF_0000;
        tmp ^= (t >> 9) ^ (t >> 10) ^ (t >> 12) ^ (t >> 13);
        let t = tmp & 0xE000;
        tmp ^= (t >> 9) ^ (t >> 10) ^ (t >> 12) ^ (t >> 13);
    }
    (tmp as Gf) & P::GFMASK
}

/// `a^2`.
#[inline(always)]
pub(crate) fn sq<P: Params>(a: Gf) -> Gf {
    // Spread the bits to the even positions, then reduce.
    let mut x = a as u64;
    x = (x | (x << 8)) & 0x00FF_00FF;
    x = (x | (x << 4)) & 0x0F0F_0F0F;
    x = (x | (x << 2)) & 0x3333_3333;
    x = (x | (x << 1)) & 0x5555_5555;
    reduce::<P>(x)
}

/// `a^(-1)` (with `0^(-1) = 0`), as `a^(2^m - 2)`.
pub(crate) fn inv<P: Params>(a: Gf) -> Gf {
    // out = a^(2^k - 1) for k = 1 .. m-1, then one final squaring.
    let mut out = a;
    for _ in 1..P::M - 1 {
        out = mul::<P>(sq::<P>(out), a);
    }
    sq::<P>(out)
}

/// `num / den`.
#[inline]
pub(crate) fn frac<P: Params>(den: Gf, num: Gf) -> Gf {
    mul::<P>(inv::<P>(den), num)
}

/// Reverses the low `m` bits of `a`.
#[inline(always)]
pub(crate) fn bitrev<P: Params>(a: Gf) -> Gf {
    a.reverse_bits() >> (16 - P::M)
}

/// Product in `GF(2^(mt)) = GF(2^m)[y]/F(y)`: `out = a * b`, each a vector
/// of `t` coefficients (lowest degree first).
pub(crate) fn poly_mul_mod<P: Params>(out: &mut [Gf], a: &[Gf], b: &[Gf]) {
    let t = P::T;
    let mut prod = [0 as Gf; 2 * MAX_T - 1];
    let prod = &mut prod[..2 * t - 1];
    for i in 0..t {
        let ai = a[i];
        for j in 0..t {
            prod[i + j] ^= mul::<P>(ai, b[j]);
        }
    }
    for i in (t..=2 * (t - 1)).rev() {
        let c = prod[i];
        for &k in P::F_TAPS {
            prod[i - t + k] ^= c;
        }
        prod[i - t] ^= if P::F_CONST == 1 {
            c
        } else {
            mul::<P>(c, P::F_CONST)
        };
    }
    out[..t].copy_from_slice(&prod[..t]);
    // Powers of the secret field element that defines the Goppa polynomial.
    prod.zeroize();
}

#[cfg(test)]
mod tests {
    use super::super::params::{P348864, P460896};
    use super::*;

    fn slow_mul(a: u32, b: u32, poly: u32, m: u32) -> u32 {
        let mut r = 0u32;
        for i in 0..m {
            if (b >> i) & 1 == 1 {
                r ^= a << i;
            }
        }
        for i in (m..2 * m).rev() {
            if (r >> i) & 1 == 1 {
                r ^= poly << (i - m);
            }
        }
        r
    }

    #[test]
    fn field_ops_match_schoolbook() {
        for (a, b) in [(1u16, 1u16), (0x123, 0xABC), (0xFFF, 0xFFF), (7, 0x800)] {
            assert_eq!(
                mul::<P348864>(a, b) as u32,
                slow_mul(a as u32, b as u32, 0x1009, 12)
            );
            assert_eq!(sq::<P348864>(a), mul::<P348864>(a, a));
            assert_eq!(mul::<P348864>(inv::<P348864>(a), a), 1);
        }
        for (a, b) in [
            (1u16, 1u16),
            (0x1234, 0x0ABC),
            (0x1FFF, 0x1FFF),
            (7, 0x1000),
        ] {
            assert_eq!(
                mul::<P460896>(a, b) as u32,
                slow_mul(a as u32, b as u32, 0x201B, 13)
            );
            assert_eq!(sq::<P460896>(a), mul::<P460896>(a, a));
            assert_eq!(mul::<P460896>(inv::<P460896>(a), a), 1);
        }
        assert_eq!(inv::<P460896>(0), 0);
        assert_eq!(is_zero_mask(0), 0xFFFF);
        assert_eq!(is_zero_mask(1), 0);
        assert_eq!(is_zero_mask(0x1FFF), 0);
    }
}
