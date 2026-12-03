//! GF(16) = GF(2)\[x\]/(x⁴ + x + 1) arithmetic, table-free.
//!
//! Field elements live either one per byte (low nibble) or packed sixteen
//! to a `u64` limb, element `i` in bits `4i .. 4i + 4` ("nibble vectors").
//! Every product with a possibly secret operand is computed without a
//! table lookup indexed by a field element and without a branch on one:
//! scalar products are one integer multiplication of the operands spread
//! one bit per nibble, vector-by-scalar products XOR the four multiples
//! `a, a·x, a·x², a·x³` under masks made opaque to the optimiser.

use core::hint::black_box;

/// One bit set per nibble.
const LSB: u64 = 0x1111_1111_1111_1111;

/// Multiplies every nibble of `a` by `x` (reduction by `x⁴ = x + 1`).
#[inline(always)]
pub(super) fn mul_x(a: u64) -> u64 {
    // Each nibble's top bit becomes `x + 1 = 0b0011`; the multiply by 3
    // acts on isolated 0/1 nibbles, so it never carries into a neighbour.
    ((a & 0x7777_7777_7777_7777) << 1) ^ (((a >> 3) & LSB) * 3)
}

/// The all-ones mask when bit `i` of `b` is set, else zero; opaque, so the
/// masked XORs it feeds are not turned into branches on `b`.
#[inline(always)]
fn bit_mask(b: u8, i: u32) -> u64 {
    black_box((((b >> i) & 1) as u64).wrapping_neg())
}

/// Multiplies all sixteen nibbles of `a` by the scalar `b`.
#[inline(always)]
pub(super) fn mul_u64(a: u64, b: u8) -> u64 {
    let a1 = mul_x(a);
    let a2 = mul_x(a1);
    let a3 = mul_x(a2);
    (a & bit_mask(b, 0)) ^ (a1 & bit_mask(b, 1)) ^ (a2 & bit_mask(b, 2)) ^ (a3 & bit_mask(b, 3))
}

/// The all-ones mask when bit `i` of the *public* `b` is set, else zero.
#[inline(always)]
fn pub_mask(b: u8, i: u32) -> u64 {
    (((b >> i) & 1) as u64).wrapping_neg()
}

/// [`mul_u64`] for a public scalar `b` (the masks need not be opaque).
#[inline(always)]
pub(super) fn mul_u64_pub(a: u64, b: u8) -> u64 {
    let a1 = mul_x(a);
    let a2 = mul_x(a1);
    let a3 = mul_x(a2);
    (a & pub_mask(b, 0)) ^ (a1 & pub_mask(b, 1)) ^ (a2 & pub_mask(b, 2)) ^ (a3 & pub_mask(b, 3))
}

/// Spreads the four bits of a field element one per nibble.
#[inline(always)]
fn spread(x: u8) -> u32 {
    let x = u32::from(x & 0xf);
    (x & 1) | ((x & 2) << 3) | ((x & 4) << 6) | ((x & 8) << 9)
}

/// Field multiplication of two elements.
///
/// The carry-less product is one integer multiplication of the spread
/// operands: each nibble of the product counts at most four terms, so it
/// never carries into the next, and its low bit is the GF(2) coefficient.
#[inline(always)]
pub(super) fn mul(a: u8, b: u8) -> u8 {
    let c = spread(a).wrapping_mul(spread(b)) & 0x0111_1111;
    let r = (c & 1)
        | ((c >> 3) & 2)
        | ((c >> 6) & 4)
        | ((c >> 9) & 8)
        | ((c >> 12) & 16)
        | ((c >> 15) & 32)
        | ((c >> 18) & 64);
    // Reduce by x⁴ = x + 1: x⁴⁺ʲ = xʲ + xʲ⁺¹ for j < 3.
    let hi = r >> 4;
    ((r & 0xf) ^ hi ^ (hi << 1)) as u8
}

/// Multiplicative inverse (`a¹⁴`; maps 0 to 0).
#[inline]
pub(super) fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    let a6 = mul(a2, a4);
    mul(a8, a6)
}

/// The all-ones mask when `a == 0`, else zero (branch-free, opaque).
#[inline(always)]
pub(super) fn zero_mask(a: u8) -> u64 {
    black_box((u64::from(a).wrapping_sub(1) >> 63).wrapping_neg())
}

/// The four multiples `a, a·x, a·x², a·x³` of a nibble vector.
#[inline(always)]
pub(super) fn multiples<const NL: usize>(a: &[u64; NL]) -> [[u64; NL]; 4] {
    let mut m = [[0u64; NL]; 4];
    for t in 0..NL {
        let a1 = mul_x(a[t]);
        let a2 = mul_x(a1);
        m[0][t] = a[t];
        m[1][t] = a1;
        m[2][t] = a2;
        m[3][t] = mul_x(a2);
    }
    m
}

/// `acc ← acc + b·a`, with `mult = multiples(a)`.
#[inline(always)]
pub(super) fn madd<const NL: usize>(acc: &mut [u64; NL], mult: &[[u64; NL]; 4], b: u8) {
    let (m0, m1, m2, m3) = (
        bit_mask(b, 0),
        bit_mask(b, 1),
        bit_mask(b, 2),
        bit_mask(b, 3),
    );
    for t in 0..NL {
        acc[t] ^= (mult[0][t] & m0) ^ (mult[1][t] & m1) ^ (mult[2][t] & m2) ^ (mult[3][t] & m3);
    }
}

/// [`madd`] for a public scalar `b`.
#[inline(always)]
pub(super) fn madd_pub<const NL: usize>(acc: &mut [u64; NL], mult: &[[u64; NL]; 4], b: u8) {
    let (m0, m1, m2, m3) = (
        pub_mask(b, 0),
        pub_mask(b, 1),
        pub_mask(b, 2),
        pub_mask(b, 3),
    );
    for t in 0..NL {
        acc[t] ^= (mult[0][t] & m0) ^ (mult[1][t] & m1) ^ (mult[2][t] & m2) ^ (mult[3][t] & m3);
    }
}

/// `Σₐ a·b[a]` over the sixteen buckets of [`super::scheme`]'s row kernel.
#[inline(always)]
pub(super) fn combine_buckets<const NL: usize>(b: &[[u64; NL]; 16]) -> [u64; NL] {
    let mut out = [0u64; NL];
    for t in 0..NL {
        let mut s = [0u64; 4];
        for (a, bucket) in b.iter().enumerate().skip(1) {
            for (bit, sb) in s.iter_mut().enumerate() {
                if (a >> bit) & 1 == 1 {
                    *sb ^= bucket[t];
                }
            }
        }
        out[t] = mul_x(mul_x(mul_x(s[3]) ^ s[2]) ^ s[1]) ^ s[0];
    }
    out
}

/// Nibble `i` of a nibble vector.
#[inline(always)]
pub(super) fn nib(a: &[u64], i: usize) -> u8 {
    ((a[i / 16] >> ((i % 16) * 4)) & 0xf) as u8
}

/// `a[i] ← a[i] + x` for nibble `i`.
#[inline(always)]
pub(super) fn xor_nib(a: &mut [u64], i: usize, x: u8) {
    a[i / 16] ^= u64::from(x & 0xf) << ((i % 16) * 4);
}

/// Adds the packed value `val` (at most 16 nibbles that do not straddle more
/// than two limbs) at nibble offset `off` of `row`.
#[inline(always)]
pub(super) fn xor_at(row: &mut [u64], off: usize, val: u64) {
    let sh = (off % 16) * 4;
    row[off / 16] ^= val << sh;
    if sh != 0 {
        let hi = val >> (64 - sh);
        if off / 16 + 1 < row.len() {
            row[off / 16 + 1] ^= hi;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Schoolbook GF(16) product, for cross-checking.
    fn mul_ref(a: u8, b: u8) -> u8 {
        let mut p = 0u8;
        for i in 0..4 {
            if (b >> i) & 1 == 1 {
                p ^= a << i;
            }
        }
        for i in (4..8).rev() {
            if (p >> i) & 1 == 1 {
                p ^= 0b10011 << (i - 4);
            }
        }
        p
    }

    #[test]
    fn field_ops() {
        for a in 0..16u8 {
            for b in 0..16u8 {
                assert_eq!(mul(a, b), mul_ref(a, b));
            }
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
            assert_eq!(zero_mask(a) == u64::MAX, a == 0);
        }
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn vector_ops() {
        let a: u64 = 0x0123_4567_89ab_cdef;
        for b in 0..16u8 {
            let r = mul_u64(a, b);
            for i in 0..16 {
                assert_eq!(nib(&[r], i), mul(nib(&[a], i), b));
            }
            assert_eq!(mul_u64_pub(a, b), r);
            let mut acc = [0u64; 1];
            madd(&mut acc, &multiples(&[a]), b);
            assert_eq!(acc[0], r);
            let mut acc = [0u64; 1];
            madd_pub(&mut acc, &multiples(&[a]), b);
            assert_eq!(acc[0], r);
        }
        // Buckets: Σ a·b[a] with b[a] = a-dependent vectors.
        let mut buckets = [[0u64; 2]; 16];
        let mut want = [0u64; 2];
        for (a, bk) in buckets.iter_mut().enumerate() {
            *bk = [
                (a as u64).wrapping_mul(0x1357_9bdf_0246_8ace),
                0xfedc_ba98_7654_3210 ^ a as u64,
            ];
            for t in 0..2 {
                want[t] ^= mul_u64(bk[t], a as u8);
            }
        }
        assert_eq!(combine_buckets(&buckets), want);
    }
}
