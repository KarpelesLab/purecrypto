//! GF(16) and GF(256) arithmetic for UOV, SWAR-sliced and table-free.
//!
//! * GF(256) = GF(2)\[x\]/(x⁸ + x⁴ + x³ + x + 1) (the AES polynomial), one
//!   element per byte;
//! * GF(16) = GF(2)\[x\]/(x⁴ + x + 1), two elements per byte, element `2i`
//!   in the low nibble of byte `i` — the same field and packing as MAYO, whose
//!   nibble-sliced helpers (`mayo/gf16.rs`) are compiled in here unchanged.
//!
//! An *m-vector* (the `m` coefficients one matrix entry carries across the
//! `m` public polynomials) is `W` little-endian `u64` words: exactly the
//! packed byte layout of the keys, zero-padded. Multiplying a vector by a
//! (possibly secret) scalar `b` is `a·b = ⊕ᵢ bᵢ·(a·xⁱ)`: the bits of `b`
//! become all-zero / all-one masks, and `a·xⁱ` is computed lane-wise by
//! shifts and a constant multiply of isolated carry bits. No table lookup is
//! ever indexed by a field element and no branch depends on one.
//!
//! The masks of a scalar are produced once and passed through
//! [`core::hint::black_box`], so LLVM cannot see their `0 / -1` range and
//! lower the masked XORs back into branches on the secret.

// A second, independent copy of MAYO's module (MAYO itself is untouched and
// may be compiled out); only part of its helper set is needed here.
#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../mayo/gf16.rs"]
mod gf16;

/// Loads a packed m-vector (`bytes.len() ≤ 8·W`, zero-padded).
#[inline(always)]
pub(super) fn unpack<const W: usize>(bytes: &[u8]) -> [u64; W] {
    gf16::unpack::<W>(bytes)
}

/// Stores the first `out.len()` bytes of an m-vector.
#[inline(always)]
pub(super) fn pack<const W: usize>(a: &[u64; W], out: &mut [u8]) {
    gf16::pack::<W>(a, out);
}

/// A UOV base field.
pub(super) trait Gf {
    /// Bits per element (4 or 8).
    const BITS: usize;
    /// Elements per byte (2 or 1).
    const PER_BYTE: usize;
    /// Multiplies every lane (nibble or byte) of `w` by `x`.
    fn mul_x(w: u64) -> u64;
    /// Multiplicative inverse (`0 ↦ 0`), constant time.
    fn inv(a: u8) -> u8;

    /// Element `i` of a packed vector.
    #[inline(always)]
    fn get(bytes: &[u8], i: usize) -> u8 {
        if Self::PER_BYTE == 2 {
            (bytes[i / 2] >> ((i & 1) * 4)) & 0xf
        } else {
            bytes[i]
        }
    }

    /// Sets element `i` of a packed vector (which must hold zero there).
    #[inline(always)]
    fn or_into(bytes: &mut [u8], i: usize, e: u8) {
        if Self::PER_BYTE == 2 {
            bytes[i / 2] |= e << ((i & 1) * 4);
        } else {
            bytes[i] |= e;
        }
    }

    /// Element `i` of a vector held as `u64` words.
    #[inline(always)]
    fn get_w(words: &[u64], i: usize) -> u8 {
        let bit = i * Self::BITS;
        ((words[bit / 64] >> (bit % 64)) & ((1u64 << Self::BITS) - 1)) as u8
    }

    /// Bytes taken by `n` packed elements.
    #[inline(always)]
    fn bytes_for(n: usize) -> usize {
        n.div_ceil(Self::PER_BYTE)
    }

    /// Field product of two elements.
    #[inline(always)]
    fn mul(a: u8, b: u8) -> u8 {
        let m = masks::<Self>(b);
        let mut t = u64::from(a);
        let mut r = t & m[0];
        for mi in m.iter().take(Self::BITS).skip(1) {
            t = Self::mul_x(t);
            r ^= t & mi;
        }
        r as u8
    }
}

/// GF(256) with the AES polynomial.
pub(super) struct Gf256;
/// GF(16) with `x⁴ + x + 1`.
pub(super) struct Gf16;

impl Gf for Gf256 {
    const BITS: usize = 8;
    const PER_BYTE: usize = 1;

    #[inline(always)]
    fn mul_x(w: u64) -> u64 {
        // Each byte's top bit becomes `0x1b`; the multiply acts on isolated
        // 0/1 bytes, so it never carries into a neighbour.
        ((w & 0x7f7f_7f7f_7f7f_7f7f) << 1) ^ (((w >> 7) & 0x0101_0101_0101_0101) * 0x1b)
    }

    /// `a²⁵⁴` by a fixed addition chain.
    fn inv(a: u8) -> u8 {
        let sq = |x: u8| Self::mul(x, x);
        let a2 = sq(a);
        let a3 = Self::mul(a2, a);
        let a6 = sq(a3);
        let a7 = Self::mul(a6, a);
        let a14 = sq(a7);
        let a15 = Self::mul(a14, a);
        let a30 = sq(a15);
        let a60 = sq(a30);
        let a120 = sq(a60);
        let a127 = Self::mul(a120, a7);
        sq(a127)
    }
}

impl Gf for Gf16 {
    const BITS: usize = 4;
    const PER_BYTE: usize = 2;

    #[inline(always)]
    fn mul_x(w: u64) -> u64 {
        gf16::mul_x(w)
    }

    fn inv(a: u8) -> u8 {
        gf16::inv(a)
    }
}

/// The `BITS` bit masks of the scalar `b` (unused entries zero), behind an
/// optimisation barrier.
#[inline(always)]
pub(super) fn masks<F: Gf + ?Sized>(b: u8) -> [u64; 8] {
    let mut m = [0u64; 8];
    for (i, mi) in m.iter_mut().enumerate().take(F::BITS) {
        *mi = (u64::from(b >> i) & 1).wrapping_neg();
    }
    core::hint::black_box(&mut m);
    m
}

/// The all-ones mask when `e == 0`, else zero, behind an optimisation
/// barrier.
#[inline(always)]
pub(super) fn zero_mask(e: u8) -> u64 {
    let nz = (u64::from(e) | u64::from(e).wrapping_neg()) >> 63;
    core::hint::black_box(nz.wrapping_sub(1))
}

/// `acc ← acc + b·a` (one-off product: the `a·xⁱ` chain is computed here).
#[inline(always)]
pub(super) fn madd<F: Gf, const W: usize>(acc: &mut [u64; W], a: &[u64; W], b: u8) {
    madd_masked::<F, W>(acc, a, &masks::<F>(b));
}

/// [`madd`] with precomputed scalar masks.
#[inline(always)]
pub(super) fn madd_masked<F: Gf, const W: usize>(acc: &mut [u64; W], a: &[u64; W], m: &[u64; 8]) {
    for l in 0..W {
        let mut t = a[l];
        let mut r = t & m[0];
        for mi in m.iter().take(F::BITS).skip(1) {
            t = F::mul_x(t);
            r ^= t & mi;
        }
        acc[l] ^= r;
    }
}

/// A product accumulator in bit-plane form: `Σ bₖ·aₖ` is collected as
/// `BITS` planes `planeᵢ = Σ bₖ,ᵢ·aₖ` (one masked XOR per plane per word,
/// no field multiplication), and [`finish`](Self::finish) folds them with
/// Horner's rule: `Σᵢ xⁱ·planeᵢ`.
#[derive(Clone)]
pub(super) struct Planes<const W: usize>(pub(super) [[u64; W]; 8]);

impl<const W: usize> Planes<W> {
    pub(super) const ZERO: Self = Planes([[0u64; W]; 8]);

    /// Adds `b·a`, with `m = masks(b)`.
    #[inline(always)]
    pub(super) fn add<F: Gf>(&mut self, a: &[u64; W], m: &[u64; 8]) {
        for (plane, mi) in self.0.iter_mut().zip(m).take(F::BITS) {
            for l in 0..W {
                plane[l] ^= a[l] & mi;
            }
        }
    }

    /// The accumulated vector.
    #[inline(always)]
    pub(super) fn finish<F: Gf>(&self) -> [u64; W] {
        let mut r = self.0[F::BITS - 1];
        for i in (0..F::BITS - 1).rev() {
            for l in 0..W {
                r[l] = F::mul_x(r[l]) ^ self.0[i][l];
            }
        }
        r
    }
}

impl<const W: usize> crate::zeroize::Zeroize for Planes<W> {
    fn zeroize(&mut self) {
        for p in self.0.iter_mut() {
            p.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mul256_ref(a: u8, b: u8) -> u8 {
        let mut p = 0u16;
        for i in 0..8 {
            if (b >> i) & 1 == 1 {
                p ^= u16::from(a) << i;
            }
        }
        for i in (8..16).rev() {
            if (p >> i) & 1 == 1 {
                p ^= 0x11b << (i - 8);
            }
        }
        p as u8
    }

    #[test]
    fn gf256_ops() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(Gf256::mul(a, b), mul256_ref(a, b));
            }
            if a != 0 {
                assert_eq!(Gf256::mul(a, Gf256::inv(a)), 1, "inv {a}");
            }
        }
        assert_eq!(Gf256::inv(0), 0);
        // Lane-wise products agree with the scalar ones.
        let a: [u64; 2] = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
        for b in 0..=255u8 {
            let mut acc = [0u64; 2];
            madd::<Gf256, 2>(&mut acc, &a, b);
            let mut planes = Planes::<2>::ZERO;
            planes.add::<Gf256>(&a, &masks::<Gf256>(b));
            assert_eq!(planes.finish::<Gf256>(), acc);
            for i in 0..16 {
                assert_eq!(Gf256::get_w(&acc, i), mul256_ref(Gf256::get_w(&a, i), b));
            }
        }
    }

    #[test]
    fn gf16_ops() {
        for a in 0..16u8 {
            for b in 0..16u8 {
                assert_eq!(Gf16::mul(a, b), gf16::mul(a, b));
            }
            if a != 0 {
                assert_eq!(Gf16::mul(a, Gf16::inv(a)), 1);
            }
        }
        let a: [u64; 1] = [0x0123_4567_89ab_cdef];
        for b in 0..16u8 {
            let mut acc = [0u64; 1];
            madd::<Gf16, 1>(&mut acc, &a, b);
            let mut planes = Planes::<1>::ZERO;
            planes.add::<Gf16>(&a, &masks::<Gf16>(b));
            assert_eq!(planes.finish::<Gf16>(), acc);
            for i in 0..16 {
                assert_eq!(Gf16::get_w(&acc, i), Gf16::mul(Gf16::get_w(&a, i), b));
            }
        }
        assert_eq!(zero_mask(0), u64::MAX);
        assert_eq!(zero_mask(9), 0);
    }
}
