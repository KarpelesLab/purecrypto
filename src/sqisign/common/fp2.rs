//! `GF(p²) = GF(p)[i]/(i² + 1)` arithmetic (reference `gf/ref/lvlx/fp2.c`).

#![allow(dead_code)]

use super::fp::Fp;
use super::params::{FP_ENCODED_BYTES, FP2_ENCODED_BYTES, NL};

/// An element `re + i·im` of `GF(p²)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Fp2 {
    pub(crate) re: Fp,
    pub(crate) im: Fp,
}

impl Fp2 {
    pub(crate) const ZERO: Fp2 = Fp2 {
        re: Fp::ZERO,
        im: Fp::ZERO,
    };
    pub(crate) const ONE: Fp2 = Fp2 {
        re: Fp::ONE,
        im: Fp::ZERO,
    };

    pub(crate) const fn from_canonical_limbs(re: [u64; NL], im: [u64; NL]) -> Fp2 {
        Fp2 {
            re: Fp::from_canonical_limbs(&re),
            im: Fp::from_canonical_limbs(&im),
        }
    }

    pub(crate) fn set_small(val: u64) -> Fp2 {
        Fp2 {
            re: Fp::set_small(val),
            im: Fp::ZERO,
        }
    }

    pub(crate) fn mul_small(&self, n: u32) -> Fp2 {
        Fp2 {
            re: self.re.mul_small(n),
            im: self.im.mul_small(n),
        }
    }

    #[inline]
    pub(crate) fn is_zero(&self) -> u32 {
        self.re.is_zero() & self.im.is_zero()
    }

    #[inline]
    pub(crate) fn is_equal(&self, b: &Fp2) -> u32 {
        self.re.is_equal(&b.re) & self.im.is_equal(&b.im)
    }

    #[inline]
    pub(crate) fn is_one(&self) -> u32 {
        self.re.is_equal(&Fp::ONE) & self.im.is_zero()
    }

    #[inline]
    pub(crate) fn add(&self, b: &Fp2) -> Fp2 {
        Fp2 {
            re: self.re.add(&b.re),
            im: self.im.add(&b.im),
        }
    }

    #[inline]
    pub(crate) fn add_one(&self) -> Fp2 {
        Fp2 {
            re: self.re.add(&Fp::ONE),
            im: self.im,
        }
    }

    #[inline]
    pub(crate) fn sub(&self, b: &Fp2) -> Fp2 {
        Fp2 {
            re: self.re.sub(&b.re),
            im: self.im.sub(&b.im),
        }
    }

    #[inline]
    pub(crate) fn neg(&self) -> Fp2 {
        Fp2 {
            re: self.re.neg(),
            im: self.im.neg(),
        }
    }

    #[inline]
    pub(crate) fn mul(&self, z: &Fp2) -> Fp2 {
        let t0 = self.re.add(&self.im).mul(&z.re.add(&z.im));
        let t1 = self.im.mul(&z.im);
        let re = self.re.mul(&z.re);
        let im = t0.sub(&t1).sub(&re);
        Fp2 {
            re: re.sub(&t1),
            im,
        }
    }

    #[inline]
    pub(crate) fn sqr(&self) -> Fp2 {
        let sum = self.re.add(&self.im);
        let diff = self.re.sub(&self.im);
        let im = self.re.mul(&self.im);
        Fp2 {
            re: sum.mul(&diff),
            im: im.add(&im),
        }
    }

    /// Multiplication by `i` (`ctl = 0`) or by `−i` (`ctl = 1`).
    pub(crate) fn mul_by_i(&self, ctl: u32) -> Fp2 {
        let t0 = self.re.neg();
        let t1 = self.im.neg();
        let c = ctl.wrapping_neg();
        Fp2 {
            re: Fp::select(&self.im, &t1, c),
            im: Fp::select(&t0, &self.re, c),
        }
    }

    pub(crate) fn frob(&self) -> Fp2 {
        Fp2 {
            re: self.re,
            im: self.im.neg(),
        }
    }

    pub(crate) fn inv(&self) -> Fp2 {
        let t0 = self.re.sqr().add(&self.im.sqr()).inv();
        Fp2 {
            re: self.re.mul(&t0),
            im: self.im.mul(&t0).neg(),
        }
    }

    pub(crate) fn is_square(&self) -> u32 {
        self.re.sqr().add(&self.im.sqr()).is_square()
    }

    /// Square root with the reference's choice of root (Aardal et al.,
    /// eprint 2024/1563).
    pub(crate) fn sqrt(&self) -> Fp2 {
        let a = self;
        let mut x0 = a.re.sqr().add(&a.im.sqr()).sqrt();
        x0 = Fp::select(&x0, &a.re, a.im.is_zero());
        x0 = x0.add(&a.re);
        let t0 = x0.add(&x0);
        let mut x1 = t0.exp3div4();
        x0 = x0.mul(&x1);
        x1 = x1.mul(&a.im);
        let t1 = x0.add(&x0).sqr();
        let f = t0.sub(&t1).is_zero();
        let t1 = x0.neg();
        let t0 = x1;
        Fp2 {
            re: Fp::select(&t0, &x0, f),
            im: Fp::select(&t1, &x1, f),
        }
    }

    /// Square root, returning all-ones iff the input was a square.
    pub(crate) fn sqrt_verify(&self) -> (Fp2, u32) {
        let r = self.sqrt();
        let ok = r.sqr().is_equal(self);
        (r, ok)
    }

    pub(crate) fn half(&self) -> Fp2 {
        Fp2 {
            re: self.re.half(),
            im: self.im.half(),
        }
    }

    /// Montgomery batch inversion of `x[..]` (all inputs must be nonzero,
    /// otherwise everything becomes zero).
    pub(crate) fn batched_inv(x: &mut [Fp2]) {
        let len = x.len();
        debug_assert!(len <= 8);
        let mut t1 = [Fp2::ZERO; 8];
        let mut t2 = [Fp2::ZERO; 8];
        t1[0] = x[0];
        for i in 1..len {
            t1[i] = t1[i - 1].mul(&x[i]);
        }
        let inverse = t1[len - 1].inv();
        t2[0] = inverse;
        for i in 1..len {
            t2[i] = t2[i - 1].mul(&x[len - i]);
        }
        x[0] = t2[len - 1];
        for i in 1..len {
            x[i] = t1[i - 1].mul(&t2[len - i - 1]);
        }
    }

    /// Variable-time square-and-multiply with a little-endian exponent.
    pub(crate) fn pow_vartime(&self, exp: &[u64]) -> Fp2 {
        let mut acc = *self;
        let mut out = Fp2::ONE;
        for &w in exp {
            for i in 0..64 {
                if (w >> i) & 1 == 1 {
                    out = out.mul(&acc);
                }
                acc = acc.sqr();
            }
        }
        out
    }

    pub(crate) fn encode(&self, dst: &mut [u8]) {
        self.re.encode(&mut dst[..FP_ENCODED_BYTES]);
        self.im
            .encode(&mut dst[FP_ENCODED_BYTES..FP2_ENCODED_BYTES]);
    }

    /// Decodes; returns all-ones iff both halves were canonical.
    pub(crate) fn decode(src: &[u8]) -> (Fp2, u32) {
        let (re, a) = Fp::decode(&src[..FP_ENCODED_BYTES]);
        let (im, b) = Fp::decode(&src[FP_ENCODED_BYTES..FP2_ENCODED_BYTES]);
        (Fp2 { re, im }, a & b)
    }

    #[inline]
    pub(crate) fn select(a0: &Fp2, a1: &Fp2, ctl: u32) -> Fp2 {
        Fp2 {
            re: Fp::select(&a0.re, &a1.re, ctl),
            im: Fp::select(&a0.im, &a1.im, ctl),
        }
    }

    #[inline]
    pub(crate) fn cswap(a: &mut Fp2, b: &mut Fp2, ctl: u32) {
        Fp::cswap(&mut a.re, &mut b.re, ctl);
        Fp::cswap(&mut a.im, &mut b.im, ctl);
    }

    /// All-ones iff `x1 < x2` comparing `encode(im) ‖ encode(re)` as
    /// little-endian integers (imaginary part most significant).
    pub(crate) fn less_than(x1: &Fp2, x2: &Fp2) -> u32 {
        let mut b1 = [0u8; FP2_ENCODED_BYTES];
        let mut b2 = [0u8; FP2_ENCODED_BYTES];
        x1.encode(&mut b1);
        x2.encode(&mut b2);
        let mut result = 0u32;
        let mut all_equal = u32::MAX;
        for idx in (0..FP2_ENCODED_BYTES).rev() {
            let a = b1[idx] as u32;
            let b = b2[idx] as u32;
            let less = ((a.wrapping_sub(b) >> 8) & 1).wrapping_neg();
            let x = a ^ b;
            let nonzero = (x | x.wrapping_neg()) >> 31;
            let equal = !(nonzero.wrapping_neg());
            result |= all_equal & less;
            all_equal &= equal;
        }
        result
    }
}
