//! `GF(p)` arithmetic for one SQIsign parameter set, `p = c·2^k − 1`.
//!
//! Elements are kept in Montgomery form `a·R mod p` (`R = 2^(64·NL)`),
//! always fully reduced into `[0, p)`, so every element has exactly one
//! representation and any correct formula yields the same bits as the
//! reference implementation's (differently-represented) field.
//!
//! Every operation is constant time in its operands: no secret-dependent
//! branches or memory indices. Exponentiations use public exponents only.

#![allow(dead_code)]

use super::params::{FP_ENCODED_BYTES, NL, P};

/// `-p^{-1} mod 2^64`.
const P_INV_NEG: u64 = {
    // Newton iteration for the inverse of p[0] modulo 2^64.
    let p0 = P[0];
    let mut x: u64 = 1;
    let mut i = 0;
    while i < 7 {
        x = x.wrapping_mul(2u64.wrapping_sub(p0.wrapping_mul(x)));
        i += 1;
    }
    x.wrapping_neg()
};

/// Passes a selection mask through an optimisation barrier, so LLVM cannot
/// see that it is 0 or all-ones and lower the masked arithmetic into a
/// branch on it — which it did for the final subtraction of
/// [`mont_mul_raw`] and for [`Fp::select`] (found by the Valgrind harness).
#[inline(always)]
const fn opaque_mask(m: u64) -> u64 {
    core::hint::black_box(m)
}

/// `(a + b) mod p` on raw limbs, both inputs in `[0, p)`.
const fn add_mod_raw(a: &[u64; NL], b: &[u64; NL]) -> [u64; NL] {
    let mut r = [0u64; NL];
    let mut carry = 0u64;
    let mut i = 0;
    while i < NL {
        let s = a[i] as u128 + b[i] as u128 + carry as u128;
        r[i] = s as u64;
        carry = (s >> 64) as u64;
        i += 1;
    }
    // Subtract p, keep the result if no borrow (or if there was a carry).
    let mut t = [0u64; NL];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < NL {
        let d = (r[i] as u128).wrapping_sub(P[i] as u128 + borrow as u128);
        t[i] = d as u64;
        borrow = ((d >> 64) as u64) & 1;
        i += 1;
    }
    // keep t when carry == 1 or borrow == 0
    let keep_t = opaque_mask((carry | (borrow ^ 1)).wrapping_neg());
    let mut i = 0;
    while i < NL {
        r[i] = (t[i] & keep_t) | (r[i] & !keep_t);
        i += 1;
    }
    r
}

/// Montgomery multiplication (CIOS): `a·b·R^{-1} mod p`.
#[inline(always)]
const fn mont_mul_raw(a: &[u64; NL], b: &[u64; NL]) -> [u64; NL] {
    let mut t = [0u64; NL];
    let mut t_hi: u64 = 0; // limb NL
    let mut i = 0;
    while i < NL {
        // t += a[i] * b
        let ai = a[i] as u128;
        let mut carry: u128 = 0;
        let mut j = 0;
        while j < NL {
            let s = t[j] as u128 + ai * b[j] as u128 + carry;
            t[j] = s as u64;
            carry = s >> 64;
            j += 1;
        }
        let s = t_hi as u128 + carry;
        t_hi = s as u64;
        let t_hi2 = (s >> 64) as u64;
        // reduce
        let m = t[0].wrapping_mul(P_INV_NEG) as u128;
        let s = t[0] as u128 + m * P[0] as u128;
        let mut carry: u128 = s >> 64;
        let mut j = 1;
        while j < NL {
            let s = t[j] as u128 + m * P[j] as u128 + carry;
            t[j - 1] = s as u64;
            carry = s >> 64;
            j += 1;
        }
        let s = t_hi as u128 + carry;
        t[NL - 1] = s as u64;
        t_hi = t_hi2 + (s >> 64) as u64;
        i += 1;
    }
    // final conditional subtraction
    let mut r = [0u64; NL];
    let mut borrow = 0u64;
    let mut j = 0;
    while j < NL {
        let d = (t[j] as u128).wrapping_sub(P[j] as u128 + borrow as u128);
        r[j] = d as u64;
        borrow = ((d >> 64) as u64) & 1;
        j += 1;
    }
    // keep r if t_hi != 0 or no borrow
    let keep_r = opaque_mask(((t_hi != 0) as u64 | (borrow ^ 1)).wrapping_neg());
    let mut j = 0;
    while j < NL {
        r[j] = (r[j] & keep_r) | (t[j] & !keep_r);
        j += 1;
    }
    r
}

/// `R mod p`.
const R1: [u64; NL] = {
    // 2^(64·NL) mod p by doubling 1 that many times.
    let mut r = [0u64; NL];
    r[0] = 1;
    let mut i = 0;
    while i < 64 * NL {
        r = add_mod_raw(&r, &r);
        i += 1;
    }
    r
};

/// `R² mod p`.
const R2: [u64; NL] = {
    let mut r = R1;
    let mut i = 0;
    while i < 64 * NL {
        r = add_mod_raw(&r, &r);
        i += 1;
    }
    r
};

/// `(p − 3) / 4` (p ≡ 3 mod 4), the exponent of the reference's `modpro`.
const EXP_P_M3_D4: [u64; NL] = {
    let mut e = P;
    // p - 3
    let mut borrow = 3u64;
    let mut i = 0;
    while i < NL {
        let (d, b) = e[i].overflowing_sub(borrow);
        e[i] = d;
        borrow = b as u64;
        i += 1;
    }
    // >> 2
    let mut i = 0;
    while i < NL {
        let hi = if i + 1 < NL { e[i + 1] } else { 0 };
        e[i] = (e[i] >> 2) | (hi << 62);
        i += 1;
    }
    e
};

/// An element of `GF(p)` in Montgomery form, fully reduced.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fp(pub(crate) [u64; NL]);

impl core::fmt::Debug for Fp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut b = [0u8; FP_ENCODED_BYTES];
        self.encode(&mut b);
        f.write_str("0x")?;
        for x in b.iter().rev() {
            write!(f, "{x:02x}")?;
        }
        Ok(())
    }
}

impl Fp {
    pub(crate) const ZERO: Fp = Fp([0u64; NL]);
    pub(crate) const ONE: Fp = Fp(R1);

    /// Converts canonical little-endian limbs (value `< p`) to Montgomery form
    /// at compile time.
    pub(crate) const fn from_canonical_limbs(a: &[u64; NL]) -> Fp {
        Fp(mont_mul_raw(a, &R2))
    }

    /// Little-endian canonical limbs of the value.
    pub(crate) fn to_canonical_limbs(&self) -> [u64; NL] {
        let mut one = [0u64; NL];
        one[0] = 1;
        mont_mul_raw(&self.0, &one)
    }

    #[inline]
    pub(crate) fn set_small(val: u64) -> Fp {
        let mut a = [0u64; NL];
        a[0] = val;
        Fp(mont_mul_raw(&a, &R2))
    }

    #[inline]
    pub(crate) fn add(&self, b: &Fp) -> Fp {
        Fp(add_mod_raw(&self.0, &b.0))
    }

    #[inline]
    pub(crate) fn sub(&self, b: &Fp) -> Fp {
        let mut r = [0u64; NL];
        let mut borrow = 0u64;
        for i in 0..NL {
            let d = (self.0[i] as u128).wrapping_sub(b.0[i] as u128 + borrow as u128);
            r[i] = d as u64;
            borrow = ((d >> 64) as u64) & 1;
        }
        // add p back if borrow
        let mask = opaque_mask(borrow.wrapping_neg());
        let mut carry = 0u64;
        for i in 0..NL {
            let s = r[i] as u128 + (P[i] & mask) as u128 + carry as u128;
            r[i] = s as u64;
            carry = (s >> 64) as u64;
        }
        Fp(r)
    }

    #[inline]
    pub(crate) fn neg(&self) -> Fp {
        Fp::ZERO.sub(self)
    }

    #[inline]
    pub(crate) fn mul(&self, b: &Fp) -> Fp {
        Fp(mont_mul_raw(&self.0, &b.0))
    }

    #[inline]
    pub(crate) fn sqr(&self) -> Fp {
        Fp(mont_mul_raw(&self.0, &self.0))
    }

    pub(crate) fn mul_small(&self, val: u32) -> Fp {
        self.mul(&Fp::set_small(val as u64))
    }

    /// `x^e` for a public exponent `e` (fixed 4-bit windows; branches only
    /// on exponent bits).
    fn pow_public(&self, e: &[u64; NL]) -> Fp {
        let mut table = [Fp::ONE; 16];
        for i in 1..16 {
            table[i] = table[i - 1].mul(self);
        }
        let mut acc = Fp::ONE;
        let mut started = false;
        for i in (0..NL * 16).rev() {
            let w = ((e[i / 16] >> ((i % 16) * 4)) & 0xf) as usize;
            if started {
                acc = acc.sqr().sqr().sqr().sqr();
            }
            if w != 0 {
                acc = if started {
                    acc.mul(&table[w])
                } else {
                    table[w]
                };
                started = true;
            }
        }
        acc
    }

    /// `a^((p−3)/4)`, the reference's `fp_exp3div4` / `modpro`.
    pub(crate) fn exp3div4(&self) -> Fp {
        self.pow_public(&EXP_P_M3_D4)
    }

    /// Multiplicative inverse (`0 ↦ 0`).
    pub(crate) fn inv(&self) -> Fp {
        let t = self.exp3div4();
        t.sqr().sqr().mul(self)
    }

    /// Square root `a^((p+1)/4)` (the reference's root choice).
    pub(crate) fn sqrt(&self) -> Fp {
        self.exp3div4().mul(self)
    }

    /// All-ones if `a` is a square (including 0), else 0.
    pub(crate) fn is_square(&self) -> u32 {
        let r = self.exp3div4().sqr().mul(self);
        r.is_equal(&Fp::ONE) | self.is_zero()
    }

    pub(crate) fn half(&self) -> Fp {
        const TWO_INV: Fp = {
            // (p + 1) / 2 in canonical form
            let mut h = P;
            let mut carry = 1u64;
            let mut i = 0;
            while i < NL {
                let (s, c) = h[i].overflowing_add(carry);
                h[i] = s;
                carry = c as u64;
                i += 1;
            }
            let mut i = 0;
            while i < NL {
                let hi = if i + 1 < NL { h[i + 1] } else { 0 };
                h[i] = (h[i] >> 1) | (hi << 63);
                i += 1;
            }
            Fp::from_canonical_limbs(&h)
        };
        self.mul(&TWO_INV)
    }

    pub(crate) fn div3(&self) -> Fp {
        self.mul(&Fp::set_small(3).inv())
    }

    #[inline]
    pub(crate) fn is_zero(&self) -> u32 {
        let mut d = 0u64;
        for x in self.0.iter() {
            d |= x;
        }
        // all-ones iff d == 0
        (((d | d.wrapping_neg()) >> 63) as u32).wrapping_sub(1)
    }

    #[inline]
    pub(crate) fn is_equal(&self, b: &Fp) -> u32 {
        let mut d = 0u64;
        for i in 0..NL {
            d |= self.0[i] ^ b.0[i];
        }
        (((d | d.wrapping_neg()) >> 63) as u32).wrapping_sub(1)
    }

    /// `a0` if `ctl == 0`, `a1` if `ctl == 0xFFFFFFFF`.
    #[inline]
    pub(crate) fn select(a0: &Fp, a1: &Fp, ctl: u32) -> Fp {
        let cw = opaque_mask((ctl as i32) as i64 as u64);
        let mut r = [0u64; NL];
        for i in 0..NL {
            r[i] = a0.0[i] ^ (cw & (a0.0[i] ^ a1.0[i]));
        }
        Fp(r)
    }

    /// Swaps `a` and `b` if the low bit of `ctl` is set.
    #[inline]
    pub(crate) fn cswap(a: &mut Fp, b: &mut Fp, ctl: u32) {
        let m = opaque_mask(((ctl & 1) as u64).wrapping_neg());
        for i in 0..NL {
            let t = m & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }

    /// Little-endian canonical encoding into `FP_ENCODED_BYTES` bytes.
    pub(crate) fn encode(&self, out: &mut [u8]) {
        let c = self.to_canonical_limbs();
        for (i, o) in out.iter_mut().enumerate().take(FP_ENCODED_BYTES) {
            *o = (c[i / 8] >> ((i % 8) * 8)) as u8;
        }
    }

    /// Decodes a canonical encoding. Returns all-ones on success; on a
    /// non-canonical input (`≥ p`) returns 0 and the value is zero.
    pub(crate) fn decode(src: &[u8]) -> (Fp, u32) {
        let mut a = [0u64; NL];
        for i in 0..FP_ENCODED_BYTES {
            a[i / 8] |= (src[i] as u64) << ((i % 8) * 8);
        }
        // a < p ?
        let mut borrow = 0u64;
        for i in 0..NL {
            let d = (a[i] as u128).wrapping_sub(P[i] as u128 + borrow as u128);
            borrow = ((d >> 64) as u64) & 1;
        }
        let ok = borrow.wrapping_neg();
        for x in a.iter_mut() {
            *x &= ok;
        }
        (Fp(mont_mul_raw(&a, &R2)), ok as u32)
    }

    /// Reduces an arbitrary-length little-endian byte string modulo `p`.
    pub(crate) fn decode_reduce(src: &[u8]) -> Fp {
        let mut d = Fp::ZERO;
        let k256 = Fp::set_small(256);
        for &b in src.iter().rev() {
            d = d.mul(&k256).add(&Fp::set_small(b as u64));
        }
        d
    }
}
