//! Constant-time arithmetic modulo the CSIDH prime `p = 4·ℓ1···ℓn − 1`.
//!
//! Elements are `N` little-endian 64-bit limbs in Montgomery form
//! (`x·R mod p`, `R = 2^(64N)`), always fully reduced to `[0, p)`. Every
//! operation is branch-free in the element values: the final conditional
//! subtraction / addition of `p` is applied through an opaque all-ones /
//! all-zero mask. Exponentiations take *public* exponents (`p − 2`,
//! `(p − 1)/2`) and may branch on their bits.
//!
//! Both CSIDH primes leave the top bit of the top limb clear (`2p < R`,
//! checked at compile time in `params`), so the sum of *two* reduced elements
//! never carries out of `N` limbs, and the Montgomery product, which is below
//! `2p` before its final subtraction, fits them too. That is the whole margin
//! for CSIDH-512, whose prime has 511 bits (`R/4 < p < R/2`): a sum of three
//! unreduced elements could overflow. (CSIDH-1024 has four spare bits.)

use crate::ct::Choice;
use crate::zeroize::Zeroize;

/// A field element (Montgomery form), `N` little-endian limbs.
pub(crate) type Fe<const N: usize> = [u64; N];

/// One CSIDH parameter set: the prime, its Montgomery constants and the
/// odd prime factors `ℓi` of `(p + 1)/4`.
pub(crate) struct Params<const N: usize, const L: usize> {
    /// `p`.
    pub(crate) p: [u64; N],
    /// `−p^−1 mod 2^64`.
    pub(crate) pinv: u64,
    /// `R mod p` (the Montgomery form of 1).
    pub(crate) one: Fe<N>,
    /// `R² mod p`.
    pub(crate) r2: Fe<N>,
    /// `p − 2` (the Fermat-inversion exponent).
    pub(crate) p_minus_2: [u64; N],
    /// `(p − 1)/2` (the Euler-criterion exponent).
    pub(crate) p_minus_1_halves: [u64; N],
    /// `⌊4·√p⌋`.
    pub(crate) four_sqrt_p: [u64; N],
    /// The small odd primes `ℓ1 < … < ℓn`, `p + 1 = 4·∏ ℓi`.
    pub(crate) primes: [u16; L],
    /// The exponent bound `B`: private exponents lie in `[−B, B]`.
    pub(crate) max_exponent: u8,
}

/// All-ones when `bit == 1`, else zero, hidden from the optimizer so masked
/// arithmetic is not turned back into a branch.
#[inline(always)]
fn mask_from_bit(bit: u64) -> u64 {
    core::hint::black_box(bit.wrapping_neg())
}

// The carry chains go through `u128` arithmetic. Written as two
// `overflowing_add`s with `(c1 | c2)` as the carry, LLVM compiled them on
// aarch64 into a conditional branch per limb on the (secret) carry, which
// the Valgrind harness flagged; the double-width form lowers to `adds`/`adcs`
// (`subs`/`sbcs`) chains.

/// `a + b + carry` as `(sum, carry_out)`, `carry ∈ {0, 1}`.
#[inline(always)]
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = a as u128 + b as u128 + carry as u128;
    (t as u64, (t >> 64) as u64)
}

/// `a − b − borrow` as `(difference, borrow_out)`, `borrow ∈ {0, 1}`.
#[inline(always)]
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub(b as u128 + borrow as u128);
    (t as u64, ((t >> 64) as u64) & 1)
}

impl<const N: usize, const L: usize> Params<N, L> {
    /// `x − p` if `x ≥ p`, else `x`, for `x < 2p`.
    #[inline(always)]
    fn reduce_once(&self, x: &Fe<N>) -> Fe<N> {
        let mut d = [0u64; N];
        let mut borrow = 0u64;
        for i in 0..N {
            (d[i], borrow) = sbb(x[i], self.p[i], borrow);
        }
        // borrow == 1 means x < p: keep x.
        let keep = mask_from_bit(borrow);
        let mut out = [0u64; N];
        for i in 0..N {
            out[i] = d[i] ^ (keep & (d[i] ^ x[i]));
        }
        out
    }

    /// `a + b mod p`.
    #[inline]
    pub(crate) fn add(&self, a: &Fe<N>, b: &Fe<N>) -> Fe<N> {
        let mut s = [0u64; N];
        let mut carry = 0u64;
        for i in 0..N {
            (s[i], carry) = adc(a[i], b[i], carry);
        }
        // a + b < 2p < 2^(64N): no carry out.
        self.reduce_once(&s)
    }

    /// `a − b mod p`.
    #[inline]
    pub(crate) fn sub(&self, a: &Fe<N>, b: &Fe<N>) -> Fe<N> {
        let mut d = [0u64; N];
        let mut borrow = 0u64;
        for i in 0..N {
            (d[i], borrow) = sbb(a[i], b[i], borrow);
        }
        let m = mask_from_bit(borrow);
        let mut carry = 0u64;
        for i in 0..N {
            (d[i], carry) = adc(d[i], self.p[i] & m, carry);
        }
        d
    }

    /// `−a mod p`.
    #[inline]
    pub(crate) fn neg(&self, a: &Fe<N>) -> Fe<N> {
        self.sub(&[0u64; N], a)
    }

    /// Montgomery product `a·b·R^−1 mod p` (CIOS). Correct for any `a < R`
    /// and `b < p`, so it also converts arbitrary `N`-limb integers into
    /// Montgomery form (`mul(x, r2)`).
    ///
    /// The accumulator is deliberately not wiped: this is the innermost
    /// operation of the group action. That leaves the last product of an
    /// agreement, which is the shared secret, to the compiler's register
    /// allocation; what it spills is out of reach of a wipe of `t` anyway.
    #[inline]
    pub(crate) fn mul(&self, a: &Fe<N>, b: &Fe<N>) -> Fe<N> {
        let mut t = [0u64; N];
        let mut hi = 0u64;
        for &ai in a.iter() {
            let ai = ai as u128;
            let mut c: u128 = 0;
            for j in 0..N {
                let s = t[j] as u128 + ai * b[j] as u128 + c;
                t[j] = s as u64;
                c = s >> 64;
            }
            let s = hi as u128 + c;
            hi = s as u64;
            let hi2 = (s >> 64) as u64;

            let m = t[0].wrapping_mul(self.pinv) as u128;
            let s = t[0] as u128 + m * self.p[0] as u128;
            let mut c = s >> 64;
            for j in 1..N {
                let s = t[j] as u128 + m * self.p[j] as u128 + c;
                t[j - 1] = s as u64;
                c = s >> 64;
            }
            let s = hi as u128 + c;
            t[N - 1] = s as u64;
            hi = hi2 + (s >> 64) as u64;
        }
        // The result is < 2p < R, so `hi` is zero here.
        debug_assert_eq!(hi, 0);
        self.reduce_once(&t)
    }

    /// `a²`.
    #[inline]
    pub(crate) fn sqr(&self, a: &Fe<N>) -> Fe<N> {
        self.mul(a, a)
    }

    /// `a^e` for a **public** exponent `e` (4-bit fixed window; the window
    /// values index the table, which is fine because `e` is public). `a` may
    /// be secret, so its powers are wiped.
    pub(crate) fn pow_public(&self, a: &Fe<N>, e: &[u64; N]) -> Fe<N> {
        let mut table = [self.one; 16];
        for i in 1..16 {
            table[i] = self.mul(&table[i - 1], a);
        }
        let mut r = self.one;
        let mut started = false;
        for limb in (0..N).rev() {
            for nib in (0..16).rev() {
                let w = ((e[limb] >> (4 * nib)) & 0xf) as usize;
                if started {
                    for _ in 0..4 {
                        r = self.sqr(&r);
                    }
                }
                if w != 0 {
                    r = self.mul(&r, &table[w]);
                    started = true;
                }
            }
        }
        let out = r;
        table.zeroize();
        r.zeroize();
        out
    }

    /// `a^−1` (Fermat; `0^−1 = 0`).
    #[inline]
    pub(crate) fn inv(&self, a: &Fe<N>) -> Fe<N> {
        self.pow_public(a, &self.p_minus_2)
    }

    /// Whether `a` is a nonzero square (Euler's criterion). Zero reports
    /// `false`.
    #[inline]
    pub(crate) fn is_square(&self, a: &Fe<N>) -> Choice {
        let t = self.pow_public(a, &self.p_minus_1_halves);
        eq(&t, &self.one)
    }

    /// Converts a canonical integer `< R` into Montgomery form (reducing it
    /// modulo `p`).
    #[inline]
    pub(crate) fn to_mont(&self, x: &[u64; N]) -> Fe<N> {
        self.mul(x, &self.r2)
    }

    /// Converts out of Montgomery form into the canonical integer `< p`.
    #[inline]
    pub(crate) fn decode_mont(&self, x: &Fe<N>) -> [u64; N] {
        let mut one = [0u64; N];
        one[0] = 1;
        self.mul(x, &one)
    }
}

/// Constant-time equality of two limb arrays.
#[inline]
pub(crate) fn eq<const N: usize>(a: &[u64; N], b: &[u64; N]) -> Choice {
    let mut acc = 0u64;
    for i in 0..N {
        acc |= a[i] ^ b[i];
    }
    is_zero_word(acc)
}

/// Constant-time `x == 0` for a limb array.
#[inline]
pub(crate) fn is_zero<const N: usize>(a: &[u64; N]) -> Choice {
    let mut acc = 0u64;
    for &w in a.iter() {
        acc |= w;
    }
    is_zero_word(acc)
}

#[inline(always)]
fn is_zero_word(acc: u64) -> Choice {
    // (acc | −acc) has its top bit set iff acc ≠ 0.
    let nz = (acc | acc.wrapping_neg()) >> 63;
    Choice::from((nz ^ 1) as u8)
}

/// `a ← b` when `c`, else unchanged.
#[inline(always)]
pub(crate) fn cmov<const N: usize>(a: &mut [u64; N], b: &[u64; N], c: Choice) {
    let m = mask_from_bit(c.unwrap_u8() as u64);
    for i in 0..N {
        a[i] ^= m & (a[i] ^ b[i]);
    }
}

/// Swaps `a` and `b` when `c`.
#[inline(always)]
pub(crate) fn cswap<const N: usize>(a: &mut [u64; N], b: &mut [u64; N], c: Choice) {
    let m = mask_from_bit(c.unwrap_u8() as u64);
    for i in 0..N {
        let t = m & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

// ---------------------------------------------------------------------------
// Plain (public, variable-time) multi-limb integer helpers for the scalar
// products `∏ ℓi` used as ladder multipliers and for validation bounds.
// ---------------------------------------------------------------------------

/// `x ← x·m` (wrapping; callers stay below `2^(64N)`).
#[inline]
pub(crate) fn uint_mul_small<const N: usize>(x: &mut [u64; N], m: u64) {
    let mut c: u128 = 0;
    for w in x.iter_mut() {
        let s = *w as u128 * m as u128 + c;
        *w = s as u64;
        c = s >> 64;
    }
}

/// `a < b` for public integers.
///
/// Callers only pass public values, but the comparison is still a full
/// borrow chain rather than an early-exit limb scan: on 32-bit Arm the scan
/// compiled to `orrs` (which keeps the carry flag) followed by `bne`, and
/// memcheck, evaluating that condition from the flags thunk across a
/// superblock boundary, charged it with the stale carry left by the secret
/// group action that ran before — a false positive in the Valgrind harness
/// (the decision only depends on `a` and `b`). A `subs`/`sbcs` chain sets
/// every flag from its operands.
#[inline]
pub(crate) fn uint_lt<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    let mut borrow = 0u64;
    for i in 0..N {
        (_, borrow) = sbb(a[i], b[i], borrow);
    }
    borrow == 1
}

/// Bit length of a public integer.
#[inline]
pub(crate) fn uint_bits<const N: usize>(x: &[u64; N]) -> usize {
    for i in (0..N).rev() {
        if x[i] != 0 {
            return 64 * i + 64 - x[i].leading_zeros() as usize;
        }
    }
    0
}

/// Little-endian bytes → limbs (`bytes.len() == 8N`).
#[inline]
pub(crate) fn limbs_from_le<const N: usize>(bytes: &[u8]) -> [u64; N] {
    let mut out = [0u64; N];
    for (i, w) in out.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[8 * i..8 * i + 8]);
        *w = u64::from_le_bytes(b);
    }
    out
}

/// Limbs → little-endian bytes (`out.len() == 8N`).
#[inline]
pub(crate) fn limbs_to_le<const N: usize>(x: &[u64; N], out: &mut [u8]) {
    for (i, w) in x.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
}
