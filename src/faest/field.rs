//! Binary-field arithmetic for FAEST: GF(2^λ) for λ ∈ {128, 192, 256}, the
//! GF(2^8) helpers of the S-box, and the wide GF(2^3λ) used by the leaf
//! hash.
//!
//! Every field is `GF(2)[x] / (x^n + r(x))` with a low-degree `r`, held as
//! little-endian `u64` limbs (bit `i` of limb `j` is the coefficient of
//! `x^(64j + i)`), which is the byte order of the specification's
//! `ToField`/`ToBits` maps. Multiplication is a schoolbook product of
//! carry-less 64×64 limb products followed by a top-down fold of the high
//! half through `r`.
//!
//! **Constant time.** The carry-less limb product is either the CPU's
//! data-independent PCLMULQDQ / PMULL instruction or the integer-multiply
//! "holes" construction of BearSSL's `bmul64`, and the reduction is a fixed
//! sequence of limb products with the public `r`; nothing branches on or
//! indexes by a field element.

use core::ops::{Add, AddAssign};

// ---------------------------------------------------------------------------
// Carry-less 64×64 → 128 products
// ---------------------------------------------------------------------------

/// The low 64 bits of the carry-less product of `x` and `y`, from ordinary
/// integer multiplications (BearSSL's `bmul64`): every operand is split into
/// four words keeping every fourth bit, so each column of the sixteen integer
/// products receives at most sixteen partial products and the carries never
/// reach the next column kept by the final masks.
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

/// Software carry-less product `(lo, hi)`: the low word from [`bmul64`], the
/// high word from the same product of the bit-reversed operands.
#[inline(always)]
fn clmul_soft(a: u64, b: u64) -> (u64, u64) {
    let lo = bmul64(a, b);
    let hi = bmul64(a.reverse_bits(), b.reverse_bits()).reverse_bits() >> 1;
    (lo, hi)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod hw {
    #![allow(unsafe_code)]

    /// Whether PCLMULQDQ may be used (honouring the constant-time harness's
    /// `force_portable` switch, so the software path is exercised too).
    #[inline]
    pub(super) fn available() -> bool {
        crate::cpu::pclmulqdq() && crate::cpu::sse2() && !crate::ct::force_portable()
    }

    #[target_feature(enable = "pclmulqdq,sse2")]
    unsafe fn clmul_pclmul(a: u64, b: u64) -> (u64, u64) {
        use core::arch::x86_64::*;
        let p = _mm_clmulepi64_si128(_mm_set_epi64x(0, a as i64), _mm_set_epi64x(0, b as i64), 0);
        let lo = _mm_cvtsi128_si64(p) as u64;
        let hi = _mm_cvtsi128_si64(_mm_unpackhi_epi64(p, p)) as u64;
        (lo, hi)
    }

    /// PCLMULQDQ product; requires [`available`].
    #[inline]
    pub(super) fn clmul(a: u64, b: u64) -> (u64, u64) {
        // SAFETY: only reached when `available()` returned true, i.e. the CPU
        // supports PCLMULQDQ and SSE2.
        unsafe { clmul_pclmul(a, b) }
    }
}

#[cfg(all(target_arch = "aarch64", feature = "std"))]
mod hw {
    #![allow(unsafe_code)]

    /// Whether PMULL may be used.
    #[inline]
    pub(super) fn available() -> bool {
        crate::cpu::aes() && crate::cpu::neon() && !crate::ct::force_portable()
    }

    #[target_feature(enable = "aes,neon")]
    unsafe fn clmul_pmull(a: u64, b: u64) -> (u64, u64) {
        let p = core::arch::aarch64::vmull_p64(a, b);
        (p as u64, (p >> 64) as u64)
    }

    /// PMULL product; requires [`available`].
    #[inline]
    pub(super) fn clmul(a: u64, b: u64) -> (u64, u64) {
        // SAFETY: only reached when `available()` returned true, i.e. the CPU
        // supports the PMULL instruction (FEAT_PMULL, reported under "aes").
        unsafe { clmul_pmull(a, b) }
    }
}

/// Which carry-less multiplier to use, chosen once per top-level operation
/// so the per-limb hot loop does not re-query the CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Clmul {
    Soft,
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", feature = "std")
    ))]
    Hw,
}

impl Clmul {
    /// The fastest constant-time multiplier available on this CPU.
    pub(crate) fn detect() -> Self {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "aarch64", feature = "std")
        ))]
        if hw::available() {
            return Clmul::Hw;
        }
        Clmul::Soft
    }

    #[inline(always)]
    fn mul(self, a: u64, b: u64) -> (u64, u64) {
        match self {
            Clmul::Soft => clmul_soft(a, b),
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(target_arch = "aarch64", feature = "std")
            ))]
            Clmul::Hw => hw::clmul(a, b),
        }
    }
}

/// `a · b mod (x^(64·a.len()) + r)` for `b.len() <= a.len()`, written to
/// `out` (`a.len()` limbs). `t` is scratch of at least `a.len() + b.len()`.
#[inline(always)]
fn mul_reduce(cl: Clmul, a: &[u64], b: &[u64], r: u64, t: &mut [u64], out: &mut [u64]) {
    let n = a.len();
    let m = b.len();
    let t = &mut t[..n + m];
    t.fill(0);
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            let (lo, hi) = cl.mul(ai, bj);
            t[i + j] ^= lo;
            t[i + j + 1] ^= hi;
        }
    }
    // Fold the high limbs down, top first: x^(64n) ≡ r.
    for i in (n..n + m).rev() {
        let h = t[i];
        t[i] = 0;
        let (lo, hi) = cl.mul(h, r);
        t[i - n] ^= lo;
        t[i - n + 1] ^= hi;
    }
    out.copy_from_slice(&t[..n]);
}

// ---------------------------------------------------------------------------
// GF(2^8) (the AES field, x^8 + x^4 + x^3 + x + 1)
// ---------------------------------------------------------------------------

/// GF(2^8) product, branch-free.
#[inline]
pub(crate) fn bf8_mul(mut lhs: u8, rhs: u8) -> u8 {
    let mut result = (rhs & 1).wrapping_neg() & lhs;
    for idx in 1..8 {
        let mask = (lhs >> 7).wrapping_neg();
        lhs = (lhs << 1) ^ (mask & 0x1b);
        result ^= ((rhs >> idx) & 1).wrapping_neg() & lhs;
    }
    result
}

/// GF(2^8) inverse as `x^254` (with `0 ↦ 0`), a fixed addition chain.
#[inline]
pub(crate) fn bf8_inv(x: u8) -> u8 {
    let t2 = bf8_mul(x, x);
    let t3 = bf8_mul(x, t2);
    let t5 = bf8_mul(t3, t2);
    let t7 = bf8_mul(t5, t2);
    let t14 = bf8_mul(t7, t7);
    let t28 = bf8_mul(t14, t14);
    let t56 = bf8_mul(t28, t28);
    let t63 = bf8_mul(t56, t7);
    let t126 = bf8_mul(t63, t63);
    let t252 = bf8_mul(t126, t126);
    bf8_mul(t252, t2)
}

/// The AES S-box, constant time (inverse then the forward affine map).
#[inline]
pub(crate) fn sbox(x: u8) -> u8 {
    let t = bf8_inv(x);
    t ^ t.rotate_left(1) ^ t.rotate_left(2) ^ t.rotate_left(3) ^ t.rotate_left(4) ^ 0x63
}

// ---------------------------------------------------------------------------
// GF(2^λ)
// ---------------------------------------------------------------------------

/// An element of GF(2^(64·N)) for N ∈ {2, 3, 4}.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Gf<const N: usize>(pub(crate) [u64; N]);

impl<const N: usize> Default for Gf<N> {
    #[inline]
    fn default() -> Self {
        Gf([0; N])
    }
}

// Addition in characteristic 2 is XOR.
impl<const N: usize> Add for Gf<N> {
    type Output = Self;
    #[inline(always)]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(mut self, rhs: Self) -> Self {
        for (a, b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a ^= b;
        }
        self
    }
}

impl<const N: usize> AddAssign for Gf<N> {
    #[inline(always)]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        for (a, b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a ^= b;
        }
    }
}

impl<const N: usize> crate::zeroize::DefaultIsZeroes for Gf<N> {}

/// Operations FAEST needs from its main field GF(2^λ).
pub(crate) trait Field:
    Copy + Default + PartialEq + Add<Output = Self> + AddAssign + crate::zeroize::DefaultIsZeroes
{
    /// λ in bits.
    const LAMBDA: usize;
    /// λ in bytes.
    const BYTES: usize = Self::LAMBDA / 8;

    /// The multiplicative identity.
    fn one() -> Self;
    /// `bit ∈ {0, 1}` as a field element.
    fn from_bit(bit: u8) -> Self;
    /// Little-endian load of `BYTES` bytes.
    fn load(src: &[u8]) -> Self;
    /// Little-endian store of `BYTES` bytes.
    fn store(&self, dst: &mut [u8]);
    /// Product.
    fn mul(&self, rhs: &Self, cl: Clmul) -> Self;
    /// Product with a polynomial of degree < 64 (the `t` of the hashes).
    fn mul_u64(&self, rhs: u64, cl: Clmul) -> Self;
    /// `self` if `bit & 1`, else zero (branch-free).
    fn mul_bit(&self, bit: u8) -> Self;
    /// The `i`-th of the seven powers `α^1..α^7` of the byte-combination
    /// basis (`i ∈ 0..7`).
    fn alpha(i: usize) -> Self;
    /// The constant `c_i` of the degree-7 S-box polynomial (`i ∈ 0..9`).
    fn sbox_c(i: usize) -> Self;
    /// The image of `0x02 ∈ GF(2^8)` in GF(2^λ), for MixColumns.
    fn bc2() -> Self;

    /// Square.
    #[inline]
    fn square(&self, cl: Clmul) -> Self {
        self.mul(self, cl)
    }

    /// `x_0 + Σ_{i≥1} x_i α^i`: embeds eight bit-commitments as a GF(2^8)
    /// element of GF(2^λ).
    #[inline]
    fn byte_combine(x: &[Self], cl: Clmul) -> Self {
        let mut d = x[0];
        for i in 1..8 {
            d += x[i].mul(&Self::alpha(i - 1), cl);
        }
        d
    }

    /// The embedding of the byte `x`.
    #[inline]
    fn byte_combine_bits(x: u8) -> Self {
        let mut d = Self::from_bit(x & 1);
        for i in 1..8 {
            d += Self::alpha(i - 1).mul_bit(x >> i);
        }
        d
    }

    /// The bit-commitments of the square of a byte from those of the byte
    /// (squaring is GF(2)-linear in the bits).
    #[inline]
    fn sq_bit(input: &[Self]) -> [Self; 8] {
        let mut out = [Self::default(); 8];
        out[7] = input[6] + input[7];
        out[0] = input[0] + input[4] + input[6];
        out[1] = input[4] + out[7];
        out[2] = input[1] + input[5];
        out[3] = out[1] + input[5];
        out[4] = input[2] + input[4] + input[7];
        out[5] = input[5] + input[6];
        out[6] = input[3] + input[5];
        out
    }

    /// [`byte_combine`](Self::byte_combine) of [`sq_bit`](Self::sq_bit).
    #[inline]
    fn byte_combine_sq(x: &[Self], cl: Clmul) -> Self {
        let s = Self::sq_bit(x);
        Self::byte_combine(&s, cl)
    }
}

/// `x^128 + x^7 + x^2 + x + 1`, `x^192 + x^7 + x^2 + x + 1`,
/// `x^256 + x^10 + x^5 + x^2 + 1`.
const fn modulus_low(n: usize) -> u64 {
    if n == 4 { 0x425 } else { 0x87 }
}

macro_rules! impl_field {
    ($n:literal, $alpha:ident, $c:ident, $bc2:ident) => {
        impl Field for Gf<$n> {
            const LAMBDA: usize = 64 * $n;

            #[inline(always)]
            fn one() -> Self {
                let mut v = [0u64; $n];
                v[0] = 1;
                Gf(v)
            }

            #[inline(always)]
            fn from_bit(bit: u8) -> Self {
                let mut v = [0u64; $n];
                v[0] = (bit & 1) as u64;
                Gf(v)
            }

            #[inline(always)]
            fn load(src: &[u8]) -> Self {
                let mut v = [0u64; $n];
                for (limb, chunk) in v.iter_mut().zip(src[..8 * $n].chunks_exact(8)) {
                    *limb = u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
                }
                Gf(v)
            }

            #[inline(always)]
            fn store(&self, dst: &mut [u8]) {
                for (limb, chunk) in self.0.iter().zip(dst[..8 * $n].chunks_exact_mut(8)) {
                    chunk.copy_from_slice(&limb.to_le_bytes());
                }
            }

            #[inline]
            fn mul(&self, rhs: &Self, cl: Clmul) -> Self {
                let mut t = [0u64; 2 * $n];
                let mut out = [0u64; $n];
                mul_reduce(cl, &self.0, &rhs.0, modulus_low($n), &mut t, &mut out);
                Gf(out)
            }

            #[inline]
            fn mul_u64(&self, rhs: u64, cl: Clmul) -> Self {
                let mut t = [0u64; $n + 1];
                let mut out = [0u64; $n];
                mul_reduce(cl, &self.0, &[rhs], modulus_low($n), &mut t, &mut out);
                Gf(out)
            }

            #[inline(always)]
            fn mul_bit(&self, bit: u8) -> Self {
                let m = ((bit & 1) as u64).wrapping_neg();
                let mut v = self.0;
                for x in v.iter_mut() {
                    *x &= m;
                }
                Gf(v)
            }

            #[inline(always)]
            fn alpha(i: usize) -> Self {
                Gf($alpha[i])
            }

            #[inline(always)]
            fn sbox_c(i: usize) -> Self {
                Gf($c[i])
            }

            #[inline(always)]
            fn bc2() -> Self {
                Gf($bc2)
            }
        }
    };
}

impl_field!(2, ALPHA_128, C_128, BC2_128);
impl_field!(3, ALPHA_192, C_192, BC2_192);
impl_field!(4, ALPHA_256, C_256, BC2_256);

/// GF(2^128).
pub(crate) type Gf128 = Gf<2>;
/// GF(2^192).
pub(crate) type Gf192 = Gf<3>;
/// GF(2^256).
pub(crate) type Gf256 = Gf<4>;

// ---------------------------------------------------------------------------
// The leaf hash's wide fields GF(2^3λ)
// ---------------------------------------------------------------------------

/// The leaf hash `u · x₀ + x₁` over GF(2^3λ) (`x^384 + x^12 + x^3 + x^2 + 1`,
/// `x^576 + x^13 + x^4 + x^3 + 1`, `x^768 + x^19 + x^17 + x^4 + 1`), where
/// `u` is the `3λ`-bit universal-hash key and `x = x₀ ‖ x₁` the `4λ`-bit PRG
/// output of the leaf. Writes `3λ/8` bytes to `out`.
pub(crate) fn leaf_hash(lambda: usize, uhash: &[u8], x: &[u8], out: &mut [u8], cl: Clmul) {
    let n = lambda / 64; // limbs of x₀
    let w = 3 * n; // limbs of the wide field
    let r = match lambda {
        128 => (1 << 12) | (1 << 3) | (1 << 2) | 1,
        192 => (1 << 13) | (1 << 4) | (1 << 3) | 1,
        _ => (1 << 19) | (1 << 17) | (1 << 4) | 1,
    };
    let mut u = [0u64; 12];
    let mut x0 = [0u64; 4];
    for (i, limb) in u[..w].iter_mut().enumerate() {
        *limb = u64::from_le_bytes(uhash[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    for (i, limb) in x0[..n].iter_mut().enumerate() {
        *limb = u64::from_le_bytes(x[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    let mut t = [0u64; 16];
    let mut prod = [0u64; 12];
    mul_reduce(cl, &u[..w], &x0[..n], r, &mut t, &mut prod[..w]);
    for (i, limb) in prod[..w].iter().enumerate() {
        let x1 = u64::from_le_bytes(x[8 * (n + i)..8 * (n + i) + 8].try_into().expect("8 bytes"));
        out[8 * i..8 * i + 8].copy_from_slice(&(limb ^ x1).to_le_bytes());
    }
}

// ---------------------------------------------------------------------------
// Constants (from the reference implementation's `fields.c` / `faest_aes.c`)
// ---------------------------------------------------------------------------

const ALPHA_128: [[u64; 2]; 7] = [
    [0xa13fe8ac5560ce0d, 0x053d8555a9979a1c],
    [0xec7759ca3488aee1, 0x4cf4b7439cbfbb84],
    [0xbfcf02ae363946a8, 0x35ad604f7d51d2c6],
    [0x6b8330483c2e9849, 0x0dcb364640a222fe],
    [0x252b49277b1b82b4, 0x549810e11a88dea5],
    [0xc72bf2ef2521ff22, 0xd681a5686c0c1f75],
    [0x7a7a8e94e136f9bc, 0x0950311a4fb78fe0],
];
const ALPHA_192: [[u64; 3]; 7] = [
    [0xccc8a3d56f389763, 0xe665d76c966ebdea, 0x310bc8140e6b3662],
    [0xb233619e7cf450bb, 0x7bf61f19d5633f26, 0xda933726d491db34],
    [0x9c6d2c13f5398a0d, 0x8232e37706328d19, 0x0c3b0d703c754ef6],
    [0xdd20747cbd2bf75d, 0x7a5542ab0058d22e, 0x45ec519c94bc1251],
    [0xd8d50ce28ace2bf8, 0x08168cb767debe84, 0xd67d146a4ba67045],
    [0x970f9c76eed5e1ba, 0xf3eaf7ae5fd72048, 0x29a6bd5f696cea43],
    [0xf5945dc265068571, 0x6019fd623906e9d3, 0xc77c56540f87c4b0],
];
const ALPHA_256: [[u64; 4]; 7] = [
    [
        0x969788420bdefee7,
        0xbed68d38a0474e67,
        0xdf229845f8f1e16a,
        0x04c9a8cf20c95833,
    ],
    [
        0xa95af52ad52289c1,
        0x2ba5c48d2c42072f,
        0xd14a0d376c00b0ea,
        0x064e4d699c5b4af1,
    ],
    [
        0x55dab3833f809d1d,
        0x1771831e533b0f57,
        0xfb96573fad3fac10,
        0x6195e3db7011f68d,
    ],
    [
        0xde010519b01bcdd5,
        0x752758911a30e3f6,
        0x2a0778b6489ea03f,
        0x56c24fd64f768838,
    ],
    [
        0x98c2f529e98a30b6,
        0x1bc4dbd440f18482,
        0x2fbe09947d49a981,
        0x22270b6d71574ffc,
    ],
    [
        0x9e75afb9de44670b,
        0xaced66c666f1afbc,
        0xf001253ff2991f7e,
        0xc03d372fd1fa29f3,
    ],
    [
        0xba43b698b332e88b,
        0x5237c4d625b86f0d,
        0x2f652b2af4e81545,
        0x133eea09d26b7bb8,
    ],
];
const C_128: [[u64; 2]; 9] = [
    [0xec7759ca3488aee0, 0x4cf4b7439cbfbb84],
    [0xbfcf02ae363946a9, 0x35ad604f7d51d2c6],
    [0x4c3607bab51b5aca, 0xb32fd29a04c0be08],
    [0xc95c10ed4f932c54, 0x186ca7a286376521],
    [0x1f8e5cdeb7aab282, 0xca760596e52ed74a],
    [0x0000000000000001, 0x0000000000000000],
    [0xd8a5ae31928b4da1, 0x1cf7a0fe8922c83f],
    [0x88fd3d5cb6e7dff9, 0x7534634307ce7cbe],
    [0x433f53640b5ab39a, 0x872430dcdf135bcc],
];
const BC2_128: [u64; 2] = [0xa13fe8ac5560ce0d, 0x053d8555a9979a1c];
const C_192: [[u64; 3]; 9] = [
    [0xb233619e7cf450ba, 0x7bf61f19d5633f26, 0xda933726d491db34],
    [0x9c6d2c13f5398a0c, 0x8232e37706328d19, 0x0c3b0d703c754ef6],
    [0xfb039539490f3262, 0x638227a707652828, 0x7170a38d85840211],
    [0x6ae66d7cf63a7b42, 0x73e093aeb2bd81a2, 0x0cee234c9f37ab71],
    [0xd55dd8b4c0c2e8d5, 0x9a46dbc9d4349a17, 0xa7d899db6d6097d3],
    [0x0000000000000001, 0x0000000000000000, 0x0000000000000000],
    [0x425244c22e17096e, 0x69ac2c678be3ba5f, 0x8e7e2484040c7d90],
    [0x1702b39a83f3c8a5, 0x7fb8d6607c39e606, 0x20dfa416e9086710],
    [0x831233410b235d20, 0x1d99ac75ae672326, 0xced061212ca1ac64],
];
const BC2_192: [u64; 3] = [0xccc8a3d56f389763, 0xe665d76c966ebdea, 0x310bc8140e6b3662];
const C_256: [[u64; 4]; 9] = [
    [
        0xa95af52ad52289c0,
        0x2ba5c48d2c42072f,
        0xd14a0d376c00b0ea,
        0x064e4d699c5b4af1,
    ],
    [
        0x55dab3833f809d1c,
        0x1771831e533b0f57,
        0xfb96573fad3fac10,
        0x6195e3db7011f68d,
    ],
    [
        0x372f5a920b67efff,
        0x8748a24b4ab3a892,
        0x214b28089e99af95,
        0xc6737a464da16302,
    ],
    [
        0x319800033ca8b976,
        0x30611f596cb383ad,
        0xfef404a31149196b,
        0x24694604ed0c050d,
    ],
    [
        0xcbaf1c3be1c5fb22,
        0xbb9ce5d835caa0ea,
        0x0b9772005fa6b36f,
        0xa1a8d4f4a1ebdf7e,
    ],
    [
        0x0000000000000001,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ],
    [
        0x55dab3823f819c28,
        0x1771831e533b0f56,
        0xfb96573fad3fac11,
        0x6195e3db7011f68d,
    ],
    [
        0xd0547873524e02b1,
        0xd0350e7dfa862912,
        0xda9be967cd26e8d5,
        0x702cec741ee89ff7,
    ],
    [
        0x9020d2d23c10a95b,
        0x09ff302a86476559,
        0x009db4ee77215795,
        0xe6d3948d80643e3c,
    ],
];
const BC2_256: [u64; 4] = [
    0x969788420bdefee7,
    0xbed68d38a0474e67,
    0xdf229845f8f1e16a,
    0x04c9a8cf20c95833,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Bit-serial reference product in GF(2^(64n)) with the given `r`.
    fn mul_ref(a: &[u64], b: &[u64], r: u64) -> [u64; 4] {
        let n = a.len();
        let mut acc = [0u64; 4];
        let mut t = [0u64; 4];
        t[..n].copy_from_slice(a);
        for bit in 0..64 * n {
            if (b[bit / 64] >> (bit % 64)) & 1 == 1 {
                for i in 0..n {
                    acc[i] ^= t[i];
                }
            }
            let carry = t[n - 1] >> 63;
            for i in (1..n).rev() {
                t[i] = (t[i] << 1) | (t[i - 1] >> 63);
            }
            t[0] = (t[0] << 1) ^ (carry.wrapping_neg() & r);
        }
        acc
    }

    #[test]
    fn clmul_soft_matches_hw_or_ref() {
        let mut x = 0x0123_4567_89ab_cdefu64;
        for _ in 0..200 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let y = x.rotate_left(17) ^ 0x5555_aaaa_0f0f_f0f0;
            let (lo, hi) = clmul_soft(x, y);
            let mut rlo = 0u64;
            let mut rhi = 0u64;
            for i in 0..64 {
                if (y >> i) & 1 == 1 {
                    rlo ^= x << i;
                    if i > 0 {
                        rhi ^= x >> (64 - i);
                    }
                }
            }
            assert_eq!((lo, hi), (rlo, rhi));
            assert_eq!(Clmul::detect().mul(x, y), (rlo, rhi));
        }
    }

    #[test]
    fn field_mul_matches_bit_serial() {
        let cl = Clmul::detect();
        let mut s = 7u64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s
        };
        for _ in 0..50 {
            let a2 = Gf::<2>([next(), next()]);
            let b2 = Gf::<2>([next(), next()]);
            assert_eq!(a2.mul(&b2, cl).0[..], mul_ref(&a2.0, &b2.0, 0x87)[..2]);
            assert_eq!(a2.mul(&b2, Clmul::Soft), a2.mul(&b2, cl));
            let a3 = Gf::<3>([next(), next(), next()]);
            let b3 = Gf::<3>([next(), next(), next()]);
            assert_eq!(a3.mul(&b3, cl).0[..], mul_ref(&a3.0, &b3.0, 0x87)[..3]);
            let a4 = Gf::<4>([next(), next(), next(), next()]);
            let b4 = Gf::<4>([next(), next(), next(), next()]);
            assert_eq!(a4.mul(&b4, cl).0[..], mul_ref(&a4.0, &b4.0, 0x425)[..4]);
            let t = next();
            assert_eq!(a4.mul_u64(t, cl), a4.mul(&Gf([t, 0, 0, 0]), cl));
        }
    }

    #[test]
    fn sbox_matches_aes() {
        assert_eq!(sbox(0x00), 0x63);
        assert_eq!(sbox(0x01), 0x7c);
        assert_eq!(sbox(0x53), 0xed);
        assert_eq!(sbox(0xff), 0x16);
    }

    /// `byte_combine_bits` is a ring embedding of GF(2^8): it must respect
    /// multiplication.
    #[test]
    fn byte_combine_is_multiplicative() {
        fn check<F: Field>() {
            let cl = Clmul::detect();
            for a in [0x00u8, 0x01, 0x02, 0x53, 0xca, 0xff] {
                for b in [0x01u8, 0x03, 0x1b, 0x80, 0xfe] {
                    let lhs = F::byte_combine_bits(bf8_mul(a, b));
                    let rhs = F::byte_combine_bits(a).mul(&F::byte_combine_bits(b), cl);
                    assert!(lhs == rhs);
                }
            }
            assert!(F::byte_combine_bits(2) == F::bc2());
        }
        check::<Gf128>();
        check::<Gf192>();
        check::<Gf256>();
    }
}
