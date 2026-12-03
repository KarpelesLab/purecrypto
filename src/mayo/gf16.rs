//! GF(16) = GF(2)\[x\]/(x⁴ + x + 1) arithmetic, nibble-sliced and table-free.
//!
//! An *m-vector* — the `m` coefficients one entry of a sequence of `m`
//! matrices carries, or one element of `F₁₆[z]/(f(z))` — is held as `NL`
//! little-endian `u64` limbs with element `i` in bits `4(i % 16) ..` of limb
//! `i / 16`: exactly the byte layout of the specification's `Encode_vec`, so a
//! packed m-vector is a straight little-endian load. Nibbles at and above `m`
//! are kept zero.
//!
//! Every multiplication by a (possibly secret) scalar `b` is
//! `a·b = ⊕ᵢ bᵢ·(a·xⁱ)`, the four bits of `b` turned into all-zero / all-one
//! masks by arithmetic negation: no table lookup indexed by a field element
//! and no branch on one, anywhere in this module.

/// One bit set per nibble.
const LSB: u64 = 0x1111_1111_1111_1111;

/// Multiplies every nibble of `a` by `x` (reduction by `x⁴ = x + 1`).
#[inline(always)]
pub(super) fn mul_x(a: u64) -> u64 {
    // Each nibble's top bit becomes `x + 1 = 0b0011`; the multiply by 3 acts
    // on isolated 0/1 nibbles, so it never carries into a neighbour.
    ((a & 0x7777_7777_7777_7777) << 1) ^ (((a >> 3) & LSB) * 3)
}

/// The all-ones mask when bit `i` of `b` is set, else zero (branch-free).
#[inline(always)]
pub(super) fn bit_mask(b: u8, i: u32) -> u64 {
    (((b >> i) & 1) as u64).wrapping_neg()
}

/// Multiplies all 16 nibbles of `a` by the scalar `b`.
///
/// The four bit masks pass through an optimisation barrier: when `a` is
/// loop-invariant (as `ftail` is in [`mul_z`]) LLVM otherwise precomputes
/// the `a·xⁱ` and lowers each masked term into a branch on a bit of the
/// secret `b` — it did on aarch64, and the Valgrind harness flagged it.
#[inline(always)]
pub(super) fn mul_u64(a: u64, b: u8) -> u64 {
    let a1 = mul_x(a);
    let a2 = mul_x(a1);
    let a3 = mul_x(a2);
    let [m0, m1, m2, m3] = core::hint::black_box([
        bit_mask(b, 0),
        bit_mask(b, 1),
        bit_mask(b, 2),
        bit_mask(b, 3),
    ]);
    (a & m0) ^ (a1 & m1) ^ (a2 & m2) ^ (a3 & m3)
}

/// Spreads the four bits of a field element one per nibble.
#[inline(always)]
fn spread(x: u8) -> u32 {
    let x = u32::from(x & 0xf);
    (x & 1) | ((x & 2) << 3) | ((x & 4) << 6) | ((x & 8) << 9)
}

/// Field multiplication of two elements (low nibbles).
///
/// The carry-less product is one integer multiplication of the operands
/// spread one bit per nibble: each nibble of the product counts at most four
/// terms, so it never carries into the next, and its low bit is the GF(2)
/// coefficient. (Masking `a·xⁱ` by the bits of `b`, as [`mul_u64`] does, was
/// compiled into a branch per bit of `b` here, which the Valgrind harness
/// flagged; a multiplication cannot be.)
#[inline(always)]
pub(super) fn mul(a: u8, b: u8) -> u8 {
    let c = spread(a).wrapping_mul(spread(b)) & 0x0111_1111;
    // Gather the seven coefficients (bits 0, 4, ..., 24) into bits 0..6.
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

/// The four multiples `a, a·x, a·x², a·x³` of an m-vector, so that one
/// m-vector times many scalars costs four masked XORs per limb each.
#[inline(always)]
pub(super) fn multiples<const NL: usize>(a: &[u64; NL]) -> [[u64; NL]; 4] {
    let mut m = [[0u64; NL]; 4];
    for l in 0..NL {
        let a1 = mul_x(a[l]);
        let a2 = mul_x(a1);
        m[0][l] = a[l];
        m[1][l] = a1;
        m[2][l] = a2;
        m[3][l] = mul_x(a2);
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
    for l in 0..NL {
        acc[l] ^= (mult[0][l] & m0) ^ (mult[1][l] & m1) ^ (mult[2][l] & m2) ^ (mult[3][l] & m3);
    }
}

/// `acc ← acc + a`.
#[inline(always)]
pub(super) fn add<const NL: usize>(acc: &mut [u64; NL], a: &[u64; NL]) {
    for l in 0..NL {
        acc[l] ^= a[l];
    }
}

/// Multiplies the m-vector `a`, read as an element of `F₁₆[z]/(f(z))` with
/// coefficient `i` in nibble `i`, by `z`. `ftail` packs the low coefficients
/// of `f(z) = zᵐ + Σ f_t zᵗ` one per nibble.
#[inline(always)]
pub(super) fn mul_z<const NL: usize>(a: &mut [u64; NL], m: usize, ftail: u64) {
    let top = ((a[(m - 1) / 16] >> (((m - 1) % 16) * 4)) & 0xf) as u8;
    for l in (1..NL).rev() {
        a[l] = (a[l] << 4) | (a[l - 1] >> 60);
    }
    a[0] <<= 4;
    if !m.is_multiple_of(16) {
        a[NL - 1] &= (1u64 << ((m % 16) * 4)) - 1;
    }
    a[0] ^= mul_u64(ftail, top);
}

/// Nibble `i` of an m-vector (or of any nibble-packed limb row).
#[inline(always)]
pub(super) fn nibble(a: &[u64], i: usize) -> u8 {
    ((a[i / 16] >> ((i % 16) * 4)) & 0xf) as u8
}

/// Loads a packed m-vector (`bytes.len() == m/2`, little-endian nibbles).
#[inline]
pub(super) fn unpack<const NL: usize>(bytes: &[u8]) -> [u64; NL] {
    let mut out = [0u64; NL];
    for (l, chunk) in bytes.chunks(8).enumerate() {
        let mut w = [0u8; 8];
        w[..chunk.len()].copy_from_slice(chunk);
        out[l] = u64::from_le_bytes(w);
    }
    out
}

/// Stores an m-vector as `out.len() == m/2` packed bytes.
#[inline]
pub(super) fn pack<const NL: usize>(a: &[u64; NL], out: &mut [u8]) {
    for (l, chunk) in out.chunks_mut(8).enumerate() {
        let w = a[l].to_le_bytes();
        chunk.copy_from_slice(&w[..chunk.len()]);
    }
}

/// `Decode_vec`: `out.len()` nibbles from `bytes`, low nibble first.
#[inline]
pub(super) fn decode_vec(bytes: &[u8], out: &mut [u8]) {
    for (i, o) in out.iter_mut().enumerate() {
        *o = (bytes[i / 2] >> ((i % 2) * 4)) & 0xf;
    }
}

/// `Encode_vec`: packs `v` two nibbles per byte (a trailing odd nibble gets a
/// zero high half).
#[inline]
pub(super) fn encode_vec(v: &[u8], out: &mut [u8]) {
    for (i, pair) in v.chunks(2).enumerate() {
        let hi = if pair.len() == 2 { pair[1] << 4 } else { 0 };
        out[i] = pair[0] | hi;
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
        }
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn sliced_matches_scalar() {
        let a: u64 = 0x0123_4567_89ab_cdef;
        for b in 0..16u8 {
            let r = mul_u64(a, b);
            for i in 0..16 {
                assert_eq!(nibble(&[r], i), mul(nibble(&[a], i), b));
            }
            let mut acc = [0u64; 1];
            madd(&mut acc, &multiples(&[a]), b);
            assert_eq!(acc[0], r);
        }
    }
}
