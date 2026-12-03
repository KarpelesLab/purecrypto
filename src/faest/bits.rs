//! Bit-vector helpers (LSB-first within each byte, as in the specification's
//! `ToBits`), GF(2) matrix products against the precomputed tables, and bit
//! matrix transposition.
//!
//! Every index and length here is public (derived from the parameter set or
//! the public challenge); secret data only flows through XOR/AND masks.

use super::params::Table;

/// Bit `i` of `buf`.
#[inline(always)]
pub(crate) fn get_bit(buf: &[u8], i: usize) -> u8 {
    (buf[i / 8] >> (i % 8)) & 1
}

/// Sets bit `i` of `buf` to `v & 1`.
#[inline(always)]
pub(crate) fn set_bit(buf: &mut [u8], i: usize, v: u8) {
    let s = i % 8;
    buf[i / 8] = (buf[i / 8] & !(1 << s)) | ((v & 1) << s);
}

/// The `bits ≤ 16` bits of `src` starting at bit `offset`.
#[inline]
pub(crate) fn extract_bits(src: &[u8], offset: usize, bits: usize) -> u16 {
    debug_assert!(bits > 0 && bits <= 16);
    let bit_offset = offset & 7;
    let byte = offset >> 3;
    let mut value = (src[byte] >> bit_offset) as u32;
    if bit_offset + bits > 8 {
        value |= (src[byte + 1] as u32) << (8 - bit_offset);
    }
    if bit_offset + bits > 16 {
        value |= (src[byte + 2] as u32) << (16 - bit_offset);
    }
    (value & ((1u32 << bits) - 1)) as u16
}

/// ORs the `bits ≤ 16`-bit `value` into `dst` at bit `offset`.
#[inline]
pub(crate) fn insert_bits(dst: &mut [u8], offset: usize, value: u16, bits: usize) {
    debug_assert!(bits > 0 && bits <= 16);
    let bit_offset = offset & 7;
    let byte = offset >> 3;
    let shifted = (value as u32) << bit_offset;
    dst[byte] |= shifted as u8;
    if bit_offset + bits > 8 {
        dst[byte + 1] |= (shifted >> 8) as u8;
    }
    if bit_offset + bits > 16 {
        dst[byte + 2] |= (shifted >> 16) as u8;
    }
}

/// A mask of the low `bits` bits of a word.
#[inline(always)]
pub(crate) fn word_mask(bits: usize) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Word `w` of the `bits`-bit vector `src` (bits past the end read as zero;
/// bytes past the end are not touched).
#[inline(always)]
pub(crate) fn load_word(src: &[u8], w: usize, bits: usize) -> u64 {
    let off = 64 * w;
    if off >= bits {
        return 0;
    }
    let remaining = bits - off;
    let mut buf = [0u8; 8];
    let n = remaining.min(64).div_ceil(8);
    buf[..n].copy_from_slice(&src[8 * w..8 * w + n]);
    u64::from_le_bytes(buf) & word_mask(remaining)
}

/// `dst[c] = ⟨table[c], src⟩` for `c ∈ 0..columns`: the product of the
/// `columns × rows` matrix `table` with the `rows`-bit vector `src`. Output
/// bits are overwritten; other bits of `dst` are left alone.
pub(crate) fn matrix_mul(dst: &mut [u8], src: &[u8], table: Table, rows: usize, columns: usize) {
    let row_words = rows.div_ceil(64);
    let mut src_words = [0u64; 12];
    for (w, sw) in src_words[..row_words].iter_mut().enumerate() {
        *sw = load_word(src, w, rows);
    }
    for col in 0..columns {
        let mut acc = 0u64;
        for (w, sw) in src_words[..row_words].iter().enumerate() {
            acc ^= sw & table.word(col, w);
        }
        set_bit(dst, col, (acc.count_ones() & 1) as u8);
    }
}

/// XORs `(table << shift) & mask` into the `dst_bits`-bit vector `dst`.
fn xor_shifted(dst: &mut [u8], dst_bits: usize, table: &[u64], shift: usize, mask: u64) {
    let word0 = shift / 64;
    let off = shift % 64;
    let mut carry = 0u64;
    let xor_word = |dst: &mut [u8], w: usize, v: u64| {
        let base = 64 * w;
        if base >= dst_bits {
            return;
        }
        let bits = (dst_bits - base).min(64);
        let n = bits.div_ceil(8);
        let mut buf = [0u8; 8];
        buf[..n].copy_from_slice(&dst[8 * w..8 * w + n]);
        let x = u64::from_le_bytes(buf) ^ (v & word_mask(bits));
        dst[8 * w..8 * w + n].copy_from_slice(&x.to_le_bytes()[..n]);
    };
    for (i, &t) in table.iter().enumerate() {
        let mut shifted = t;
        if off != 0 {
            shifted = (t << off) | carry;
            carry = t >> (64 - off);
        }
        xor_word(dst, word0 + i, shifted & mask);
    }
    if off != 0 {
        xor_word(dst, word0 + table.len(), carry & mask);
    }
}

/// `dst ^= src(x) · table(x)` over GF(2)[x], `src` of `src_bits` bits and
/// `table` of `table_bits` bits; `dst` holds `src_bits + table_bits − 1`
/// bits.
pub(crate) fn poly_mul(
    dst: &mut [u8],
    src: &[u8],
    src_bits: usize,
    table: &[u64],
    table_bits: usize,
) {
    let dst_bits = src_bits + table_bits - 1;
    let tw = &table[..table_bits.div_ceil(64)];
    for i in 0..src_bits {
        let mask = (get_bit(src, i) as u64).wrapping_neg();
        xor_shifted(dst, dst_bits, tw, i, mask);
    }
}

/// `src(x) mod m(x)` where `m` has `m_bits` coefficients (degree
/// `m_bits − 1`); the low `m_bits − 1` bits of the result are left in
/// `buf` (which initially holds the `src_bits`-bit dividend).
pub(crate) fn poly_reduce(buf: &mut [u8], src_bits: usize, m: u64, m_bits: usize) {
    let tw = [m];
    let mut i = src_bits;
    while i >= m_bits {
        let mask = (get_bit(buf, i - 1) as u64).wrapping_neg();
        xor_shifted(buf, src_bits, &tw, i - m_bits, mask);
        i -= 1;
    }
}

/// Parity of a word.
#[inline(always)]
pub(crate) fn parity(x: u64) -> u8 {
    (x.count_ones() & 1) as u8
}

#[inline(always)]
fn transpose_8x8(mut v: u64) -> u64 {
    let t = (v ^ (v >> 7)) & 0x00aa_00aa_00aa_00aa;
    v ^= t ^ (t << 7);
    let t = (v ^ (v >> 14)) & 0x0000_cccc_0000_cccc;
    v ^= t ^ (t << 14);
    let t = (v ^ (v >> 28)) & 0x0000_0000_f0f0_f0f0;
    v ^ t ^ (t << 28)
}

/// Bit-matrix transpose: for `r < rows`, `c < cols`, bit `r` of row `c` of
/// `dst` becomes bit `c` of row `r` of `src`. Rows are `src_stride` /
/// `dst_stride` bytes apart. Bits of `dst` outside the `cols × rows` window
/// are left untouched, except that whole output bytes covering eight source
/// rows are overwritten.
pub(crate) fn transpose(
    dst: &mut [u8],
    dst_stride: usize,
    src: &[u8],
    src_stride: usize,
    rows: usize,
    cols: usize,
) {
    let full_rows = rows & !7;
    for row in (0..full_rows).step_by(8) {
        let dst_byte = row / 8;
        for col in (0..cols).step_by(8) {
            let src_byte = col / 8;
            let mut block = 0u64;
            for b in 0..8 {
                block |= (src[(row + b) * src_stride + src_byte] as u64) << (8 * b);
            }
            let block = transpose_8x8(block);
            for b in 0..(cols - col).min(8) {
                dst[(col + b) * dst_stride + dst_byte] = (block >> (8 * b)) as u8;
            }
        }
    }
    let rest = rows - full_rows;
    if rest != 0 {
        let dst_byte = full_rows / 8;
        let mask = word_mask(rest) as u8;
        for col in 0..cols {
            let mut v = 0u8;
            for b in 0..rest {
                v |= get_bit(&src[(full_rows + b) * src_stride..], col) << b;
            }
            let d = &mut dst[col * dst_stride + dst_byte];
            *d = (*d & !mask) | v;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpose_matches_bitwise() {
        for (rows, cols) in [(13usize, 21usize), (64, 64), (8, 3), (121, 40)] {
            let ss = cols.div_ceil(8);
            let ds = rows.div_ceil(8);
            let mut src = alloc::vec![0u8; rows * ss];
            let mut x = 0x9e37_79b9u32;
            for b in src.iter_mut() {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *b = x as u8;
            }
            let mut dst = alloc::vec![0u8; cols * ds];
            transpose(&mut dst, ds, &src, ss, rows, cols);
            for r in 0..rows {
                for c in 0..cols {
                    assert_eq!(get_bit(&dst[c * ds..], r), get_bit(&src[r * ss..], c));
                }
            }
        }
    }

    #[test]
    fn poly_ops() {
        // (x + 1)(x^2 + x + 1) = x^3 + 1
        let mut d = [0u8; 2];
        poly_mul(&mut d, &[0b11], 2, &[0b111], 3);
        assert_eq!(d[0], 0b1001);
        // (x^3 + 1) mod (x^2 + x + 1) = 0
        let mut b = [0b1001u8, 0];
        poly_reduce(&mut b, 4, 0b111, 3);
        assert_eq!(b[0] & 0b11, 0);
        // x^3 mod (x^2 + x + 1) = 1
        let mut b = [0b1000u8, 0];
        poly_reduce(&mut b, 4, 0b111, 3);
        assert_eq!(b[0] & 0b11, 1);
    }
}
