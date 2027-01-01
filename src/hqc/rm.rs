//! The duplicated Reed–Muller code RM(1, 7): each byte of the Reed–Solomon
//! codeword becomes a 128-bit first-order Reed–Muller codeword, repeated
//! `n₂ / 128` times (3 for HQC-1, 5 for HQC-3/5).
//!
//! Decoding is maximum-likelihood via the fast Hadamard transform over the
//! summed copies, entirely branch-free on the received word: the peak search
//! uses arithmetic masks, never a data-dependent comparison branch. The bit
//! order (`bit ^ 7` within each 32-bit word) and the generator matrix are
//! those of the v5.1 reference implementation.

use super::params::Params;
use crate::zeroize::Zeroize;

/// Bytes of one 128-bit RM(1, 7) codeword.
const CW_BYTES: usize = 16;

/// The 128-bit RM(1, 7) codeword of `message`, as four little-endian
/// 32-bit words (generator matrix of the v5.1 reference).
#[inline]
fn encode_byte(message: u8) -> [u32; 4] {
    let bit = |i: u32| (((message >> i) & 1) as u32).wrapping_neg();
    let mut first = bit(7);
    first ^= bit(0) & 0x5555_5555;
    first ^= bit(1) & 0x3333_3333;
    first ^= bit(2) & 0x0f0f_0f0f;
    first ^= bit(3) & 0xff00_ff00;
    first ^= bit(4) & 0xffff_0000;
    let w0 = first;
    first ^= bit(5);
    let w1 = first;
    first ^= bit(6);
    let w3 = first;
    first ^= bit(5);
    let w2 = first;
    [w0, w1, w2, w3]
}

/// Encodes the `n₁`-byte Reed–Solomon codeword `msg` into the
/// `n₁·n₂ / 8`-byte concatenated codeword `out`.
pub(crate) fn encode<P: Params>(out: &mut [u8], msg: &[u8]) {
    let block = P::MULTIPLICITY * CW_BYTES;
    let mut words = [0u32; 4];
    let mut cw = [0u8; CW_BYTES];
    for (i, &m) in msg[..P::N1].iter().enumerate() {
        words = encode_byte(m);
        for (k, w) in words.iter().enumerate() {
            cw[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
        }
        for copy in 0..P::MULTIPLICITY {
            let off = i * block + copy * CW_BYTES;
            out[off..off + CW_BYTES].copy_from_slice(&cw);
        }
    }
    // The last symbol of the (secret) Reed–Solomon codeword.
    words.zeroize();
    cw.zeroize();
}

/// Decodes one byte from its `MULTIPLICITY` received copies. `a` and `b` are
/// scratch, which the caller wipes.
#[inline]
fn decode_byte(copies: &[u8], a: &mut [i32; 128], b: &mut [i32; 128]) -> u8 {
    // Expand and sum the copies: entry `part·32 + bit` counts the ones at
    // bit position `bit ^ 7` of word `part` over all copies.
    a.fill(0);
    for cw in copies.chunks_exact(CW_BYTES) {
        for part in 0..4 {
            let w = u32::from_le_bytes([
                cw[4 * part],
                cw[4 * part + 1],
                cw[4 * part + 2],
                cw[4 * part + 3],
            ]);
            for bit in 0..32 {
                a[part * 32 + bit] += ((w >> (bit ^ 7)) & 1) as i32;
            }
        }
    }

    // Fast Hadamard transform (seven butterfly passes).
    for _ in 0..7 {
        for i in 0..64 {
            b[i] = a[2 * i] + a[2 * i + 1];
            b[i + 64] = a[2 * i] - a[2 * i + 1];
        }
        core::mem::swap(a, b);
    }
    // Half Hadamard transform: remove the contribution of the all-ones
    // word from the first entry.
    a[0] -= 64 * (copies.len() / CW_BYTES) as i32;

    // Peak search: the first index of maximal |a[i]| wins (strict `>`),
    // with masks instead of comparisons that could compile to branches.
    let mut peak_abs = 0i32;
    let mut peak_value = 0i32;
    let mut peak_pos = 0i32;
    for (i, &t) in a.iter().enumerate() {
        let sign = t >> 31;
        let abs = (t ^ sign) - sign;
        // All ones iff abs > peak_abs (both are small and non-negative).
        let gt = core::hint::black_box((peak_abs - abs) >> 31);
        peak_value = (gt & t) | (!gt & peak_value);
        peak_pos = (gt & i as i32) | (!gt & peak_pos);
        peak_abs = (gt & abs) | (!gt & peak_abs);
    }
    // Bit 7 is set when the peak is positive.
    peak_pos |= 128 & ((-peak_value) >> 31);
    peak_pos as u8
}

/// Decodes the `n₁·n₂ / 8`-byte received word `cdw` into `n₁` Reed–Solomon
/// symbols.
pub(crate) fn decode<P: Params>(out: &mut [u8], cdw: &[u8]) {
    let block = P::MULTIPLICITY * CW_BYTES;
    let mut a = [0i32; 128];
    let mut b = [0i32; 128];
    for (i, o) in out[..P::N1].iter_mut().enumerate() {
        *o = decode_byte(&cdw[i * block..(i + 1) * block], &mut a, &mut b);
    }
    // The transform of the last block: its symbol and its noise.
    a.zeroize();
    b.zeroize();
}

#[cfg(test)]
mod tests {
    use super::super::params::{Hqc1Params, Hqc5Params};
    use super::*;

    fn roundtrip_with_noise<P: Params>() {
        let mut msg = [0u8; 90];
        for (i, m) in msg[..P::N1].iter_mut().enumerate() {
            *m = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let mut cw = [0u8; 7200];
        encode::<P>(&mut cw, &msg);
        // Flip a few bits in every 128-bit copy of every symbol (well within
        // RM(1,7)'s minimum distance 64 even before duplication).
        let n = P::N1N2_BYTES;
        for (idx, byte) in cw[..n].iter_mut().enumerate() {
            if idx % 5 == 0 {
                *byte ^= 1 << (idx % 8);
            }
        }
        let mut out = [0u8; 90];
        decode::<P>(&mut out, &cw[..n]);
        assert_eq!(&out[..P::N1], &msg[..P::N1]);
    }

    #[test]
    fn encode_decode_roundtrip() {
        roundtrip_with_noise::<Hqc1Params>();
        roundtrip_with_noise::<Hqc5Params>();
    }

    #[test]
    fn every_byte_roundtrips() {
        for m in 0..=255u8 {
            let w = encode_byte(m);
            let mut cw = [0u8; 16];
            for (k, x) in w.iter().enumerate() {
                cw[4 * k..4 * k + 4].copy_from_slice(&x.to_le_bytes());
            }
            let (mut a, mut b) = ([0i32; 128], [0i32; 128]);
            assert_eq!(decode_byte(&cw, &mut a, &mut b), m);
        }
    }
}
