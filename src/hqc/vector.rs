//! Vector sampling and encoding helpers (specification v5.1 §3.2–3.3).
//!
//! The fixed-weight samplers never index memory or branch on a sampled
//! position: duplicate checks, the support → vector expansion and the
//! Barrett reduction are all mask arithmetic. The one data-dependent
//! quantity is the *number* of XOF reads `SampleSupport1` performs
//! (rejection sampling, as specified and as in the reference); it reveals
//! how many draws were out of range or collided, not the accepted positions.

use super::params::{MAX_OMEGA, Params};
use crate::hash::XofReader;

/// 1 if `a == b`, else 0.
#[inline(always)]
fn eq_bit(a: u32, b: u32) -> u32 {
    let d = a ^ b;
    1 ^ ((d | d.wrapping_neg()) >> 31)
}

/// Constant-time `x mod n` for `x < 2²⁴` (Barrett with `μ = ⌊2³²/n⌋`).
#[inline(always)]
fn barrett_reduce<P: Params>(x: u32) -> u32 {
    let n = P::N as u32;
    let q = ((x as u64 * P::BARRETT_MU) >> 32) as u32;
    let r = x.wrapping_sub(q.wrapping_mul(n));
    // r is in [0, 2n): subtract n once more when r >= n.
    let ge = (r.wrapping_sub(n) >> 31) ^ 1;
    r.wrapping_sub(ge.wrapping_neg() & n)
}

/// `SampleSupport1`: `weight` distinct uniform positions in `[0, n)` by
/// rejection sampling on 24-bit draws (used for the secret key `x`, `y`).
fn sample_support1<P: Params, R: XofReader>(xof: &mut R, support: &mut [u32], weight: usize) {
    let mut i = 0;
    while i < weight {
        let mut b = [0u8; 3];
        xof.read(&mut b);
        let cand = u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16);
        let mut accept = (cand.wrapping_sub(P::THRESHOLD) >> 31) & 1; // cand < threshold
        let cand = barrett_reduce::<P>(cand);
        let mut found = 0;
        for &s in &support[..i] {
            found |= eq_bit(s, cand);
        }
        accept &= found ^ 1;
        support[i] = cand;
        // Whether this draw was kept is the documented public quantity
        // (only the number of XOF reads depends on it, as in the reference).
        i += crate::ct::declassify_value(accept) as usize;
    }
}

/// `SampleSupport2` (Algorithm 5 of ePrint 2021/1631): `weight` distinct
/// positions without rejection (used for `r₁`, `r₂`, `e`).
fn sample_support2<P: Params, R: XofReader>(xof: &mut R, support: &mut [u32], weight: usize) {
    let mut rnd = [0u8; 4 * MAX_OMEGA];
    xof.read(&mut rnd[..4 * weight]);
    for i in 0..weight {
        let r = u32::from_le_bytes([rnd[4 * i], rnd[4 * i + 1], rnd[4 * i + 2], rnd[4 * i + 3]]);
        support[i] = i as u32 + ((r as u64 * (P::N - i) as u64) >> 32) as u32;
    }
    for i in (0..weight.saturating_sub(1)).rev() {
        let mut found = 0;
        for j in i + 1..weight {
            found |= eq_bit(support[j], support[i]);
        }
        let mask = core::hint::black_box(found.wrapping_neg());
        support[i] = (mask & i as u32) ^ (!mask & support[i]);
    }
    crate::zeroize::Zeroize::zeroize(&mut rnd[..]);
}

/// `1 << s` for `s < 64`, built with fixed shifts selected by masks: a
/// secret shift *count* is avoided (memcheck rightly flags the vector
/// shift LLVM makes of a batch of them).
#[inline(always)]
fn one_shl(s: u32) -> u64 {
    let mut bit = 1u64;
    for b in 0..6 {
        let m = u64::from((s >> b) & 1).wrapping_neg();
        bit ^= m & (bit ^ (bit << (1u32 << b)));
    }
    bit
}

/// XORs the weight-`weight` vector with the given (distinct) support into
/// `v` (`P::W` words), touching every word of `v` the same way: one masked
/// pass over `v` per position. (An earlier form accumulated each word over
/// all positions; LLVM turned that inner mask into a branch on the secret
/// word index.)
pub(crate) fn xor_support<P: Params>(v: &mut [u64], support: &[u32]) {
    for &pos in support {
        let index = pos >> 6;
        let bit = one_shl(pos & 63);
        for (i, word) in v[..P::W].iter_mut().enumerate() {
            let mask = u64::from(eq_bit(i as u32, index)).wrapping_neg();
            *word ^= bit & mask;
        }
    }
}

/// `SampleFixedWeightVect$` into the support buffer (keygen sampler).
pub(crate) fn sample_fixed_weight1<P: Params, R: XofReader>(
    xof: &mut R,
    support: &mut [u32],
    weight: usize,
) {
    sample_support1::<P, R>(xof, &mut support[..weight], weight);
}

/// `SampleFixedWeightVect` into the support buffer (encryption sampler).
pub(crate) fn sample_fixed_weight2<P: Params, R: XofReader>(
    xof: &mut R,
    support: &mut [u32],
    weight: usize,
) {
    sample_support2::<P, R>(xof, &mut support[..weight], weight);
}

/// `SampleVect`: a uniform `n`-bit vector from `⌈n/8⌉` XOF bytes.
pub(crate) fn sample_vect<P: Params, R: XofReader>(xof: &mut R, v: &mut [u64]) {
    let mut bytes = [0u8; super::params::MAX_N_BYTES];
    xof.read(&mut bytes[..P::N_BYTES]);
    load_bytes(&mut v[..P::W], &bytes[..P::N_BYTES]);
    v[P::W - 1] &= P::LAST_WORD_MASK;
}

/// Little-endian bytes → words (the last word zero-padded).
pub(crate) fn load_bytes(v: &mut [u64], bytes: &[u8]) {
    for (i, w) in v.iter_mut().enumerate() {
        let mut buf = [0u8; 8];
        let start = 8 * i;
        if start < bytes.len() {
            let end = core::cmp::min(start + 8, bytes.len());
            buf[..end - start].copy_from_slice(&bytes[start..end]);
        }
        *w = u64::from_le_bytes(buf);
    }
}

/// Words → little-endian bytes (`bytes.len()` bytes; the tail of the last
/// word is dropped).
pub(crate) fn store_bytes(bytes: &mut [u8], v: &[u64]) {
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        let b = v[i].to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::super::params::{Hqc1Params, Hqc5Params, MAX_W};
    use super::*;
    use crate::hash::{ExtendableOutput, Shake256};

    #[test]
    fn barrett_matches_modulo() {
        fn check<P: Params>() {
            for x in (0..(1u32 << 24))
                .step_by(997)
                .chain([P::N as u32, P::THRESHOLD - 1])
            {
                assert_eq!(barrett_reduce::<P>(x), x % P::N as u32, "x = {x}");
            }
        }
        check::<Hqc1Params>();
        check::<Hqc5Params>();
    }

    fn weight_check<P: Params>() {
        let mut xof = Shake256::new();
        xof.update(b"hqc sampler test");
        let mut r = xof.finalize_xof();
        for (sampler, w) in [(1, P::OMEGA), (2, P::OMEGA_R), (2, P::OMEGA_E)] {
            let mut sup = [0u32; MAX_OMEGA];
            if sampler == 1 {
                sample_fixed_weight1::<P, _>(&mut r, &mut sup, w);
            } else {
                sample_fixed_weight2::<P, _>(&mut r, &mut sup, w);
            }
            let mut v = [0u64; MAX_W];
            xor_support::<P>(&mut v, &sup[..w]);
            let weight: u32 = v[..P::W].iter().map(|x| x.count_ones()).sum();
            assert_eq!(weight as usize, w);
            assert!(sup[..w].iter().all(|&s| (s as usize) < P::N));
        }
    }

    #[test]
    fn samplers_produce_exact_weight() {
        weight_check::<Hqc1Params>();
        weight_check::<Hqc5Params>();
    }
}
