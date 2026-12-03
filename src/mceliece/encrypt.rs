//! Niederreiter encryption: FixedWeight (§2.4 / §3.6 of the round-4
//! specification) and Encode, `C = H e`.

use super::gf::Gf;
use super::params::{MAX_T, Params};
use crate::ct::ConstantTimeEq;
use crate::rng::RngCore;
use crate::zeroize::Zeroize;

/// FixedWeight: samples a uniformly random weight-`t` vector `e` of `n`
/// bits (`n/8` bytes, little-endian bit order) with the exact `randombytes`
/// call pattern of the reference implementation.
pub(crate) fn gen_e<P: Params, R: RngCore + ?Sized>(rng: &mut R, e: &mut [u8]) {
    let t = P::T;
    let mut ind = [0 as Gf; MAX_T];
    let mut bytes = [0u8; 4 * MAX_T];
    loop {
        if P::N == P::Q {
            // Every m-bit value is a valid position: t samples.
            let bytes = &mut bytes[..2 * t];
            rng.fill_bytes(bytes);
            for i in 0..t {
                ind[i] = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]) & P::GFMASK;
            }
        } else {
            // 2t samples, keeping the first t that fall below n.
            let bytes = &mut bytes[..4 * t];
            rng.fill_bytes(bytes);
            let mut count = 0;
            for i in 0..2 * t {
                if count >= t {
                    break;
                }
                let v = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]) & P::GFMASK;
                // Which samples are rejected is public (it reveals nothing
                // about the accepted values), as in the reference.
                let below = crate::ct::ConstantTimeLess::ct_lt(&v, &(P::N as u16));
                if below.declassify() {
                    ind[count] = v;
                    count += 1;
                }
            }
            if count < t {
                continue;
            }
        }
        // Reject vectors with repeated positions.
        let mut eq = crate::ct::Choice::from(0u8);
        for i in 1..t {
            for j in 0..i {
                eq |= ind[i].ct_eq(&ind[j]);
            }
        }
        // The rejection itself is public (the vector is resampled).
        if !eq.declassify() {
            break;
        }
    }

    // Spread the positions into the bit vector without indexing by them.
    for (i, byte) in e[..P::N / 8].iter_mut().enumerate() {
        let mut acc = 0u8;
        for &x in &ind[..t] {
            let same = (x >> 3).ct_eq(&(i as u16)).unwrap_u8();
            acc |= (1u8 << (x & 7)) & 0u8.wrapping_sub(same);
        }
        *byte = acc;
    }
    ind.zeroize();
    bytes.zeroize();
}

/// Encode: the syndrome `s = H e = [I | T] e` for the public key `pk`.
pub(crate) fn syndrome<P: Params>(s: &mut [u8], pk: &[u8], e: &[u8]) {
    let rows = P::PK_NROWS;
    let rb = P::PK_ROW_BYTES;
    let tail = rows % 8;

    // e restricted to columns mt .. n, as PK_ROW_BYTES packed bytes padded
    // to a whole number of words.
    let mut et = [0u8; super::params::MAX_N / 8 + 8];
    let base = rows / 8;
    for j in 0..rb {
        let lo = e[base + j];
        let hi = if base + j + 1 < P::N / 8 {
            e[base + j + 1]
        } else {
            0
        };
        et[j] = if tail == 0 {
            lo
        } else {
            (lo >> tail) | (hi << (8 - tail))
        };
    }
    let words = rb.div_ceil(8);
    let mut etw = [0u64; super::params::MAX_N / 64 + 1];
    for (w, chunk) in etw[..words].iter_mut().zip(et.chunks_exact(8)) {
        *w = u64::from_le_bytes(chunk.try_into().unwrap());
    }

    s[..P::SYND_BYTES].fill(0);
    for i in 0..rows {
        let row = &pk[i * rb..(i + 1) * rb];
        let mut acc = 0u64;
        let mut chunks = row.chunks_exact(8);
        for (c, w) in (&mut chunks).zip(etw.iter()) {
            acc ^= u64::from_le_bytes(c.try_into().unwrap()) & *w;
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut buf = [0u8; 8];
            buf[..rem.len()].copy_from_slice(rem);
            acc ^= u64::from_le_bytes(buf) & etw[rb / 8];
        }
        acc ^= acc >> 32;
        acc ^= acc >> 16;
        acc ^= acc >> 8;
        acc ^= acc >> 4;
        acc ^= acc >> 2;
        acc ^= acc >> 1;
        let mut b = (acc & 1) as u8;
        b ^= (e[i / 8] >> (i % 8)) & 1;
        s[i / 8] |= b << (i % 8);
    }
    et.zeroize();
    etw.zeroize();
}
