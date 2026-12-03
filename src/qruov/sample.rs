//! Rejection sampling of field elements and the packed `F_q` encoding.
//!
//! QR-UOV draws `τ` bytes for `len` coefficients: every byte is masked to
//! `qlog` bits, and each of the first `len` that equals `q` (the one
//! out-of-range value) is replaced by the next in-range byte of the
//! auxiliary tail `[len, τ)`, or by 0 when the tail runs out.
//!
//! [`reject_public`] is the straightforward version, for data derived from
//! public seeds (the public map, the message digest). [`reject_secret`]
//! produces the same output without any branch or memory access that
//! depends on the bytes: the tail's in-range values are compacted to the
//! front, then routed to the rejected positions in order, both with
//! `O(τ log τ)` oblivious shifting networks.

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use super::params::Params;

/// Variable-time rejection sampling: `buf[..len]` receives the samples.
pub(super) fn reject_public(p: &Params, buf: &mut [u8], len: usize) {
    let q = p.q as u8;
    for b in buf.iter_mut() {
        *b &= q;
    }
    let (head, tail) = buf.split_at_mut(len);
    let mut aux = tail.iter().copied().filter(|&b| b != q);
    for b in head.iter_mut() {
        if *b == q {
            *b = aux.next().unwrap_or(0);
        }
    }
}

/// `0xFF` if `x != 0`, else `0`, kept opaque to the optimizer.
#[inline(always)]
fn nz_mask(x: u32) -> u32 {
    black_box(0u32.wrapping_sub((x | x.wrapping_neg()) >> 31))
}

/// One oblivious routing network over `val`/`dist`/`occ`: every occupied
/// slot moves by its `dist` (left when `left`, right otherwise), one bit of
/// the distance per round. Left moves take the bits from the least
/// significant up (the order-preserving compaction), right moves from the
/// most significant down (its exact inverse), so no two items ever collide.
fn route(val: &mut [u8], dist: &mut [u32], occ: &mut [u32], left: bool) {
    let n = val.len();
    let mut rounds = 0;
    while (1usize << rounds) < n {
        rounds += 1;
    }
    for r in 0..rounds {
        let bit = if left { r } else { rounds - 1 - r };
        let step = 1usize << bit;
        let mut one = |from: usize, to: usize| {
            let m = occ[from] & nz_mask((dist[from] >> bit) & 1);
            let mb = m as u8;
            val[to] = (val[from] & mb) | (val[to] & !mb);
            dist[to] = (dist[from] & m) | (dist[to] & !m);
            occ[to] |= m;
            occ[from] &= !m;
        };
        if left {
            for from in step..n {
                one(from, from - step);
            }
        } else {
            for from in (0..n - step).rev() {
                one(from, from + step);
            }
        }
    }
}

/// Constant-time rejection sampling, output identical to [`reject_public`].
pub(super) fn reject_secret(p: &Params, buf: &mut [u8], len: usize) {
    let q = p.q as u8;
    for b in buf.iter_mut() {
        *b &= q;
    }
    let (head, tail) = buf.split_at_mut(len);
    // 1. Compact the tail's in-range values to its front (zeros after).
    let a = tail.len();
    let mut cval = tail.to_vec();
    let mut cdist = vec![0u32; a];
    let mut cocc = vec![0u32; a];
    let mut bad = 0u32;
    for i in 0..a {
        let ok = nz_mask((cval[i] ^ q) as u32);
        cocc[i] = ok;
        cdist[i] = bad;
        bad += 1 & !ok;
    }
    route(&mut cval, &mut cdist, &mut cocc, true);
    for (v, &o) in cval.iter_mut().zip(&cocc) {
        *v &= o as u8;
    }
    // 2. The k-th rejected head position p_k must receive cval[k]. Compact
    // the distances p_k - k (count of accepted positions before p_k) to slot
    // k, attach cval[k], and route it back out to p_k.
    let mut val = vec![0u8; len];
    let mut dist = vec![0u32; len];
    let mut occ = vec![0u32; len];
    let mut good = 0u32;
    for i in 0..len {
        let rej = !nz_mask((head[i] ^ q) as u32);
        occ[i] = rej;
        dist[i] = good;
        good += 1 & !rej;
    }
    let rejected: Vec<u32> = occ.clone();
    route(&mut val, &mut dist, &mut occ, true);
    let n = len.min(a);
    val[..n].copy_from_slice(&cval[..n]);
    route(&mut val, &mut dist, &mut occ, false);
    for i in 0..len {
        let m = rejected[i] as u8;
        head[i] = (val[i] & m) | (head[i] & !m);
    }
    crate::zeroize::Zeroize::zeroize(&mut cval[..]);
    crate::zeroize::Zeroize::zeroize(&mut val[..]);
}

/// Packs `src` (each `< 2^qlog`) little-endian bit-first into `dst`.
pub(super) fn store(p: &Params, src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(dst.len(), p.packed_len(src.len()));
    let mut acc = 0u32;
    let mut bits = 0;
    let mut out = 0;
    for &s in src {
        acc |= (s as u32) << bits;
        bits += p.qlog;
        while bits >= 8 {
            dst[out] = acc as u8;
            out += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        dst[out] = acc as u8;
    }
}

/// Unpacks `dst.len()` coefficients from `src`; `false` if the encoding is
/// not canonical (nonzero padding bits, or a coefficient equal to `q`).
/// Only used on public data (keys, signatures).
pub(super) fn load_checked(p: &Params, src: &[u8], dst: &mut [u8]) -> bool {
    debug_assert_eq!(src.len(), p.packed_len(dst.len()));
    let mask = p.q;
    let mut acc = 0u32;
    let mut bits = 0;
    let mut inp = 0;
    let mut ok = true;
    for d in dst.iter_mut() {
        while bits < p.qlog {
            acc |= (src[inp] as u32) << bits;
            inp += 1;
            bits += 8;
        }
        *d = (acc & mask) as u8;
        ok &= *d as u32 != p.q;
        acc >>= p.qlog;
        bits -= p.qlog;
    }
    ok && acc == 0
}

#[cfg(test)]
mod tests {
    use super::super::params::SETS;
    use super::*;

    #[test]
    fn secret_sampler_matches_public() {
        let mut s = 0x9E37_79B9u32;
        for p in &SETS[..5] {
            for (len, tau) in [(0, 0), (1, 1), (5, 9), (40, 41), (300, 333), (2808, 2916)] {
                for density in [0u32, 1, 3, 8, 64] {
                    let mut buf: Vec<u8> = (0..tau)
                        .map(|_| {
                            s ^= s << 13;
                            s ^= s >> 17;
                            s ^= s << 5;
                            // Force out-of-range bytes at the chosen rate.
                            if density > 0 && s.is_multiple_of(density) {
                                0x80 | p.q as u8
                            } else {
                                (s >> 8) as u8
                            }
                        })
                        .collect();
                    let mut want = buf.clone();
                    reject_public(p, &mut want, len);
                    reject_secret(p, &mut buf, len);
                    assert_eq!(&buf[..len], &want[..len], "q={} len={len}", p.q);
                }
            }
        }
    }

    #[test]
    fn pack_roundtrip_and_canonical() {
        for p in &SETS[..5] {
            let n = 37;
            let src: Vec<u8> = (0..n).map(|i| (i * 5 % p.q as usize) as u8).collect();
            let mut packed = vec![0u8; p.packed_len(n)];
            store(p, &src, &mut packed);
            let mut back = vec![0u8; n];
            assert!(load_checked(p, &packed, &mut back));
            assert_eq!(back, src);
            // A coefficient equal to q is refused.
            let mut bad = src.clone();
            bad[3] = p.q as u8;
            store(p, &bad, &mut packed);
            assert!(!load_checked(p, &packed, &mut back));
            // So are nonzero padding bits (37·qlog is never a multiple of 8).
            store(p, &src, &mut packed);
            *packed.last_mut().unwrap() |= 0x80;
            assert!(!load_checked(p, &packed, &mut back));
        }
    }
}
