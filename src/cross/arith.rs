//! Arithmetic over F_p and F_z, the restricted-group exponential, and the
//! little-endian bit packing of specification §5.4.
//!
//! Every value is kept in canonical form (`[0, p)` / `[0, z)`), which is
//! exactly what the reference implementation normalises to before anything
//! is packed or hashed; its redundant "double zero" encodings never reach the
//! wire, so the two compute the same bytes.
//!
//! All reductions are branch-free Barrett reductions by a compile-time
//! modulus, so they are constant time on secret operands.

use super::params::Problem;

/// One of the two CROSS problem families, fixing `p`, `z` and the restricted
/// group generator `g` (of multiplicative order `z` in F_p^*).
pub(crate) trait Variant {
    const PROBLEM: Problem;
    const P: u32;
    const Z: u32;
    /// `g^(2^i) mod p` for `i` in `0..bits(z - 1)`.
    const G_POW: &'static [u32];
}

/// R-SDP: `p = 127`, `z = 7`, `g = 2`.
pub(crate) struct Rsdp;
/// R-SDP(G): `p = 509`, `z = 127`, `g = 16`.
pub(crate) struct RsdpG;

impl Variant for Rsdp {
    const PROBLEM: Problem = Problem::Rsdp;
    const P: u32 = 127;
    const Z: u32 = 7;
    const G_POW: &'static [u32] = &[2, 4, 16];
}

impl Variant for RsdpG {
    const PROBLEM: Problem = Problem::RsdpG;
    const P: u32 = 509;
    const Z: u32 = 127;
    const G_POW: &'static [u32] = &[16, 256, 384, 355, 302, 93, 505];
}

/// `x mod Q` for any `x < 2^32`, branch-free.
#[inline(always)]
pub(crate) const fn red<const Q: u32>(x: u32) -> u32 {
    // Barrett with m = floor(2^32 / Q): the quotient estimate is short by at
    // most one, so `r < 2Q` and one masked subtraction finishes the job.
    let m = (1u64 << 32) / Q as u64;
    let q = ((x as u64 * m) >> 32) as u32;
    let r = x - q * Q;
    let t = r.wrapping_sub(Q);
    // t's top bit is set iff r < Q.
    let keep_r = 0u32.wrapping_sub(t >> 31);
    (r & keep_r) | (t & !keep_r)
}

/// `x mod p`.
#[inline(always)]
pub(crate) fn red_p<V: Variant>(x: u32) -> u32 {
    if V::P == 127 {
        red::<127>(x)
    } else {
        red::<509>(x)
    }
}

/// `x mod z`.
#[inline(always)]
pub(crate) fn red_z<V: Variant>(x: u32) -> u32 {
    if V::Z == 7 {
        red::<7>(x)
    } else {
        red::<127>(x)
    }
}

/// `g^e mod p` for an exponent `e < 2^bits(z-1)`, by a constant-time
/// square-and-multiply over precomputed squares (the reference's
/// `RESTR_TO_VAL`).
#[inline(always)]
pub(crate) fn restr_to_val<V: Variant>(e: u8) -> u32 {
    let mut acc = 1u32;
    for (i, &g) in V::G_POW.iter().enumerate() {
        let bit = ((e >> i) & 1) as u32;
        let mask = 0u32.wrapping_sub(bit);
        acc = red_p::<V>(acc * ((g & mask) | (1 & !mask)));
    }
    acc
}

/// `res = a - b mod z` elementwise (`fz_vec_sub`).
pub(crate) fn fz_sub<V: Variant>(res: &mut [u8], a: &[u8], b: &[u8]) {
    for ((r, &x), &y) in res.iter_mut().zip(a).zip(b) {
        *r = red_z::<V>(x as u32 + V::Z - y as u32) as u8;
    }
}

/// `res = e_G · [W | I_m]`, the R-SDP(G) expansion of an `m`-element
/// information word into an `n`-element vector of the subgroup `G`
/// (`fz_inf_w_by_fz_matrix`). `w_mat` is `m × (n - m)`, row-major.
pub(crate) fn fz_inf_w_by_matrix<V: Variant>(res: &mut [u8], e_g: &[u8], w_mat: &[u8], n: usize) {
    let m = e_g.len();
    let nm = n - m;
    let mut acc = [0u32; super::params::MAX_N];
    for (i, &e) in e_g.iter().enumerate() {
        let row = &w_mat[i * nm..(i + 1) * nm];
        for (a, &wij) in acc[..nm].iter_mut().zip(row) {
            *a += e as u32 * wij as u32;
        }
    }
    for (r, &a) in res[..nm].iter_mut().zip(acc[..nm].iter()) {
        *r = red_z::<V>(a) as u8;
    }
    res[nm..n].copy_from_slice(e_g);
    crate::zeroize::Zeroize::zeroize(&mut acc);
}

/// `res = x · [V^T | I_{n-k}]^T`, i.e. the syndrome `x · H^T` for the
/// systematic parity-check matrix `H = [V | I]`, with `v_tr` the `k × (n-k)`
/// row-major transpose (`fp_vec_by_fp_matrix`). `x` holds `n` F_p elements.
pub(crate) fn fp_vec_by_matrix<V: Variant>(
    res: &mut [u32],
    x: &[u32],
    v_tr: &[u16],
    n: usize,
    k: usize,
) {
    let nk = n - k;
    let mut acc = [0u32; super::params::MAX_NK];
    acc[..nk].copy_from_slice(&x[k..n]);
    for (i, &xi) in x[..k].iter().enumerate() {
        let row = &v_tr[i * nk..(i + 1) * nk];
        for (a, &vij) in acc[..nk].iter_mut().zip(row) {
            // k·p² + p < 2^25 for every set: no intermediate reduction needed.
            *a += xi * vij as u32;
        }
    }
    for (r, &a) in res[..nk].iter_mut().zip(acc[..nk].iter()) {
        *r = red_p::<V>(a);
    }
    crate::zeroize::Zeroize::zeroize(&mut acc);
}

/// Little-endian bit packing of `vals` (each `< 2^bits`) into exactly
/// `ceil(len · bits / 8)` bytes of `out`, zero-padded.
pub(crate) fn pack<T: Copy + Into<u32>>(out: &mut [u8], vals: &[T], bits: usize) {
    let mut acc: u64 = 0;
    let mut nb = 0usize;
    let mut o = 0usize;
    for &v in vals {
        acc |= (v.into() as u64) << nb;
        nb += bits;
        while nb >= 8 {
            out[o] = acc as u8;
            acc >>= 8;
            nb -= 8;
            o += 1;
        }
    }
    if nb > 0 {
        out[o] = acc as u8;
        o += 1;
    }
    debug_assert_eq!(o, out.len());
}

/// Inverse of [`pack`]: reads `out.len()` values of `bits` bits from `inp`
/// (exactly `ceil(len · bits / 8)` bytes). Returns `false` if any value is
/// `>= bound` or the padding bits of the last byte are not zero (§5.4).
///
/// Only ever applied to public data (keys and signatures).
pub(crate) fn unpack<T: Copy + TryFrom<u32>>(
    out: &mut [T],
    inp: &[u8],
    bits: usize,
    bound: u32,
) -> bool {
    let total = out.len() * bits;
    if inp.len() != total.div_ceil(8) {
        return false;
    }
    let mask = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut nb = 0usize;
    let mut i = 0usize;
    let mut ok = true;
    for o in out.iter_mut() {
        while nb < bits {
            acc |= (inp[i] as u64) << nb;
            i += 1;
            nb += 8;
        }
        let v = (acc & mask) as u32;
        acc >>= bits;
        nb -= bits;
        ok &= v < bound;
        *o = match T::try_from(v) {
            Ok(x) => x,
            Err(_) => return false,
        };
    }
    // Whatever is left in the accumulator is the padding of the last byte.
    ok && acc == 0 && i == inp.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barrett_is_exact() {
        // Exhaustive over the operand range the code ever produces, plus
        // a sweep of large values.
        for x in 0u32..(1 << 22) {
            assert_eq!(red::<127>(x), x % 127);
            assert_eq!(red::<509>(x), x % 509);
            assert_eq!(red::<7>(x), x % 7);
        }
        let mut x = 0xffff_ffffu32;
        for _ in 0..100_000 {
            assert_eq!(red::<127>(x), x % 127);
            assert_eq!(red::<509>(x), x % 509);
            assert_eq!(red::<7>(x), x % 7);
            x = x.wrapping_mul(2_654_435_761).wrapping_add(12345);
        }
    }

    #[test]
    fn restricted_group() {
        let mut g = 1u32;
        for e in 0..7u8 {
            assert_eq!(restr_to_val::<Rsdp>(e), g);
            g = g * 2 % 127;
        }
        assert_eq!(g, 1, "2 has order 7 mod 127");
        let mut g = 1u32;
        for e in 0..127u8 {
            assert_eq!(restr_to_val::<RsdpG>(e), g);
            g = g * 16 % 509;
        }
        assert_eq!(g, 1, "16 has order 127 mod 509");
    }

    #[test]
    fn pack_roundtrip_and_padding() {
        for &(bits, count) in &[
            (3usize, 127usize),
            (7, 51),
            (7, 25),
            (9, 19),
            (9, 106),
            (3, 8),
        ] {
            let bound = 1u32 << bits;
            let vals: alloc::vec::Vec<u16> = (0..count as u32)
                .map(|i| ((i * 37 + 5) % bound) as u16)
                .collect();
            let mut buf = alloc::vec![0u8; (count * bits).div_ceil(8)];
            pack(&mut buf, &vals, bits);
            let mut back = alloc::vec![0u16; count];
            assert!(unpack(&mut back, &buf, bits, bound));
            assert_eq!(back, vals);
            if (count * bits) % 8 != 0 {
                *buf.last_mut().unwrap() |= 0x80;
                assert!(
                    !unpack(&mut back, &buf, bits, bound),
                    "padding must be checked"
                );
            }
        }
    }
}
