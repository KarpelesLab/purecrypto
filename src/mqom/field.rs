//! Field arithmetic (spec §2.3): the base fields GF(2) and GF(16), and the
//! extension fields K = GF(256) = GF(2)[X]/(X⁸+X⁴+X³+X+1) and
//! K = GF(2^16) = GF(256)[Y]/(Y² + Y + X⁵).
//!
//! An extension-field element is held as a `u16` "repr": for GF(256) the
//! byte, for GF(2^16) `a0 + 256·a1` for `a0 + a1·Y` (which is also its
//! little-endian serialization). GF(16) = GF(2)[X]/(X⁴+X+1) embeds in
//! GF(256) through the specification's fixed subfield embedding, which is
//! GF(2)-linear and therefore computed as a masked sum of four constants.
//!
//! The quadratic-form evaluation that dominates signing and verification
//! runs on a *bitsliced* representation: lane `l` of a `[u64; KB]` holds one
//! field element, bit-plane `p` holding bit `p` of every lane. This
//! evaluates all τ executions (plus the witness itself) at once, and
//! multiplication by a public coefficient becomes XORs of precomputed
//! multiples of the secret operand selected by the coefficient's nibbles,
//! so the secret operand never selects a branch or an address.

/// Images of the GF(16) basis `1, X, X², X³` in GF(256).
const LIFT16: [u8; 4] = [1, 224, 93, 176];

/// All-ones if bit `i` of `v` is set (constant time).
#[inline(always)]
fn bitmask8(v: u8, i: u32) -> u8 {
    ((v >> i) & 1).wrapping_neg()
}

#[inline(always)]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ ((x >> 7).wrapping_neg() & 0x1b)
}

/// GF(256) product (constant time).
#[inline]
pub(crate) fn gf256_mul(mut a: u8, b: u8) -> u8 {
    let mut r = 0u8;
    for i in 0..8 {
        r ^= a & bitmask8(b, i);
        a = xtime(a);
    }
    r
}

/// `X⁵ · a` in GF(256).
#[inline]
fn mul_x5(a: u8) -> u8 {
    xtime(xtime(xtime(xtime(xtime(a)))))
}

/// Product in K (`kbits` ∈ {8, 16}), constant time.
#[inline]
pub(crate) fn kmul(kbits: usize, a: u16, b: u16) -> u16 {
    if kbits == 8 {
        gf256_mul(a as u8, b as u8) as u16
    } else {
        let (a0, a1) = (a as u8, (a >> 8) as u8);
        let (b0, b1) = (b as u8, (b >> 8) as u8);
        let lead = gf256_mul(a1, b1);
        let cnst = gf256_mul(a0, b0);
        let r0 = cnst ^ mul_x5(lead);
        let r1 = cnst ^ gf256_mul(a0 ^ a1, b0 ^ b1);
        (r0 as u16) | ((r1 as u16) << 8)
    }
}

/// The embedding of a base-field element (`base_bits` ∈ {1, 4}) in K.
#[inline]
pub(crate) fn lift(base_bits: usize, v: u8) -> u16 {
    if base_bits == 1 {
        (v & 1) as u16
    } else {
        let mut r = 0u8;
        for (i, c) in LIFT16.iter().enumerate() {
            r ^= c & bitmask8(v, i as u32);
        }
        r as u16
    }
}

/// Base-field element `j` of a packed vector (bits / nibbles, LSB first).
#[inline]
pub(crate) fn get_base(base_bits: usize, bytes: &[u8], j: usize) -> u8 {
    if base_bits == 1 {
        (bytes[j / 8] >> (j % 8)) & 1
    } else {
        (bytes[j / 2] >> (4 * (j % 2))) & 0xf
    }
}

/// Extension-field element `j` of a packed vector.
#[inline]
pub(crate) fn get_ext(kbits: usize, bytes: &[u8], j: usize) -> u16 {
    if kbits == 8 {
        bytes[j] as u16
    } else {
        u16::from_le_bytes([bytes[2 * j], bytes[2 * j + 1]])
    }
}

/// Stores extension-field element `j` of a packed vector.
#[inline]
pub(crate) fn set_ext(kbits: usize, bytes: &mut [u8], j: usize, v: u16) {
    if kbits == 8 {
        bytes[j] = v as u8;
    } else {
        bytes[2 * j..2 * j + 2].copy_from_slice(&v.to_le_bytes());
    }
}

/// `e_b · v` for the repr basis element `e_b = K(1 << b)`.
#[inline]
pub(crate) fn mul_basis(kbits: usize, b: usize, v: u16) -> u16 {
    kmul(kbits, 1u16 << b, v)
}

// ---------------------------------------------------------------------------
// Bitsliced K
// ---------------------------------------------------------------------------

/// A bitsliced vector of up to 64 K-elements (`KB` = 8 or 16 planes).
pub(crate) type Bs<const KB: usize> = [u64; KB];

/// `X · v` on each GF(256) half.
#[inline(always)]
fn bs_mul_x<const KB: usize>(v: &Bs<KB>) -> Bs<KB> {
    let mut r = [0u64; KB];
    for h in 0..KB / 8 {
        let o = 8 * h;
        let top = v[o + 7];
        r[o] = top;
        for i in 1..8 {
            r[o + i] = v[o + i - 1];
        }
        r[o + 1] ^= top;
        r[o + 3] ^= top;
        r[o + 4] ^= top;
    }
    r
}

/// `Y · v` in GF(2^16): `(a0, a1) ↦ (X⁵·a1, a0 + a1)`.
#[inline(always)]
fn bs_mul_y<const KB: usize>(v: &Bs<KB>) -> Bs<KB> {
    let mut hi = [0u64; KB];
    hi[..8].copy_from_slice(&v[8..16]);
    for _ in 0..5 {
        hi = bs_mul_x(&hi);
    }
    let mut r = [0u64; KB];
    r[..8].copy_from_slice(&hi[..8]);
    for i in 0..8 {
        r[8 + i] = v[i] ^ v[8 + i];
    }
    r
}

/// The multiples `e_b · v` of `v` by the `KB` repr basis elements.
pub(crate) fn bs_basis<const KB: usize>(v: &Bs<KB>, out: &mut [Bs<KB>]) {
    out[0] = *v;
    for b in 1..8 {
        out[b] = bs_mul_x(&out[b - 1]);
    }
    if KB == 16 {
        out[8] = bs_mul_y(v);
        for b in 9..16 {
            out[b] = bs_mul_x(&out[b - 1]);
        }
    }
}

/// Entries of a [`bs_window_table`]: 16 per 4-bit window of the coefficient.
pub(crate) const fn window_table_len(kb: usize) -> usize {
    4 * kb
}

/// The 4-bit-window multiples of `v`: entry `16·w + c` is
/// `(c · 2^(4w)) · v`, i.e. the sum of `e_{4w+i} · v` over the set bits `i`
/// of `c`. `out` holds [`window_table_len`] entries.
pub(crate) fn bs_window_table<const KB: usize>(v: &Bs<KB>, out: &mut [Bs<KB>]) {
    let mut basis = [[0u64; KB]; KB];
    bs_basis(v, &mut basis);
    for w in 0..KB / 4 {
        let t = &mut out[16 * w..16 * w + 16];
        t[0] = [0u64; KB];
        for c in 1..16usize {
            let low = c.trailing_zeros() as usize;
            let mut e = t[c & (c - 1)];
            for p in 0..KB {
                e[p] ^= basis[4 * w + low][p];
            }
            t[c] = e;
        }
    }
    crate::zeroize::Zeroize::zeroize(&mut basis);
}

/// `acc += a · v` for a **public** coefficient `a`, given
/// `tab = bs_window_table(v)`: the nibbles of `a` index the table, which
/// is safe because `a` is public (the secret `v` is only XORed).
#[inline(always)]
pub(crate) fn bs_mul_pub_acc<const KB: usize>(acc: &mut Bs<KB>, a: u16, tab: &[Bs<KB>]) {
    for w in 0..KB / 4 {
        let e = &tab[16 * w + ((a >> (4 * w)) & 15) as usize];
        for p in 0..KB {
            acc[p] ^= e[p];
        }
    }
}

/// Bitsliced GF(256) product of planes `a[o..o+8]`, `b[o..o+8]`.
#[inline(always)]
fn bs256_mul(a: &[u64], b: &[u64]) -> [u64; 8] {
    let mut p = [0u64; 15];
    for i in 0..8 {
        for j in 0..8 {
            p[i + j] ^= a[i] & b[j];
        }
    }
    for t in (8..15).rev() {
        let c = p[t];
        p[t - 8] ^= c;
        p[t - 7] ^= c;
        p[t - 5] ^= c;
        p[t - 4] ^= c;
    }
    let mut r = [0u64; 8];
    r.copy_from_slice(&p[..8]);
    r
}

/// Lane-wise product in K.
#[inline]
pub(crate) fn bs_mul<const KB: usize>(a: &Bs<KB>, b: &Bs<KB>) -> Bs<KB> {
    let mut r = [0u64; KB];
    if KB == 8 {
        r[..8].copy_from_slice(&bs256_mul(&a[..8], &b[..8]));
    } else {
        let cnst = bs256_mul(&a[..8], &b[..8]);
        let mut lead = [0u64; KB];
        lead[..8].copy_from_slice(&bs256_mul(&a[8..16], &b[8..16]));
        let mut sa = [0u64; 8];
        let mut sb = [0u64; 8];
        for i in 0..8 {
            sa[i] = a[i] ^ a[8 + i];
            sb[i] = b[i] ^ b[8 + i];
        }
        let mid = bs256_mul(&sa, &sb);
        for _ in 0..5 {
            lead = bs_mul_x(&lead);
        }
        for i in 0..8 {
            r[i] = cnst[i] ^ lead[i];
            r[8 + i] = cnst[i] ^ mid[i];
        }
    }
    r
}

/// Every lane set to `s` (constant time).
#[inline]
pub(crate) fn bs_bcast<const KB: usize>(s: u16) -> Bs<KB> {
    let mut r = [0u64; KB];
    for (p, plane) in r.iter_mut().enumerate() {
        *plane = (((s >> p) & 1) as u64).wrapping_neg();
    }
    r
}

/// Lane `l` of `v`.
#[inline]
pub(crate) fn bs_get<const KB: usize>(v: &Bs<KB>, l: usize) -> u16 {
    let mut s = 0u16;
    for (p, plane) in v.iter().enumerate() {
        s |= (((plane >> l) & 1) as u16) << p;
    }
    s
}

/// Sets lane `l` of `v` (assumed zero) to `s`.
#[inline]
pub(crate) fn bs_set<const KB: usize>(v: &mut Bs<KB>, l: usize, s: u16) {
    for (p, plane) in v.iter_mut().enumerate() {
        *plane |= (((s >> p) & 1) as u64) << l;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Peasant multiplication modulo an arbitrary polynomial (the
    /// specification's `_gf_mul`).
    fn ref_mul(a: u32, b: u32, deg: u32, modulus: u32) -> u32 {
        let mut r = 0u32;
        for i in 0..deg {
            if (b >> i) & 1 == 1 {
                r ^= a << i;
            }
        }
        for i in (deg..2 * deg - 1).rev() {
            if (r >> i) & 1 == 1 {
                r ^= modulus << (i - deg);
            }
        }
        r
    }

    #[test]
    fn gf256_matches_reference() {
        for a in 0..256u32 {
            for b in 0..256u32 {
                assert_eq!(gf256_mul(a as u8, b as u8) as u32, ref_mul(a, b, 8, 0x11b));
            }
        }
    }

    /// The embedding is a ring homomorphism GF(16) → GF(256).
    #[test]
    fn lift_is_homomorphism() {
        for a in 0..16u8 {
            for b in 0..16u8 {
                let ab = ref_mul(a as u32, b as u32, 4, 0x13) as u8;
                assert_eq!(
                    lift(4, ab),
                    gf256_mul(lift(4, a) as u8, lift(4, b) as u8) as u16
                );
                assert_eq!(lift(4, a ^ b), lift(4, a) ^ lift(4, b));
            }
        }
    }

    #[test]
    fn bitsliced_matches_scalar() {
        let mut s = 0x1234_5678_9abc_def1u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for kb in [8usize, 16] {
            let mask = if kb == 8 { 0xff } else { 0xffff };
            let a: Vec<u16> = (0..64).map(|_| next() as u16 & mask).collect();
            let b: Vec<u16> = (0..64).map(|_| next() as u16 & mask).collect();
            let c = next() as u16 & mask;
            if kb == 8 {
                check::<8>(&a, &b, c);
            } else {
                check::<16>(&a, &b, c);
            }
        }

        fn check<const KB: usize>(a: &[u16], b: &[u16], c: u16) {
            let mut ba = [0u64; KB];
            let mut bb = [0u64; KB];
            for l in 0..64 {
                bs_set(&mut ba, l, a[l]);
                bs_set(&mut bb, l, b[l]);
            }
            let prod = bs_mul(&ba, &bb);
            let mut d = [[0u64; KB]; 64];
            bs_window_table(&ba, &mut d[..window_table_len(KB)]);
            let mut pc = [0u64; KB];
            bs_mul_pub_acc(&mut pc, c, &d);
            let bc = bs_mul(&bs_bcast::<KB>(c), &ba);
            for l in 0..64 {
                assert_eq!(bs_get(&prod, l), kmul(KB, a[l], b[l]));
                assert_eq!(bs_get(&pc, l), kmul(KB, c, a[l]));
                assert_eq!(bs_get(&bc, l), kmul(KB, c, a[l]));
            }
        }
    }
}
