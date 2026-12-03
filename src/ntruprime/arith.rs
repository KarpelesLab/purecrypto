//! Scalar arithmetic, constant-time sorting and the byte encodings shared by
//! both NTRU Prime families: a line-by-line port of the reference
//! `uint32.c` / `int32.c` / `crypto_sort_uint32.c` / `Encode.c` / `Decode.c`
//! and the `Small_encode` / `Small_decode` routines of `kem.c`.

/// Largest `p` of any parameter set (sntrup1277 / ntrulpr1277).
pub(crate) const MAX_P: usize = 1277;

// ---------------------------------------------------------------- division

/// Constant-time `(x / m, x % m)` for `0 < m < 16384`, valid for every `x`
/// (the reference `uint32_divmod_uint14`). Its running time does not depend
/// on `x`; `m` is always a public parameter.
#[inline(always)]
pub(crate) fn u32_divmod_u14(x: u32, m: u16) -> (u32, u16) {
    let m32 = m as u32;
    let v = 0x8000_0000u32 / m32;
    let mut x = x;
    let mut q = 0u32;

    let qpart = ((x as u64 * v as u64) >> 31) as u32;
    x = x.wrapping_sub(qpart.wrapping_mul(m32));
    q = q.wrapping_add(qpart);

    let qpart = ((x as u64 * v as u64) >> 31) as u32;
    x = x.wrapping_sub(qpart.wrapping_mul(m32));
    q = q.wrapping_add(qpart);

    x = x.wrapping_sub(m32);
    q = q.wrapping_add(1);
    let mask = (x >> 31).wrapping_neg();
    x = x.wrapping_add(mask & m32);
    q = q.wrapping_add(mask);
    (q, x as u16)
}

/// Constant-time `x mod m` (the reference `uint32_mod_uint14`).
#[inline(always)]
pub(crate) fn u32_mod_u14(x: u32, m: u16) -> u16 {
    u32_divmod_u14(x, m).1
}

/// Constant-time `x mod m` in `0..m` for a signed `x` (the reference
/// `int32_mod_uint14`).
#[cfg(test)]
pub(crate) fn i32_mod_u14(x: i32, m: u16) -> u16 {
    let (_, ur) = u32_divmod_u14(0x8000_0000u32.wrapping_add(x as u32), m);
    let (_, ur2) = u32_divmod_u14(0x8000_0000, m);
    let mut ur = ur.wrapping_sub(ur2);
    let mask = ((ur >> 15) as u32).wrapping_neg();
    ur = ur.wrapping_add((mask & m as u32) as u16);
    ur
}

// ------------------------------------------------------------- reductions

/// `F3_freeze`: the representative of `x mod 3` in `{-1, 0, 1}`.
///
/// Exact (equal to the reference `int32_mod_uint14(x+1,3)-1`) for
/// `|x| < 2^15`, which covers every call site. One multiplication, no
/// division, no branch.
#[inline(always)]
pub(crate) fn f3_freeze(x: i32) -> i8 {
    debug_assert!(x.abs() < 1 << 15);
    // t = x + 1 shifted into [0, 2^17) by a multiple of 3.
    let t = (x + 1 + 3 * (1 << 14)) as u32;
    // floor(t / 3) for t < 2^17: 43691 = ceil(2^17 / 3).
    let q = (t * 43691) >> 17;
    (t - 3 * q) as i8 - 1
}

/// `Fq_freeze`: the representative of `x mod Q` in `-(Q-1)/2 ..= (Q-1)/2`.
///
/// Exact (equal to the reference `int32_mod_uint14(x+q12,q)-q12`) for
/// `|x| < 2^25`, which covers every call site (the largest is the
/// `f0*g - g0*f` step of the reciprocal, below `2*3939^2 < 2^25`). Barrett
/// reduction with a 39-bit shift: for `t < 2^26` and `Q < 2^13`,
/// `floor(t * ceil(2^39/Q) / 2^39) = floor(t / Q)`.
#[inline(always)]
pub(crate) fn fq_freeze<const Q: i32>(x: i32) -> i16 {
    debug_assert!(x.abs() < 1 << 25);
    let q12 = (Q - 1) / 2;
    let off = Q * ((1 << 25) / Q + 1);
    let t = (x + q12 + off) as u64;
    let m = (1u64 << 39).div_ceil(Q as u64);
    let quo = (t * m) >> 39;
    (t - quo * Q as u64) as i16 - q12 as i16
}

/// `-1` if `x != 0`, else `0` (`int16_nonzero_mask`).
#[inline(always)]
pub(crate) fn nonzero_mask(x: i16) -> i32 {
    let v = (x as u16 as u32).wrapping_neg();
    -((v >> 31) as i32)
}

/// `-1` if `x < 0`, else `0` (`int16_negative_mask`).
#[inline(always)]
pub(crate) fn negative_mask(x: i16) -> i32 {
    -(((x as u16) >> 15) as i32)
}

// ---------------------------------------------------------------- sorting

/// `crypto_sort_uint32` (reference portable version): a data-oblivious
/// sorting network, so the permutation it applies leaks nothing about the
/// (secret) inputs.
pub(crate) fn sort_u32(x: &mut [u32]) {
    #[inline(always)]
    fn minmax(x: &mut [u32], a: usize, b: usize) {
        let xi = x[a];
        let yi = x[b];
        let xy = xi ^ yi;
        let mut c = yi.wrapping_sub(xi);
        c ^= xy & (c ^ yi ^ 0x8000_0000);
        c >>= 31;
        c = c.wrapping_neg();
        c &= xy;
        x[a] = xi ^ c;
        x[b] = yi ^ c;
    }

    let n = x.len();
    if n < 2 {
        return;
    }
    let mut top = 1;
    while top < n - top {
        top += top;
    }
    let mut p = top;
    while p > 0 {
        for i in 0..n - p {
            if i & p == 0 {
                minmax(x, i, i + p);
            }
        }
        let mut q = top;
        while q > p {
            for i in 0..n - q {
                if i & p == 0 {
                    minmax(x, i + p, i + q);
                }
            }
            q >>= 1;
        }
        p >>= 1;
    }
}

// --------------------------------------------------- Encode / Decode (§2.4)

/// Number of bytes `Encode` emits for `len` values that all have modulus
/// `m` (the spec's `Rq_bytes` / `Rounded_bytes`), computed by running the
/// encoder's modulus recursion.
pub(crate) const fn encoded_len(len: usize, m: u32) -> usize {
    // Moduli of the current level: all equal to `m0` except possibly the
    // last one, `mlast` (odd lengths carry the last value up unchanged).
    let mut len = len;
    let mut m0 = m;
    let mut mlast = m;
    let mut out = 0;
    while len > 1 {
        let pairs = len / 2;
        // Every full pair but possibly the last has moduli (m0, m0).
        let mut mm = m0 * m0;
        let mut n = 0;
        while mm >= 16384 {
            n += 1;
            mm = (mm + 255) >> 8;
        }
        let new_m0 = mm;
        let new_mlast = if len % 2 == 1 {
            out += n * pairs;
            mlast
        } else {
            // The last pair is (m0, mlast).
            out += n * (pairs - 1);
            let mut ml = m0 * mlast;
            while ml >= 16384 {
                out += 1;
                ml = (ml + 255) >> 8;
            }
            ml
        };
        m0 = new_m0;
        mlast = new_mlast;
        len = len.div_ceil(2);
    }
    let mut mm = mlast;
    while mm > 1 {
        out += 1;
        mm = (mm + 255) >> 8;
    }
    out
}

/// `Encode(out, R, M, len)` with `R[i] < M[i] < 16384`, all moduli equal to
/// `m`. `r` is clobbered (the reference's recursion, run in place).
pub(crate) fn encode(out: &mut [u8], r: &mut [u32], m: u32) {
    let mut ms = [0u32; MAX_P];
    let mut len = r.len();
    let ms = &mut ms[..len];
    ms.fill(m);
    let mut pos = 0;
    while len > 1 {
        let mut i = 0;
        while i + 1 < len {
            let m0 = ms[i];
            let mut rr = r[i] + r[i + 1] * m0;
            let mut mm = ms[i + 1] * m0;
            while mm >= 16384 {
                out[pos] = rr as u8;
                pos += 1;
                rr >>= 8;
                mm = (mm + 255) >> 8;
            }
            r[i / 2] = rr;
            ms[i / 2] = mm;
            i += 2;
        }
        if i < len {
            r[i / 2] = r[i];
            ms[i / 2] = ms[i];
        }
        len = len.div_ceil(2);
    }
    let mut rr = r[0];
    let mut mm = ms[0];
    while mm > 1 {
        out[pos] = rr as u8;
        pos += 1;
        rr >>= 8;
        mm = (mm + 255) >> 8;
    }
    debug_assert_eq!(pos, out.len());
}

/// `Decode(out, S, M, len)` with all moduli equal to `m`: the inverse of
/// [`encode`]. Every output is reduced below `m`, whatever the input bytes
/// (so any byte string decodes to a well-formed vector).
pub(crate) fn decode(out: &mut [u32], s: &[u8], m: u32) {
    // All levels' moduli, concatenated, and each level's start offset.
    let mut ms = [0u32; 2 * MAX_P + 16];
    let mut lvl_start = [0usize; 16];
    let mut lvl_len = [0usize; 16];
    // Per-pair bottom bytes, all levels concatenated.
    let mut bottomr = [0u32; MAX_P];
    let mut bottomt = [0u32; MAX_P];
    let mut bot_start = [0usize; 16];

    let len0 = out.len();
    ms[..len0].fill(m);
    let mut nlvl = 0;
    let mut start = 0;
    let mut len = len0;
    let mut bpos = 0;
    let mut spos = 0;
    while len > 1 {
        lvl_start[nlvl] = start;
        lvl_len[nlvl] = len;
        bot_start[nlvl] = bpos;
        let next = start + len;
        let mut i = 0;
        while i + 1 < len {
            let mm = ms[start + i] * ms[start + i + 1];
            if mm > 256 * 16383 {
                bottomt[bpos] = 256 * 256;
                bottomr[bpos] = s[spos] as u32 + 256 * s[spos + 1] as u32;
                spos += 2;
                ms[next + i / 2] = (((mm + 255) >> 8) + 255) >> 8;
            } else if mm >= 16384 {
                bottomt[bpos] = 256;
                bottomr[bpos] = s[spos] as u32;
                spos += 1;
                ms[next + i / 2] = (mm + 255) >> 8;
            } else {
                bottomt[bpos] = 1;
                bottomr[bpos] = 0;
                ms[next + i / 2] = mm;
            }
            bpos += 1;
            i += 2;
        }
        if i < len {
            ms[next + i / 2] = ms[start + i];
        }
        nlvl += 1;
        start = next;
        len = len.div_ceil(2);
    }
    // Top level: a single value.
    let mtop = ms[start];
    let top = if mtop == 1 {
        0
    } else if mtop <= 256 {
        u32_mod_u14(s[spos] as u32, mtop as u16) as u32
    } else {
        u32_mod_u14(s[spos] as u32 + ((s[spos + 1] as u32) << 8), mtop as u16) as u32
    };
    out[0] = top;
    // Unwind: rebuild each level from the one above, in place in `out`
    // (descending indices never overwrite a value still to be read).
    for l in (0..nlvl).rev() {
        let len = lvl_len[l];
        let base = lvl_start[l];
        let b0 = bot_start[l];
        if len % 2 == 1 {
            out[len - 1] = out[(len - 1) / 2];
        }
        let mut i = len / 2 * 2;
        while i >= 2 {
            i -= 2;
            let r = bottomr[b0 + i / 2] + bottomt[b0 + i / 2] * out[i / 2];
            let (r1, r0) = u32_divmod_u14(r, ms[base + i] as u16);
            // Only needed for invalid inputs.
            let r1 = u32_mod_u14(r1, ms[base + i + 1] as u16);
            out[i] = r0 as u32;
            out[i + 1] = r1 as u32;
        }
    }
}

// ------------------------------------------------- small polynomials (R/3)

/// `Small_bytes`: four coefficients per byte, `p mod 4 = 1` extra.
pub(crate) const fn small_bytes(p: usize) -> usize {
    p.div_ceil(4)
}

/// `Small_encode`: coefficients in `{-1, 0, 1}` stored as 2-bit `c + 1`.
/// Relies on `p mod 4 = 1`, as the reference does.
pub(crate) fn small_encode(s: &mut [u8], f: &[i8]) {
    let p = f.len();
    for i in 0..p / 4 {
        let mut x = (f[4 * i] + 1) as u8;
        x += ((f[4 * i + 1] + 1) as u8) << 2;
        x += ((f[4 * i + 2] + 1) as u8) << 4;
        x += ((f[4 * i + 3] + 1) as u8) << 6;
        s[i] = x;
    }
    s[p / 4] = (f[p - 1] + 1) as u8;
}

/// `Small_decode`: the inverse of [`small_encode`] (no validation; a `3`
/// field decodes to `2`, exactly as in the reference).
pub(crate) fn small_decode(f: &mut [i8], s: &[u8]) {
    let p = f.len();
    for i in 0..p / 4 {
        let mut x = s[i];
        f[4 * i] = (x & 3) as i8 - 1;
        x >>= 2;
        f[4 * i + 1] = (x & 3) as i8 - 1;
        x >>= 2;
        f[4 * i + 2] = (x & 3) as i8 - 1;
        x >>= 2;
        f[4 * i + 3] = (x & 3) as i8 - 1;
    }
    f[p - 1] = (s[p / 4] & 3) as i8 - 1;
}

/// Whether `s` is a canonical `Small_encode` output: no `3` field and the
/// unused top six bits of the last byte clear. Public-data check only (used
/// when importing secret keys; it runs in constant time anyway).
pub(crate) fn small_is_canonical(s: &[u8]) -> bool {
    let n = s.len();
    let mut bad = 0u8;
    for &b in &s[..n - 1] {
        // A field is 3 iff both of its bits are set.
        bad |= b & (b >> 1) & 0x55;
    }
    let last = s[n - 1];
    bad |= last & 0xfc;
    bad |= last & (last >> 1) & 1;
    bad == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divmod_matches_division() {
        let ms = [1u16, 2, 3, 255, 256, 1531, 4591, 7879, 16383];
        let xs = [
            0u32,
            1,
            2,
            3,
            1000,
            65535,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX,
            123_456_789,
        ];
        for &m in &ms {
            for &x in &xs {
                let (q, r) = u32_divmod_u14(x, m);
                assert_eq!(q, x / m as u32);
                assert_eq!(r as u32, x % m as u32);
            }
        }
    }

    #[test]
    fn freezes_match_reference() {
        for x in -(1 << 15) + 2..(1 << 15) - 2 {
            assert_eq!(f3_freeze(x) as i32, i32_mod_u14(x + 1, 3) as i32 - 1);
        }
        fn check<const Q: i32>() {
            let q12 = (Q - 1) / 2;
            let mut x = -(1 << 25) + 1;
            while x < 1 << 25 {
                assert_eq!(
                    fq_freeze::<Q>(x) as i32,
                    i32_mod_u14(x + q12, Q as u16) as i32 - q12,
                    "x={x}"
                );
                x += 997;
            }
            for x in [-(1 << 25) + 1, (1 << 25) - 1, 0, 1, -1, q12, -q12, Q, -Q] {
                assert_eq!(
                    fq_freeze::<Q>(x) as i32,
                    i32_mod_u14(x + q12, Q as u16) as i32 - q12
                );
            }
        }
        check::<4591>();
        check::<4621>();
        check::<5167>();
        check::<6343>();
        check::<7177>();
        check::<7879>();
    }

    #[test]
    fn sort_sorts() {
        let mut x = [0u32; 761];
        let mut s = 0x1234_5678u32;
        for v in x.iter_mut() {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            *v = s;
        }
        let mut y = x;
        sort_u32(&mut x);
        y.sort_unstable();
        assert_eq!(x, y);
    }

    #[test]
    fn encoded_lengths_match_spec() {
        // (p, q, Rq_bytes, Rounded_bytes) from the reference params.h.
        for (p, q, rq, rounded) in [
            (653usize, 4621u32, 994usize, 865usize),
            (761, 4591, 1158, 1007),
            (857, 5167, 1322, 1152),
            (953, 6343, 1505, 1317),
            (1013, 7177, 1623, 1423),
            (1277, 7879, 2067, 1815),
        ] {
            assert_eq!(encoded_len(p, q), rq);
            assert_eq!(encoded_len(p, q.div_ceil(3)), rounded);
        }
    }

    #[test]
    fn encode_decode_round_trip() {
        for (p, m) in [
            (761usize, 4591u32),
            (761, 1531),
            (653, 4621),
            (1277, 2627),
            (5, 7),
            (2, 300),
        ] {
            let mut r = [0u32; MAX_P];
            let mut s = 7u32;
            for v in r[..p].iter_mut() {
                s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
                *v = (s >> 8) % m;
            }
            let orig = r;
            let n = encoded_len(p, m);
            let mut bytes = [0u8; 4096];
            encode(&mut bytes[..n], &mut r[..p], m);
            let mut back = [0u32; MAX_P];
            decode(&mut back[..p], &bytes[..n], m);
            assert_eq!(&back[..p], &orig[..p], "p={p} m={m}");
        }
    }
}
