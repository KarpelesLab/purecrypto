//! Polynomial arithmetic for NTRU, ported from the round-3 reference
//! implementation (`ref-common/` of the submission package).
//!
//! A polynomial is `[u16; N]`. Coefficients of `R_q` / `S_q` elements are kept
//! as residues modulo `2^16` and only reduced modulo `q = 2^LOGQ` (which
//! divides `2^16`) where the reference does, so every intermediate value
//! matches the reference bit for bit. Trinary (`S_3`) polynomials hold
//! coefficients in `{0, 1, 2}`.
//!
//! Nothing here branches on, or indexes memory by, coefficient values: loop
//! bounds depend only on `N`, and every data-dependent decision is a mask.

/// The largest `N` of the supported parameter sets (ntruhps4096821).
pub(crate) const MAX_N: usize = 821;

/// `x mod q` for `q = 2^LOGQ`.
#[inline(always)]
fn modq<const LOGQ: u32>(x: u16) -> u16 {
    x & ((1u16 << LOGQ) - 1)
}

/// Constant-time reduction of a `u16` modulo 3 (`poly_mod.c` / `sample_iid.c`).
#[inline(always)]
pub(crate) fn mod3(a: u16) -> u16 {
    let mut r = (a >> 8) + (a & 0xff); // r mod 255 == a mod 255
    r = (r >> 4) + (r & 0xf); // r' mod 15 == r mod 15
    r = (r >> 2) + (r & 0x3); // r' mod 3 == r mod 3
    r = (r >> 2) + (r & 0x3); // r' mod 3 == r mod 3
    let t = (r as i16).wrapping_sub(3);
    let c = (t >> 15) as u16;
    (c & r) ^ (!c & (t as u16))
}

/// Constant-time reduction modulo 3 of a small value in `0..=9`
/// (`poly_s3_inv.c`).
#[inline(always)]
fn mod3_small(a: u16) -> u16 {
    let a = (a >> 2) + (a & 3); // between 0 and 4
    let t = (a as i16) - 3;
    let c = (t >> 5) as u16;
    (t as u16 ^ (c & (a ^ t as u16))) & 0xff
}

/// Map `{0, 1, 2} -> {0, 1, q-1}` in place.
pub(crate) fn z3_to_zq<const N: usize, const LOGQ: u32>(r: &mut [u16; N]) {
    let qm1 = (1u16 << LOGQ) - 1;
    for c in r.iter_mut() {
        *c |= (*c >> 1).wrapping_neg() & qm1;
    }
}

/// Map `{0, 1, q-1} -> {0, 1, 2}` in place.
pub(crate) fn trinary_zq_to_z3<const N: usize, const LOGQ: u32>(r: &mut [u16; N]) {
    for c in r.iter_mut() {
        let x = modq::<LOGQ>(*c);
        *c = 3 & (x ^ (x >> (LOGQ - 1)));
    }
}

/// `r = a * b` in `Z_{2^16}[x] / (x^N - 1)` (hence also in `R_q`).
///
/// Schoolbook, split so each inner loop is a contiguous multiply-accumulate
/// the compiler vectorizes; the access pattern is independent of the data.
pub(crate) fn rq_mul<const N: usize>(r: &mut [u16; N], a: &[u16; N], b: &[u16; N]) {
    let mut acc = [0u16; N];
    for (i, &ai) in a.iter().enumerate() {
        // x^i * b: coefficient j of b lands at (i + j) mod N.
        let (hi, lo) = acc.split_at_mut(i);
        let (b_lo, b_hi) = b.split_at(N - i);
        for (o, &bj) in lo.iter_mut().zip(b_lo) {
            *o = o.wrapping_add(ai.wrapping_mul(bj));
        }
        for (o, &bj) in hi.iter_mut().zip(b_hi) {
            *o = o.wrapping_add(ai.wrapping_mul(bj));
        }
    }
    *r = acc;
    // Callers wipe `r`; `acc` is the same product (`r*h` of an encapsulation
    // gives the message, `b/h` of a decapsulation is `r` itself).
    crate::zeroize::Zeroize::zeroize(&mut acc);
}

/// Reduce modulo `(q, Phi_N)`: subtract `r[N-1]` from every coefficient.
pub(crate) fn mod_q_phi_n<const N: usize>(r: &mut [u16; N]) {
    let last = r[N - 1];
    for c in r.iter_mut() {
        *c = c.wrapping_sub(last);
    }
}

/// Reduce modulo `(3, Phi_N)`.
pub(crate) fn mod_3_phi_n<const N: usize>(r: &mut [u16; N]) {
    let last2 = r[N - 1].wrapping_mul(2);
    for c in r.iter_mut() {
        *c = mod3(c.wrapping_add(last2));
    }
}

/// `r = a * b` in `S_q`.
pub(crate) fn sq_mul<const N: usize>(r: &mut [u16; N], a: &[u16; N], b: &[u16; N]) {
    rq_mul(r, a, b);
    mod_q_phi_n(r);
}

/// `r = a * b` in `S_3` (inputs with coefficients in `{0, 1, 2}`).
pub(crate) fn s3_mul<const N: usize, const LOGQ: u32>(
    r: &mut [u16; N],
    a: &[u16; N],
    b: &[u16; N],
) {
    // The products do not overflow mod q, so R_q multiplication followed by an
    // explicit reduction mod q is exact.
    rq_mul(r, a, b);
    for c in r.iter_mut() {
        *c = modq::<LOGQ>(*c);
    }
    mod_3_phi_n(r);
}

/// `r = a mod (3, Phi_N)` for `a` in `R_q`, using centered representatives.
pub(crate) fn rq_to_s3<const N: usize, const LOGQ: u32>(r: &mut [u16; N], a: &[u16; N]) {
    for (o, &x) in r.iter_mut().zip(a) {
        let mut v = modq::<LOGQ>(x);
        // flag = 1 if v >= q/2: add (-q) mod 3 = 1 << (1 - (LOGQ & 1)).
        let flag = v >> (LOGQ - 1);
        v += flag << (1 - (LOGQ & 1));
        *o = v;
    }
    mod_3_phi_n(r);
}

/// The NTRU-HPS lift: `{0, 1, 2} -> {0, 1, q-1}`.
fn lift_hps<const N: usize, const LOGQ: u32>(r: &mut [u16; N], a: &[u16; N]) {
    *r = *a;
    z3_to_zq::<N, LOGQ>(r);
}

/// The NTRU-HRSS lift: `r = (x - 1) * (a / (x - 1) mod (3, Phi_N))`, with
/// output coefficients in `[0, q-1]` (input in `{0, 1, 2}`).
fn lift_hrss<const N: usize, const LOGQ: u32>(r: &mut [u16; N], a: &[u16; N]) {
    let mut b = [0u16; N];
    // z defined by <z*x^i, x-1> = delta_{i,0} mod 3; t = -1/N mod 3 = -N mod 3.
    let t = (3 - (N % 3)) as u16;
    let w = |x: u16, y: u16| x.wrapping_mul(y);
    b[0] = w(a[0], 2u16.wrapping_sub(t)).wrapping_add(w(a[2], t));
    b[1] = w(a[1], 2u16.wrapping_sub(t));
    b[2] = w(a[2], 2u16.wrapping_sub(t));
    let mut zj: u16 = 0; // z[1]
    for &ai in &a[3..] {
        b[0] = b[0].wrapping_add(w(ai, zj + 2 * t));
        b[1] = b[1].wrapping_add(w(ai, zj + t));
        b[2] = b[2].wrapping_add(w(ai, zj));
        zj = (zj + t) % 3; // public: depends only on the loop index
    }
    b[1] = b[1].wrapping_add(w(a[0], zj + t));
    b[2] = b[2].wrapping_add(w(a[0], zj));
    b[2] = b[2].wrapping_add(w(a[1], zj + t));
    for i in 3..N {
        let s = a[i].wrapping_add(a[i - 1]).wrapping_add(a[i - 2]);
        b[i] = b[i - 3].wrapping_add(s.wrapping_mul(2));
    }
    // Finish the reduction mod Phi_N, then switch to {0, 1, q-1}.
    mod_3_phi_n(&mut b);
    z3_to_zq::<N, LOGQ>(&mut b);
    // Multiply by (x - 1).
    r[0] = b[0].wrapping_neg();
    for i in 0..N - 1 {
        r[i + 1] = b[i].wrapping_sub(b[i + 1]);
    }
    crate::zeroize::Zeroize::zeroize(&mut b);
}

/// The message lift `Lift(m)`.
pub(crate) fn lift<const N: usize, const LOGQ: u32, const HPS: bool>(
    r: &mut [u16; N],
    a: &[u16; N],
) {
    if HPS {
        lift_hps::<N, LOGQ>(r, a)
    } else {
        lift_hrss::<N, LOGQ>(r, a)
    }
}

/// All-ones `u16` mask if `x < 0` and `y < 0`, else zero.
#[inline(always)]
fn both_negative_mask(x: i16, y: i16) -> u16 {
    ((x & y) >> 15) as u16
}

/// Inverse in `S_2 = Z_2[x] / Phi_N` by the constant-time Bernstein–Yang
/// divstep loop (reference `poly_r2_inv.c`, after supercop
/// `crypto_core/invhrss701/simpler`).
fn r2_inv<const N: usize>(r: &mut [u16; N], a: &[u16; N]) {
    let mut f = [1u16; N];
    let mut g = [0u16; N];
    let mut v = [0u16; N];
    let mut w = [0u16; N];
    w[0] = 1;
    for i in 0..N - 1 {
        g[N - 2 - i] = (a[i] ^ a[N - 1]) & 1;
    }
    let mut delta: i16 = 1;
    for _ in 0..2 * (N - 1) - 1 {
        for i in (1..N).rev() {
            v[i] = v[i - 1];
        }
        v[0] = 0;
        let sign = g[0] & f[0];
        let swap = both_negative_mask(delta.wrapping_neg(), (g[0] as i16).wrapping_neg());
        let sw = swap as i16;
        delta ^= sw & (delta ^ delta.wrapping_neg());
        delta = delta.wrapping_add(1);
        for i in 0..N {
            let t = swap & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let t = swap & (v[i] ^ w[i]);
            v[i] ^= t;
            w[i] ^= t;
        }
        let m = sign.wrapping_neg();
        for i in 0..N {
            g[i] ^= m & f[i];
            w[i] ^= m & v[i];
        }
        for i in 0..N - 1 {
            g[i] = g[i + 1];
        }
        g[N - 1] = 0;
    }
    for i in 0..N - 1 {
        r[i] = v[N - 2 - i];
    }
    r[N - 1] = 0;
    crate::zeroize::Zeroize::zeroize(&mut f);
    crate::zeroize::Zeroize::zeroize(&mut g);
    crate::zeroize::Zeroize::zeroize(&mut v);
    crate::zeroize::Zeroize::zeroize(&mut w);
}

/// Inverse in `S_3 = Z_3[x] / Phi_N` by the same constant-time divstep loop
/// (reference `poly_s3_inv.c`).
pub(crate) fn s3_inv<const N: usize>(r: &mut [u16; N], a: &[u16; N]) {
    let mut f = [1u16; N];
    let mut g = [0u16; N];
    let mut v = [0u16; N];
    let mut w = [0u16; N];
    w[0] = 1;
    for i in 0..N - 1 {
        g[N - 2 - i] = mod3_small((a[i] & 3) + 2 * (a[N - 1] & 3));
    }
    let mut delta: i16 = 1;
    for _ in 0..2 * (N - 1) - 1 {
        for i in (1..N).rev() {
            v[i] = v[i - 1];
        }
        v[0] = 0;
        let sign = mod3_small(2 * g[0] * f[0]);
        let swap = both_negative_mask(delta.wrapping_neg(), (g[0] as i16).wrapping_neg());
        let sw = swap as i16;
        delta ^= sw & (delta ^ delta.wrapping_neg());
        delta = delta.wrapping_add(1);
        for i in 0..N {
            let t = swap & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let t = swap & (v[i] ^ w[i]);
            v[i] ^= t;
            w[i] ^= t;
        }
        for i in 0..N {
            g[i] = mod3_small(g[i] + sign * f[i]);
            w[i] = mod3_small(w[i] + sign * v[i]);
        }
        for i in 0..N - 1 {
            g[i] = g[i + 1];
        }
        g[N - 1] = 0;
    }
    let sign = f[0];
    for i in 0..N - 1 {
        r[i] = mod3_small(sign * v[N - 2 - i]);
    }
    r[N - 1] = 0;
    crate::zeroize::Zeroize::zeroize(&mut f);
    crate::zeroize::Zeroize::zeroize(&mut g);
    crate::zeroize::Zeroize::zeroize(&mut v);
    crate::zeroize::Zeroize::zeroize(&mut w);
}

/// Inverse in `S_q`: invert mod 2, then lift by four Newton iterations
/// `ai <- ai * (2 - a * ai)` (reference `poly.c`).
pub(crate) fn rq_inv<const N: usize>(r: &mut [u16; N], a: &[u16; N]) {
    let mut ai = [0u16; N];
    r2_inv(&mut ai, a);
    let mut b = [0u16; N];
    for (o, &x) in b.iter_mut().zip(a) {
        *o = x.wrapping_neg();
    }
    let mut c = [0u16; N];
    let mut s = [0u16; N];
    *r = ai;
    rq_mul(&mut c, r, &b);
    c[0] = c[0].wrapping_add(2); // c = 2 - a*ai
    rq_mul(&mut s, &c, r); // s = ai*c
    rq_mul(&mut c, &s, &b);
    c[0] = c[0].wrapping_add(2); // c = 2 - a*s
    rq_mul(r, &c, &s); // r = s*c
    rq_mul(&mut c, r, &b);
    c[0] = c[0].wrapping_add(2); // c = 2 - a*r
    rq_mul(&mut s, &c, r); // s = r*c
    rq_mul(&mut c, &s, &b);
    c[0] = c[0].wrapping_add(2); // c = 2 - a*s
    rq_mul(r, &c, &s); // r = s*c
    crate::zeroize::Zeroize::zeroize(&mut ai);
    crate::zeroize::Zeroize::zeroize(&mut b);
    crate::zeroize::Zeroize::zeroize(&mut c);
    crate::zeroize::Zeroize::zeroize(&mut s);
}

// ---------------------------------------------------------------------------
// Encodings
// ---------------------------------------------------------------------------

/// Bytes of a packed trinary polynomial (`N - 1` coefficients, 5 per byte).
pub(crate) const fn pack_trinary_bytes(n: usize) -> usize {
    (n - 1).div_ceil(5)
}

/// Bytes of a packed `S_q` polynomial (`N - 1` coefficients of `LOGQ` bits).
pub(crate) const fn pack_q_bytes(n: usize, logq: u32) -> usize {
    (logq as usize * (n - 1)).div_ceil(8)
}

/// Pack the first `N - 1` trinary coefficients, five per byte in base 3.
pub(crate) fn s3_tobytes<const N: usize>(msg: &mut [u8], a: &[u16; N]) {
    debug_assert_eq!(msg.len(), pack_trinary_bytes(N));
    for (out, chunk) in msg.iter_mut().zip(a[..N - 1].chunks(5)) {
        let mut c: u32 = 0;
        for &x in chunk.iter().rev() {
            c = (3 * c + x as u32) & 255;
        }
        *out = c as u8;
    }
}

/// Unpack a trinary polynomial and reduce it mod `(3, Phi_N)`.
pub(crate) fn s3_frombytes<const N: usize>(r: &mut [u16; N], msg: &[u8]) {
    debug_assert_eq!(msg.len(), pack_trinary_bytes(N));
    let deg = N - 1;
    for (i, &byte) in msg.iter().enumerate() {
        let c = byte as u32;
        if 5 * i + 5 <= deg {
            r[5 * i] = c as u16;
            r[5 * i + 1] = ((c * 171) >> 9) as u16; // division by 3
            r[5 * i + 2] = ((c * 57) >> 9) as u16; // division by 3^2
            r[5 * i + 3] = ((c * 19) >> 9) as u16; // division by 3^3
            r[5 * i + 4] = ((c * 203) >> 14) as u16; // etc.
        } else {
            // Final partial byte (5 does not divide N - 1).
            let mut c = c;
            let mut j = 0;
            while 5 * i + j < deg {
                r[5 * i + j] = c as u16;
                c = (c * 171) >> 9;
                j += 1;
            }
        }
    }
    r[N - 1] = 0;
    mod_3_phi_n(r);
}

/// Pack the first `N - 1` coefficients (reduced mod q) as a little-endian
/// stream of `LOGQ`-bit fields.
pub(crate) fn sq_tobytes<const N: usize, const LOGQ: u32>(out: &mut [u8], a: &[u16; N]) {
    debug_assert_eq!(out.len(), pack_q_bytes(N, LOGQ));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut k = 0;
    for &x in &a[..N - 1] {
        acc |= (modq::<LOGQ>(x) as u32) << bits;
        bits += LOGQ;
        while bits >= 8 {
            out[k] = acc as u8;
            k += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out[k] = acc as u8;
    }
}

/// Unpack `N - 1` coefficients of `LOGQ` bits; `r[N-1] = 0`.
pub(crate) fn sq_frombytes<const N: usize, const LOGQ: u32>(r: &mut [u16; N], a: &[u8]) {
    debug_assert_eq!(a.len(), pack_q_bytes(N, LOGQ));
    let mask = (1u32 << LOGQ) - 1;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut k = 0;
    for c in r[..N - 1].iter_mut() {
        while bits < LOGQ {
            acc |= (a[k] as u32) << bits;
            k += 1;
            bits += 8;
        }
        *c = (acc & mask) as u16;
        acc >>= LOGQ;
        bits -= LOGQ;
    }
    r[N - 1] = 0;
}

/// Unpack an `R_q` element known to have coefficient sum zero mod q: the
/// omitted coefficient `r[N-1]` is recomputed from the others.
pub(crate) fn rq_sum_zero_frombytes<const N: usize, const LOGQ: u32>(r: &mut [u16; N], a: &[u8]) {
    sq_frombytes::<N, LOGQ>(r, a);
    let mut s: u16 = 0;
    for &c in &r[..N - 1] {
        s = s.wrapping_sub(c);
    }
    r[N - 1] = s;
}

// ---------------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------------

/// Uniform-ish iid trinary sample from `N - 1` bytes (`r[N-1] = 0`).
pub(crate) fn sample_iid<const N: usize>(r: &mut [u16; N], uniform: &[u8]) {
    debug_assert_eq!(uniform.len(), N - 1);
    for (o, &b) in r.iter_mut().zip(uniform) {
        *o = mod3(b as u16);
    }
    r[N - 1] = 0;
}

/// `sample_iid` followed by the NTRU-HRSS sign fix-up making `<x*r, r> >= 0`.
pub(crate) fn sample_iid_plus<const N: usize>(r: &mut [u16; N], uniform: &[u8]) {
    sample_iid(r, uniform);
    // Map {0,1,2} -> {0, 1, 2^16 - 1}.
    for c in r[..N - 1].iter_mut() {
        *c |= (*c >> 1).wrapping_neg();
    }
    // s = <x*r, r> (r[N-1] = 0).
    let mut s: u16 = 0;
    for i in 0..N - 1 {
        s = s.wrapping_add(r[i + 1].wrapping_mul(r[i]));
    }
    // Sign of s (sign(0) = 1).
    let s = 1 | (s >> 15).wrapping_neg();
    for c in r.iter_mut().step_by(2) {
        *c = s.wrapping_mul(*c);
    }
    // Map {0, 1, 2^16 - 1} -> {0, 1, 2}.
    for c in r.iter_mut() {
        *c = 3 & (*c ^ (*c >> 15));
    }
}

/// Bytes consumed by [`sample_fixed_type`]: 30 bits per coefficient.
pub(crate) const fn sample_ft_bytes(n: usize) -> usize {
    (30 * (n - 1)).div_ceil(8)
}

/// Constant-time `min/max` exchange (djbsort `int32_MINMAX`).
///
/// The all-zero / all-one swap mask passes through an optimisation barrier:
/// without it LLVM lowered `c & ab` into a branch on the mask's sign bit on
/// aarch64 (the Valgrind harness flagged it in fixed-type sampling, whose
/// sort keys are secret).
#[inline(always)]
fn minmax(a: &mut i32, b: &mut i32) {
    let ab = *b ^ *a;
    let mut c = b.wrapping_sub(*a);
    c ^= ab & (c ^ *b);
    c = core::hint::black_box(c >> 31);
    c &= ab;
    *a ^= c;
    *b ^= c;
}

/// Constant-time sort of `i32`s (djbsort portable, supercop-20190110
/// `crypto_sort/int32`): the sequence of compare-exchanges depends only on
/// `x.len()`.
pub(crate) fn sort_i32(x: &mut [i32]) {
    let n = x.len();
    if n < 2 {
        return;
    }
    let mut top = 1;
    while top < n - top {
        top += top;
    }
    let mut p = top;
    while p >= 1 {
        let mut i = 0;
        while i + 2 * p <= n {
            for j in i..i + p {
                let (lo, hi) = x.split_at_mut(j + p);
                minmax(&mut lo[j], &mut hi[0]);
            }
            i += 2 * p;
        }
        for j in i..n - p {
            let (lo, hi) = x.split_at_mut(j + p);
            minmax(&mut lo[j], &mut hi[0]);
        }
        i = 0;
        let mut j = 0;
        let mut q = top;
        while q > p {
            'done: {
                if j != i {
                    loop {
                        if j == n - q {
                            break 'done;
                        }
                        let mut a = x[j + p];
                        let mut r = q;
                        while r > p {
                            minmax(&mut a, &mut x[j + r]);
                            r >>= 1;
                        }
                        x[j + p] = a;
                        j += 1;
                        if j == i + p {
                            i += 2 * p;
                            break;
                        }
                    }
                }
                while i + p <= n - q {
                    for jj in i..i + p {
                        let mut a = x[jj + p];
                        let mut r = q;
                        while r > p {
                            minmax(&mut a, &mut x[jj + r]);
                            r >>= 1;
                        }
                        x[jj + p] = a;
                    }
                    i += 2 * p;
                }
                // now i + p > n - q
                j = i;
                while j < n - q {
                    let mut a = x[j + p];
                    let mut r = q;
                    while r > p {
                        minmax(&mut a, &mut x[j + r]);
                        r >>= 1;
                    }
                    x[j + p] = a;
                    j += 1;
                }
            }
            q >>= 1;
        }
        p >>= 1;
    }
}

/// Fixed-type trinary sample for NTRU-HPS: exactly `weight/2` coefficients
/// equal to 1 and `weight/2` equal to 2 (i.e. -1), placed by sorting 30-bit
/// random keys in constant time.
pub(crate) fn sample_fixed_type<const N: usize>(r: &mut [u16; N], u: &[u8], weight: usize) {
    debug_assert_eq!(u.len(), sample_ft_bytes(N));
    let mut s = [0i32; MAX_N];
    let s = &mut s[..N - 1];
    let b = |k: usize| u[k] as u32;
    for i in 0..(N - 1) / 4 {
        let o = 15 * i;
        s[4 * i] = ((b(o) << 2) + (b(o + 1) << 10) + (b(o + 2) << 18) + (b(o + 3) << 26)) as i32;
        s[4 * i + 1] = (((b(o + 3) & 0xc0) >> 4)
            + (b(o + 4) << 4)
            + (b(o + 5) << 12)
            + (b(o + 6) << 20)
            + (b(o + 7) << 28)) as i32;
        s[4 * i + 2] = (((b(o + 7) & 0xf0) >> 2)
            + (b(o + 8) << 6)
            + (b(o + 9) << 14)
            + (b(o + 10) << 22)
            + (b(o + 11) << 30)) as i32;
        s[4 * i + 3] =
            ((b(o + 11) & 0xfc) + (b(o + 12) << 8) + (b(o + 13) << 16) + (b(o + 14) << 24)) as i32;
    }
    if !(N - 1).is_multiple_of(4) {
        // (N - 1) = 2 mod 4
        let i = (N - 1) / 4;
        let o = 15 * i;
        s[4 * i] = ((b(o) << 2) + (b(o + 1) << 10) + (b(o + 2) << 18) + (b(o + 3) << 26)) as i32;
        s[4 * i + 1] = (((b(o + 3) & 0xc0) >> 4)
            + (b(o + 4) << 4)
            + (b(o + 5) << 12)
            + (b(o + 6) << 20)
            + (b(o + 7) << 28)) as i32;
    }
    for x in &mut s[..weight / 2] {
        *x |= 1;
    }
    for x in &mut s[weight / 2..weight] {
        *x |= 2;
    }
    sort_i32(s);
    for (o, &x) in r.iter_mut().zip(s.iter()) {
        *o = (x & 3) as u16;
    }
    r[N - 1] = 0;
    crate::zeroize::Zeroize::zeroize(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod3_matches_remainder() {
        for a in 0..=u16::MAX {
            assert_eq!(mod3(a), a % 3, "a = {a}");
        }
        for a in 0..=9u16 {
            assert_eq!(mod3_small(a), a % 3);
        }
    }

    #[test]
    fn sort_is_a_sort() {
        let mut seed = 0x1234_5678u32;
        for n in [2usize, 3, 5, 17, 100, 508, 700, 820] {
            let mut v: [i32; 820] = core::array::from_fn(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                seed as i32
            });
            let x = &mut v[..n];
            let mut want = [0i32; 820];
            want[..n].copy_from_slice(x);
            want[..n].sort_unstable();
            sort_i32(x);
            assert_eq!(x, &want[..n]);
        }
    }

    #[test]
    fn inverses() {
        const N: usize = 509;
        let mut seed = 7u32;
        let mut bytes = [0u8; N - 1];
        for b in bytes.iter_mut() {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (seed >> 24) as u8;
        }
        let mut f = [0u16; N];
        sample_iid(&mut f, &bytes);
        // S_3 inverse.
        let mut fi = [0u16; N];
        s3_inv(&mut fi, &f);
        let mut p = [0u16; N];
        s3_mul::<N, 11>(&mut p, &f, &fi);
        assert_eq!(p[0], 1);
        assert!(p[1..].iter().all(|&c| c == 0));
        // S_q inverse of the lifted polynomial.
        let mut fq = f;
        z3_to_zq::<N, 11>(&mut fq);
        let mut fqi = [0u16; N];
        rq_inv(&mut fqi, &fq);
        sq_mul(&mut p, &fq, &fqi);
        assert_eq!(p[0] & 2047, 1);
        assert!(p[1..].iter().all(|&c| c & 2047 == 0));
    }
}
