//! 4-way Keccak-p[1600] — four independent 1600-bit states permuted in
//! parallel across the four 64-bit lanes of AVX2 `__m256i` registers.
//!
//! Independent sponges have no cross-state data dependency, so every step of
//! the round function vectorises perfectly 4-wide (χ's `!a & b` maps to the
//! native `vpandn`, so no lane complementing is needed here). This is the
//! right primitive for the FIPS 203/204/205 expansion hot paths, which
//! squeeze many independent SHAKE streams from a common public seed: ML-KEM's
//! matrix `Â` (K² streams), ML-DSA's matrix expansion (K·L streams), and the
//! CBD noise PRF (one stream per nonce).
//!
//! The kernel exposes [`keccak_p_x4`] over an interleaved `[u64; 100]` state
//! (lane `i` of stream `l` at index `4·i + l`, so each register loads
//! contiguously), plus [`KeccakXn`], an `L`-stream one-shot sponge for
//! short (single-block) inputs with block-at-a-time squeezing. Per-stream
//! output is byte-identical to the scalar [`super::keccak::Keccak`] sponge —
//! pinned by a differential test against `L` scalar `keccak_p` runs. The
//! kernels are branch-free in the state (bitwise/rotate only).
//!
//! Widths per architecture: x86_64 has the 4-way AVX2 and 8-way AVX-512
//! kernels ([`supported`] / [`supported8`]); aarch64 has a 2-way kernel on
//! the FEAT_SHA3 instructions (`eor3`, `rax1`, `xar`, `bcax`; [`supported2`],
//! [`keccak_p_x2`]), where two states ride in the two 64-bit lanes of a
//! `uint64x2_t`. Callers pick the widest `supported*()` width and fall back
//! to the scalar path.
#![allow(unsafe_code)]
#![allow(unused_unsafe)]
// On aarch64 only the 2-way kernel has a caller today (the KangarooTwelve /
// MarsupilamiFourteen leaf pairs); the sponge and the x86 names are kept
// compiled so the PQ modules can adopt the 2-way width without touching this
// file, and so the sponge differential test runs there.
#![cfg_attr(
    not(all(
        target_arch = "x86_64",
        any(feature = "mlkem", feature = "mldsa", feature = "slhdsa")
    )),
    allow(dead_code)
)]

/// Streams processed in parallel (AVX2 64-bit lane count).
pub(crate) const LANES: usize = 4;

/// Streams processed in parallel by the AVX-512 kernel.
pub(crate) const LANES8: usize = 8;

/// Streams processed in parallel by the aarch64 FEAT_SHA3 kernel.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) const LANES2: usize = 2;

/// Whether the 2-way aarch64 Keccak backend is available on this CPU
/// (FEAT_SHA3; `false` elsewhere).
#[cfg(target_arch = "aarch64")]
pub(crate) fn supported2() -> bool {
    !crate::ct::force_portable() && crate::cpu::sha3()
}
#[cfg(not(target_arch = "aarch64"))]
#[allow(dead_code)]
pub(crate) fn supported2() -> bool {
    false
}

/// Keccak-p[1600, `rounds`] applied to two interleaved states: lane `i` of
/// stream `l` lives at `state[2 * i + l]`.
///
/// Callers are expected to have checked [`supported2`]; this re-checks the
/// (cached) CPU feature flag and panics rather than executing the kernel on
/// a CPU without FEAT_SHA3, so the function is safe to call unconditionally.
#[cfg(target_arch = "aarch64")]
pub(crate) fn keccak_p_x2(state: &mut [u64; 50], rounds: usize) {
    assert!(
        supported2(),
        "keccak_p_x2 called on a CPU without FEAT_SHA3; check supported2() first"
    );
    // SAFETY: `supported2()` just confirmed FEAT_SHA3 on this CPU, and the
    // kernel has no other preconditions (the array type fixes the length).
    unsafe { neon_sha3::keccak_p_x2(state, rounds) }
}

/// Interleaved state words for the widest kernel (`25 * LANES8`). The generic
/// sponge always carries this array and uses the `25 * L` prefix, because
/// `[u64; 25 * L]` needs unstable generic-const-expressions to spell.
const MAX_STATE: usize = 25 * LANES8;

/// Whether the 8-way Keccak backend is available on this CPU.
#[cfg(target_arch = "x86_64")]
pub(crate) fn supported8() -> bool {
    !crate::ct::force_portable() && crate::cpu::avx512f()
}
#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn supported8() -> bool {
    false
}

/// Keccak-p[1600, `rounds`] applied to eight interleaved states: lane `i` of
/// stream `l` lives at `state[8 * i + l]`.
///
/// Callers are expected to have checked [`supported8`]; this re-checks the
/// (cached) CPU feature flag and panics rather than executing the kernel on
/// a CPU without AVX-512F, so the function is safe to call unconditionally.
#[cfg(target_arch = "x86_64")]
pub(crate) fn keccak_p_x8(state: &mut [u64; MAX_STATE], rounds: usize) {
    assert!(
        supported8(),
        "keccak_p_x8 called on a CPU without AVX-512F; check supported8() first"
    );
    // SAFETY: `supported8()` just confirmed AVX-512F on this CPU, and the
    // kernel has no other preconditions (the array type fixes the length).
    unsafe { avx512::keccak_p_x8(state, rounds) }
}

/// The maximum rate handled by [`KeccakX4`] (SHAKE128's 168 bytes).
pub(crate) const MAX_RATE: usize = 168;

/// Whether the 4-way Keccak backend is available on this CPU.
#[cfg(target_arch = "x86_64")]
pub(crate) fn supported() -> bool {
    !crate::ct::force_portable() && crate::cpu::avx2()
}
#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn supported() -> bool {
    false
}

/// Keccak-p[1600, `rounds`] applied to four interleaved states: lane `i` of
/// stream `l` lives at `state[4 * i + l]`.
///
/// Callers are expected to have checked [`supported`]; this re-checks the
/// (cached) CPU feature flag and panics rather than executing the kernel on
/// a CPU without AVX2, so the function is safe to call unconditionally.
#[cfg(target_arch = "x86_64")]
pub(crate) fn keccak_p_x4(state: &mut [u64; 100], rounds: usize) {
    assert!(
        supported(),
        "keccak_p_x4 called on a CPU without AVX2; check supported() first"
    );
    // SAFETY: `supported()` just confirmed AVX2 on this CPU, and the kernel
    // has no other preconditions (the array type fixes the length).
    unsafe { avx2::keccak_p_x4(state, rounds) }
}

#[cfg(target_arch = "x86_64")]
mod avx512 {
    use crate::hash::keccak::RC;
    use core::arch::x86_64::*;

    /// Rotate-left each 64-bit lane by `N` — one `vprolq`, where the AVX2
    /// kernel needs a shift/shift/or trio.
    #[inline(always)]
    unsafe fn rotl<const N: i32>(x: __m512i) -> __m512i {
        unsafe { _mm512_rol_epi64::<N>(x) }
    }
    #[inline(always)]
    unsafe fn xor(a: __m512i, b: __m512i) -> __m512i {
        unsafe { _mm512_xor_si512(a, b) }
    }
    /// `a ^ b ^ c` in one `vpternlogq`.
    #[inline(always)]
    unsafe fn xor3(a: __m512i, b: __m512i, c: __m512i) -> __m512i {
        unsafe { _mm512_ternarylogic_epi64::<0x96>(a, b, c) }
    }
    /// The chi nonlinearity `a ^ (!b & c)` in one `vpternlogq`, replacing the
    /// `vpandn` + `vpxor` pair the AVX2 kernel uses.
    #[inline(always)]
    unsafe fn chi(a: __m512i, b: __m512i, c: __m512i) -> __m512i {
        unsafe { _mm512_ternarylogic_epi64::<0xD2>(a, b, c) }
    }

    /// One Keccak-p round, 8-wide. Same theta/rho-pi/chi/iota data flow as the
    /// 4-wide kernel; only the instruction selection differs.
    #[inline(always)]
    unsafe fn round(v: &mut [__m512i; 25], rc: __m512i) {
        unsafe {
            // Theta parities are 5-term XORs: two 3-input `vpternlogq`s each
            // (the second folds in the running value), rather than four
            // 2-input XORs.
            let c0 = xor3(xor3(v[0], v[5], v[10]), v[15], v[20]);
            let c1 = xor3(xor3(v[1], v[6], v[11]), v[16], v[21]);
            let c2 = xor3(xor3(v[2], v[7], v[12]), v[17], v[22]);
            let c3 = xor3(xor3(v[3], v[8], v[13]), v[18], v[23]);
            let c4 = xor3(xor3(v[4], v[9], v[14]), v[19], v[24]);
            let d0 = xor(c4, rotl::<1>(c1));
            let d1 = xor(c0, rotl::<1>(c2));
            let d2 = xor(c1, rotl::<1>(c3));
            let d3 = xor(c2, rotl::<1>(c4));
            let d4 = xor(c3, rotl::<1>(c0));
            let b0 = xor(v[0], d0);
            let b1 = rotl::<44>(xor(v[6], d1));
            let b2 = rotl::<43>(xor(v[12], d2));
            let b3 = rotl::<21>(xor(v[18], d3));
            let b4 = rotl::<14>(xor(v[24], d4));
            let b5 = rotl::<28>(xor(v[3], d3));
            let b6 = rotl::<20>(xor(v[9], d4));
            let b7 = rotl::<3>(xor(v[10], d0));
            let b8 = rotl::<45>(xor(v[16], d1));
            let b9 = rotl::<61>(xor(v[22], d2));
            let b10 = rotl::<1>(xor(v[1], d1));
            let b11 = rotl::<6>(xor(v[7], d2));
            let b12 = rotl::<25>(xor(v[13], d3));
            let b13 = rotl::<8>(xor(v[19], d4));
            let b14 = rotl::<18>(xor(v[20], d0));
            let b15 = rotl::<27>(xor(v[4], d4));
            let b16 = rotl::<36>(xor(v[5], d0));
            let b17 = rotl::<10>(xor(v[11], d1));
            let b18 = rotl::<15>(xor(v[17], d2));
            let b19 = rotl::<56>(xor(v[23], d3));
            let b20 = rotl::<62>(xor(v[2], d2));
            let b21 = rotl::<55>(xor(v[8], d3));
            let b22 = rotl::<39>(xor(v[14], d4));
            let b23 = rotl::<41>(xor(v[15], d0));
            let b24 = rotl::<2>(xor(v[21], d1));
            v[0] = xor(chi(b0, b1, b2), rc);
            v[1] = chi(b1, b2, b3);
            v[2] = chi(b2, b3, b4);
            v[3] = chi(b3, b4, b0);
            v[4] = chi(b4, b0, b1);
            v[5] = chi(b5, b6, b7);
            v[6] = chi(b6, b7, b8);
            v[7] = chi(b7, b8, b9);
            v[8] = chi(b8, b9, b5);
            v[9] = chi(b9, b5, b6);
            v[10] = chi(b10, b11, b12);
            v[11] = chi(b11, b12, b13);
            v[12] = chi(b12, b13, b14);
            v[13] = chi(b13, b14, b10);
            v[14] = chi(b14, b10, b11);
            v[15] = chi(b15, b16, b17);
            v[16] = chi(b16, b17, b18);
            v[17] = chi(b17, b18, b19);
            v[18] = chi(b18, b19, b15);
            v[19] = chi(b19, b15, b16);
            v[20] = chi(b20, b21, b22);
            v[21] = chi(b21, b22, b23);
            v[22] = chi(b22, b23, b24);
            v[23] = chi(b23, b24, b20);
            v[24] = chi(b24, b20, b21);
        }
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn keccak_p_x8(state: &mut [u64; super::MAX_STATE], rounds: usize) {
        unsafe {
            let p = state.as_mut_ptr();
            let mut v = [_mm512_setzero_si512(); 25];
            for (i, vi) in v.iter_mut().enumerate() {
                *vi = _mm512_loadu_si512(p.add(8 * i) as *const _);
            }
            for &rc in RC[24 - rounds..].iter() {
                round(&mut v, _mm512_set1_epi64(rc as i64));
            }
            for (i, vi) in v.iter().enumerate() {
                _mm512_storeu_si512(p.add(8 * i) as *mut _, *vi);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use crate::hash::keccak::RC;
    use core::arch::x86_64::*;

    /// Rotate-left each 64-bit lane by `N` (with `M = 64 - N`).
    #[inline(always)]
    unsafe fn rotl<const N: i32, const M: i32>(x: __m256i) -> __m256i {
        unsafe { _mm256_or_si256(_mm256_slli_epi64::<N>(x), _mm256_srli_epi64::<M>(x)) }
    }
    #[inline(always)]
    unsafe fn xor(a: __m256i, b: __m256i) -> __m256i {
        unsafe { _mm256_xor_si256(a, b) }
    }
    /// `!a & b` (the χ nonlinearity), one `vpandn`.
    #[inline(always)]
    unsafe fn andnot(a: __m256i, b: __m256i) -> __m256i {
        unsafe { _mm256_andnot_si256(a, b) }
    }

    /// One Keccak-p round, 4-wide. Same θ/ρπ/χ/ι data flow as the scalar
    /// round in [`crate::hash::keccak`], but with the standard (plain) χ
    /// since `vpandn` computes `!a & b` in one instruction.
    #[inline(always)]
    unsafe fn round(v: &mut [__m256i; 25], rc: __m256i) {
        unsafe {
            let c0 = xor(xor(xor(xor(v[0], v[5]), v[10]), v[15]), v[20]);
            let c1 = xor(xor(xor(xor(v[1], v[6]), v[11]), v[16]), v[21]);
            let c2 = xor(xor(xor(xor(v[2], v[7]), v[12]), v[17]), v[22]);
            let c3 = xor(xor(xor(xor(v[3], v[8]), v[13]), v[18]), v[23]);
            let c4 = xor(xor(xor(xor(v[4], v[9]), v[14]), v[19]), v[24]);
            let d0 = xor(c4, rotl::<1, 63>(c1));
            let d1 = xor(c0, rotl::<1, 63>(c2));
            let d2 = xor(c1, rotl::<1, 63>(c3));
            let d3 = xor(c2, rotl::<1, 63>(c4));
            let d4 = xor(c3, rotl::<1, 63>(c0));
            let b0 = xor(v[0], d0);
            let b1 = rotl::<44, 20>(xor(v[6], d1));
            let b2 = rotl::<43, 21>(xor(v[12], d2));
            let b3 = rotl::<21, 43>(xor(v[18], d3));
            let b4 = rotl::<14, 50>(xor(v[24], d4));
            let b5 = rotl::<28, 36>(xor(v[3], d3));
            let b6 = rotl::<20, 44>(xor(v[9], d4));
            let b7 = rotl::<3, 61>(xor(v[10], d0));
            let b8 = rotl::<45, 19>(xor(v[16], d1));
            let b9 = rotl::<61, 3>(xor(v[22], d2));
            let b10 = rotl::<1, 63>(xor(v[1], d1));
            let b11 = rotl::<6, 58>(xor(v[7], d2));
            let b12 = rotl::<25, 39>(xor(v[13], d3));
            let b13 = rotl::<8, 56>(xor(v[19], d4));
            let b14 = rotl::<18, 46>(xor(v[20], d0));
            let b15 = rotl::<27, 37>(xor(v[4], d4));
            let b16 = rotl::<36, 28>(xor(v[5], d0));
            let b17 = rotl::<10, 54>(xor(v[11], d1));
            let b18 = rotl::<15, 49>(xor(v[17], d2));
            let b19 = rotl::<56, 8>(xor(v[23], d3));
            let b20 = rotl::<62, 2>(xor(v[2], d2));
            let b21 = rotl::<55, 9>(xor(v[8], d3));
            let b22 = rotl::<39, 25>(xor(v[14], d4));
            let b23 = rotl::<41, 23>(xor(v[15], d0));
            let b24 = rotl::<2, 62>(xor(v[21], d1));
            v[0] = xor(xor(b0, andnot(b1, b2)), rc);
            v[1] = xor(b1, andnot(b2, b3));
            v[2] = xor(b2, andnot(b3, b4));
            v[3] = xor(b3, andnot(b4, b0));
            v[4] = xor(b4, andnot(b0, b1));
            v[5] = xor(b5, andnot(b6, b7));
            v[6] = xor(b6, andnot(b7, b8));
            v[7] = xor(b7, andnot(b8, b9));
            v[8] = xor(b8, andnot(b9, b5));
            v[9] = xor(b9, andnot(b5, b6));
            v[10] = xor(b10, andnot(b11, b12));
            v[11] = xor(b11, andnot(b12, b13));
            v[12] = xor(b12, andnot(b13, b14));
            v[13] = xor(b13, andnot(b14, b10));
            v[14] = xor(b14, andnot(b10, b11));
            v[15] = xor(b15, andnot(b16, b17));
            v[16] = xor(b16, andnot(b17, b18));
            v[17] = xor(b17, andnot(b18, b19));
            v[18] = xor(b18, andnot(b19, b15));
            v[19] = xor(b19, andnot(b15, b16));
            v[20] = xor(b20, andnot(b21, b22));
            v[21] = xor(b21, andnot(b22, b23));
            v[22] = xor(b22, andnot(b23, b24));
            v[23] = xor(b23, andnot(b24, b20));
            v[24] = xor(b24, andnot(b20, b21));
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn keccak_p_x4(state: &mut [u64; 100], rounds: usize) {
        unsafe {
            let p = state.as_mut_ptr();
            let mut v = [_mm256_setzero_si256(); 25];
            for (i, vi) in v.iter_mut().enumerate() {
                *vi = _mm256_loadu_si256(p.add(4 * i) as *const __m256i);
            }
            for &rc in RC[24 - rounds..].iter() {
                round(&mut v, _mm256_set1_epi64x(rc as i64));
            }
            for (i, vi) in v.iter().enumerate() {
                _mm256_storeu_si256(p.add(4 * i) as *mut __m256i, *vi);
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod neon_sha3 {
    use crate::hash::keccak::RC;
    use core::arch::aarch64::*;

    /// One Keccak-p round on two states (one per 64-bit lane) with the
    /// FEAT_SHA3 instructions: θ's five-way parities are two `eor3`s each,
    /// the `c[x-1] ^ rotl(c[x+1], 1)` mixers one `rax1` each, the fused
    /// θ-update/ρ/π one `xar` per lane (`rotr(a ^ d, 64 - ρ)`), and χ one
    /// `bcax` per lane (`a ^ (!b & c)`), so the plain χ form needs no lane
    /// complementing. Same data flow as the scalar / AVX rounds.
    #[inline(always)]
    unsafe fn round(a: &mut [uint64x2_t; 25], rc: uint64x2_t) {
        unsafe {
            let c0 = veor3q_u64(veor3q_u64(a[0], a[5], a[10]), a[15], a[20]);
            let c1 = veor3q_u64(veor3q_u64(a[1], a[6], a[11]), a[16], a[21]);
            let c2 = veor3q_u64(veor3q_u64(a[2], a[7], a[12]), a[17], a[22]);
            let c3 = veor3q_u64(veor3q_u64(a[3], a[8], a[13]), a[18], a[23]);
            let c4 = veor3q_u64(veor3q_u64(a[4], a[9], a[14]), a[19], a[24]);
            let d0 = vrax1q_u64(c4, c1);
            let d1 = vrax1q_u64(c0, c2);
            let d2 = vrax1q_u64(c1, c3);
            let d3 = vrax1q_u64(c2, c4);
            let d4 = vrax1q_u64(c3, c0);
            let b0 = veorq_u64(a[0], d0);
            let b1 = vxarq_u64::<{ 64 - 44 }>(a[6], d1);
            let b2 = vxarq_u64::<{ 64 - 43 }>(a[12], d2);
            let b3 = vxarq_u64::<{ 64 - 21 }>(a[18], d3);
            let b4 = vxarq_u64::<{ 64 - 14 }>(a[24], d4);
            let b5 = vxarq_u64::<{ 64 - 28 }>(a[3], d3);
            let b6 = vxarq_u64::<{ 64 - 20 }>(a[9], d4);
            let b7 = vxarq_u64::<{ 64 - 3 }>(a[10], d0);
            let b8 = vxarq_u64::<{ 64 - 45 }>(a[16], d1);
            let b9 = vxarq_u64::<{ 64 - 61 }>(a[22], d2);
            let b10 = vxarq_u64::<{ 64 - 1 }>(a[1], d1);
            let b11 = vxarq_u64::<{ 64 - 6 }>(a[7], d2);
            let b12 = vxarq_u64::<{ 64 - 25 }>(a[13], d3);
            let b13 = vxarq_u64::<{ 64 - 8 }>(a[19], d4);
            let b14 = vxarq_u64::<{ 64 - 18 }>(a[20], d0);
            let b15 = vxarq_u64::<{ 64 - 27 }>(a[4], d4);
            let b16 = vxarq_u64::<{ 64 - 36 }>(a[5], d0);
            let b17 = vxarq_u64::<{ 64 - 10 }>(a[11], d1);
            let b18 = vxarq_u64::<{ 64 - 15 }>(a[17], d2);
            let b19 = vxarq_u64::<{ 64 - 56 }>(a[23], d3);
            let b20 = vxarq_u64::<{ 64 - 62 }>(a[2], d2);
            let b21 = vxarq_u64::<{ 64 - 55 }>(a[8], d3);
            let b22 = vxarq_u64::<{ 64 - 39 }>(a[14], d4);
            let b23 = vxarq_u64::<{ 64 - 41 }>(a[15], d0);
            let b24 = vxarq_u64::<{ 64 - 2 }>(a[21], d1);
            // χ: a[i] = b[i] ^ (!b[i+1] & b[i+2]) = bcax(b[i], b[i+2], b[i+1]).
            a[0] = veorq_u64(vbcaxq_u64(b0, b2, b1), rc);
            a[1] = vbcaxq_u64(b1, b3, b2);
            a[2] = vbcaxq_u64(b2, b4, b3);
            a[3] = vbcaxq_u64(b3, b0, b4);
            a[4] = vbcaxq_u64(b4, b1, b0);
            a[5] = vbcaxq_u64(b5, b7, b6);
            a[6] = vbcaxq_u64(b6, b8, b7);
            a[7] = vbcaxq_u64(b7, b9, b8);
            a[8] = vbcaxq_u64(b8, b5, b9);
            a[9] = vbcaxq_u64(b9, b6, b5);
            a[10] = vbcaxq_u64(b10, b12, b11);
            a[11] = vbcaxq_u64(b11, b13, b12);
            a[12] = vbcaxq_u64(b12, b14, b13);
            a[13] = vbcaxq_u64(b13, b10, b14);
            a[14] = vbcaxq_u64(b14, b11, b10);
            a[15] = vbcaxq_u64(b15, b17, b16);
            a[16] = vbcaxq_u64(b16, b18, b17);
            a[17] = vbcaxq_u64(b17, b19, b18);
            a[18] = vbcaxq_u64(b18, b15, b19);
            a[19] = vbcaxq_u64(b19, b16, b15);
            a[20] = vbcaxq_u64(b20, b22, b21);
            a[21] = vbcaxq_u64(b21, b23, b22);
            a[22] = vbcaxq_u64(b22, b24, b23);
            a[23] = vbcaxq_u64(b23, b20, b24);
            a[24] = vbcaxq_u64(b24, b21, b20);
        }
    }

    #[target_feature(enable = "sha3")]
    pub(super) unsafe fn keccak_p_x2(state: &mut [u64; 50], rounds: usize) {
        unsafe {
            let p = state.as_mut_ptr();
            let mut a = [vdupq_n_u64(0); 25];
            for (i, ai) in a.iter_mut().enumerate() {
                *ai = vld1q_u64(p.add(2 * i));
            }
            for &rc in RC[24 - rounds..].iter() {
                round(&mut a, vdupq_n_u64(rc));
            }
            for (i, ai) in a.iter().enumerate() {
                vst1q_u64(p.add(2 * i), *ai);
            }
        }
    }
}

/// Parallel one-shot Keccak sponges over short (single-block) inputs, squeezed
/// a rate block at a time — the shape of the FIPS 203/204/205 expansion XOFs
/// (`SHAKE(seed ‖ indices)` squeezed until rejection sampling finishes).
///
/// Generic over the lane count so one implementation serves every kernel;
/// instantiate `KeccakXn<LANES8>` when [`supported8`], `KeccakXn<LANES>` when
/// [`supported`], and `KeccakXn<LANES2>` when [`supported2`]. The state array
/// is always sized for the widest kernel and only its `25 * L` prefix is
/// used, because `[u64; 25 * L]` needs unstable generic-const-expressions to
/// spell.
pub(crate) struct KeccakXn<const L: usize> {
    /// Interleaved states: lane `i` of stream `l` at `L * i + l`.
    state: [u64; MAX_STATE],
    rate: usize,
    /// Whether the state still holds the first, not-yet-extracted block
    /// (produced by the absorb permutation).
    fresh: bool,
}

impl<const L: usize> KeccakXn<L> {
    /// Absorbs `msgs[l]` into stream `l` with domain-separation byte `pad`.
    /// Each message must be shorter than `rate` (a single padded block).
    ///
    /// Callers must have checked [`supported`] (for `L == LANES`),
    /// [`supported8`] (for `L == LANES8`) or [`supported2`] (for
    /// `L == LANES2`).
    ///
    /// # Panics
    ///
    /// Panics unless `rate` is a multiple of 8 no larger than [`MAX_RATE`] and
    /// every message is shorter than `rate`. These are real assertions, not
    /// `debug_assert!`s: an over-long message would place the domain byte
    /// outside the absorbed `block[..rate]` region, silently producing a sponge
    /// with no domain separation and non-injective padding that diverges from
    /// the scalar [`super::keccak::Keccak`] on AVX2/AVX-512 hosts only. They run
    /// once per sponge, not per block, so the cost is nil.
    pub(crate) fn new(rate: usize, msgs: [&[u8]; L], pad: u8) -> Self {
        assert!(
            rate <= MAX_RATE && rate.is_multiple_of(8),
            "Keccak rate must be a multiple of 8 and at most MAX_RATE"
        );
        // Absorb straight into `me.state` (rather than a local array moved
        // in afterwards) so no stray copy of the un-permuted, secret-bearing
        // state is left behind on the stack; `me` is wiped on drop.
        let mut me = KeccakXn {
            state: [0u64; MAX_STATE],
            rate,
            fresh: true,
        };
        // `block` holds the last padded input in the clear (e.g. ML-KEM's
        // `sigma || nonce`): wiped before returning.
        let mut block = [0u8; MAX_RATE];
        for (l, msg) in msgs.iter().enumerate() {
            assert!(
                msg.len() < rate,
                "each absorbed message must be shorter than the rate"
            );
            block[..rate].fill(0);
            block[..msg.len()].copy_from_slice(msg);
            block[msg.len()] ^= pad;
            block[rate - 1] ^= 0x80;
            for (i, chunk) in block[..rate].chunks_exact(8).enumerate() {
                me.state[L * i + l] = u64::from_le_bytes(chunk.try_into().unwrap());
            }
        }
        super::zeroize::zero_bytes(&mut block);
        me.permute();
        me
    }

    /// Applies the 24-round permutation with the kernel matching `L`.
    fn permute(&mut self) {
        match L {
            #[cfg(target_arch = "x86_64")]
            LANES => {
                let st: &mut [u64; 25 * LANES] = (&mut self.state[..25 * LANES])
                    .try_into()
                    .expect("prefix is exactly 25 * LANES words");
                keccak_p_x4(st, 24);
            }
            #[cfg(target_arch = "x86_64")]
            LANES8 => keccak_p_x8(&mut self.state, 24),
            #[cfg(target_arch = "aarch64")]
            LANES2 => {
                let st: &mut [u64; 25 * LANES2] = (&mut self.state[..25 * LANES2])
                    .try_into()
                    .expect("prefix is exactly 25 * LANES2 words");
                keccak_p_x2(st, 24);
            }
            _ => unreachable!("no Keccak kernel of this lane count on this architecture"),
        }
    }

    /// Squeezes the next `rate` bytes of every stream into `out[l][..rate]`.
    pub(crate) fn squeeze_blocks(&mut self, out: &mut [[u8; MAX_RATE]; L]) {
        if self.fresh {
            self.fresh = false;
        } else {
            self.permute();
        }
        for (l, lane_out) in out.iter_mut().enumerate() {
            for (i, chunk) in lane_out[..self.rate].chunks_exact_mut(8).enumerate() {
                chunk.copy_from_slice(&self.state[L * i + l].to_le_bytes());
            }
        }
    }

    /// Best-effort wipe of the sponge states (for secret-seeded streams such as
    /// the CBD noise PRF).
    pub(crate) fn zeroize(&mut self) {
        // Only the `25 * L` prefix is ever written; the rest of the
        // widest-kernel-sized array stays at its initial zero.
        super::zeroize::zero_words(&mut self.state[..25 * L]);
    }
}

/// Sponges seeded with secret material (SLH-DSA's PRF/Hash calls, ML-KEM's CBD
/// noise) must not leave that material in freed stack/heap; ML-KEM and ML-DSA
/// call [`KeccakXn::zeroize`] explicitly, this makes it automatic everywhere.
impl<const L: usize> Drop for KeccakXn<L> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::keccak::keccak_p;

    /// A tiny xorshift for reproducible pseudo-random test states.
    fn xorshift(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    /// The aarch64 2-way kernel must match two independent scalar
    /// permutations, for every round count the crate uses, over random
    /// states.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn keccak_p_x2_matches_scalar() {
        std::eprintln!(
            "keccak_p_x2: sha3={}",
            if supported2() { "RUNNING" } else { "SKIPPED" },
        );
        if !supported2() {
            return;
        }
        let mut seed = 0x1234_5678_9abc_def0u64;
        for trial in 0..60 {
            let rounds = [24usize, 12, 14][trial % 3];
            let mut scalar = [[0u64; 25]; LANES2];
            let mut interleaved = [0u64; 50];
            for (l, st) in scalar.iter_mut().enumerate() {
                for (i, w) in st.iter_mut().enumerate() {
                    *w = xorshift(&mut seed);
                    interleaved[LANES2 * i + l] = *w;
                }
            }
            keccak_p_x2(&mut interleaved, rounds);
            for (l, st) in scalar.iter_mut().enumerate() {
                keccak_p(st, rounds);
                for (i, w) in st.iter().enumerate() {
                    assert_eq!(
                        interleaved[LANES2 * i + l],
                        *w,
                        "trial {trial} rounds {rounds}: lane {i} stream {l}"
                    );
                }
            }
        }
    }

    /// The 4-way kernel must match four independent scalar permutations,
    /// for both supported round counts, over random states.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn keccak_p_x4_matches_scalar() {
        std::eprintln!(
            "keccak_mb: avx2={} avx512={}",
            if supported() { "RUNNING" } else { "SKIPPED" },
            if supported8() { "RUNNING" } else { "SKIPPED" },
        );
        if !supported() {
            return;
        }
        let mut seed = 0x1234_5678_9abc_def0u64;
        for trial in 0..50 {
            let rounds = if trial % 2 == 0 { 24 } else { 12 };
            let mut scalar = [[0u64; 25]; LANES];
            let mut interleaved = [0u64; 100];
            for (l, st) in scalar.iter_mut().enumerate() {
                for (i, w) in st.iter_mut().enumerate() {
                    *w = xorshift(&mut seed);
                    interleaved[4 * i + l] = *w;
                }
            }
            keccak_p_x4(&mut interleaved, rounds);
            for (l, st) in scalar.iter_mut().enumerate() {
                keccak_p(st, rounds);
                for (i, w) in st.iter().enumerate() {
                    assert_eq!(
                        interleaved[4 * i + l],
                        *w,
                        "trial {trial} rounds {rounds}: lane {i} stream {l}"
                    );
                }
            }
        }
    }

    /// `KeccakXn` streams must be byte-identical to `L` scalar SHAKE sponges
    /// over the same messages, for every available lane width.
    #[test]
    fn keccak_sponge_matches_scalar_shake() {
        #[cfg(target_arch = "x86_64")]
        if supported() {
            sponge_matches_scalar::<LANES>();
        }
        #[cfg(target_arch = "x86_64")]
        if supported8() {
            sponge_matches_scalar::<LANES8>();
        }
        #[cfg(target_arch = "aarch64")]
        if supported2() {
            sponge_matches_scalar::<LANES2>();
        }
    }

    /// The lane width every `KeccakXn` test below instantiates.
    #[cfg(target_arch = "x86_64")]
    const TEST_LANES: usize = LANES;
    #[cfg(target_arch = "aarch64")]
    const TEST_LANES: usize = LANES2;

    /// A message at least as long as the rate would push the domain byte past
    /// `block[..rate]`, dropping domain separation entirely. The check must
    /// fire in release builds too, so it is a real `assert!`.
    #[test]
    #[should_panic(expected = "shorter than the rate")]
    fn absorb_rejects_message_at_or_above_rate() {
        let msg = [0u8; 136];
        let msgs: [&[u8]; TEST_LANES] = [&msg[..]; TEST_LANES];
        let _ = KeccakXn::<TEST_LANES>::new(136, msgs, 0x1F);
    }

    /// Likewise for a rate the interleaved block buffer cannot hold.
    #[test]
    #[should_panic(expected = "multiple of 8")]
    fn absorb_rejects_oversized_rate() {
        let msg = [0u8; 4];
        let msgs: [&[u8]; TEST_LANES] = [&msg[..]; TEST_LANES];
        let _ = KeccakXn::<TEST_LANES>::new(MAX_RATE + 8, msgs, 0x1F);
    }

    fn sponge_matches_scalar<const L: usize>() {
        for &(rate, pad) in &[(168usize, 0x1Fu8), (136, 0x1F)] {
            let msgs_buf: [[u8; 34]; L] =
                core::array::from_fn(|l| core::array::from_fn(|i| (l * 37 + i) as u8));
            let msgs: [&[u8]; L] = core::array::from_fn(|l| &msgs_buf[l][..]);
            let mut x = KeccakXn::<L>::new(rate, msgs, pad);
            let mut blocks = [[0u8; MAX_RATE]; L];
            let mut scalars: [crate::hash::keccak::Keccak; L] = core::array::from_fn(|l| {
                let mut k = crate::hash::keccak::Keccak::new(rate);
                k.update(&msgs_buf[l]);
                k.finalize(pad);
                k
            });
            for block_idx in 0..5 {
                x.squeeze_blocks(&mut blocks);
                for (l, k) in scalars.iter_mut().enumerate() {
                    let mut expect = [0u8; MAX_RATE];
                    k.squeeze(&mut expect[..rate]);
                    assert_eq!(
                        &blocks[l][..rate],
                        &expect[..rate],
                        "lanes {L} rate {rate} stream {l} block {block_idx}"
                    );
                }
            }
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests_x8 {
    use super::*;
    use crate::hash::keccak::keccak_p;

    fn xorshift(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    /// The 8-way kernel must match eight independent scalar permutations, for
    /// both supported round counts, over random states.
    #[test]
    fn keccak_p_x8_matches_scalar() {
        std::eprintln!(
            "keccak_p_x8: avx512={}",
            if supported8() { "RUNNING" } else { "SKIPPED" },
        );
        if !supported8() {
            return;
        }
        let mut seed = 0x0f1e_2d3c_4b5a_6978u64;
        for trial in 0..50 {
            let rounds = if trial % 2 == 0 { 24 } else { 12 };
            let mut scalar = [[0u64; 25]; LANES8];
            let mut interleaved = [0u64; MAX_STATE];
            for (l, st) in scalar.iter_mut().enumerate() {
                for (i, w) in st.iter_mut().enumerate() {
                    *w = xorshift(&mut seed);
                    interleaved[LANES8 * i + l] = *w;
                }
            }
            keccak_p_x8(&mut interleaved, rounds);
            for (l, st) in scalar.iter_mut().enumerate() {
                keccak_p(st, rounds);
                for (i, w) in st.iter().enumerate() {
                    assert_eq!(
                        interleaved[LANES8 * i + l],
                        *w,
                        "trial {trial} rounds {rounds}: lane {i} stream {l}"
                    );
                }
            }
        }
    }
}
