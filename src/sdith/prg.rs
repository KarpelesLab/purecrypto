//! SDitH v3's block-cipher PRGs (spec §3.2.1–3.2.2) and the two
//! proof-of-work variants (§3.2.6).
//!
//! * Category I: AES-128 (the crate's constant-time AES, hardware or
//!   bitsliced).
//! * Category III: Rijndael-256-256 keyed with `seed ‖ 0^64`; the seed tree
//!   and the seed commitments keep the low 192 bits of each block
//!   (`LSB_192`), the VOLE keystream and the matrix PRG the whole block.
//! * Category V: Rijndael-256-256.
//!
//! Rijndael-256 (256-bit block, 256-bit key, 14 rounds, ShiftRows offsets
//! 0/1/3/4) runs either on AES-NI — each round is two `AESENC` on the two
//! 128-bit halves after a fixed byte permutation that turns AES's ShiftRows
//! into Rijndael-256's — or portably on the crate's bitsliced AES S-box
//! (32 bytes = one Rijndael-256 state per S-box evaluation). Both are
//! constant time: the only data-dependent operation is the S-box, which is
//! the instruction or the boolean circuit.

use crate::cipher::aes::gf::sub_words;
use crate::cipher::{Aes128, BlockCipher};

/// Rijndael-256 ShiftRows offsets per row.
const SHIFTS: [usize; 4] = [0, 1, 3, 4];

/// Key-schedule round constants (14 are used).
const RCON: [u8; 14] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d,
];

/// Rijndael-256 ShiftRows as a byte gather: `out[i] = in[SR[i]]`.
const SR: [u8; 32] = {
    let mut t = [0u8; 32];
    let mut c = 0;
    while c < 8 {
        let mut r = 0;
        while r < 4 {
            t[4 * c + r] = (4 * ((c + SHIFTS[r]) % 8) + r) as u8;
            r += 1;
        }
        c += 1;
    }
    t
};

/// The permutation `Q` with `AES-ShiftRows(Q(x)) = Rijndael256-ShiftRows(x)`
/// on each 128-bit half (`y[i] = x[Q[i]]`), so that one `AESENC` per half
/// computes a Rijndael-256 round.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const Q: [u8; 32] = {
    let mut t = [0u8; 32];
    let mut h = 0;
    while h < 2 {
        let mut c = 0;
        while c < 4 {
            let mut r = 0;
            while r < 4 {
                t[h * 16 + 4 * ((c + r) % 4) + r] = (4 * ((4 * h + c + SHIFTS[r]) % 8) + r) as u8;
                r += 1;
            }
            c += 1;
        }
        h += 1;
    }
    t
};

/// A Rijndael-256 key: the raw key for the AES-NI path (which expands it
/// on the fly, interleaved with the encryption), or the expanded round keys
/// (15 × 32 bytes) for the portable path.
#[derive(Clone)]
pub(crate) struct R256 {
    key: [u8; 32],
    rk: [u8; 480],
    /// Whether the AES-NI path is used (always false off x86-64).
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    hw: bool,
}

impl Drop for R256 {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.key);
        crate::zeroize::Zeroize::zeroize(&mut self.rk);
    }
}

/// Keys per multi-key batch.
pub(crate) const MULTI: usize = 8;

/// SubWord on the portable bitsliced S-box.
#[inline]
fn sub_word_soft(w: u32) -> u32 {
    let mut s = [w as u64, 0, 0, 0];
    sub_words(&mut s, false);
    let out = s[0] as u32;
    crate::zeroize::Zeroize::zeroize(&mut s);
    out
}

/// One portable Rijndael-256 round on `s` (32 little-endian bytes as four
/// words): SubBytes, ShiftRows, MixColumns (unless `last`), AddRoundKey.
#[inline]
fn round_soft(s: &mut [u64; 4], rk: &[u8], last: bool) {
    sub_words(s, false);
    let mut b = [0u8; 32];
    for (i, w) in s.iter().enumerate() {
        b[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    let mut p = [0u8; 32];
    for i in 0..32 {
        p[i] = b[SR[i] as usize];
    }
    for i in 0..4 {
        let mut w = u64::from_le_bytes(p[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        if !last {
            w = mix_columns2(w);
        }
        s[i] = w ^ u64::from_le_bytes(rk[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    crate::zeroize::Zeroize::zeroize(&mut b);
    crate::zeroize::Zeroize::zeroize(&mut p);
}

/// `xtime` on every byte.
#[inline(always)]
fn xtime8(x: u64) -> u64 {
    ((x & 0x7f7f_7f7f_7f7f_7f7f) << 1) ^ (((x >> 7) & 0x0101_0101_0101_0101) * 0x1b)
}

/// Rotates each 32-bit column right by `8k` bits: byte `r` takes byte `r+k`.
#[inline(always)]
fn rot_col(x: u64, k: u32) -> u64 {
    let low = (u32::MAX >> (8 * k)) as u64 * 0x0000_0001_0000_0001;
    ((x >> (8 * k)) & low) | ((x << (32 - 8 * k)) & !low)
}

/// MixColumns on the two columns held in `x`.
#[inline(always)]
fn mix_columns2(x: u64) -> u64 {
    let r1 = rot_col(x, 1);
    let t = x ^ r1;
    xtime8(t) ^ r1 ^ rot_col(t, 2)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod hw {
    #![allow(unsafe_code)]
    use core::arch::x86_64::*;

    use super::MULTI;

    /// Whether the AES-NI kernels may be used.
    #[inline]
    pub(super) fn available() -> bool {
        crate::cpu::aes()
            && crate::cpu::sse2()
            && crate::cpu::ssse3()
            && !crate::ct::force_portable()
    }

    /// `RotWord(w3)` broadcast to all four words.
    #[inline(always)]
    unsafe fn rwbc() -> __m128i {
        // SAFETY: SSE2 is baseline on x86_64.
        unsafe { _mm_set1_epi32(0x0c0f_0e0d) }
    }

    /// `w3` broadcast to all four words.
    #[inline(always)]
    unsafe fn wbc() -> __m128i {
        // SAFETY: SSE2 is baseline on x86_64.
        unsafe { _mm_set1_epi32(0x0f0e_0d0c) }
    }

    /// `g ⊕ w ⊕ (w ≪ 32) ⊕ (w ≪ 64) ⊕ (w ≪ 96)`: one key-schedule step.
    #[inline(always)]
    unsafe fn cascade(w: __m128i, g: __m128i) -> __m128i {
        // SAFETY: SSE2 is enabled by every caller.
        unsafe {
            let a = _mm_xor_si128(w, _mm_slli_si128(w, 4));
            let t = _mm_xor_si128(a, _mm_slli_si128(a, 8));
            _mm_xor_si128(t, g)
        }
    }

    /// Byte-gather masks of the pre-round permutation `Q`: for output half
    /// `h`, the bytes taken from the input's low half and from its high
    /// half.
    struct Masks {
        lo: [__m128i; 2],
        hi: [__m128i; 2],
    }

    #[inline(always)]
    unsafe fn masks() -> Masks {
        let mut idx = [[0x80u8; 16]; 4];
        for h in 0..2 {
            for i in 0..16 {
                let q = super::Q[16 * h + i];
                if q < 16 {
                    idx[h][i] = q;
                } else {
                    idx[2 + h][i] = q - 16;
                }
            }
        }
        // SAFETY: 16-byte unaligned loads from 16-byte arrays.
        unsafe {
            Masks {
                lo: [
                    _mm_loadu_si128(idx[0].as_ptr().cast()),
                    _mm_loadu_si128(idx[1].as_ptr().cast()),
                ],
                hi: [
                    _mm_loadu_si128(idx[2].as_ptr().cast()),
                    _mm_loadu_si128(idx[3].as_ptr().cast()),
                ],
            }
        }
    }

    /// `Q` applied to the state `(a, b)`.
    #[inline(always)]
    unsafe fn permute(m: &Masks, a: __m128i, b: __m128i) -> (__m128i, __m128i) {
        // SAFETY: SSSE3 is enabled by every caller.
        unsafe {
            (
                _mm_or_si128(_mm_shuffle_epi8(a, m.lo[0]), _mm_shuffle_epi8(b, m.hi[0])),
                _mm_or_si128(_mm_shuffle_epi8(a, m.lo[1]), _mm_shuffle_epi8(b, m.hi[1])),
            )
        }
    }

    /// Rijndael-256 key schedules of `n ≤ MULTI` keys (`lo`, `hi` halves)
    /// into `rk[j][2r], rk[j][2r + 1]`.
    #[inline(always)]
    unsafe fn r256_expand(
        lo: &mut [__m128i],
        hi: &mut [__m128i],
        rk: &mut [[__m128i; 30]],
        n: usize,
    ) {
        // SAFETY: AES-NI, SSE2 and SSSE3 are enabled by every caller.
        unsafe {
            for j in 0..n {
                rk[j][0] = lo[j];
                rk[j][1] = hi[j];
            }
            for r in 0..14 {
                let rc = _mm_set1_epi32(super::RCON[r] as i32);
                for j in 0..n {
                    lo[j] = cascade(
                        lo[j],
                        _mm_aesenclast_si128(_mm_shuffle_epi8(hi[j], rwbc()), rc),
                    );
                }
                for j in 0..n {
                    hi[j] = cascade(
                        hi[j],
                        _mm_aesenclast_si128(_mm_shuffle_epi8(lo[j], wbc()), _mm_setzero_si128()),
                    );
                    rk[j][2 * r + 2] = lo[j];
                    rk[j][2 * r + 3] = hi[j];
                }
            }
        }
    }

    /// Rijndael-256 encryption of the 32-byte blocks of `buf`, block `i`
    /// under key `i / nblk`.
    #[inline(always)]
    unsafe fn r256_encrypt(rk: &[[__m128i; 30]], buf: &mut [u8], nblk: usize) {
        // SAFETY (whole body): unaligned loads / stores of 16-byte halves of
        // 32-byte blocks inside `buf`; the instruction sets are enabled by
        // every caller.
        unsafe {
            let m = masks();
            let total = buf.len() / 32;
            let p = buf.as_mut_ptr();
            let mut start = 0;
            while start < total {
                // At most 8 blocks (16 registers) in flight.
                let cnt = (total - start).min(8);
                let mut a = [_mm_setzero_si128(); 8];
                let mut b = [_mm_setzero_si128(); 8];
                let mut kid = [0usize; 8];
                for i in 0..cnt {
                    kid[i] = (start + i) / nblk;
                    let k = &rk[kid[i]];
                    a[i] = _mm_xor_si128(_mm_loadu_si128(p.add(32 * (start + i)).cast()), k[0]);
                    b[i] =
                        _mm_xor_si128(_mm_loadu_si128(p.add(32 * (start + i) + 16).cast()), k[1]);
                }
                for r in 1..15 {
                    for i in 0..cnt {
                        let k = &rk[kid[i]];
                        let (x, y) = permute(&m, a[i], b[i]);
                        if r < 14 {
                            a[i] = _mm_aesenc_si128(x, k[2 * r]);
                            b[i] = _mm_aesenc_si128(y, k[2 * r + 1]);
                        } else {
                            a[i] = _mm_aesenclast_si128(x, k[2 * r]);
                            b[i] = _mm_aesenclast_si128(y, k[2 * r + 1]);
                        }
                    }
                }
                for i in 0..cnt {
                    _mm_storeu_si128(p.add(32 * (start + i)).cast(), a[i]);
                    _mm_storeu_si128(p.add(32 * (start + i) + 16).cast(), b[i]);
                }
                start += cnt;
            }
        }
    }

    #[target_feature(enable = "aes,sse2,ssse3")]
    unsafe fn r256_one_inner(key: &[u8; 32], blocks: &mut [u8]) {
        // SAFETY: in-bounds unaligned loads of the 32-byte key.
        unsafe {
            let mut lo = [_mm_loadu_si128(key.as_ptr().cast())];
            let mut hi = [_mm_loadu_si128(key.as_ptr().add(16).cast())];
            let mut rk = [[_mm_setzero_si128(); 30]; 1];
            r256_expand(&mut lo, &mut hi, &mut rk, 1);
            r256_encrypt(&rk, blocks, usize::MAX);
            wipe(&mut rk);
            lo[0] = _mm_setzero_si128();
            hi[0] = _mm_setzero_si128();
            core::hint::black_box((&lo, &hi));
        }
    }

    /// Rijndael-256 under one key; requires [`available`].
    pub(super) fn r256_one(key: &[u8; 32], blocks: &mut [u8]) {
        // SAFETY: only reached when `available()` returned true.
        unsafe { r256_one_inner(key, blocks) }
    }

    #[inline(always)]
    fn wipe(rk: &mut [[__m128i; 30]]) {
        for k in rk.iter_mut() {
            for x in k.iter_mut() {
                // SAFETY: SSE2 is baseline on x86_64.
                *x = unsafe { _mm_setzero_si128() };
            }
        }
        core::hint::black_box(&rk);
    }

    #[target_feature(enable = "aes,sse2,ssse3")]
    unsafe fn multi_inner(lb: usize, keys: &[u8], n: usize, buf: &mut [u8], nblk: usize) {
        // SAFETY (whole body): unaligned loads from `keys` (`n · lb`
        // bytes, read 16 / 8 bytes at a time strictly inside each key) and
        // in-bounds loads / stores of the blocks of `buf`.
        unsafe {
            let kp = keys.as_ptr();
            if lb == 16 {
                // AES-128: schedules interleaved over the keys, then all
                // blocks round by round.
                let mut rk = [[_mm_setzero_si128(); 11]; MULTI];
                let mut k = [_mm_setzero_si128(); MULTI];
                for j in 0..n {
                    k[j] = _mm_loadu_si128(kp.add(16 * j).cast());
                    rk[j][0] = k[j];
                }
                for r in 0..10 {
                    let rc = _mm_set1_epi32(super::RCON[r] as i32);
                    for j in 0..n {
                        let g = _mm_aesenclast_si128(_mm_shuffle_epi8(k[j], rwbc()), rc);
                        k[j] = cascade(k[j], g);
                        rk[j][r + 1] = k[j];
                    }
                }
                let p = buf.as_mut_ptr();
                let total = buf.len() / 16;
                let mut start = 0;
                while start < total {
                    let cnt = (total - start).min(16);
                    let mut s = [_mm_setzero_si128(); 16];
                    let mut kid = [0usize; 16];
                    for i in 0..cnt {
                        kid[i] = (start + i) / nblk;
                        s[i] = _mm_xor_si128(
                            _mm_loadu_si128(p.add(16 * (start + i)).cast()),
                            rk[kid[i]][0],
                        );
                    }
                    for r in 1..10 {
                        for i in 0..cnt {
                            s[i] = _mm_aesenc_si128(s[i], rk[kid[i]][r]);
                        }
                    }
                    for i in 0..cnt {
                        s[i] = _mm_aesenclast_si128(s[i], rk[kid[i]][10]);
                        _mm_storeu_si128(p.add(16 * (start + i)).cast(), s[i]);
                    }
                    start += cnt;
                }
                for x in rk.iter_mut().flatten().chain(k.iter_mut()) {
                    *x = _mm_setzero_si128();
                }
                core::hint::black_box((&rk, &k));
            } else {
                let mut lo = [_mm_setzero_si128(); MULTI];
                let mut hi = [_mm_setzero_si128(); MULTI];
                for j in 0..n {
                    lo[j] = _mm_loadu_si128(kp.add(lb * j).cast());
                    hi[j] = if lb == 32 {
                        _mm_loadu_si128(kp.add(lb * j + 16).cast())
                    } else {
                        // `seed ‖ 0^64` (category III).
                        _mm_loadl_epi64(kp.add(lb * j + 16).cast())
                    };
                }
                let mut rk = [[_mm_setzero_si128(); 30]; MULTI];
                r256_expand(&mut lo, &mut hi, &mut rk, n);
                r256_encrypt(&rk, buf, nblk);
                wipe(&mut rk);
                for x in lo.iter_mut().chain(hi.iter_mut()) {
                    *x = _mm_setzero_si128();
                }
                core::hint::black_box((&lo, &hi));
            }
        }
    }

    /// See [`super::encrypt_multi`]; requires [`available`].
    pub(super) fn multi(lb: usize, keys: &[u8], n: usize, buf: &mut [u8], nblk: usize) {
        // `multi_inner` reads the keys through raw pointers: these checks
        // keep this safe wrapper sound for any input.
        assert!(matches!(lb, 16 | 24 | 32) && n <= MULTI);
        assert!(keys.len() >= n * lb);
        // SAFETY: only reached when `available()` returned true; `keys`
        // holds `n ≤ MULTI` keys of a supported length (checked above).
        unsafe { multi_inner(lb, keys, n, buf, nblk) }
    }
}

/// Encrypts, for each of the `n ≤ MULTI` seeds in `keys` (`λ/8` bytes
/// each, consecutive), its `nblk` consecutive blocks of `buf` under the
/// category's cipher keyed with that seed (the multi-key batch of the seed
/// tree and the leaf expansion; the hardware path interleaves the keys).
pub(crate) fn encrypt_multi(lb: usize, keys: &[u8], n: usize, buf: &mut [u8], nblk: usize) {
    assert!(n <= MULTI && keys.len() >= n * lb);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if hw::available() {
        hw::multi(lb, keys, n, buf, nblk);
        return;
    }
    let bs = if lb == 16 { 16 } else { 32 };
    for (j, chunk) in buf.chunks_mut(nblk * bs).take(n).enumerate() {
        Bc::new(lb, &keys[j * lb..(j + 1) * lb]).encrypt_blocks(chunk);
    }
}

/// The Rijndael-256 (Nk = Nb = 8, Nr = 14) key schedule with the given
/// SubWord.
#[inline(always)]
fn expand_with(key: &[u8; 32], rk: &mut [u8; 480], sub: impl Fn(u32) -> u32) {
    let mut w = [0u32; 120];
    for (wi, k) in w.iter_mut().zip(key.chunks_exact(4)) {
        *wi = u32::from_le_bytes(k.try_into().expect("4 bytes"));
    }
    for i in 8..120 {
        let mut t = w[i - 1];
        if i % 8 == 0 {
            t = sub(t.rotate_right(8)) ^ RCON[i / 8 - 1] as u32;
        } else if i % 8 == 4 {
            t = sub(t);
        }
        w[i] = w[i - 8] ^ t;
    }
    for (o, wi) in rk.chunks_exact_mut(4).zip(w.iter()) {
        o.copy_from_slice(&wi.to_le_bytes());
    }
    crate::zeroize::Zeroize::zeroize(&mut w);
}

impl R256 {
    /// Keys Rijndael-256 with a 32-byte key.
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if hw::available() {
            return R256 {
                key: *key,
                rk: [0; 480],
                hw: true,
            };
        }
        let mut rk = [0u8; 480];
        expand_with(key, &mut rk, sub_word_soft);
        R256 {
            key: [0; 32],
            rk,
            hw: false,
        }
    }

    /// Encrypts every 32-byte block of `blocks` in place.
    pub(crate) fn encrypt_blocks(&self, blocks: &mut [u8]) {
        debug_assert_eq!(blocks.len() % 32, 0);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if self.hw {
            hw::r256_one(&self.key, blocks);
            return;
        }
        for blk in blocks.chunks_exact_mut(32) {
            let mut s = [0u64; 4];
            for (i, w) in s.iter_mut().enumerate() {
                *w = u64::from_le_bytes(blk[8 * i..8 * i + 8].try_into().expect("8 bytes"));
                *w ^= u64::from_le_bytes(self.rk[8 * i..8 * i + 8].try_into().expect("8 bytes"));
            }
            for r in 1..15 {
                round_soft(&mut s, &self.rk[32 * r..32 * r + 32], r == 14);
            }
            for (i, w) in s.iter().enumerate() {
                blk[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
            }
            crate::zeroize::Zeroize::zeroize(&mut s);
        }
    }
}

// ---------------------------------------------------------------------------
// The per-category keyed cipher
// ---------------------------------------------------------------------------

/// The block cipher of a category keyed with a λ-bit seed: AES-128 (I),
/// Rijndael-256 with key `seed ‖ 0^64` (III), Rijndael-256 (V).
// Short-lived and on the stack: boxing the Rijndael-256 key would cost an
// allocation per seed.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Bc {
    Aes(Aes128),
    Rij(R256),
}

/// Batch size (bytes) for counter-mode encryption.
const BATCH: usize = 16 * 32;

impl Bc {
    /// Keys the category's cipher with the first `λ/8` bytes of `seed`.
    #[inline]
    pub(crate) fn new(lambda_bytes: usize, seed: &[u8]) -> Self {
        if lambda_bytes == 16 {
            Bc::Aes(Aes128::new(seed[..16].try_into().expect("16 bytes")))
        } else {
            let mut k = [0u8; 32];
            k[..lambda_bytes].copy_from_slice(&seed[..lambda_bytes]);
            let c = Bc::Rij(R256::new(&k));
            crate::zeroize::Zeroize::zeroize(&mut k);
            c
        }
    }

    /// Keys AES-128 or Rijndael-256 directly with a 16- or 32-byte key (the
    /// cipher-based proof of work).
    pub(crate) fn with_key(key: &[u8]) -> Self {
        if key.len() == 16 {
            Bc::Aes(Aes128::new(key.try_into().expect("16 bytes")))
        } else {
            Bc::Rij(R256::new(key.try_into().expect("32 bytes")))
        }
    }

    /// The block size in bytes (16 or 32).
    #[inline(always)]
    pub(crate) fn block(&self) -> usize {
        match self {
            Bc::Aes(_) => 16,
            Bc::Rij(_) => 32,
        }
    }

    /// Encrypts the blocks of `buf` in place.
    #[inline]
    pub(crate) fn encrypt_blocks(&self, buf: &mut [u8]) {
        match self {
            Bc::Aes(a) => a.encrypt_blocks(buf),
            Bc::Rij(r) => r.encrypt_blocks(buf),
        }
    }

    /// Counter mode: block `j` (for `j` in `start..start + n`) is `base`
    /// with the little-endian `j` XORed into its low 32 bits — the
    /// little-endian increment of the reference's CTR-LE, valid because the
    /// callers' bases are zero wherever the counter reaches. The first
    /// `take` bytes of each output block are written consecutively to
    /// `out` (`out.len()` must be a multiple of `take`, or the last block is
    /// cut short).
    pub(crate) fn ctr(&self, base: &[u8; 32], start: u32, take: usize, out: &mut [u8]) {
        let bs = self.block();
        let mut buf = [0u8; BATCH];
        let mut j = start;
        for chunk in out.chunks_mut((BATCH / bs) * take) {
            let nb = chunk.len().div_ceil(take);
            for b in buf[..nb * bs].chunks_exact_mut(bs) {
                b.copy_from_slice(&base[..bs]);
                for (x, y) in b[..4].iter_mut().zip(j.to_le_bytes()) {
                    *x ^= y;
                }
                j = j.wrapping_add(1);
            }
            self.encrypt_blocks(&mut buf[..nb * bs]);
            for (o, b) in chunk.chunks_mut(take).zip(buf.chunks_exact(bs)) {
                o.copy_from_slice(&b[..o.len()]);
            }
        }
        crate::zeroize::Zeroize::zeroize(&mut buf);
    }
}

/// The seed-keyed PRG stream from a zero counter (`PRG(seed)` of §3.2.2: the
/// RSD solution sampler and the parity-check matrix expansion), read
/// sequentially.
pub(crate) struct Stream {
    bc: Bc,
    ctr: u32,
    buf: [u8; BATCH],
    pos: usize,
    len: usize,
}

impl Stream {
    pub(crate) fn new(lambda_bytes: usize, seed: &[u8]) -> Self {
        Stream {
            bc: Bc::new(lambda_bytes, seed),
            ctr: 0,
            buf: [0; BATCH],
            pos: 0,
            len: 0,
        }
    }

    /// The cipher block size in bytes.
    pub(crate) fn block(&self) -> usize {
        self.bc.block()
    }

    /// Fills `out` with the next bytes of the stream.
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        let mut off = 0;
        while off < out.len() {
            if self.pos == self.len {
                let zero = [0u8; 32];
                self.bc.ctr(&zero, self.ctr, self.bc.block(), &mut self.buf);
                self.ctr = self.ctr.wrapping_add((BATCH / self.bc.block()) as u32);
                self.pos = 0;
                self.len = BATCH;
            }
            let n = (out.len() - off).min(self.len - self.pos);
            out[off..off + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            off += n;
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Straightforward table-based Rijndael-256 (the Python reference).
    fn r256_ref(key: &[u8; 32], pt: &[u8; 32]) -> [u8; 32] {
        let sbox = |x: u8| crate::cipher::aes::gf::sub_byte(x);
        let mut rk = [[0u8; 32]; 15];
        rk[0] = *key;
        for r in 1..15 {
            let prev = rk[r - 1];
            let mut cur = [0u8; 32];
            for col in 0..8 {
                if col == 0 {
                    cur[0] = prev[0] ^ sbox(prev[29]) ^ RCON[r - 1];
                    cur[1] = prev[1] ^ sbox(prev[30]);
                    cur[2] = prev[2] ^ sbox(prev[31]);
                    cur[3] = prev[3] ^ sbox(prev[28]);
                } else if col == 4 {
                    for i in 0..4 {
                        cur[16 + i] = prev[16 + i] ^ sbox(cur[12 + i]);
                    }
                } else {
                    for i in 0..4 {
                        cur[4 * col + i] = prev[4 * col + i] ^ cur[4 * (col - 1) + i];
                    }
                }
            }
            rk[r] = cur;
        }
        let xt = |a: u8| (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        let mut s = *pt;
        for i in 0..32 {
            s[i] ^= rk[0][i];
        }
        for r in 1..15 {
            for x in s.iter_mut() {
                *x = sbox(*x);
            }
            let old = s;
            for i in 0..32 {
                s[i] = old[SR[i] as usize];
            }
            if r < 14 {
                for c in 0..8 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    for i in 0..4 {
                        s[4 * c + i] = xt(a[i])
                            ^ xt(a[(i + 1) % 4])
                            ^ a[(i + 1) % 4]
                            ^ a[(i + 2) % 4]
                            ^ a[(i + 3) % 4];
                    }
                }
            }
            for i in 0..32 {
                s[i] ^= rk[r][i];
            }
        }
        s
    }

    #[test]
    fn rijndael256_matches_reference() {
        for t in 0..8u8 {
            let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ t);
            let mut blocks = [0u8; 32 * 5];
            for (i, b) in blocks.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(11) ^ (t << 3);
            }
            let orig = blocks;
            R256::new(&key).encrypt_blocks(&mut blocks);
            for k in 0..5 {
                let pt: [u8; 32] = orig[32 * k..32 * k + 32].try_into().unwrap();
                assert_eq!(&blocks[32 * k..32 * k + 32], &r256_ref(&key, &pt));
            }
            // The portable path as well.
            let mut rk = [0u8; 480];
            expand_with(&key, &mut rk, sub_word_soft);
            let soft = R256 {
                key: [0; 32],
                rk,
                hw: false,
            };
            let mut b2 = orig;
            soft.encrypt_blocks(&mut b2);
            assert_eq!(b2, blocks);
        }
    }

    /// The multi-key batch equals one cipher per seed, for every category.
    #[test]
    fn encrypt_multi_matches_single_keys() {
        for lb in [16usize, 24, 32] {
            let bs = if lb == 16 { 16 } else { 32 };
            for n in [1usize, 3, MULTI] {
                let nblk = 11;
                let keys: alloc::vec::Vec<u8> = (0..n * lb)
                    .map(|i| (i as u8).wrapping_mul(29) ^ lb as u8)
                    .collect();
                let mut buf: alloc::vec::Vec<u8> = (0..n * nblk * bs)
                    .map(|i| (i as u8).wrapping_mul(7))
                    .collect();
                let mut expect = buf.clone();
                for (j, c) in expect.chunks_mut(nblk * bs).enumerate() {
                    Bc::new(lb, &keys[j * lb..]).encrypt_blocks(c);
                }
                encrypt_multi(lb, &keys, n, &mut buf, nblk);
                assert_eq!(buf, expect, "lb {lb} n {n}");
            }
        }
    }

    /// Too few key bytes for `n` keys is a panic, never an out-of-bounds
    /// read (on any backend).
    #[test]
    #[should_panic]
    fn encrypt_multi_rejects_short_keys() {
        let keys = [7u8; 32 * 3 - 1];
        let mut buf = [0u8; 3 * 32];
        encrypt_multi(32, &keys, 3, &mut buf, 1);
    }

    #[test]
    #[should_panic]
    fn encrypt_multi_rejects_too_many_keys() {
        let keys = [7u8; 16 * (MULTI + 1)];
        let mut buf = [0u8; 16 * (MULTI + 1)];
        encrypt_multi(16, &keys, MULTI + 1, &mut buf, 1);
    }
}
