//! MQOM's symmetric primitives (spec §2.5.5–2.5.6): the SHAKE-based `XOF`,
//! the block cipher `Enc` (AES-128, Rijndael-256-256 truncated to 192 bits,
//! Rijndael-256-256), the counter-mode `PRG`, the salt tweaks and the
//! seed-derivation / seed-commitment / linear-orthomorphism helpers.
//!
//! In MQOM the cipher *key* is always public (a tweaked salt, a public
//! equation seed, or a key derived from the public signature identifier),
//! while the *plaintext* is often secret (GGM seeds). The data path is
//! therefore constant time — the crate's AES, and Rijndael-256 built on the
//! bare AES round (hardware `AESENC`/`AESE` or the table-free bitsliced
//! round) — whereas the Rijndael-256 key schedule uses a plain S-box table,
//! which only ever sees public keys.

use super::params::{MAX_LDA, Params};
use crate::cipher::{Aes128, AesRounds, BlockCipher};
use crate::hash::{ExtendableOutput, Shake128, Shake256, XofReader};

// ---------------------------------------------------------------------------
// XOF
// ---------------------------------------------------------------------------

/// SHAKE128 (λ = 128) or SHAKE256 (λ ∈ {192, 256}).
pub(crate) enum Xof {
    S128(Shake128),
    S256(Shake256),
}

/// The squeezing half of [`Xof`].
pub(crate) enum XofOut {
    S128(<Shake128 as ExtendableOutput>::Reader),
    S256(<Shake256 as ExtendableOutput>::Reader),
}

impl Xof {
    /// A fresh XOF absorbing the one-byte domain separator `dom` first.
    pub(crate) fn new(p: &Params, dom: u8) -> Self {
        let mut x = if p.lda == 16 {
            Xof::S128(Shake128::new())
        } else {
            Xof::S256(Shake256::new())
        };
        x.update(&[dom]);
        x
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Xof::S128(x) => x.update(data),
            Xof::S256(x) => x.update(data),
        }
    }

    pub(crate) fn finish(self) -> XofOut {
        match self {
            Xof::S128(x) => XofOut::S128(x.finalize_xof()),
            Xof::S256(x) => XofOut::S256(x.finalize_xof()),
        }
    }

    /// Finalizes and squeezes `out.len()` bytes.
    pub(crate) fn finish_into(self, out: &mut [u8]) {
        self.finish().read(out);
    }
}

impl XofOut {
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        match self {
            XofOut::S128(r) => r.read(out),
            XofOut::S256(r) => r.read(out),
        }
    }
}

/// `XOF_dom(parts…)` squeezed into `out`.
pub(crate) fn xof(p: &Params, dom: u8, parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Xof::new(p, dom);
    for part in parts {
        x.update(part);
    }
    x.finish_into(out);
}

// ---------------------------------------------------------------------------
// Rijndael-256-256 on the AES round
// ---------------------------------------------------------------------------

/// The AES / Rijndael S-box, computed at compile time. Used only by the
/// Rijndael-256 key schedule, whose keys are always public in MQOM.
const SBOX: [u8; 256] = build_sbox();

const fn gf_mul_const(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    r
}

const fn build_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        // x^254 = x^-1 (0 ↦ 0).
        let mut inv = 1u8;
        let mut k = 0;
        while k < 254 {
            inv = gf_mul_const(inv, x as u8);
            k += 1;
        }
        if x == 0 {
            inv = 0;
        }
        let b = inv;
        s[x] = b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
        x += 1;
    }
    s
}

const RCON: [u8; 15] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d,
];

/// Rijndael with a 256-bit block (`Nb = 8`) and a 256-bit key (`Nk = 8`,
/// 14 rounds).
pub(crate) struct Rijndael256 {
    /// 15 round keys of 32 bytes (column-major, like the state).
    rk: [[u8; 32]; 15],
    rounds: AesRounds,
    /// The x86-64 AES-NI batch kernel is usable.
    hw: bool,
}

/// `t[i] = s[PERM[i]]` makes the per-half AES `ShiftRows` (row offsets
/// 0, 1, 2, 3 within 4 columns) act as Rijndael-256's `ShiftRows` (row
/// offsets 0, 1, 3, 4 across 8 columns). `SubBytes` is byte-wise, so the
/// permutation can be applied before the AES round.
const PERM: [usize; 32] = build_perm();

const fn build_perm() -> [usize; 32] {
    const C: [usize; 4] = [0, 1, 3, 4];
    let mut p = [0usize; 32];
    let mut h = 0;
    while h < 2 {
        let mut d = 0;
        while d < 4 {
            let mut r = 0;
            while r < 4 {
                let src_col = (4 * h + (d + 4 - r) % 4 + C[r]) % 8;
                p[4 * (4 * h + d) + r] = 4 * src_col + r;
                r += 1;
            }
            d += 1;
        }
        h += 1;
    }
    p
}

#[inline(always)]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ ((x >> 7).wrapping_neg() & 0x1b)
}

/// `InvMixColumns` on the four columns of a 16-byte half state (constant
/// time: `xtime` only).
#[inline]
fn inv_mix_columns(s: &mut [u8; 16]) {
    for col in s.chunks_exact_mut(4) {
        let u = xtime(xtime(col[0] ^ col[2]));
        let v = xtime(xtime(col[1] ^ col[3]));
        let (a0, a1, a2, a3) = (col[0] ^ u, col[1] ^ v, col[2] ^ u, col[3] ^ v);
        let t = a0 ^ a1 ^ a2 ^ a3;
        col[0] = a0 ^ t ^ xtime(a0 ^ a1);
        col[1] = a1 ^ t ^ xtime(a1 ^ a2);
        col[2] = a2 ^ t ^ xtime(a2 ^ a3);
        col[3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

impl Rijndael256 {
    /// Expands a 32-byte (public) key.
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u8; 4 * 120];
        w[..32].copy_from_slice(key);
        for i in 8..120 {
            let mut t = [w[4 * i - 4], w[4 * i - 3], w[4 * i - 2], w[4 * i - 1]];
            if i % 8 == 0 {
                t = [
                    SBOX[t[1] as usize] ^ RCON[i / 8],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                    SBOX[t[0] as usize],
                ];
            } else if i % 8 == 4 {
                t = [
                    SBOX[t[0] as usize],
                    SBOX[t[1] as usize],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                ];
            }
            for j in 0..4 {
                w[4 * i + j] = w[4 * (i - 8) + j] ^ t[j];
            }
        }
        let mut rk = [[0u8; 32]; 15];
        for (r, k) in rk.iter_mut().enumerate() {
            k.copy_from_slice(&w[32 * r..32 * r + 32]);
        }
        Rijndael256 {
            rk,
            rounds: AesRounds::detect(),
            hw: x86::available(),
        }
    }

    /// Encrypts the 32-byte blocks of `blocks` in place.
    pub(crate) fn encrypt_blocks(&self, blocks: &mut [u8]) {
        if self.hw {
            x86::encrypt_blocks(&self.rk, blocks);
            return;
        }
        let mut b = [0u8; 32];
        for blk in blocks.chunks_exact_mut(32) {
            b.copy_from_slice(blk);
            self.encrypt_block(&mut b);
            blk.copy_from_slice(&b);
        }
        crate::zeroize::Zeroize::zeroize(&mut b);
    }

    /// Encrypts one 32-byte block in place.
    pub(crate) fn encrypt_block(&self, b: &mut [u8; 32]) {
        let mut s = [0u8; 32];
        for i in 0..32 {
            s[i] = b[i] ^ self.rk[0][i];
        }
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        for r in 1..15 {
            for i in 0..16 {
                lo[i] = s[PERM[i]];
                hi[i] = s[PERM[16 + i]];
            }
            let (klo, khi) = if r < 14 {
                let k = &self.rk[r];
                (
                    k[..16].try_into().expect("16 bytes"),
                    k[16..].try_into().expect("16 bytes"),
                )
            } else {
                ([0u8; 16], [0u8; 16])
            };
            lo = self.rounds.round(lo, klo);
            hi = self.rounds.round(hi, khi);
            s[..16].copy_from_slice(&lo);
            s[16..].copy_from_slice(&hi);
        }
        // The last round has no MixColumns: undo the one AESENC applied.
        inv_mix_columns(&mut lo);
        inv_mix_columns(&mut hi);
        for i in 0..16 {
            b[i] = lo[i] ^ self.rk[14][i];
            b[16 + i] = hi[i] ^ self.rk[14][16 + i];
        }
        crate::zeroize::Zeroize::zeroize(&mut s);
        crate::zeroize::Zeroize::zeroize(&mut lo);
        crate::zeroize::Zeroize::zeroize(&mut hi);
    }
}

/// Rijndael-256 on AES-NI: the state is two XMM halves; before each
/// `AESENC` the bytes are permuted by `PERM` (two `PSHUFB` per half) so that
/// the per-half `ShiftRows` acts as Rijndael-256's, and the final round is a
/// plain `AESENCLAST`. Four blocks are interleaved to fill the AES pipeline.
/// The shuffle masks are constants, so the kernel is constant time.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[allow(unsafe_code)]
mod x86 {
    use super::PERM;
    use core::arch::x86_64::*;

    /// `PSHUFB` masks: for output half `h`, the bytes taken from input
    /// half `g` (`0x80` = zero).
    const MASKS: [[[u8; 16]; 2]; 2] = build_masks();

    const fn build_masks() -> [[[u8; 16]; 2]; 2] {
        let mut m = [[[0x80u8; 16]; 2]; 2];
        let mut h = 0;
        while h < 2 {
            let mut i = 0;
            while i < 16 {
                let src = PERM[16 * h + i];
                m[h][src / 16][i] = (src % 16) as u8;
                i += 1;
            }
            h += 1;
        }
        m
    }

    #[inline]
    pub(super) fn available() -> bool {
        !crate::ct::force_portable() && crate::cpu::aes() && crate::cpu::ssse3()
    }

    pub(super) fn encrypt_blocks(rk: &[[u8; 32]; 15], blocks: &mut [u8]) {
        // SAFETY: only called when `available()` confirmed AES-NI and SSSE3.
        unsafe { encrypt_blocks_ni(rk, blocks) }
    }

    #[target_feature(enable = "aes,ssse3")]
    unsafe fn encrypt_blocks_ni(rk: &[[u8; 32]; 15], blocks: &mut [u8]) {
        let ld = |p: &[u8]| {
            debug_assert!(p.len() >= 16);
            // SAFETY: `p` has at least 16 bytes; unaligned load.
            unsafe { _mm_loadu_si128(p.as_ptr() as *const __m128i) }
        };
        let mut k = [[_mm_setzero_si128(); 2]; 15];
        for r in 0..15 {
            k[r][0] = ld(&rk[r][..16]);
            k[r][1] = ld(&rk[r][16..]);
        }
        let m00 = ld(&MASKS[0][0]);
        let m01 = ld(&MASKS[0][1]);
        let m10 = ld(&MASKS[1][0]);
        let m11 = ld(&MASKS[1][1]);
        let perm = |a: __m128i, b: __m128i| {
            (
                _mm_or_si128(_mm_shuffle_epi8(a, m00), _mm_shuffle_epi8(b, m01)),
                _mm_or_si128(_mm_shuffle_epi8(a, m10), _mm_shuffle_epi8(b, m11)),
            )
        };
        const W: usize = 4;
        for chunk in blocks.chunks_mut(32 * W) {
            let cnt = chunk.len() / 32;
            let mut s = [[_mm_setzero_si128(); 2]; W];
            for j in 0..cnt {
                s[j][0] = _mm_xor_si128(ld(&chunk[32 * j..]), k[0][0]);
                s[j][1] = _mm_xor_si128(ld(&chunk[32 * j + 16..]), k[0][1]);
            }
            for r in 1..14 {
                for st in s.iter_mut().take(cnt) {
                    let (a, b) = perm(st[0], st[1]);
                    st[0] = _mm_aesenc_si128(a, k[r][0]);
                    st[1] = _mm_aesenc_si128(b, k[r][1]);
                }
            }
            for (j, st) in s.iter().enumerate().take(cnt) {
                let (a, b) = perm(st[0], st[1]);
                let o0 = _mm_aesenclast_si128(a, k[14][0]);
                let o1 = _mm_aesenclast_si128(b, k[14][1]);
                // SAFETY: block `j` of `chunk` holds 32 bytes; unaligned stores.
                unsafe {
                    _mm_storeu_si128(chunk[32 * j..].as_mut_ptr() as *mut __m128i, o0);
                    _mm_storeu_si128(chunk[32 * j + 16..].as_mut_ptr() as *mut __m128i, o1);
                }
            }
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
mod x86 {
    #[inline]
    pub(super) fn available() -> bool {
        false
    }
    pub(super) fn encrypt_blocks(_rk: &[[u8; 32]; 15], _blocks: &mut [u8]) {
        unreachable!("no AES-NI kernel on this target")
    }
}

// ---------------------------------------------------------------------------
// Enc
// ---------------------------------------------------------------------------

/// `Enc` keyed with a λ-bit key: AES-128, Rijndael-256-256 truncated to
/// 192 bits (key and block zero-padded, output truncated), or
/// Rijndael-256-256.
// Short-lived and stack-only (one per key); boxing the Rijndael schedule
// would add a heap allocation per GGM node in the one-tree variant.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Enc {
    A128(Aes128),
    R256 { r: Rijndael256, lda: usize },
}

impl Enc {
    /// Keys `Enc` with the first λ bytes of `key`.
    pub(crate) fn new(lda: usize, key: &[u8]) -> Self {
        if lda == 16 {
            Enc::A128(Aes128::new(key[..16].try_into().expect("16 bytes")))
        } else {
            let mut k = [0u8; 32];
            k[..lda].copy_from_slice(&key[..lda]);
            Enc::R256 {
                r: Rijndael256::new(&k),
                lda,
            }
        }
    }

    /// Encrypts the λ-byte blocks of `blocks` in place.
    pub(crate) fn encrypt(&self, blocks: &mut [u8]) {
        match self {
            Enc::A128(a) => a.encrypt_blocks(blocks),
            Enc::R256 { r, lda: 32 } => r.encrypt_blocks(blocks),
            Enc::R256 { r, lda } => {
                // Rijndael-256-256 truncated: zero-pad each 24-byte block.
                const B: usize = 32;
                let mut buf = [0u8; 32 * B];
                for chunk in blocks.chunks_mut(B * lda) {
                    let cnt = chunk.len() / lda;
                    for (d, s) in buf.chunks_exact_mut(32).zip(chunk.chunks_exact(*lda)) {
                        d[..*lda].copy_from_slice(s);
                        d[*lda..].fill(0);
                    }
                    r.encrypt_blocks(&mut buf[..32 * cnt]);
                    for (s, d) in buf.chunks_exact(32).zip(chunk.chunks_exact_mut(*lda)) {
                        d.copy_from_slice(&s[..*lda]);
                    }
                }
                crate::zeroize::Zeroize::zeroize(&mut buf[..]);
            }
        }
    }
}

/// `PRG(seed, len)`: `Enc_seed(0) ‖ Enc_seed(1) ‖ …` with λ-byte
/// little-endian counters, truncated to `out.len()` bytes.
pub(crate) fn prg(p: &Params, seed: &[u8], out: &mut [u8]) {
    let lda = p.lda;
    let enc = Enc::new(lda, seed);
    let mut buf = [0u8; 64 * MAX_LDA];
    let mut ctr: u32 = 0;
    for chunk in out.chunks_mut(64 * lda) {
        let nblocks = chunk.len().div_ceil(lda);
        for b in buf[..nblocks * lda].chunks_exact_mut(lda) {
            b.fill(0);
            b[..4].copy_from_slice(&ctr.to_le_bytes());
            ctr += 1;
        }
        enc.encrypt(&mut buf[..nblocks * lda]);
        chunk.copy_from_slice(&buf[..chunk.len()]);
    }
}

// ---------------------------------------------------------------------------
// Seed helpers
// ---------------------------------------------------------------------------

/// `tweak_salt` selectors.
pub(crate) const SEL_BLC_LEFT: u32 = 0;
pub(crate) const SEL_BLC_RIGHT: u32 = 1;
pub(crate) const SEL_GGM: u32 = 2;
pub(crate) const SEL_SEED_EXPAND: u32 = 3;

/// `index_identifier(e, j) = e + 64·j`.
#[inline]
pub(crate) fn index_id(e: usize, j: usize) -> u32 {
    (e + 64 * j) as u32
}

/// `TweakSalt(salt, sel, v)`: the salt with its last 2 (`-ct`) or 3 (`-ot`)
/// bytes replaced by `sel + 4·v` in little endian. Returns λ bytes.
pub(crate) fn tweak_salt(p: &Params, salt: &[u8], sel: u32, v: u32) -> [u8; MAX_LDA] {
    let mut t = [0u8; MAX_LDA];
    let lda = p.lda;
    let ns = p.sep_bytes();
    t[..lda].copy_from_slice(&salt[..lda]);
    let tw = (sel + 4 * v).to_le_bytes();
    t[lda - ns..lda].copy_from_slice(&tw[..ns]);
    t
}

/// `Enc` keyed with `TweakSalt(salt, sel, v)`.
#[inline]
pub(crate) fn tweaked_enc(p: &Params, salt: &[u8], sel: u32, v: u32) -> Enc {
    Enc::new(p.lda, &tweak_salt(p, salt, sel, v))
}

/// The linear orthomorphism `ψ(L ‖ R) = (L ⊕ R) ‖ L`, XORed into `out`.
#[inline]
pub(crate) fn xor_lin_ortho(seed: &[u8], out: &mut [u8]) {
    let h = seed.len() / 2;
    for i in 0..h {
        out[i] ^= seed[i] ^ seed[h + i];
        out[h + i] ^= seed[i];
    }
}

/// `SeedDerive` on a batch of λ-byte seeds under one key:
/// `out[k] = Enc(seed[k]) ⊕ ψ(seed[k])`.
pub(crate) fn seed_derive_batch(p: &Params, enc: &Enc, seeds: &[u8], out: &mut [u8]) {
    let lda = p.lda;
    out.copy_from_slice(seeds);
    enc.encrypt(out);
    for (o, s) in out.chunks_exact_mut(lda).zip(seeds.chunks_exact(lda)) {
        xor_lin_ortho(s, o);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Textbook byte-wise Rijndael-256-256 (the specification's
    /// `rijndael.py`).
    fn ref_rijndael256(key: &[u8; 32], pt: &[u8; 32]) -> [u8; 32] {
        let r = Rijndael256::new(key); // the key schedule is shared
        let mut s = *pt;
        let ark = |s: &mut [u8; 32], k: &[u8; 32]| {
            for i in 0..32 {
                s[i] ^= k[i];
            }
        };
        ark(&mut s, &r.rk[0]);
        for round in 1..15 {
            for b in s.iter_mut() {
                *b = SBOX[*b as usize];
            }
            let old = s;
            const C: [usize; 4] = [0, 1, 3, 4];
            for c in 0..8 {
                for row in 0..4 {
                    s[4 * c + row] = old[4 * ((c + C[row]) % 8) + row];
                }
            }
            if round < 14 {
                for col in s.chunks_exact_mut(4) {
                    let [a0, a1, a2, a3] = [col[0], col[1], col[2], col[3]];
                    let t = a0 ^ a1 ^ a2 ^ a3;
                    col[0] = a0 ^ t ^ xtime(a0 ^ a1);
                    col[1] = a1 ^ t ^ xtime(a1 ^ a2);
                    col[2] = a2 ^ t ^ xtime(a2 ^ a3);
                    col[3] = a3 ^ t ^ xtime(a3 ^ a0);
                }
            }
            ark(&mut s, &r.rk[round]);
        }
        s
    }

    #[test]
    fn sbox_known_values() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
    }

    #[test]
    fn rijndael256_matches_textbook() {
        for t in 0..8u8 {
            let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(t + 3) ^ t);
            let pt: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x1d) ^ (t << 4));
            let mut ct = pt;
            let r = Rijndael256::new(&key);
            r.encrypt_block(&mut ct);
            let expect = ref_rijndael256(&key, &pt);
            assert_eq!(ct, expect);
            // The batch path (AES-NI where available), across a partial
            // interleave group.
            let mut many = [0u8; 32 * 5];
            for (i, b) in many.chunks_exact_mut(32).enumerate() {
                b.copy_from_slice(&pt);
                b[0] ^= i as u8;
            }
            r.encrypt_blocks(&mut many);
            for (i, b) in many.chunks_exact(32).enumerate() {
                let mut p = pt;
                p[0] ^= i as u8;
                assert_eq!(b, &ref_rijndael256(&key, &p)[..]);
            }
        }
    }

    /// The key schedule against the Rijndael reference: for Nk = Nb = 4
    /// the same recurrence gives AES-128, so check the shared word rule on
    /// the FIPS-197 A.3 AES-256 key (Nk = 8): its first round keys.
    #[test]
    fn key_schedule_fips197_aes256() {
        let key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let r = Rijndael256::new(&key);
        // w[8..16] of FIPS-197 A.3 (the Nk = 8 recurrence is Nb-independent).
        assert_eq!(
            &r.rk[1][..8],
            &[0x9b, 0xa3, 0x54, 0x11, 0x8e, 0x69, 0x25, 0xaf]
        );
        assert_eq!(&r.rk[1][16..20], &[0xa8, 0xb0, 0x9c, 0x1a]);
    }
}
