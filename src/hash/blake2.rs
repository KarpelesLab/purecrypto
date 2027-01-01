//! BLAKE2 (RFC 7693): BLAKE2b (64-bit) and BLAKE2s (32-bit), unkeyed.
//!
//! The digest length is a parameter folded into the initial state, so the same
//! core produces BLAKE2b-256/384/512 and BLAKE2s-256. Keyed mode and a runtime
//! digest length are [`Blake2bMac`] / [`Blake2sMac`]; their
//! `try_new_with_salt_personal` constructors also set the parameter block's
//! salt and personalization (libsodium's
//! `crypto_generichash_blake2b_salt_personal`). Every type here implements
//! [`ExportableState`](super::ExportableState).

use super::zeroize::Schedule;
use super::{Digest, Mac};
use crate::ct::{Choice, ConstantTimeEq};

/// Error returned by the fallible BLAKE2 constructors ([`Blake2bMac::try_new`],
/// [`Blake2sMac::try_new`], [`Blake2xb::try_new`], [`Blake2xs::try_new`], …)
/// when a caller-chosen parameter is outside what RFC 7693 allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The output length is zero or exceeds the variant's maximum (64 bytes
    /// for BLAKE2b, 32 for BLAKE2s, `u32::MAX` / `u16::MAX` for the
    /// BLAKE2Xb / BLAKE2Xs XOF length field).
    InvalidOutputLength,
    /// The key exceeds half a block (64 bytes for BLAKE2b, 32 for BLAKE2s;
    /// RFC 7693 §2.5).
    KeyTooLong,
    /// The salt exceeds the parameter block's salt field (16 bytes for
    /// BLAKE2b, 8 for BLAKE2s).
    SaltTooLong,
    /// The personalization exceeds its parameter-block field (16 bytes for
    /// BLAKE2b, 8 for BLAKE2s).
    PersonalTooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidOutputLength => {
                f.write_str("BLAKE2 output length outside the variant's range")
            }
            Error::KeyTooLong => f.write_str("BLAKE2 key longer than half a block"),
            Error::SaltTooLong => f.write_str("BLAKE2 salt longer than the parameter field"),
            Error::PersonalTooLong => {
                f.write_str("BLAKE2 personalization longer than the parameter field")
            }
        }
    }
}

impl core::error::Error for Error {}

/// Message-word schedule (12 rounds). BLAKE2b uses all 12; BLAKE2s uses the
/// first 10.
#[rustfmt::skip]
const SIGMA: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

// ---- BLAKE2b (64-bit words, 128-byte blocks, 12 rounds) ----

const IV_B: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// BLAKE2b compression. The message words go to the caller's `w` and are left
/// there for it to wipe (see [`Schedule`]); `compress_s` likewise.
fn compress_b(
    h: &mut [u64; 8],
    block: &[u8; 128],
    t0: u64,
    t1: u64,
    last: bool,
    w: &mut Schedule<u64, 16>,
) {
    let m = w.get();
    for (word, chunk) in m.iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().unwrap());
    }

    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV_B);
    v[12] ^= t0;
    v[13] ^= t1;
    if last {
        v[14] ^= !0u64;
    }

    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(32);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(24);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(63);
        };
    }

    for s in SIGMA.iter() {
        g!(0, 4, 8, 12, m[s[0] as usize], m[s[1] as usize]);
        g!(1, 5, 9, 13, m[s[2] as usize], m[s[3] as usize]);
        g!(2, 6, 10, 14, m[s[4] as usize], m[s[5] as usize]);
        g!(3, 7, 11, 15, m[s[6] as usize], m[s[7] as usize]);
        g!(0, 5, 10, 15, m[s[8] as usize], m[s[9] as usize]);
        g!(1, 6, 11, 12, m[s[10] as usize], m[s[11] as usize]);
        g!(2, 7, 8, 13, m[s[12] as usize], m[s[13] as usize]);
        g!(3, 4, 9, 14, m[s[14] as usize], m[s[15] as usize]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

#[derive(Clone)]
struct Blake2bState {
    h: [u64; 8],
    t0: u64,
    t1: u64,
    buf: [u8; 128],
    buf_len: usize,
}

/// Builds a 64-byte BLAKE2b parameter block.
#[allow(clippy::too_many_arguments)]
fn param_b(
    digest_length: u8,
    key_length: u8,
    fanout: u8,
    depth: u8,
    leaf_length: u32,
    node_offset: u32,
    xof_length: u32,
    node_depth: u8,
    inner_length: u8,
) -> [u8; 64] {
    let mut p = [0u8; 64];
    p[0] = digest_length;
    p[1] = key_length;
    p[2] = fanout;
    p[3] = depth;
    p[4..8].copy_from_slice(&leaf_length.to_le_bytes());
    p[8..12].copy_from_slice(&node_offset.to_le_bytes());
    p[12..16].copy_from_slice(&xof_length.to_le_bytes());
    p[16] = node_depth;
    p[17] = inner_length;
    p
}

/// Initial state = IV XOR the parameter block, word by word.
fn iv_from_param_b(p: &[u8; 64]) -> [u64; 8] {
    let mut h = IV_B;
    for (i, hw) in h.iter_mut().enumerate() {
        *hw ^= u64::from_le_bytes(p[8 * i..8 * i + 8].try_into().unwrap());
    }
    h
}

impl Blake2bState {
    fn from_h(h: [u64; 8]) -> Self {
        Blake2bState {
            h,
            t0: 0,
            t1: 0,
            buf: [0u8; 128],
            buf_len: 0,
        }
    }

    fn new(outlen: usize) -> Self {
        Self::from_h(iv_from_param_b(&param_b(
            outlen as u8,
            0,
            1,
            1,
            0,
            0,
            0,
            0,
            0,
        )))
    }

    /// Keyed init: the key is processed as a zero-padded first block.
    ///
    /// RFC 7693 §3.3 prepends that block only when `keylen > 0`; an empty key
    /// must hash exactly like the unkeyed function of the same output length,
    /// so the zero block is skipped (feeding it would add a whole extra
    /// compression and change every digest).
    fn with_key(outlen: usize, key: &[u8]) -> Self {
        Self::with_key_salt_personal(outlen, key, &[], &[])
    }

    /// Keyed init with the parameter block's salt (bytes 32..48) and
    /// personalization (bytes 48..64) set; shorter values are zero-padded.
    /// Callers have checked `key.len() <= 64` and both fields `<= 16`.
    fn with_key_salt_personal(outlen: usize, key: &[u8], salt: &[u8], personal: &[u8]) -> Self {
        let mut p = param_b(outlen as u8, key.len() as u8, 1, 1, 0, 0, 0, 0, 0);
        p[32..32 + salt.len()].copy_from_slice(salt);
        p[48..48 + personal.len()].copy_from_slice(personal);
        let mut s = Self::from_h(iv_from_param_b(&p));
        if !key.is_empty() {
            let mut block = [0u8; 128];
            block[..key.len()].copy_from_slice(key);
            s.update(&block);
            super::zeroize::zero_bytes(&mut block);
        }
        s
    }

    fn inc(&mut self, n: u64) {
        let (t0, carry) = self.t0.overflowing_add(n);
        self.t0 = t0;
        if carry {
            self.t1 = self.t1.wrapping_add(1);
        }
    }

    /// Writes the chaining value, counter and buffer, then the digest length
    /// and BLAKE2Xb output length the wrapper supplies (see
    /// [`super::state`]).
    fn export_into(&self, w: &mut super::state::Writer<'_>, out_len: usize, xof_len: u32) {
        w.u64s(&self.h);
        w.u64(self.t0);
        w.u64(self.t1);
        w.buffer(&self.buf, self.buf_len);
        w.u8(out_len as u8);
        w.u32(xof_len);
    }

    /// Parses an [`export_into`](Self::export_into) state, returning it with
    /// its digest length and XOF length for the wrapper to check.
    fn import_from(
        r: &mut super::state::Reader<'_>,
    ) -> Result<(Self, usize, u32), super::StateError> {
        let h = r.u64s::<8>();
        let t0 = r.u64();
        let t1 = r.u64();
        let mut buf = [0u8; 128];
        // BLAKE2 holds back a full block (it might be the last), so 128 is a
        // valid count here.
        let buf_len = r.buffer(&mut buf, 128)?;
        let out_len = r.u8() as usize;
        let xof_len = r.u32();
        // Only whole blocks are counted before finalization, and once one has
        // been compressed at least one byte is always held back.
        if !t0.is_multiple_of(128)
            || ((t0 | t1) != 0 && buf_len == 0)
            || !(1..=64).contains(&out_len)
        {
            return Err(super::StateError::Inconsistent);
        }
        let st = Blake2bState {
            h,
            t0,
            t1,
            buf,
            buf_len,
        };
        Ok((st, out_len, xof_len))
    }

    /// Best-effort wipe of the chaining value and buffered block.
    fn zeroize(&mut self) {
        super::zeroize::zero_words(&mut self.h);
        super::zeroize::zero_bytes(&mut self.buf);
        self.t0 = 0;
        self.t1 = 0;
        self.buf_len = 0;
    }

    fn update(&mut self, mut data: &[u8]) {
        let mut w = Schedule::new();
        let fill = 128 - self.buf_len;
        // Only compress a full buffer when more data is known to follow, so the
        // final block is processed with the last-block flag in `finalize`.
        if data.len() > fill {
            self.buf[self.buf_len..].copy_from_slice(&data[..fill]);
            self.inc(128);
            compress_b(&mut self.h, &self.buf, self.t0, self.t1, false, &mut w);
            self.buf_len = 0;
            data = &data[fill..];
            while data.len() > 128 {
                let block: &[u8; 128] = data[..128].try_into().unwrap();
                self.inc(128);
                compress_b(&mut self.h, block, self.t0, self.t1, false, &mut w);
                data = &data[128..];
            }
        }
        self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
        self.buf_len += data.len();
    }

    fn finalize_into(&mut self, out: &mut [u8]) {
        self.inc(self.buf_len as u64);
        for b in self.buf[self.buf_len..].iter_mut() {
            *b = 0;
        }
        let mut w = Schedule::new();
        compress_b(&mut self.h, &self.buf, self.t0, self.t1, true, &mut w);

        let mut bytes = [0u8; 64];
        for (chunk, word) in bytes.chunks_exact_mut(8).zip(self.h.iter()) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out.copy_from_slice(&bytes[..out.len()]);

        // Finalization is terminal. The chaining value is the full untruncated
        // digest (and, keyed, key-derived), the buffer holds the message tail,
        // and `bytes` carries digest bytes past `out.len()`; wipe all three
        // rather than leaving them for the caller's (possibly `Drop`-less)
        // hasher.
        super::zeroize::zero_bytes(&mut bytes);
        self.zeroize();
    }
}

// ---- BLAKE2s (32-bit words, 64-byte blocks, 10 rounds) ----

const IV_S: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

fn compress_s(
    h: &mut [u32; 8],
    block: &[u8; 64],
    t0: u32,
    t1: u32,
    last: bool,
    w: &mut Schedule<u32, 16>,
) {
    let m = w.get();
    for (word, chunk) in m.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }

    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV_S);
    v[12] ^= t0;
    v[13] ^= t1;
    if last {
        v[14] ^= !0u32;
    }

    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(12);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(8);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(7);
        };
    }

    for s in SIGMA.iter().take(10) {
        g!(0, 4, 8, 12, m[s[0] as usize], m[s[1] as usize]);
        g!(1, 5, 9, 13, m[s[2] as usize], m[s[3] as usize]);
        g!(2, 6, 10, 14, m[s[4] as usize], m[s[5] as usize]);
        g!(3, 7, 11, 15, m[s[6] as usize], m[s[7] as usize]);
        g!(0, 5, 10, 15, m[s[8] as usize], m[s[9] as usize]);
        g!(1, 6, 11, 12, m[s[10] as usize], m[s[11] as usize]);
        g!(2, 7, 8, 13, m[s[12] as usize], m[s[13] as usize]);
        g!(3, 4, 9, 14, m[s[14] as usize], m[s[15] as usize]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

#[derive(Clone)]
struct Blake2sState {
    h: [u32; 8],
    t0: u32,
    t1: u32,
    buf: [u8; 64],
    buf_len: usize,
}

/// Builds a 32-byte BLAKE2s parameter block (`xof_length` is 16-bit here).
#[allow(clippy::too_many_arguments)]
fn param_s(
    digest_length: u8,
    key_length: u8,
    fanout: u8,
    depth: u8,
    leaf_length: u32,
    node_offset: u32,
    xof_length: u16,
    node_depth: u8,
    inner_length: u8,
) -> [u8; 32] {
    let mut p = [0u8; 32];
    p[0] = digest_length;
    p[1] = key_length;
    p[2] = fanout;
    p[3] = depth;
    p[4..8].copy_from_slice(&leaf_length.to_le_bytes());
    p[8..12].copy_from_slice(&node_offset.to_le_bytes());
    p[12..14].copy_from_slice(&xof_length.to_le_bytes());
    p[14] = node_depth;
    p[15] = inner_length;
    p
}

/// Initial state = IV XOR the parameter block, word by word.
fn iv_from_param_s(p: &[u8; 32]) -> [u32; 8] {
    let mut h = IV_S;
    for (i, hw) in h.iter_mut().enumerate() {
        *hw ^= u32::from_le_bytes(p[4 * i..4 * i + 4].try_into().unwrap());
    }
    h
}

impl Blake2sState {
    fn from_h(h: [u32; 8]) -> Self {
        Blake2sState {
            h,
            t0: 0,
            t1: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn new(outlen: usize) -> Self {
        Self::from_h(iv_from_param_s(&param_s(
            outlen as u8,
            0,
            1,
            1,
            0,
            0,
            0,
            0,
            0,
        )))
    }

    /// Keyed init: the key is processed as a zero-padded first block.
    ///
    /// As for BLAKE2b, RFC 7693 §3.3 prepends that block only when
    /// `keylen > 0`; an empty key must hash exactly like the unkeyed function.
    fn with_key(outlen: usize, key: &[u8]) -> Self {
        Self::with_key_salt_personal(outlen, key, &[], &[])
    }

    /// Keyed init with the parameter block's salt (bytes 16..24) and
    /// personalization (bytes 24..32) set; shorter values are zero-padded.
    /// Callers have checked `key.len() <= 32` and both fields `<= 8`.
    fn with_key_salt_personal(outlen: usize, key: &[u8], salt: &[u8], personal: &[u8]) -> Self {
        let mut p = param_s(outlen as u8, key.len() as u8, 1, 1, 0, 0, 0, 0, 0);
        p[16..16 + salt.len()].copy_from_slice(salt);
        p[24..24 + personal.len()].copy_from_slice(personal);
        let mut s = Self::from_h(iv_from_param_s(&p));
        if !key.is_empty() {
            let mut block = [0u8; 64];
            block[..key.len()].copy_from_slice(key);
            s.update(&block);
            super::zeroize::zero_bytes(&mut block);
        }
        s
    }

    fn inc(&mut self, n: u32) {
        let (t0, carry) = self.t0.overflowing_add(n);
        self.t0 = t0;
        if carry {
            self.t1 = self.t1.wrapping_add(1);
        }
    }

    /// As [`Blake2bState::export_into`], with a 16-bit BLAKE2Xs length.
    fn export_into(&self, w: &mut super::state::Writer<'_>, out_len: usize, xof_len: u16) {
        w.u32s(&self.h);
        w.u32(self.t0);
        w.u32(self.t1);
        w.buffer(&self.buf, self.buf_len);
        w.u8(out_len as u8);
        w.u16(xof_len);
    }

    /// As [`Blake2bState::import_from`].
    fn import_from(
        r: &mut super::state::Reader<'_>,
    ) -> Result<(Self, usize, u16), super::StateError> {
        let h = r.u32s::<8>();
        let t0 = r.u32();
        let t1 = r.u32();
        let mut buf = [0u8; 64];
        let buf_len = r.buffer(&mut buf, 64)?;
        let out_len = r.u8() as usize;
        let xof_len = r.u16();
        if !t0.is_multiple_of(64)
            || ((t0 | t1) != 0 && buf_len == 0)
            || !(1..=32).contains(&out_len)
        {
            return Err(super::StateError::Inconsistent);
        }
        let st = Blake2sState {
            h,
            t0,
            t1,
            buf,
            buf_len,
        };
        Ok((st, out_len, xof_len))
    }

    /// Best-effort wipe of the chaining value and buffered block.
    fn zeroize(&mut self) {
        super::zeroize::zero_words(&mut self.h);
        super::zeroize::zero_bytes(&mut self.buf);
        self.t0 = 0;
        self.t1 = 0;
        self.buf_len = 0;
    }

    fn update(&mut self, mut data: &[u8]) {
        let mut w = Schedule::new();
        let fill = 64 - self.buf_len;
        if data.len() > fill {
            self.buf[self.buf_len..].copy_from_slice(&data[..fill]);
            self.inc(64);
            compress_s(&mut self.h, &self.buf, self.t0, self.t1, false, &mut w);
            self.buf_len = 0;
            data = &data[fill..];
            while data.len() > 64 {
                let block: &[u8; 64] = data[..64].try_into().unwrap();
                self.inc(64);
                compress_s(&mut self.h, block, self.t0, self.t1, false, &mut w);
                data = &data[64..];
            }
        }
        self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
        self.buf_len += data.len();
    }

    fn finalize_into(&mut self, out: &mut [u8]) {
        self.inc(self.buf_len as u32);
        for b in self.buf[self.buf_len..].iter_mut() {
            *b = 0;
        }
        let mut w = Schedule::new();
        compress_s(&mut self.h, &self.buf, self.t0, self.t1, true, &mut w);

        let mut bytes = [0u8; 32];
        for (chunk, word) in bytes.chunks_exact_mut(4).zip(self.h.iter()) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out.copy_from_slice(&bytes[..out.len()]);

        // Terminal: wipe the chaining value, message tail and spare digest
        // bytes (see `Blake2bState::finalize_into`).
        super::zeroize::zero_bytes(&mut bytes);
        self.zeroize();
    }
}

/// Defines a BLAKE2b variant of the given output length.
macro_rules! blake2b {
    ($name:ident, $func:ident, $out:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name {
            state: Blake2bState,
        }
        impl Digest for $name {
            type Output = [u8; $out];
            type Block = [u8; 128];
            const OUTPUT_LEN: usize = $out;
            const BLOCK_LEN: usize = 128;
            #[inline]
            fn new() -> Self {
                $name {
                    state: Blake2bState::new($out),
                }
            }
            #[inline]
            fn zeroed_block() -> [u8; 128] {
                [0u8; 128]
            }
            #[inline]
            fn zeroed_output() -> [u8; $out] {
                [0u8; $out]
            }
            #[inline]
            fn update(&mut self, data: &[u8]) {
                self.state.update(data);
            }
            #[inline]
            fn finalize(mut self) -> [u8; $out] {
                let mut out = [0u8; $out];
                self.state.finalize_into(&mut out);
                out
            }
            #[inline]
            fn zeroize(&mut self) {
                self.state.zeroize();
            }
        }
        #[doc = $doc]
        #[inline]
        pub fn $func(data: &[u8]) -> [u8; $out] {
            $name::digest(data)
        }

        impl super::ExportableState for $name {
            const STATE_LEN: usize = BLAKE2B_STATE_LEN;
            type State = [u8; BLAKE2B_STATE_LEN];
            fn export_state(&self) -> Self::State {
                export_b(&self.state, $out, 0)
            }
            fn from_state(state: &[u8]) -> Result<Self, super::StateError> {
                let (state, out_len, xof_len) = import_b(state)?;
                if out_len != $out || xof_len != 0 {
                    return Err(super::StateError::WrongAlgorithm);
                }
                Ok($name { state })
            }
        }
    };
}

/// Serialized BLAKE2b state: header, `h`, `t0`, `t1`, `u8` count + 128-byte
/// buffer, digest length, `u32` XOF length.
const BLAKE2B_STATE_LEN: usize = 2 + 64 + 16 + 1 + 128 + 1 + 4;
/// Serialized BLAKE2s state: as BLAKE2b with 32-bit words, a 64-byte buffer
/// and a `u16` XOF length.
const BLAKE2S_STATE_LEN: usize = 2 + 32 + 8 + 1 + 64 + 1 + 2;

fn export_b(st: &Blake2bState, out_len: usize, xof_len: u32) -> [u8; BLAKE2B_STATE_LEN] {
    let mut out = [0u8; BLAKE2B_STATE_LEN];
    let mut w = super::state::Writer::new(&mut out, super::state::tag::BLAKE2B);
    st.export_into(&mut w, out_len, xof_len);
    w.finish();
    out
}

fn import_b(state: &[u8]) -> Result<(Blake2bState, usize, u32), super::StateError> {
    let mut r = super::state::Reader::new(state, super::state::tag::BLAKE2B, BLAKE2B_STATE_LEN)?;
    let parsed = Blake2bState::import_from(&mut r)?;
    r.finish();
    Ok(parsed)
}

fn export_s(st: &Blake2sState, out_len: usize, xof_len: u16) -> [u8; BLAKE2S_STATE_LEN] {
    let mut out = [0u8; BLAKE2S_STATE_LEN];
    let mut w = super::state::Writer::new(&mut out, super::state::tag::BLAKE2S);
    st.export_into(&mut w, out_len, xof_len);
    w.finish();
    out
}

fn import_s(state: &[u8]) -> Result<(Blake2sState, usize, u16), super::StateError> {
    let mut r = super::state::Reader::new(state, super::state::tag::BLAKE2S, BLAKE2S_STATE_LEN)?;
    let parsed = Blake2sState::import_from(&mut r)?;
    r.finish();
    Ok(parsed)
}

blake2b!(Blake2b256, blake2b256, 32, "BLAKE2b with a 256-bit digest.");
blake2b!(Blake2b384, blake2b384, 48, "BLAKE2b with a 384-bit digest.");
blake2b!(Blake2b512, blake2b512, 64, "BLAKE2b with a 512-bit digest.");

/// BLAKE2s with a 256-bit digest.
#[derive(Clone)]
pub struct Blake2s256 {
    state: Blake2sState,
}
impl Digest for Blake2s256 {
    type Output = [u8; 32];
    type Block = [u8; 64];
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
    #[inline]
    fn new() -> Self {
        Blake2s256 {
            state: Blake2sState::new(32),
        }
    }
    #[inline]
    fn zeroed_block() -> [u8; 64] {
        [0u8; 64]
    }
    #[inline]
    fn zeroed_output() -> [u8; 32] {
        [0u8; 32]
    }
    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }
    #[inline]
    fn finalize(mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.state.finalize_into(&mut out);
        out
    }
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
    }
}

/// BLAKE2s-256 of `data`.
#[inline]
pub fn blake2s256(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data)
}

impl super::ExportableState for Blake2s256 {
    const STATE_LEN: usize = BLAKE2S_STATE_LEN;
    type State = [u8; BLAKE2S_STATE_LEN];
    fn export_state(&self) -> Self::State {
        export_s(&self.state, 32, 0)
    }
    fn from_state(state: &[u8]) -> Result<Self, super::StateError> {
        let (state, out_len, xof_len) = import_s(state)?;
        if out_len != 32 || xof_len != 0 {
            return Err(super::StateError::WrongAlgorithm);
        }
        Ok(Blake2s256 { state })
    }
}

// ---- Keyed BLAKE2 (MAC) ----

/// BLAKE2b in keyed mode — a MAC with a caller-chosen key and output length.
#[derive(Clone)]
pub struct Blake2bMac {
    state: Blake2bState,
    out_len: usize,
}

impl Blake2bMac {
    /// A keyed BLAKE2b producing `out_len` bytes (1..=64); `key` ≤ 64 bytes.
    ///
    /// An empty `key` gives exactly the unkeyed BLAKE2b of that output length
    /// (RFC 7693 §3.3 prepends the key block only when `keylen > 0`), i.e. the
    /// same value as [`new_unkeyed`](Self::new_unkeyed).
    ///
    /// # Panics
    /// Panics if `out_len` is 0 or > 64, or if `key.len() > 64`. RFC 7693
    /// §2.5 restricts the digest length to that range; an out-of-range
    /// value would otherwise be silently truncated by the BLAKE2 parameter
    /// block and surface later as a buffer overflow in `finalize_into` /
    /// `verify`. The same section caps the key at half a block (64 bytes);
    /// a longer key would wrap the parameter-block length field and panic
    /// out-of-bounds while padding the key block.
    pub fn new(key: &[u8], out_len: usize) -> Self {
        Self::try_new(key, out_len).unwrap_or_else(|e| match e {
            Error::InvalidOutputLength => {
                panic!("Blake2bMac out_len must be in 1..=64 (RFC 7693 §2.5)")
            }
            _ => panic!("Blake2bMac key must be <= 64 bytes (RFC 7693 §2.5)"),
        })
    }

    /// Fallible [`new`](Self::new): returns [`Error::InvalidOutputLength`]
    /// for `out_len` outside `1..=64` and [`Error::KeyTooLong`] for a key
    /// over 64 bytes, instead of panicking.
    pub fn try_new(key: &[u8], out_len: usize) -> Result<Self, Error> {
        if !(1..=64).contains(&out_len) {
            return Err(Error::InvalidOutputLength);
        }
        if key.len() > 64 {
            return Err(Error::KeyTooLong);
        }
        Ok(Blake2bMac {
            state: Blake2bState::with_key(out_len, key),
            out_len,
        })
    }

    /// Keyed (or, with an empty `key`, unkeyed) BLAKE2b with the parameter
    /// block's 16-byte salt and personalization fields set — libsodium's
    /// `crypto_generichash_blake2b_salt_personal`, and Python's
    /// `hashlib.blake2b(key=…, salt=…, person=…, digest_size=…)`.
    ///
    /// `salt` and `personal` may be shorter than 16 bytes; they are
    /// zero-padded, so an empty one is the same as the all-zero field (what
    /// libsodium uses for a `NULL` salt or personalization). With both empty
    /// this is [`try_new`](Self::try_new).
    ///
    /// Returns [`Error::InvalidOutputLength`] for `out_len` outside `1..=64`,
    /// [`Error::KeyTooLong`] for a key over 64 bytes, and
    /// [`Error::SaltTooLong`] / [`Error::PersonalTooLong`] for a field over 16
    /// bytes.
    pub fn try_new_with_salt_personal(
        key: &[u8],
        out_len: usize,
        salt: &[u8],
        personal: &[u8],
    ) -> Result<Self, Error> {
        if !(1..=64).contains(&out_len) {
            return Err(Error::InvalidOutputLength);
        }
        if key.len() > 64 {
            return Err(Error::KeyTooLong);
        }
        if salt.len() > 16 {
            return Err(Error::SaltTooLong);
        }
        if personal.len() > 16 {
            return Err(Error::PersonalTooLong);
        }
        Ok(Blake2bMac {
            state: Blake2bState::with_key_salt_personal(out_len, key, salt, personal),
            out_len,
        })
    }

    /// Unkeyed BLAKE2b with variable `out_len` (1..=64). Equivalent to
    /// `Blake2b<N>` for N ≤ 64 but with `out_len` chosen at runtime — useful
    /// for variable-length expansion routines like Argon2's `H′`.
    ///
    /// # Panics
    /// Panics if `out_len` is 0 or > 64.
    pub fn new_unkeyed(out_len: usize) -> Self {
        Self::try_new_unkeyed(out_len)
            .unwrap_or_else(|_| panic!("Blake2bMac out_len must be in 1..=64 (RFC 7693 §2.5)"))
    }

    /// Fallible [`new_unkeyed`](Self::new_unkeyed): returns
    /// [`Error::InvalidOutputLength`] for `out_len` outside `1..=64`.
    pub fn try_new_unkeyed(out_len: usize) -> Result<Self, Error> {
        if !(1..=64).contains(&out_len) {
            return Err(Error::InvalidOutputLength);
        }
        Ok(Blake2bMac {
            state: Blake2bState::new(out_len),
            out_len,
        })
    }
    /// Feeds message bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }
    /// Writes the `out_len`-byte tag into `out`.
    ///
    /// # Panics
    /// Panics unless `out.len()` equals the `out_len` given to
    /// [`new`](Self::new) / [`new_unkeyed`](Self::new_unkeyed). BLAKE2 folds
    /// the digest length into the parameter block, so a shorter `out` would
    /// silently yield a *truncation* of the `out_len`-byte tag — a different,
    /// weaker value than the `out.len()`-byte BLAKE2b MAC the [`Mac`] trait
    /// contract promises — and a longer one would run past the 64-byte digest.
    /// This is a real assertion, matching the `out_len`/`key.len()` checks in
    /// the constructors.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        assert_eq!(
            out.len(),
            self.out_len,
            "Blake2bMac output length is fixed at construction"
        );
        self.state.finalize_into(out);
    }
    /// Consumes the MAC and checks it against `expected` in constant time.
    pub fn verify(mut self, expected: &[u8]) -> Choice {
        let mut buf = [0u8; 64];
        let n = self.out_len;
        self.state.finalize_into(&mut buf[..n]);
        // Fails closed if `expected.len() != out_len`.
        let eq = buf[..n].ct_eq(expected);
        super::zeroize::zero_bytes(&mut buf);
        eq
    }
}

impl Mac for Blake2bMac {
    fn update(&mut self, data: &[u8]) {
        Blake2bMac::update(self, data);
    }
    fn finalize_into(self, out: &mut [u8]) {
        Blake2bMac::finalize_into(self, out);
    }
    fn verify(self, expected: &[u8]) -> Choice {
        Blake2bMac::verify(self, expected)
    }
}

impl Drop for Blake2bMac {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

/// The exported state of a keyed MAC is key-derived (and holds the key block
/// itself until the first message byte arrives): keep it as secret as the key.
/// The digest length travels with the state; a [`Blake2b256`] state imports
/// here as the equivalent `new_unkeyed(32)`, and vice versa.
impl super::ExportableState for Blake2bMac {
    const STATE_LEN: usize = BLAKE2B_STATE_LEN;
    type State = [u8; BLAKE2B_STATE_LEN];
    fn export_state(&self) -> Self::State {
        export_b(&self.state, self.out_len, 0)
    }
    fn from_state(state: &[u8]) -> Result<Self, super::StateError> {
        let (state, out_len, xof_len) = import_b(state)?;
        if xof_len != 0 {
            return Err(super::StateError::WrongAlgorithm);
        }
        Ok(Blake2bMac { state, out_len })
    }
}

/// BLAKE2s in keyed mode — a MAC with a caller-chosen key and output length.
#[derive(Clone)]
pub struct Blake2sMac {
    state: Blake2sState,
    out_len: usize,
}

impl Blake2sMac {
    /// A keyed BLAKE2s producing `out_len` bytes (1..=32); `key` ≤ 32 bytes.
    ///
    /// An empty `key` gives exactly the unkeyed BLAKE2s of that output length
    /// (RFC 7693 §3.3 prepends the key block only when `keylen > 0`).
    ///
    /// # Panics
    /// Panics if `out_len` is 0 or > 32, or if `key.len() > 32`. RFC 7693
    /// §2.5 restricts the digest length to that range and caps the key at
    /// half a block (32 bytes); a longer key would wrap the parameter-block
    /// length field and panic out-of-bounds while padding the key block.
    pub fn new(key: &[u8], out_len: usize) -> Self {
        Self::try_new(key, out_len).unwrap_or_else(|e| match e {
            Error::InvalidOutputLength => {
                panic!("Blake2sMac out_len must be in 1..=32 (RFC 7693 §2.5)")
            }
            _ => panic!("Blake2sMac key must be <= 32 bytes (RFC 7693 §2.5)"),
        })
    }

    /// Fallible [`new`](Self::new): returns [`Error::InvalidOutputLength`]
    /// for `out_len` outside `1..=32` and [`Error::KeyTooLong`] for a key
    /// over 32 bytes, instead of panicking.
    pub fn try_new(key: &[u8], out_len: usize) -> Result<Self, Error> {
        if !(1..=32).contains(&out_len) {
            return Err(Error::InvalidOutputLength);
        }
        if key.len() > 32 {
            return Err(Error::KeyTooLong);
        }
        Ok(Blake2sMac {
            state: Blake2sState::with_key(out_len, key),
            out_len,
        })
    }

    /// Keyed (or, with an empty `key`, unkeyed) BLAKE2s with the parameter
    /// block's 8-byte salt and personalization fields set (Python's
    /// `hashlib.blake2s(key=…, salt=…, person=…, digest_size=…)`).
    ///
    /// Shorter `salt` / `personal` values are zero-padded. Returns
    /// [`Error::InvalidOutputLength`] for `out_len` outside `1..=32`,
    /// [`Error::KeyTooLong`] for a key over 32 bytes, and
    /// [`Error::SaltTooLong`] / [`Error::PersonalTooLong`] for a field over 8
    /// bytes.
    pub fn try_new_with_salt_personal(
        key: &[u8],
        out_len: usize,
        salt: &[u8],
        personal: &[u8],
    ) -> Result<Self, Error> {
        if !(1..=32).contains(&out_len) {
            return Err(Error::InvalidOutputLength);
        }
        if key.len() > 32 {
            return Err(Error::KeyTooLong);
        }
        if salt.len() > 8 {
            return Err(Error::SaltTooLong);
        }
        if personal.len() > 8 {
            return Err(Error::PersonalTooLong);
        }
        Ok(Blake2sMac {
            state: Blake2sState::with_key_salt_personal(out_len, key, salt, personal),
            out_len,
        })
    }
    /// Feeds message bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }
    /// Writes the `out_len`-byte tag into `out`.
    ///
    /// # Panics
    /// Panics unless `out.len()` equals the `out_len` given to
    /// [`new`](Self::new). BLAKE2 folds the digest length into the parameter
    /// block, so a shorter `out` would silently yield a *truncation* of the
    /// `out_len`-byte tag rather than the `out.len()`-byte BLAKE2s MAC the
    /// [`Mac`] trait contract promises, and a longer one would run past the
    /// 32-byte digest.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        assert_eq!(
            out.len(),
            self.out_len,
            "Blake2sMac output length is fixed at construction"
        );
        self.state.finalize_into(out);
    }
    /// Consumes the MAC and checks it against `expected` in constant time.
    pub fn verify(mut self, expected: &[u8]) -> Choice {
        let mut buf = [0u8; 32];
        let n = self.out_len;
        self.state.finalize_into(&mut buf[..n]);
        // Fails closed if `expected.len() != out_len`.
        let eq = buf[..n].ct_eq(expected);
        super::zeroize::zero_bytes(&mut buf);
        eq
    }
}

impl Mac for Blake2sMac {
    fn update(&mut self, data: &[u8]) {
        Blake2sMac::update(self, data);
    }
    fn finalize_into(self, out: &mut [u8]) {
        Blake2sMac::finalize_into(self, out);
    }
    fn verify(self, expected: &[u8]) -> Choice {
        Blake2sMac::verify(self, expected)
    }
}

impl Drop for Blake2sMac {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

/// See the [`Blake2bMac`] impl: the state of a keyed MAC is secret.
impl super::ExportableState for Blake2sMac {
    const STATE_LEN: usize = BLAKE2S_STATE_LEN;
    type State = [u8; BLAKE2S_STATE_LEN];
    fn export_state(&self) -> Self::State {
        export_s(&self.state, self.out_len, 0)
    }
    fn from_state(state: &[u8]) -> Result<Self, super::StateError> {
        let (state, out_len, xof_len) = import_s(state)?;
        if xof_len != 0 {
            return Err(super::StateError::WrongAlgorithm);
        }
        Ok(Blake2sMac { state, out_len })
    }
}

// ---- BLAKE2X (extendable output) ----

/// BLAKE2Xb: an extendable-output function built on BLAKE2b. The total output
/// length is declared up front (folded into the parameter block).
#[derive(Clone)]
pub struct Blake2xb {
    state: Blake2bState,
    xof_len: u32,
}

/// Output reader for [`Blake2xb`].
#[derive(Clone)]
pub struct Blake2xbReader {
    b0: [u8; 64],
    xof_len: u32,
    pos: u32,
    node: [u8; 64],
    node_idx: u32,
    node_len: usize,
}

impl Blake2xb {
    /// A BLAKE2Xb producing `out_len` output bytes in total.
    ///
    /// # Panics
    /// Panics if `out_len` is 0 or exceeds `u32::MAX` (the width of the XOF
    /// length field in the BLAKE2 parameter block).
    pub fn new(out_len: usize) -> Self {
        Self::try_new(out_len).unwrap_or_else(|_| {
            if out_len == 0 {
                panic!("Blake2xb output length must be > 0")
            }
            panic!("Blake2xb output length must fit in the 32-bit XOF length field")
        })
    }

    /// Fallible [`new`](Self::new): returns [`Error::InvalidOutputLength`]
    /// when `out_len` is 0 or exceeds `u32::MAX`, instead of panicking.
    pub fn try_new(out_len: usize) -> Result<Self, Error> {
        if out_len == 0 {
            return Err(Error::InvalidOutputLength);
        }
        let xof_len = u32::try_from(out_len).map_err(|_| Error::InvalidOutputLength)?;
        Ok(Blake2xb {
            state: Blake2bState::from_h(iv_from_param_b(&param_b(
                64, 0, 1, 1, 0, 0, xof_len, 0, 0,
            ))),
            xof_len,
        })
    }
    /// Feeds input.
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }
    /// Finalizes and returns the output reader.
    pub fn finalize_xof(mut self) -> Blake2xbReader {
        let mut b0 = [0u8; 64];
        self.state.finalize_into(&mut b0);
        Blake2xbReader {
            b0,
            xof_len: self.xof_len,
            pos: 0,
            node: [0u8; 64],
            node_idx: u32::MAX,
            node_len: 0,
        }
    }
    /// Finalizes and squeezes `out.len()` bytes.
    pub fn finalize_into(self, out: &mut [u8]) {
        use super::XofReader;
        self.finalize_xof().read(out);
    }
}

/// The BLAKE2Xb output length travels with the state.
impl super::ExportableState for Blake2xb {
    const STATE_LEN: usize = BLAKE2B_STATE_LEN;
    type State = [u8; BLAKE2B_STATE_LEN];
    fn export_state(&self) -> Self::State {
        export_b(&self.state, 64, self.xof_len)
    }
    fn from_state(state: &[u8]) -> Result<Self, super::StateError> {
        let (state, out_len, xof_len) = import_b(state)?;
        if out_len != 64 || xof_len == 0 {
            return Err(super::StateError::WrongAlgorithm);
        }
        Ok(Blake2xb { state, xof_len })
    }
}

impl super::XofReader for Blake2xbReader {
    fn read(&mut self, out: &mut [u8]) {
        let mut i = 0;
        while i < out.len() {
            // The total output length was declared up front; squeezing more
            // would otherwise make `take` 0 and loop forever.
            assert!(
                self.pos < self.xof_len,
                "Blake2xb: read past the declared XOF output length"
            );
            let idx = self.pos / 64;
            let within = (self.pos % 64) as usize;
            if self.node_idx != idx {
                let block_len = (self.xof_len - idx * 64).min(64) as usize;
                let h = iv_from_param_b(&param_b(
                    block_len as u8,
                    0,
                    0,
                    0,
                    64,
                    idx,
                    self.xof_len,
                    0,
                    64,
                ));
                let mut st = Blake2bState::from_h(h);
                st.update(&self.b0);
                self.node = [0u8; 64];
                st.finalize_into(&mut self.node[..block_len]);
                self.node_len = block_len;
                self.node_idx = idx;
            }
            let take = (out.len() - i).min(self.node_len - within);
            out[i..i + take].copy_from_slice(&self.node[within..within + take]);
            i += take;
            self.pos += take as u32;
        }
    }
}

impl Drop for Blake2xbReader {
    fn drop(&mut self) {
        // `b0` (the finalized root hash) and `node` (squeezed output blocks)
        // are key material; wipe them on drop.
        super::zeroize::zero_bytes(&mut self.b0);
        super::zeroize::zero_bytes(&mut self.node);
    }
}

/// BLAKE2Xs: an extendable-output function built on BLAKE2s.
#[derive(Clone)]
pub struct Blake2xs {
    state: Blake2sState,
    xof_len: u16,
}

/// Output reader for [`Blake2xs`].
#[derive(Clone)]
pub struct Blake2xsReader {
    b0: [u8; 32],
    xof_len: u16,
    pos: u32,
    node: [u8; 32],
    node_idx: u32,
    node_len: usize,
}

impl Blake2xs {
    /// A BLAKE2Xs producing `out_len` output bytes in total (≤ 65535).
    ///
    /// # Panics
    /// Panics if `out_len` is 0 or exceeds `u16::MAX` (the width of the XOF
    /// length field in the BLAKE2s parameter block).
    pub fn new(out_len: usize) -> Self {
        Self::try_new(out_len).unwrap_or_else(|_| {
            if out_len == 0 {
                panic!("Blake2xs output length must be > 0")
            }
            panic!("Blake2xs output length must fit in the 16-bit XOF length field")
        })
    }

    /// Fallible [`new`](Self::new): returns [`Error::InvalidOutputLength`]
    /// when `out_len` is 0 or exceeds `u16::MAX`, instead of panicking.
    pub fn try_new(out_len: usize) -> Result<Self, Error> {
        if out_len == 0 {
            return Err(Error::InvalidOutputLength);
        }
        let xof_len = u16::try_from(out_len).map_err(|_| Error::InvalidOutputLength)?;
        Ok(Blake2xs {
            state: Blake2sState::from_h(iv_from_param_s(&param_s(
                32, 0, 1, 1, 0, 0, xof_len, 0, 0,
            ))),
            xof_len,
        })
    }
    /// Feeds input.
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }
    /// Finalizes and returns the output reader.
    pub fn finalize_xof(mut self) -> Blake2xsReader {
        let mut b0 = [0u8; 32];
        self.state.finalize_into(&mut b0);
        Blake2xsReader {
            b0,
            xof_len: self.xof_len,
            pos: 0,
            node: [0u8; 32],
            node_idx: u32::MAX,
            node_len: 0,
        }
    }
    /// Finalizes and squeezes `out.len()` bytes.
    pub fn finalize_into(self, out: &mut [u8]) {
        use super::XofReader;
        self.finalize_xof().read(out);
    }
}

/// The BLAKE2Xs output length travels with the state.
impl super::ExportableState for Blake2xs {
    const STATE_LEN: usize = BLAKE2S_STATE_LEN;
    type State = [u8; BLAKE2S_STATE_LEN];
    fn export_state(&self) -> Self::State {
        export_s(&self.state, 32, self.xof_len)
    }
    fn from_state(state: &[u8]) -> Result<Self, super::StateError> {
        let (state, out_len, xof_len) = import_s(state)?;
        if out_len != 32 || xof_len == 0 {
            return Err(super::StateError::WrongAlgorithm);
        }
        Ok(Blake2xs { state, xof_len })
    }
}

impl super::XofReader for Blake2xsReader {
    fn read(&mut self, out: &mut [u8]) {
        let mut i = 0;
        while i < out.len() {
            // The total output length was declared up front; squeezing more
            // would otherwise make `take` 0 and loop forever.
            assert!(
                self.pos < u32::from(self.xof_len),
                "Blake2xs: read past the declared XOF output length"
            );
            let idx = self.pos / 32;
            let within = (self.pos % 32) as usize;
            if self.node_idx != idx {
                let block_len = (self.xof_len as u32 - idx * 32).min(32) as usize;
                let h = iv_from_param_s(&param_s(
                    block_len as u8,
                    0,
                    0,
                    0,
                    32,
                    idx,
                    self.xof_len,
                    0,
                    32,
                ));
                let mut st = Blake2sState::from_h(h);
                st.update(&self.b0);
                self.node = [0u8; 32];
                st.finalize_into(&mut self.node[..block_len]);
                self.node_len = block_len;
                self.node_idx = idx;
            }
            let take = (out.len() - i).min(self.node_len - within);
            out[i..i + take].copy_from_slice(&self.node[within..within + take]);
            i += take;
            self.pos += take as u32;
        }
    }
}

impl Drop for Blake2xsReader {
    fn drop(&mut self) {
        // `b0` (the finalized root hash) and `node` (squeezed output blocks)
        // are key material; wipe them on drop.
        super::zeroize::zero_bytes(&mut self.b0);
        super::zeroize::zero_bytes(&mut self.node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::from_hex;

    /// Salt and personalization (RFC 7693 parameter block bytes 32..64 for
    /// BLAKE2b, 16..32 for BLAKE2s). Expected values from CPython's
    /// `hashlib.blake2b` / `hashlib.blake2s` (the reference BLAKE2 code),
    /// which zero-pads short fields exactly as here.
    #[test]
    fn salt_and_personalization() {
        let m: [u8; 256] = core::array::from_fn(|i| i as u8);
        let key32: [u8; 32] = core::array::from_fn(|i| i as u8);
        let salt16: [u8; 16] = core::array::from_fn(|i| i as u8);

        let mac = |key: &[u8], n: usize, salt: &[u8], person: &[u8], msg: &[u8]| {
            let mut h = Blake2bMac::try_new_with_salt_personal(key, n, salt, person).unwrap();
            h.update(msg);
            let mut out = [0u8; 64];
            h.finalize_into(&mut out[..n]);
            out
        };
        // blake2b(m[:200], digest_size=64, salt=bytes(range(16)),
        //         person=b'purecrypto-test!')
        assert_eq!(
            mac(&[], 64, &salt16, b"purecrypto-test!", &m[..200]),
            from_hex::<64>(
                "56c4ab171ae43f0de2b54498d553f207128f6fda447cb5276eaa520fa4fca16a\
                 9dbe29b7c098a682525a94508dc993ca889f11e89e9b014c07bf387652ed9b3b"
            )
        );
        // blake2b(m[:3], digest_size=32, key=bytes(range(32)),
        //         salt=b'saltsaltsaltsalt', person=b'personalpersonal')
        assert_eq!(
            mac(
                &key32,
                32,
                b"saltsaltsaltsalt",
                b"personalpersonal",
                &m[..3]
            )[..32],
            from_hex::<32>("00c5f17b0e9de1fae365300b6f080b98f2e652367245c27ec16d03633e2d7506")
        );
        // blake2b(b'', digest_size=16, salt=b'abc', person=b'xy')
        assert_eq!(
            mac(&[], 16, b"abc", b"xy", b"")[..16],
            from_hex::<16>("99386eeefefd3987b4b693c97598065d")
        );
        // Empty salt and personalization are the plain hash / MAC.
        assert_eq!(mac(&[], 64, &[], &[], b"abc"), blake2b512(b"abc"));

        let smac = |key: &[u8], n: usize, salt: &[u8], person: &[u8], msg: &[u8]| {
            let mut h = Blake2sMac::try_new_with_salt_personal(key, n, salt, person).unwrap();
            h.update(msg);
            let mut out = [0u8; 32];
            h.finalize_into(&mut out[..n]);
            out
        };
        // blake2s(m[:100], digest_size=32, key=bytes(range(16)),
        //         salt=bytes(range(8)), person=b'ABCDEFGH')
        assert_eq!(
            smac(&key32[..16], 32, &salt16[..8], b"ABCDEFGH", &m[..100]),
            from_hex::<32>("7cc7fd3e9c82749ba358cf288d421872c1e37310fe47eb8db30af97150e6c49e")
        );
        // blake2s(b'abc', digest_size=20, salt=b'1')
        assert_eq!(
            smac(&[], 20, b"1", b"", b"abc")[..20],
            from_hex::<20>("70762b31e13348ae3de4bad9c38e4816422d199f")
        );
        assert_eq!(smac(&[], 32, &[], &[], b"abc"), blake2s256(b"abc"));

        // Over-long fields are rejected, not truncated.
        assert_eq!(
            Blake2bMac::try_new_with_salt_personal(&[], 32, &[0; 17], &[]).err(),
            Some(Error::SaltTooLong)
        );
        assert_eq!(
            Blake2bMac::try_new_with_salt_personal(&[], 32, &[], &[0; 17]).err(),
            Some(Error::PersonalTooLong)
        );
        assert_eq!(
            Blake2bMac::try_new_with_salt_personal(&[0; 65], 32, &[], &[]).err(),
            Some(Error::KeyTooLong)
        );
        assert_eq!(
            Blake2bMac::try_new_with_salt_personal(&[], 0, &[], &[]).err(),
            Some(Error::InvalidOutputLength)
        );
        assert_eq!(
            Blake2sMac::try_new_with_salt_personal(&[], 32, &[0; 9], &[]).err(),
            Some(Error::SaltTooLong)
        );
        assert_eq!(
            Blake2sMac::try_new_with_salt_personal(&[], 32, &[], &[0; 9]).err(),
            Some(Error::PersonalTooLong)
        );
        assert_eq!(
            Blake2sMac::try_new_with_salt_personal(&[], 33, &[], &[]).err(),
            Some(Error::InvalidOutputLength)
        );
    }

    /// The fallible constructors report out-of-range output lengths and
    /// over-long keys as errors; for valid parameters they build the same
    /// state as the panicking forms (same tag / same XOF stream).
    #[test]
    fn try_constructors_report_errors_and_match_infallible() {
        assert_eq!(
            Blake2bMac::try_new(b"k", 0).err(),
            Some(Error::InvalidOutputLength)
        );
        assert_eq!(
            Blake2bMac::try_new(b"k", 65).err(),
            Some(Error::InvalidOutputLength)
        );
        assert_eq!(
            Blake2bMac::try_new(&[0u8; 65], 32).err(),
            Some(Error::KeyTooLong)
        );
        assert_eq!(
            Blake2bMac::try_new_unkeyed(65).err(),
            Some(Error::InvalidOutputLength)
        );
        assert_eq!(
            Blake2sMac::try_new(b"k", 33).err(),
            Some(Error::InvalidOutputLength)
        );
        assert_eq!(
            Blake2sMac::try_new(&[0u8; 33], 16).err(),
            Some(Error::KeyTooLong)
        );
        assert_eq!(Blake2xb::try_new(0).err(), Some(Error::InvalidOutputLength));
        assert_eq!(Blake2xs::try_new(0).err(), Some(Error::InvalidOutputLength));
        assert_eq!(
            Blake2xs::try_new(usize::from(u16::MAX) + 1).err(),
            Some(Error::InvalidOutputLength)
        );

        let mut a = [0u8; 40];
        let mut b = [0u8; 40];
        let mut m = Blake2bMac::new(b"key", 40);
        m.update(b"msg");
        m.finalize_into(&mut a);
        let mut m = Blake2bMac::try_new(b"key", 40).unwrap();
        m.update(b"msg");
        m.finalize_into(&mut b);
        assert_eq!(a, b);

        let mut a = [0u8; 24];
        let mut b = [0u8; 24];
        let mut m = Blake2sMac::new(b"key", 24);
        m.update(b"msg");
        m.finalize_into(&mut a);
        let mut m = Blake2sMac::try_new(b"key", 24).unwrap();
        m.update(b"msg");
        m.finalize_into(&mut b);
        assert_eq!(a, b);

        let mut a = [0u8; 100];
        let mut b = [0u8; 100];
        let mut x = Blake2xb::new(100);
        x.update(b"msg");
        x.finalize_into(&mut a);
        let mut x = Blake2xb::try_new(100).unwrap();
        x.update(b"msg");
        x.finalize_into(&mut b);
        assert_eq!(a[..], b[..]);

        let mut a = [0u8; 70];
        let mut b = [0u8; 70];
        let mut x = Blake2xs::new(70);
        x.update(b"msg");
        x.finalize_into(&mut a);
        let mut x = Blake2xs::try_new(70).unwrap();
        x.update(b"msg");
        x.finalize_into(&mut b);
        assert_eq!(a[..], b[..]);
    }

    #[test]
    #[should_panic(expected = "out_len must be in 1..=64")]
    fn blake2b_mac_bad_out_len_still_panics() {
        let _ = Blake2bMac::new(b"k", 65);
    }

    // RFC 7693 Appendix A/E reference vectors for "abc".
    #[test]
    fn rfc7693_abc() {
        assert_eq!(
            blake2b512(b"abc"),
            from_hex::<64>(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
            )
        );
        assert_eq!(
            blake2s256(b"abc"),
            from_hex::<32>("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
        );
    }

    // Vectors generated with `b2sum -l <bits>` / `openssl dgst`.
    #[test]
    fn empty_and_lengths() {
        assert_eq!(
            blake2b512(b""),
            from_hex::<64>(
                "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
            )
        );
        assert_eq!(
            blake2s256(b""),
            from_hex::<32>("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
        );
        assert_eq!(
            blake2b256(b"abc"),
            from_hex::<32>("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
        );
        assert_eq!(
            blake2b384(b"abc"),
            from_hex::<48>(
                "6f56a82c8e7ef526dfe182eb5212f7db9df1317e57815dbda46083fc30f54ee6c66ba83be64b302d7cba6ce15bb556f4"
            )
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        let msg = [0xa5u8; 300];
        let oneshot = blake2b512(&msg);
        let mut h = Blake2b512::new();
        h.update(&msg[..1]);
        h.update(&msg[1..128]); // exactly fills a block at byte 129 boundary
        h.update(&msg[128..256]);
        h.update(&msg[256..]);
        assert_eq!(h.finalize(), oneshot);

        let oneshot_s = blake2s256(&msg);
        let mut hs = Blake2s256::new();
        for c in msg.chunks(7) {
            hs.update(c);
        }
        assert_eq!(hs.finalize(), oneshot_s);
    }

    // Official BLAKE2 keyed KAT (key = 00..3f / 00..1f, empty message).
    #[test]
    fn keyed_macs() {
        let key64: [u8; 64] = core::array::from_fn(|i| i as u8);
        let key32: [u8; 32] = core::array::from_fn(|i| i as u8);

        let mut out = [0u8; 64];
        Blake2bMac::new(&key64, 64).finalize_into(&mut out);
        assert_eq!(
            out,
            from_hex::<64>(
                "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568"
            )
        );

        let mut out = [0u8; 32];
        Blake2sMac::new(&key32, 32).finalize_into(&mut out);
        assert_eq!(
            out,
            from_hex::<32>("48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49")
        );
    }

    // RFC 7693 §3.3: the zero-padded key block is prepended only when
    // `keylen > 0`. With an empty key the MAC must therefore be *exactly* the
    // unkeyed hash of the same output length — an extra all-zero compression
    // would make it a different function from every other BLAKE2.
    #[test]
    fn empty_key_mac_equals_unkeyed_hash() {
        for msg in [b"".as_slice(), b"abc".as_slice(), &[0x5au8; 300][..]] {
            let mut out = [0u8; 64];
            let mut m = Blake2bMac::new(b"", 64);
            m.update(msg);
            m.finalize_into(&mut out);
            assert_eq!(out, blake2b512(msg), "blake2b, msg len {}", msg.len());

            // ... and the same value the unkeyed variable-length constructor gives.
            let mut out2 = [0u8; 48];
            let mut m = Blake2bMac::new(b"", 48);
            m.update(msg);
            m.finalize_into(&mut out2);
            let mut want = [0u8; 48];
            let mut u = Blake2bMac::new_unkeyed(48);
            u.update(msg);
            u.finalize_into(&mut want);
            assert_eq!(out2, want, "blake2b-384, msg len {}", msg.len());

            let mut out = [0u8; 32];
            let mut m = Blake2sMac::new(b"", 32);
            m.update(msg);
            m.finalize_into(&mut out);
            assert_eq!(out, blake2s256(msg), "blake2s, msg len {}", msg.len());
        }
    }

    #[test]
    #[should_panic(expected = "Blake2bMac key must be <= 64 bytes")]
    fn blake2b_mac_rejects_overlong_key() {
        // A 65-byte key exceeds the RFC 7693 §2.5 cap. Without the length
        // check this would wrap the parameter-block length field and panic
        // out-of-bounds while padding the key block; the assert rejects it
        // cleanly up front instead.
        let key = [0u8; 65];
        let _ = Blake2bMac::new(&key, 32);
    }

    #[test]
    #[should_panic(expected = "Blake2sMac key must be <= 32 bytes")]
    fn blake2s_mac_rejects_overlong_key() {
        let key = [0u8; 33];
        let _ = Blake2sMac::new(&key, 32);
    }

    #[test]
    fn keyed_mac_verify_constant_time() {
        let key = b"a secret key";
        let msg = b"authenticate me";

        let mut tag = [0u8; 32];
        let mut m = Blake2bMac::new(key, 32);
        m.update(msg);
        m.finalize_into(&mut tag);

        let mut m = Blake2bMac::new(key, 32);
        m.update(msg);
        assert!(bool::from(m.verify(&tag)));

        let mut bad = tag;
        bad[7] ^= 0x80;
        let mut m = Blake2bMac::new(key, 32);
        m.update(msg);
        assert!(!bool::from(m.verify(&bad)));

        // Wrong length fails closed.
        let mut m = Blake2bMac::new(key, 32);
        m.update(msg);
        assert!(!bool::from(m.verify(&tag[..16])));

        // BLAKE2s MAC round-trip.
        let mut tag = [0u8; 16];
        let mut m = Blake2sMac::new(key, 16);
        m.update(msg);
        m.finalize_into(&mut tag);
        let mut m = Blake2sMac::new(key, 16);
        m.update(msg);
        assert!(bool::from(m.verify(&tag)));
    }

    // Official BLAKE2X KAT: input = 00..ff (256 bytes), 256-byte output
    // (spans several output nodes). Vectors from BLAKE2/testvectors.
    #[test]
    fn blake2x_vectors() {
        let input: [u8; 256] = core::array::from_fn(|i| i as u8);

        let mut out = [0u8; 256];
        let mut xb = Blake2xb::new(256);
        xb.update(&input);
        xb.finalize_into(&mut out);
        assert_eq!(
            out,
            from_hex::<256>(
                "59f8eea01a07a2670f2fe464bd755d8cde620cb4bac6006556a8663d2d9625c62fe63b6b68adba279ab287c04d3de6c4c17e6428dff30e9b2524fea1e869e42485c03a9f48af40d12d5cba0d13abac272ee36efeb8bd098ce0e1da8233ef6e6b3e96c9e05a7fedb79ae44e698640e6b8f26c43674e2c32ef17b4d7b005554ec4fd8aa1dac0f975fc888bec5bd7a06fbf29ae09f2d37c5eb7d0f67c9c77d5caf7afe681ae336fb3fccd97ecdec0348cdea4787a4e9de4df4bbfb209eeb642ce8f92730d598a71c94259e648d0a4dd89079a06c4b463ba1d175476337d553b0401d2b6f0c32639e3edcdd8c225c61e0afa5cd103b5d26a56afe3ac9462df794dc0"
            )
        );

        let mut out = [0u8; 256];
        let mut xs = Blake2xs::new(256);
        xs.update(&input);
        xs.finalize_into(&mut out);
        assert_eq!(
            out,
            from_hex::<256>(
                "d4a23a17b657fa3ddc2df61eefce362f048b9dd156809062997ab9d5b1fb26b8542b1a638f517fcbad72a6fb23de0754db7bb488b75c12ac826dcced9806d7873e6b31922097ef7b42506275ccc54caf86918f9d1c6cdb9bad2bacf123c0380b2e5dc3e98de83a159ee9e10a8444832c371e5b72039b31c38621261aa04d8271598b17dba0d28c20d1858d879038485ab069bdb58733b5495f934889658ae81b7536bcf601cfcc572060863c1ff2202d2ea84c800482dbe777335002204b7c1f70133e4d8a6b7516c66bb433ad31030a7a9a9a6b9ea69890aa40662d908a5acfe8328802595f0284c51a000ce274a985823de9ee74250063a879a3787fca23a6"
            )
        );
    }

    // BLAKE2 folds the digest length into its parameter block, so a
    // `Blake2bMac` built for `out_len` bytes cannot honour a different
    // `out.len()`: a shorter slice would receive a truncation of the
    // `out_len`-byte tag, which is a *different* value from the BLAKE2b MAC of
    // that shorter length. The check used to be a `debug_assert_eq!` and so
    // vanished in release builds, silently violating the `Mac` contract.
    #[test]
    #[should_panic(expected = "Blake2bMac output length is fixed")]
    fn blake2b_mac_rejects_short_out() {
        let m = Blake2bMac::new(b"key", 32);
        let mut out = [0u8; 16];
        m.finalize_into(&mut out);
    }

    #[test]
    #[should_panic(expected = "Blake2bMac output length is fixed")]
    fn blake2b_mac_rejects_long_out() {
        let m = Blake2bMac::new(b"key", 32);
        // Over 64 would previously index past the digest buffer.
        let mut out = [0u8; 65];
        m.finalize_into(&mut out);
    }

    #[test]
    #[should_panic(expected = "Blake2sMac output length is fixed")]
    fn blake2s_mac_rejects_short_out() {
        let m = Blake2sMac::new(b"key", 32);
        let mut out = [0u8; 16];
        m.finalize_into(&mut out);
    }

    // Truncating a longer tag is genuinely not the shorter tag — the exact
    // reason the length cannot be chosen at finalize time.
    #[test]
    fn blake2_mac_truncation_is_not_the_shorter_tag() {
        let mut long = [0u8; 32];
        let mut m = Blake2bMac::new(b"key", 32);
        m.update(b"message");
        m.finalize_into(&mut long);

        let mut short = [0u8; 16];
        let mut m = Blake2bMac::new(b"key", 16);
        m.update(b"message");
        m.finalize_into(&mut short);

        assert_ne!(&long[..16], &short[..]);
    }

    // The BLAKE2X output length is declared up front and folded into the
    // parameter block, so the reader cannot produce more than that. It used
    // to spin forever (a zero-length `take` that never advanced) on the first
    // byte past the end; now it panics with a clear message.
    #[test]
    #[should_panic(expected = "Blake2xb: read past the declared XOF output length")]
    fn blake2xb_reader_rejects_overread() {
        use crate::hash::XofReader;
        let mut r = Blake2xb::new(100).finalize_xof();
        let mut out = [0u8; 100];
        r.read(&mut out);
        let mut extra = [0u8; 1];
        r.read(&mut extra);
    }

    #[test]
    #[should_panic(expected = "Blake2xs: read past the declared XOF output length")]
    fn blake2xs_reader_rejects_overread() {
        use crate::hash::XofReader;
        let mut r = Blake2xs::new(100).finalize_xof();
        let mut out = [0u8; 100];
        r.read(&mut out);
        let mut extra = [0u8; 1];
        r.read(&mut extra);
    }

    // Reading exactly the declared length, split across calls at a node
    // boundary and at an odd offset, still works and matches the one-shot.
    #[test]
    fn blake2x_reader_exact_length_split_reads() {
        use crate::hash::XofReader;
        let mut whole = [0u8; 200];
        Blake2xb::new(200).finalize_into(&mut whole);
        let mut r = Blake2xb::new(200).finalize_xof();
        let mut parts = [0u8; 200];
        r.read(&mut parts[..64]);
        r.read(&mut parts[64..131]);
        r.read(&mut parts[131..200]);
        r.read(&mut []); // zero-length read at the end is fine
        assert_eq!(whole, parts);

        let mut whole = [0u8; 100];
        Blake2xs::new(100).finalize_into(&mut whole);
        let mut r = Blake2xs::new(100).finalize_xof();
        let mut parts = [0u8; 100];
        r.read(&mut parts[..32]);
        r.read(&mut parts[32..71]);
        r.read(&mut parts[71..100]);
        r.read(&mut []);
        assert_eq!(whole, parts);
    }

    #[test]
    #[should_panic(expected = "Blake2xb output length must be > 0")]
    fn blake2xb_rejects_zero_length() {
        let _ = Blake2xb::new(0);
    }

    #[test]
    #[should_panic(expected = "Blake2xs output length must be > 0")]
    fn blake2xs_rejects_zero_length() {
        let _ = Blake2xs::new(0);
    }

    // `out_len as u16` used to truncate silently, so `new(65536)` was a
    // 0-byte XOF that then hung on the first read.
    #[test]
    #[should_panic(expected = "Blake2xs output length must fit in the 16-bit XOF length field")]
    fn blake2xs_rejects_oversize_length() {
        let _ = Blake2xs::new(1 << 16);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    #[should_panic(expected = "Blake2xb output length must fit in the 32-bit XOF length field")]
    fn blake2xb_rejects_oversize_length() {
        let _ = Blake2xb::new(1 << 32);
    }
}
