//! Shared 64-byte Merkle–Damgård buffering for the MD4 / MD5 / SHA-1 /
//! RIPEMD-160 family.
//!
//! These hashes share the same framing — 64-byte blocks, a `0x80` pad byte, and
//! a trailing 64-bit message-bit-length — differing only in their compression
//! function and in the endianness of the length field (big-endian for SHA-1,
//! little-endian for the MD/RIPEMD hashes). [`MdState`] captures the common
//! part; each algorithm supplies its `compress` function.

use super::zeroize::Schedule;

/// Single-block compression: folds one 64-byte block into the `W` state words,
/// expanding it in the caller's `S`-word schedule buffer.
type Compress<const W: usize, const S: usize> = fn(&mut [u32; W], &[u8; 64], &mut Schedule<u32, S>);

/// Multi-block compression: folds a whole number of 64-byte blocks into the `W`
/// state words in a single call (see [`MdState::new_bulk`]).
type CompressBlocks<const W: usize, const S: usize> =
    fn(&mut [u32; W], &[u8], &mut Schedule<u32, S>);

/// Streaming state for a 64-byte-block Merkle–Damgård hash over `W` 32-bit
/// state words, whose compression function works in an `S`-word [`Schedule`].
#[derive(Clone)]
pub(super) struct MdState<const W: usize, const S: usize> {
    h: [u32; W],
    block: [u8; 64],
    block_len: usize,
    msg_len: u64,
    /// Whether the trailing length field is big-endian (SHA-1) vs little-endian.
    len_be: bool,
    compress: Compress<W, S>,
    /// Optional multi-block compression for the bulk path (see [`Self::new_bulk`]).
    compress_blocks: Option<CompressBlocks<W, S>>,
}

impl<const W: usize, const S: usize> MdState<W, S> {
    #[inline]
    pub(super) fn new(iv: [u32; W], len_be: bool, compress: Compress<W, S>) -> Self {
        MdState {
            h: iv,
            block: [0u8; 64],
            block_len: 0,
            msg_len: 0,
            len_be,
            compress,
            compress_blocks: None,
        }
    }

    /// Like [`Self::new`], but with a multi-block compression function for the
    /// bulk path: [`Self::update`] hands every full block of the input to
    /// `compress_blocks` in one call instead of looping `compress`, so a hardware
    /// backend can keep the hash state register-resident across them (SHA-1).
    /// `compress` still handles the partial-block top-up and the padding blocks.
    #[inline]
    pub(super) fn new_bulk(
        iv: [u32; W],
        len_be: bool,
        compress: Compress<W, S>,
        compress_blocks: CompressBlocks<W, S>,
    ) -> Self {
        MdState {
            compress_blocks: Some(compress_blocks),
            ..Self::new(iv, len_be, compress)
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.msg_len = self.msg_len.wrapping_add(data.len() as u64);
        let mut w = Schedule::new();

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                (self.compress)(&mut self.h, &self.block, &mut w);
                self.block_len = 0;
            }
        }

        // Compress all full blocks. With a bulk function they go out in a single
        // call, so a hardware backend keeps the state register-resident across
        // them; otherwise, block by block.
        let full = data.len() & !63;
        if full > 0 {
            if let Some(compress_blocks) = self.compress_blocks {
                compress_blocks(&mut self.h, &data[..full], &mut w);
            } else {
                for block in data[..full].chunks_exact(64) {
                    (self.compress)(&mut self.h, block.try_into().unwrap(), &mut w);
                }
            }
            data = &data[full..];
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// Writes the chaining words, byte count and partial block (see
    /// [`super::state`] for the layout).
    pub(super) fn export_into(&self, w: &mut super::state::Writer<'_>) {
        w.u32s(&self.h);
        w.u64(self.msg_len);
        w.buffer(&self.block, self.block_len);
    }

    /// Loads what [`Self::export_into`] wrote, keeping this state's
    /// compression functions and length-field byte order. On error `self` is
    /// left unchanged.
    pub(super) fn import_from(
        &mut self,
        r: &mut super::state::Reader<'_>,
    ) -> Result<(), super::StateError> {
        let h = r.u32s::<W>();
        let msg_len = r.u64();
        let mut block = [0u8; 64];
        let block_len = r.buffer(&mut block, 63)?;
        // Whole blocks are compressed as soon as they fill, so the buffer
        // holds exactly the message length modulo the block size.
        if msg_len % 64 != block_len as u64 {
            return Err(super::StateError::Inconsistent);
        }
        self.h = h;
        self.msg_len = msg_len;
        self.block = block;
        self.block_len = block_len;
        Ok(())
    }

    /// Best-effort wipe of the state words and partial block.
    pub(super) fn zeroize(&mut self) {
        super::zeroize::zero_words(&mut self.h);
        super::zeroize::zero_bytes(&mut self.block);
        self.block_len = 0;
        self.msg_len = 0;
    }

    /// [`Digest::hmac_iterate`](super::Digest::hmac_iterate) for an `N`-byte
    /// digest whose output words use the same byte order as the length field
    /// (SHA-1: big-endian; the caller opts in per hash). Requires both states
    /// to sit right after their single pad block.
    pub(super) fn hmac_iterate<const N: usize>(
        &self,
        outer: &Self,
        u: &mut [u8; N],
        acc: &mut [u8; N],
        rounds: u32,
    ) -> bool {
        if self.block_len != 0 || outer.block_len != 0 || self.msg_len != 64 || outer.msg_len != 64
        {
            return false;
        }
        let bits = (64 + N as u64) * 8;
        let be = self.len_be;
        let len = if be {
            bits.to_be_bytes()
        } else {
            bits.to_le_bytes()
        };
        let compress = self.compress;
        let mut w = Schedule::new();
        super::hmac::hmac_iterate_with(
            (&self.h, &outer.h),
            &len,
            u,
            acc,
            rounds,
            |h, block| compress(h, block, &mut w),
            |h, out| {
                for (o, w) in out.chunks_mut(4).zip(h.iter()) {
                    let b = if be { w.to_be_bytes() } else { w.to_le_bytes() };
                    o.copy_from_slice(&b[..o.len()]);
                }
            },
        );
        true
    }

    /// [`Digest::hmac_short`](super::Digest::hmac_short) for an `N`-byte
    /// digest whose output words use the same byte order as the length field.
    /// The inner state must hold exactly its pad block plus whatever short
    /// message is buffered, the outer state exactly its pad block.
    pub(super) fn hmac_short<const N: usize>(
        &self,
        outer: &Self,
        parts: &[&[u8]],
    ) -> Option<[u8; N]> {
        if self.msg_len != 64 + self.block_len as u64 || outer.block_len != 0 || outer.msg_len != 64
        {
            return None;
        }
        let be = self.len_be;
        let compress = self.compress;
        let mut w = Schedule::new();
        super::hmac::hmac_short_with::<_, 64, N>(
            (&self.h, &outer.h),
            &self.block[..self.block_len],
            parts,
            55,
            |h, block| compress(h, block, &mut w),
            |h, out| {
                for (o, w) in out.chunks_mut(4).zip(h.iter()) {
                    let b = if be { w.to_be_bytes() } else { w.to_le_bytes() };
                    o.copy_from_slice(&b[..o.len()]);
                }
            },
            |bits, block| {
                let b = if be {
                    bits.to_be_bytes()
                } else {
                    bits.to_le_bytes()
                };
                block[56..].copy_from_slice(&b);
            },
        )
    }

    /// Applies the padding and returns the final state words.
    pub(super) fn finalize(mut self) -> [u32; W] {
        let bit_len = self.msg_len.wrapping_mul(8);
        let len_bytes = if self.len_be {
            bit_len.to_be_bytes()
        } else {
            bit_len.to_le_bytes()
        };

        let mut w = Schedule::new();
        let mut i = self.block_len;
        self.block[i] = 0x80;
        i += 1;

        if i > 56 {
            while i < 64 {
                self.block[i] = 0;
                i += 1;
            }
            (self.compress)(&mut self.h, &self.block, &mut w);
            i = 0;
        }
        while i < 56 {
            self.block[i] = 0;
            i += 1;
        }
        self.block[56..64].copy_from_slice(&len_bytes);
        (self.compress)(&mut self.h, &self.block, &mut w);

        // `self` is consumed here and has no `Drop`. The partial block still
        // holds the message tail, and under HMAC the outer hasher finalized
        // here carries the `K' ^ opad` midstate — key-equivalent material — so
        // wipe the block and state words before returning, as SHA-2 does.
        let out = self.h;
        self.zeroize();
        out
    }
}

/// Serializes `W` state words as little-endian bytes (MD4/MD5/RIPEMD-160).
#[inline]
pub(super) fn words_to_bytes_le<const W: usize, const N: usize>(h: &[u32; W]) -> [u8; N] {
    let mut out = [0u8; N];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h.iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Serializes `W` state words as big-endian bytes (SHA-1).
#[inline]
pub(super) fn words_to_bytes_be<const W: usize, const N: usize>(h: &[u32; W]) -> [u8; N] {
    let mut out = [0u8; N];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Loads the 16 little-endian message words of a block (MD4/MD5/RIPEMD) into
/// the front of the caller's schedule buffer `w`.
#[inline]
pub(super) fn load_words_le(block: &[u8; 64], w: &mut [u32; 16]) {
    for (word, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }
}
