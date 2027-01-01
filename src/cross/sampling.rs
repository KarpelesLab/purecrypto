//! SHAKE-based CSPRNG / hash (specification Table 3: SHAKE128 for category
//! 1, SHAKE256 for categories 3 and 5, a 16-bit little-endian domain
//! separator appended to every input) and the fixed-randomness rejection
//! samplers of the reference implementation's `csprng_hash.h`.
//!
//! Every sampler draws exactly `ceil(BITS_*_CT_RNG / 8)` bytes from its
//! CSPRNG state — the counts computed by the submission's script so that the
//! rejection loop runs out with probability below `2^-λ` — and consumes them
//! through a 64-bit window refilled four bytes at a time, matching the
//! reference bit for bit (including its behaviour on exhaustion, where the
//! window drains to zero bits).
//!
//! Rejection sampling leaks only *which* candidate draws were rejected,
//! never the accepted values, so it is safe on secret seeds.

use super::params::Params;
use crate::hash::{ExtendableOutput, KeccakReader, Shake128, Shake256, XofReader};

/// `CSPRNG_DOMAIN_SEP_CONST`.
pub(crate) const CSPRNG_DSC: u16 = 0;
/// `HASH_DOMAIN_SEP_CONST`.
pub(crate) const HASH_DSC: u16 = 32768;

/// An absorbing SHAKE instance of the set's strength.
#[derive(Clone)]
pub(crate) enum Xof {
    S128(Shake128),
    S256(Shake256),
}

impl Xof {
    pub(crate) fn new(p: &Params) -> Self {
        if p.lambda == 128 {
            Xof::S128(Shake128::new())
        } else {
            Xof::S256(Shake256::new())
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Xof::S128(s) => s.update(data),
            Xof::S256(s) => s.update(data),
        }
    }

    /// Appends the domain separator and switches to squeezing.
    pub(crate) fn finish(mut self, dsc: u16) -> KeccakReader {
        self.update(&dsc.to_le_bytes());
        match self {
            Xof::S128(s) => s.finalize_xof(),
            Xof::S256(s) => s.finalize_xof(),
        }
    }

    /// Appends the domain separator and squeezes a `2λ/8`-byte digest.
    pub(crate) fn digest(self, dsc: u16, out: &mut [u8]) {
        self.finish(dsc).read(out);
    }
}

/// `csprng_initialize(seed_parts..., dsc)`.
pub(crate) fn csprng(p: &Params, parts: &[&[u8]], dsc: u16) -> KeccakReader {
    let mut x = Xof::new(p);
    for part in parts {
        x.update(part);
    }
    x.finish(dsc)
}

/// `hash(parts..., dsc)` into `out` (`2λ/8` bytes).
pub(crate) fn hash(p: &Params, out: &mut [u8], parts: &[&[u8]], dsc: u16) {
    let mut x = Xof::new(p);
    for part in parts {
        x.update(part);
    }
    x.digest(dsc, out);
}

/// The reference's bit-window over a fixed-length CSPRNG output buffer,
/// streamed instead of materialised.
pub(crate) struct BitStream<'a> {
    xof: &'a mut KeccakReader,
    /// Bytes of the fixed budget not yet pulled from the XOF.
    remaining: usize,
    window: u64,
    bits: isize,
    /// The last refill of the window. Kept here so that one wipe on drop
    /// covers the whole sampler, instead of one per refill.
    refill: [u8; 4],
}

impl<'a> BitStream<'a> {
    /// Starts a sampler with a budget of `ceil(total_bits / 8)` bytes.
    pub(crate) fn new(xof: &'a mut KeccakReader, total_bits: usize) -> Self {
        let total = total_bits.div_ceil(8);
        let mut first = [0u8; 8];
        xof.read(&mut first);
        let window = u64::from_le_bytes(first);
        crate::zeroize::Zeroize::zeroize(&mut first);
        BitStream {
            xof,
            remaining: total - 8,
            window,
            bits: 64,
            refill: [0; 4],
        }
    }

    /// Draws the next `nbits`-bit candidate.
    #[inline]
    pub(crate) fn next(&mut self, nbits: u32) -> u32 {
        if self.bits <= 32 && self.remaining > 0 {
            let amount = self.remaining.min(4);
            self.refill = [0; 4];
            self.xof.read(&mut self.refill[..amount]);
            self.window |= (u32::from_le_bytes(self.refill) as u64) << self.bits;
            self.bits += 8 * amount as isize;
            self.remaining -= amount;
        }
        let v = (self.window & ((1u64 << nbits) - 1)) as u32;
        self.window >>= nbits;
        self.bits -= nbits as isize;
        v
    }

    /// Discards the unread rest of the budget, leaving the XOF where the
    /// reference's single bulk squeeze would have left it.
    pub(crate) fn finish(self) {
        let mut sink = [0u8; 64];
        let mut left = self.remaining;
        while left > 0 {
            let c = left.min(sink.len());
            self.xof.read(&mut sink[..c]);
            left -= c;
        }
        crate::zeroize::Zeroize::zeroize(&mut sink);
    }
}

impl Drop for BitStream<'_> {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.window);
        crate::zeroize::Zeroize::zeroize(&mut self.refill);
    }
}

/// `BITS_TO_REPRESENT(x)`: the bit length of `x`, with 0 taking one bit.
#[inline]
pub(crate) const fn bits_to_represent(x: u32) -> u32 {
    if x == 0 { 1 } else { 32 - x.leading_zeros() }
}

/// An element type of a sampled vector: a plain truncating conversion of an
/// accepted (secret) draw, with no range check to branch on.
pub(crate) trait Sample: Copy {
    /// `v` as `Self`; the caller guarantees `v` fits.
    fn from_draw(v: u32) -> Self;
}

impl Sample for u8 {
    #[inline(always)]
    fn from_draw(v: u32) -> Self {
        v as u8
    }
}

impl Sample for u16 {
    #[inline(always)]
    fn from_draw(v: u32) -> Self {
        v as u16
    }
}

/// Uniform rejection sampling of `out.len()` values in `[0, bound)` with
/// `nbits` bits per candidate, from a `total_bits` budget.
pub(crate) fn sample_uniform<T: Sample>(
    xof: &mut KeccakReader,
    out: &mut [T],
    bound: u32,
    nbits: u32,
    total_bits: usize,
) {
    let mut bs = BitStream::new(xof, total_bits);
    let mut placed = 0;
    while placed < out.len() {
        let v = bs.next(nbits);
        // Whether a draw is rejected is public: it reveals nothing about
        // the accepted values (the stream is fresh pseudo-randomness).
        if crate::ct::declassify_value(v < bound) {
            // `v < bound` always fits the element type (every `u8` vector
            // has `bound <= 256`). A checked conversion would branch on the
            // secret `v`, as LLVM's i686 output did.
            out[placed] = T::from_draw(v);
            placed += 1;
        }
    }
    bs.finish();
}

/// `csprng_fp_vec_chall_1`: `t` values in `[1, p)`.
pub(crate) fn sample_chall_1(xof: &mut KeccakReader, out: &mut [u16], pr: u32, total_bits: usize) {
    let nbits = bits_to_represent(pr - 2);
    let mut bs = BitStream::new(xof, total_bits);
    let mut placed = 0;
    while placed < out.len() {
        let v = bs.next(nbits) + 1;
        if v < pr {
            out[placed] = v as u16;
            placed += 1;
        }
    }
    bs.finish();
}

/// `expand_digest_to_fixed_weight`: a length-`t` binary string of weight
/// `w` (`1` = round opened through its seed), by a Fisher–Yates shuffle of
/// `1^w 0^(t-w)`. Its input is the public `digest_chall_2`.
pub(crate) fn expand_fixed_weight(p: &Params, out: &mut [u8], digest: &[u8]) {
    let t = p.t;
    let mut xof = csprng(p, &[digest], CSPRNG_DSC + 3 * t as u16);
    out[..p.w].fill(1);
    out[p.w..t].fill(0);
    let mut bs = BitStream::new(&mut xof, p.bits_cwstr);
    let mut curr = 0;
    while curr < t {
        let nbits = bits_to_represent((t - 1 - curr) as u32);
        let pos = bs.next(nbits) as usize;
        if pos < t - curr {
            out.swap(curr, curr + pos);
            curr += 1;
        }
    }
    bs.finish();
}
