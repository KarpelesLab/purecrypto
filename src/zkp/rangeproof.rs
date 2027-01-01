//! Borromean-ring range proofs over Pedersen commitments.
//!
//! **EXPERIMENTAL** — no semver-stability guarantee. See the [module-level
//! documentation](super) for the clean-room policy and interop caveats.
//!
//! # Source of truth
//!
//! *Confidential Assets* (Poelstra, Back, Friedenbach, Maxwell, Wuille,
//! FC 2017) and Maxwell–Poelstra, *Borromean Ring Signatures* (2015), plus the
//! interface contract in the public header `include/secp256k1_rangeproof.h`.
//! **The wire format has no normative specification**; it is defined by the
//! reference implementation and was recovered here by black-box probing (see
//! [Interop](#interop) below).
//!
//! # What a range proof proves
//!
//! A Pedersen [`Commitment`] `C = v·H + r·G` hides `v` perfectly, and the
//! commitment algebra is only sound if every `v` is known to be *small*: values
//! live in `Z/nZ`, so an "output" of `n − 1` behaves like `−1` and a
//! transaction that balances on paper can mint coins. A range proof closes
//! that hole. [`verify`] returns a public interval `[min, max] ⊆ [0, 2⁶⁴)` and
//! guarantees the committed value lies inside it, while revealing nothing else.
//!
//! The proven interval is
//!
//! ```text
//! [ min_value , min_value + (2^mantissa − 1)·10^exp ]
//! ```
//!
//! so the value is written as `min_value + m·10^exp` with `m` an
//! `mantissa`-bit integer. The exponent is what makes the proof compact:
//! proof size grows with `mantissa`, so an amount known to be a round number
//! of, say, thousands can publish that fact and pay only for the digits that
//! actually vary. `exp = -1` is the degenerate case that publishes the value
//! outright, proving only that `C` opens to that exact amount.
//!
//! # Construction
//!
//! The `mantissa` bits are cut into base-4 digits, one **ring** per digit
//! (`ceil(mantissa/2)` rings; the top ring has two members when `mantissa` is
//! odd). The prover splits the blinding factor `r = Σ rᵢ` and publishes a
//! digit commitment
//!
//! ```text
//! Cᵢ = dᵢ·4ⁱ·10^exp·H + rᵢ·G
//! ```
//!
//! per ring. Ring `i` has one public key per candidate digit,
//! `P_{i,j} = Cᵢ − j·4ⁱ·10^exp·H`, and the prover knows `log_G P_{i,dᵢ} = rᵢ`
//! for exactly one `j`. A **Borromean ring signature** over all the rings at
//! once proves "one member of every ring is known" with a single shared
//! challenge `e₀` plus one scalar per member.
//!
//! Two size optimisations from the reference are reproduced here:
//!
//! * the **last** ring's commitment is not transmitted — the verifier recovers
//!   it as `C − min_value·H − Σ_{i<n−1} Cᵢ`;
//! * digit commitments are stored as a 32-byte x-coordinate plus one packed
//!   bit, rather than 33 bytes each.
//!
//! Every hash is bound to
//! `m = SHA-256(C ‖ H ‖ header ‖ C₀ ‖ … ‖ C_{n−2} ‖ extra_commit)`, which
//! stops an attacker moving `y·G` from one digit commitment to another and
//! obtaining a second valid proof for the same commitment.
//!
//! # Rewinding
//!
//! All of the prover's randomness comes from an HMAC-SHA256 (RFC 6979) DRBG
//! seeded with a 32-byte `nonce` together with the commitment, the generator
//! and the proof header. Anyone holding that nonce — in Confidential Assets it
//! is an ECDH shared secret — can replay the stream and [`rewind`] the proof
//! back to the exact `value`, the blinding factor `r`, and an arbitrary
//! **embedded message** the prover XOR-folded into the ring signature's forged
//! scalars. That is how a Confidential Transactions receiver learns what it
//! was paid without a side channel.
//!
//! The nonce is therefore as sensitive as the value: **never reuse it**, and
//! never publish it to anyone who should not learn the amount.
//!
//! # Serialization
//!
//! ```text
//! byte 0      flags | exp
//!             bit 6 (0x40): a mantissa/exponent byte follows (exp >= 0)
//!             bit 5 (0x20): an 8-byte big-endian min_value follows
//!             bits 4..0   : exp, 0..=18   (bit 6 clear => exp = -1, bits 0)
//! byte 1      mantissa - 1, 0..=63              (only when bit 6 is set)
//! [8 bytes]   min_value, big-endian             (only when bit 5 is set)
//! ceil((n-1)/8) bytes  one bit per transmitted digit commitment, LSB-first:
//!                      set iff that commitment's y is a quadratic non-residue
//! 32·(n-1)    the x-coordinates of C₀ … C_{n−2}
//! 32          e₀, the Borromean ring signature's shared challenge
//! 32·N        the ring scalars, ring-major
//! ```
//!
//! with `n` rings and `N = Σ rsizes` members. The quadratic-residue convention
//! for the packed bits is [`pedersen`](super::pedersen)'s, not SEC1 parity.
//! The reserved bits (`0x80` of byte 0, `0xc0` of byte 1) and the unused high
//! bits of the last sign-bit byte must be clear, and trailing bytes are
//! refused, so every proof has exactly one encoding. The
//! largest shape the layout admits is [`MAX_PROOF_LEN`]; the largest a prover
//! can actually reach is 5126 bytes (`mantissa = 64`, `min_value = 0`).
//!
//! # Constant time
//!
//! The value, the blinding factor and the nonce are secret. The base-4 digits
//! are extracted with public shifts of a secret word; every per-ring "which
//! member do I know" decision is a constant-time select over all members, so
//! the sequence of curve operations, hashes and memory writes in [`sign`] is
//! the same for every value. The parameter selection divides the value by
//! `10^exp` with a constant-time restoring division and picks the mantissa
//! width with constant-time comparisons; what it settles on (`exp`,
//! `mantissa`, `min_value`) is a function of the value, but one the proof
//! header publishes anyway. The only value-dependent branches are the
//! fail-closed argument checks, which reveal that the arguments were invalid
//! and nothing else. The DRBG state, the per-ring secrets, the derived
//! nonces and the scratch buffers are wiped with the crate's volatile
//! [`zeroize`](crate::zeroize) stores. [`rewind`] is likewise branch-free in
//! the recovered digits, and wipes the same scratch — the DRBG output, the
//! blinding shares, the digits, the partial opening and the message — on
//! every return path, the error returns (a wrong nonce, a mismatched
//! commitment) included. Curve-point intermediates are not wiped: the
//! [`secp256k1`](crate::ec::secp256k1) point types carry no wipe, so the
//! per-ring `Cᵢ − rᵢ·G` that [`rewind`] compares against the digit candidates
//! (and the `v·H` term inside a commitment) are left to the stack.
//!
//! [`verify`] and [`info`] see only public data and are deliberately
//! variable-time. They never panic: every byte string either parses or returns
//! an error, and every peer-driven length is bounded before any buffer is
//! indexed.
//!
//! # Allocation
//!
//! This module needs **no allocator**. Every runtime length here is bounded by
//! the proof layout — at most 32 rings of 4 members, so at most 128 ring
//! members — and each scratch buffer is a fixed array of that size. A proof is
//! at most [`MAX_PROOF_LEN`] bytes, so [`sign_into`] writes into a
//! caller-supplied buffer and returns the length; [`sign`], which returns a
//! [`Vec`], is a convenience behind the `alloc` feature. [`verify`], [`info`]
//! and [`rewind`] already worked on byte slices and still do.
//!
//! The fixed arrays cost stack rather than heap: about 4 KiB for [`verify`],
//! 19 KiB for [`sign_into`] and 21 KiB for [`rewind`], whatever the proof's
//! actual shape. A typical 32-bit-mantissa proof needs half of that, so the
//! ceiling is roughly a factor of two above the common case — the same data
//! an allocator would otherwise have had to find on a heap.
//!
//! # Interop
//!
//! **Verified byte-for-byte** against the `secp256k1-zkp` black-box oracle
//! (driven through `include/secp256k1_rangeproof.h`, `secp256k1_generator.h`
//! and `secp256k1.h` only — see `tools/zkp-interop/README.md`), from the
//! vectors committed at `tools/zkp-interop/vectors/rangeproof.json`:
//!
//! * 58 proofs are reproduced **byte-identically** by [`sign`] from the same
//!   `(commitment, blind, nonce, value, min_value, exp, min_bits, message,
//!   extra_commit, generator)`. They span `value = 0`, `value = 2⁶⁴−1`,
//!   `min_value = value`, single-bit proofs, `exp` from `-1` to `6`,
//!   `min_bits` from 0 to 64, embedded messages up to the 3968-byte maximum,
//!   `extra_commit` blobs, per-asset generators, and the all-zero blinding
//!   factor the reference permits at `min_bits >= 3`.
//! * [`verify`] accepts all 58 and returns the oracle's `(min, max)`.
//! * [`info`] returns the oracle's `(exp, mantissa, min, max)` for all 58.
//! * [`rewind`] recovers the oracle's `value`, blinding factor and message
//!   buffer (including its `outlen`) for all 58.
//! * 20 proofs the oracle rejects — truncations, single-byte mutations and a
//!   proof checked against the wrong commitment — are rejected here too.
//! * The oracle's strictness was probed directly and is matched: it refuses a
//!   proof with trailing bytes, an `exp` field above 18, and either header
//!   byte's reserved bits set.
//!
//! The crate's tests read that JSON; they never link against the oracle.
//!
//! **Not verified.** The reference retries when a DRBG output is zero or `≥ n`
//! (probability ≈ 2⁻¹²⁷ per draw); this module reduces such a draw modulo `n`
//! instead, so the two would diverge on an input no one will ever find. The
//! exponent/mantissa/`min_value` selection was cross-checked against the
//! oracle over 7040 parameter combinations, including every rejection. Two
//! `u64` edges lay outside that sweep and follow the reference's rules rather
//! than an observed vector: `min_value = 2⁶⁴−1` is treated as a request for
//! an exact-value proof whatever `exp` asks for, and
//! `value = min_value = 2⁶³−1` is refused like any other offset proof that
//! reaches `2⁶³−1`.
#![cfg_attr(
    not(feature = "alloc"),
    doc = "",
    doc = "[`sign`]: crate#no_std",
    doc = "[`Vec`]: crate#no_std"
)]

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::ct::{
    Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess,
};
use crate::ec::Error;
use crate::ec::secp256k1::{ProjectivePoint, Scalar};
use crate::hash::{Digest, HmacSha256, Sha256};
use crate::zeroize::Zeroize;

use super::pedersen::{Commitment, Generator, value_scalar};

// =====================================================================
// Limits
// =====================================================================

/// The largest message [`sign`] can embed, over every proof shape.
///
/// A given proof usually holds less; [`message_capacity`] gives the exact
/// capacity for one set of parameters. This is the value the reference
/// exposes as `SECP256K1_RANGEPROOF_MAX_MESSAGE_LEN`, for buffer sizing.
#[cfg_attr(not(feature = "alloc"), doc = "", doc = "[`sign`]: crate#no_std")]
pub const MAX_MESSAGE_LEN: usize = 3968;

/// An upper bound on the size of a proof, matching the reference's documented
/// maximum. The largest proof [`sign`] actually produces is 5126 bytes.
#[cfg_attr(not(feature = "alloc"), doc = "", doc = "[`sign`]: crate#no_std")]
pub const MAX_PROOF_LEN: usize = 5134;

/// The largest `exp` [`sign`] accepts (`-1` is the smallest).
const MAX_EXP: i32 = 18;

/// `ceil(64 / 2)`, the most rings a proof can have.
const MAX_RINGS: usize = 32;

/// The most ring members a proof can have: [`MAX_RINGS`] rings of four.
///
/// Every per-member scratch array is sized by this, so nothing here needs an
/// allocator; at 128 slots the arrays are a few kilobytes, and the shape a
/// typical 32-bit-mantissa proof uses is only half that.
const MAX_NPUB: usize = 4 * MAX_RINGS;

/// The most bytes [`rewind`] can hand back, `32·(MAX_NPUB − 2)`.
///
/// Larger than [`MAX_MESSAGE_LEN`] because the two slots a prover cannot use
/// are the *last* ring's, and [`sign`] refuses that whole ring.
const MAX_REWOUND_LEN: usize = 32 * (MAX_NPUB - 2);

/// The most bytes a proof header can occupy: flags, mantissa and `min_value`.
const MAX_HEADER_LEN: usize = 1 + 1 + 8;

/// The most bytes the digit-commitment body can occupy: the packed sign bits
/// of `MAX_RINGS − 1` commitments followed by their x-coordinates.
const MAX_BODY_LEN: usize = (MAX_RINGS - 1).div_ceil(8) + 32 * (MAX_RINGS - 1);

// =====================================================================
// RFC 6979 HMAC-SHA256 DRBG
// =====================================================================

/// The deterministic bit generator the prover's randomness comes from.
///
/// This is RFC 6979 §3.2's `K`/`V` construction used as a stream: `generate`
/// performs the standard "retry" update (`K = HMAC_K(V ‖ 0x00)`, `V =
/// HMAC_K(V)`) on every call after the first, so successive 32-byte draws are
/// exactly the reference's successive `generate(..., 32)` calls.
struct Drbg {
    k: [u8; 32],
    v: [u8; 32],
    started: bool,
}

impl Drbg {
    /// Seeds the generator. `seed` plays the role of RFC 6979's
    /// `int2octets(x) ‖ bits2octets(h1)`.
    fn new(seed: &[u8]) -> Drbg {
        let mut k = [0u8; 32];
        let mut v = [1u8; 32];
        k = HmacSha256::new(&k)
            .chain(&v)
            .chain(&[0x00])
            .chain(seed)
            .finalize();
        v = HmacSha256::new(&k).chain(&v).finalize();
        k = HmacSha256::new(&k)
            .chain(&v)
            .chain(&[0x01])
            .chain(seed)
            .finalize();
        v = HmacSha256::new(&k).chain(&v).finalize();
        Drbg {
            k,
            v,
            started: false,
        }
    }

    /// Draws the next 32 bytes.
    fn generate(&mut self, out: &mut [u8; 32]) {
        if self.started {
            self.k = HmacSha256::new(&self.k)
                .chain(&self.v)
                .chain(&[0x00])
                .finalize();
            self.v = HmacSha256::new(&self.k).chain(&self.v).finalize();
        }
        self.v = HmacSha256::new(&self.k).chain(&self.v).finalize();
        *out = self.v;
        self.started = true;
    }
}

impl Drop for Drbg {
    fn drop(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
    }
}

// =====================================================================
// Proof shape
// =====================================================================

/// The parameters a proof header encodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Params {
    /// Base-10 exponent, `-1..=18`. `-1` publishes the value.
    exp: i32,
    /// Number of private bits, `0` when `exp == -1`, else `1..=64`.
    mantissa: u32,
    /// The lower end of the proven interval.
    min_value: u64,
    /// `10^exp`, or `1` when `exp == -1`.
    scale: u64,
    /// `min_value + (2^mantissa − 1)·scale`, the upper end.
    max_value: u64,
}

/// The ring structure of a proof with `mantissa` private bits.
#[derive(Clone, Copy)]
struct Layout {
    /// Members per ring.
    rsizes: [usize; MAX_RINGS],
    /// Index of ring `i`'s first member in the flat scalar array.
    starts: [usize; MAX_RINGS],
    /// Number of rings.
    rings: usize,
    /// Total number of ring members.
    npub: usize,
}

impl Layout {
    /// Derives the ring structure. `mantissa == 0` is the `exp == -1` shape:
    /// a single one-member ring, i.e. a plain Schnorr proof of knowledge of
    /// `log_G (C − value·H)`.
    fn new(mantissa: u32) -> Layout {
        let mut rsizes = [0usize; MAX_RINGS];
        let mut starts = [0usize; MAX_RINGS];
        let rings = if mantissa == 0 {
            rsizes[0] = 1;
            1
        } else {
            let rings = (mantissa as usize).div_ceil(2);
            for size in rsizes.iter_mut().take(rings) {
                *size = 4;
            }
            if mantissa % 2 == 1 {
                rsizes[rings - 1] = 2;
            }
            rings
        };
        let mut npub = 0;
        for i in 0..rings {
            starts[i] = npub;
            npub += rsizes[i];
        }
        Layout {
            rsizes,
            starts,
            rings,
            npub,
        }
    }

    /// Number of digit commitments carried in the proof (the last ring's is
    /// recovered by the verifier), and the number of bytes their packed sign
    /// bits occupy.
    fn commitments(&self) -> (usize, usize) {
        let n = if self.rsizes[0] == 1 {
            0
        } else {
            self.rings - 1
        };
        (n, n.div_ceil(8))
    }
}

/// The exact number of message bytes a proof of this shape can embed.
///
/// The embedding uses the ring signature's forged scalars, and the last ring's
/// scalars are reserved for the value marker and the blinding-factor recovery,
/// so the capacity is `32 · (members − last ring's members)`.
fn max_message_len(layout: &Layout) -> usize {
    32 * (layout.npub - layout.rsizes[layout.rings - 1])
}

/// Bit length of `x` (`0` for zero).
fn bit_len(x: u64) -> u32 {
    64 - x.leading_zeros()
}

/// `10^exp`, saturating (never reached: `exp <= 18`).
fn pow10(exp: i32) -> u64 {
    let mut scale = 1u64;
    for _ in 0..exp.max(0) {
        scale = scale.saturating_mul(10);
    }
    scale
}

/// `(delta / scale, delta % scale)` by restoring division, in time
/// independent of `delta`.
///
/// `scale` is public and at most `10^18 < 2^60`, so the partial remainder
/// (below `2·scale`) never overflows a `u64`.
fn ct_divrem(delta: u64, scale: u64) -> (u64, u64) {
    debug_assert!((1..1u64 << 63).contains(&scale));
    let mut q = 0u64;
    let mut r = 0u64;
    for i in (0..64).rev() {
        r = (r << 1) | ((delta >> i) & 1);
        let fits = !r.ct_lt(&scale);
        r = u64::conditional_select(&r.wrapping_sub(scale), &r, fits);
        q |= u64::from(fits.unwrap_u8()) << i;
    }
    (q, r)
}

/// Computes `min_value + (2^mantissa − 1)·scale`, or `None` on overflow.
fn span(min_value: u64, mantissa: u32, scale: u64) -> Option<u64> {
    let width = if mantissa >= 64 {
        u64::MAX
    } else {
        (1u64 << mantissa) - 1
    };
    width.checked_mul(scale)?.checked_add(min_value)
}

/// Picks the exponent, mantissa width and effective `min_value` for a proof,
/// mirroring the reference's choice exactly.
///
/// `exp` and `min_bits` are requests, not commands: the exponent shrinks until
/// the proven interval fits in a `u64`, the mantissa is capped so that
/// `min_value` and the interval width do not collide in 64 bits, and any part
/// of `value − min_value` below `10^exp` is folded into `min_value`.
///
/// Returns the parameters and the mantissa value `m` with
/// `value = min_value + m·10^exp`.
///
/// `value` is secret. Everything this returns except `m` ends up in the
/// public proof header, so the loop below may branch on those results; what
/// it must not do is branch on, or divide by hardware, the value itself. The
/// argument checks fail closed and reveal only that the arguments were
/// invalid.
fn choose_params(
    value: u64,
    min_value: u64,
    exp: i32,
    min_bits: u32,
) -> Result<(Params, u64), Error> {
    // Declassified (Valgrind harness), here and below: argument verdicts are
    // returned as errors, and the chosen parameters are the public header.
    if !(-1..=MAX_EXP).contains(&exp) || min_bits > 64 || min_value.ct_gt(&value).declassify() {
        return Err(Error::InvalidInput);
    }
    // `min_value == 2⁶⁴ − 1` (so `value` is too) leaves no room for a
    // mantissa; the reference treats it as a request for an exact-value proof
    // whatever `exp` asked for. `min_value` is public: it is in the header.
    let exp = if min_value == u64::MAX { -1 } else { exp };
    if exp == -1 {
        return Ok((
            Params {
                exp: -1,
                mantissa: 0,
                min_value: value,
                scale: 1,
                max_value: value,
            },
            0,
        ));
    }
    // The reference keeps a shifted or offset proof inside [0, 2^63) so the
    // proven interval cannot run past 2^64: if either `value` or `min_value`
    // is at or above 2^63 − 1, the other must be zero. With min_value == 0 a
    // large value silently falls back to exp = 0 rather than failing.
    let big = value.ct_gt(&(i64::MAX as u64));
    let offset = Choice::from(u8::from(min_value != 0));
    let min_big = Choice::from(u8::from(min_value >= i64::MAX as u64));
    // Declassified (Valgrind harness): the combined verdict is returned as an
    // error and reveals only that the arguments were invalid.
    if ((offset & big) | (min_big & !value.ct_eq(&0))).declassify() {
        return Err(Error::InvalidInput);
    }
    let mut exp = i32::conditional_select(&0, &exp, big);
    // The mantissa may not overlap min_value's high bits.
    let max_bits = 64 - bit_len(min_value);
    let floor = min_bits.min(max_bits).max(1);
    let delta = value.wrapping_sub(min_value);
    loop {
        let scale = pow10(exp);
        let (mantissa_value, rem) = ct_divrem(delta, scale);
        let effective_min = crate::ct::declassify_value(min_value + rem);
        let width = bit_len(mantissa_value);
        let mantissa = crate::ct::declassify_value(u32::conditional_select(
            &width,
            &floor,
            width.ct_gt(&floor),
        ));
        if let Some(max_value) = span(effective_min, mantissa, scale) {
            return Ok((
                Params {
                    exp,
                    mantissa,
                    min_value: effective_min,
                    scale,
                    max_value,
                },
                mantissa_value,
            ));
        }
        if exp == 0 {
            return Err(Error::InvalidInput);
        }
        exp -= 1;
    }
}

/// Serializes the header bytes of a proof, returning the buffer and its used
/// length.
fn write_header(params: &Params) -> ([u8; MAX_HEADER_LEN], usize) {
    let mut out = [0u8; MAX_HEADER_LEN];
    let mut flags = 0u8;
    if params.exp >= 0 {
        flags |= 0x40 | (params.exp as u8);
    }
    if params.min_value != 0 {
        flags |= 0x20;
    }
    out[0] = flags;
    let mut len = 1;
    if params.exp >= 0 {
        out[len] = (params.mantissa - 1) as u8;
        len += 1;
    }
    if params.min_value != 0 {
        out[len..len + 8].copy_from_slice(&params.min_value.to_be_bytes());
        len += 8;
    }
    (out, len)
}

/// Reads a proof header. Returns the parameters and the header length.
fn read_header(proof: &[u8]) -> Result<(Params, usize), Error> {
    let flags = *proof.first().ok_or(Error::Malformed)?;
    if flags & 0x80 != 0 {
        return Err(Error::Malformed);
    }
    let mut off = 1;
    let (exp, mantissa) = if flags & 0x40 != 0 {
        let byte = *proof.get(1).ok_or(Error::Malformed)?;
        off = 2;
        let exp = i32::from(flags & 0x1f);
        // The unused bits of both header bytes must be clear, so a proof has
        // exactly one encoding.
        if exp > MAX_EXP || byte & 0xc0 != 0 {
            return Err(Error::Malformed);
        }
        (exp, u32::from(byte) + 1)
    } else {
        // No exponent byte: the exponent bits must be clear too, for the same
        // single-encoding reason (the writer never sets them here).
        if flags & 0x1f != 0 {
            return Err(Error::Malformed);
        }
        (-1, 0)
    };
    let min_value = if flags & 0x20 != 0 {
        let bytes: [u8; 8] = proof
            .get(off..off + 8)
            .ok_or(Error::Malformed)?
            .try_into()
            .map_err(|_| Error::Malformed)?;
        off += 8;
        u64::from_be_bytes(bytes)
    } else {
        0
    };
    let scale = pow10(exp);
    let max_value = span(min_value, mantissa, scale).ok_or(Error::Malformed)?;
    Ok((
        Params {
            exp,
            mantissa,
            min_value,
            scale,
            max_value,
        },
        off,
    ))
}

// =====================================================================
// Hashing
// =====================================================================

/// The 33-byte "sign bit ‖ x" encoding the proof's hashes use for points:
/// byte 0 is 1 iff `y` is a quadratic non-residue, which is the low bit of the
/// [`pedersen`](super::pedersen) tagged prefix.
fn point_enc(tagged: &[u8; 33]) -> [u8; 33] {
    let mut out = *tagged;
    out[0] = tagged[0] & 1;
    out
}

/// The message every hash in the proof is bound to:
/// `SHA-256(C ‖ H ‖ header ‖ C₀ ‖ … ‖ C_{n−2} ‖ extra_commit)`.
fn proof_message(
    commit: &[u8; 33],
    generator: &[u8; 33],
    header: &[u8],
    digits: &[[u8; 33]],
    extra_commit: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(commit);
    h.update(generator);
    h.update(header);
    for digit in digits {
        h.update(digit);
    }
    h.update(extra_commit);
    h.finalize()
}

/// The Borromean ring signature's per-step challenge hash,
/// `SHA-256(e ‖ m ‖ ring ‖ pos)` with the indices big-endian 32-bit.
fn borromean_hash(m: &[u8; 32], e: &[u8], ring: u32, pos: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(e);
    h.update(m);
    h.update(&ring.to_be_bytes());
    h.update(&pos.to_be_bytes());
    h.finalize()
}

/// A fixed stand-in used when a scratch point lands on the identity, which has
/// no compressed encoding. Only reachable on discarded intermediates.
const DUMMY_POINT: [u8; 33] = [
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98,
];

/// Compressed SEC1 encoding, falling back to [`DUMMY_POINT`] for the identity.
fn sec1(point: &ProjectivePoint) -> [u8; 33] {
    match point.to_affine() {
        Some(affine) => affine.to_sec1_compressed(),
        None => DUMMY_POINT,
    }
}

// =====================================================================
// Shared plumbing
// =====================================================================

/// `commit`, `generator` and the header, laid out as the DRBG seed
/// `nonce ‖ enc(C) ‖ enc(H) ‖ header`.
fn drbg_seed(
    nonce: &[u8; 32],
    commit_enc: &[u8; 33],
    generator_enc: &[u8; 33],
    header: &[u8],
) -> ([u8; 32 + 33 + 33 + 10], usize) {
    let mut seed = [0u8; 32 + 33 + 33 + 10];
    seed[..32].copy_from_slice(nonce);
    seed[32..65].copy_from_slice(commit_enc);
    seed[65..98].copy_from_slice(generator_enc);
    seed[98..98 + header.len()].copy_from_slice(header);
    (seed, 98 + header.len())
}

/// `j · 4^ring · scale`, the value ring member `j` stands for.
///
/// Bounded by `(2^mantissa − 1)·scale`, which [`choose_params`] and
/// [`read_header`] both keep inside a `u64`.
fn member_offset(j: u64, ring: usize, scale: u64) -> u64 {
    j.wrapping_mul(1u64.wrapping_shl(2 * ring as u32))
        .wrapping_mul(scale)
}

/// Ring 0's member spacing `scale·H`; ring `i`'s is `stepᵢ = 4ⁱ·scale·H`.
///
/// Ring member `j`'s public key is `Cᵢ − j·stepᵢ`, so a walk over a ring's
/// members costs one point addition per member instead of a scalar
/// multiplication, and each ring's step is the previous one doubled twice.
/// `scale` is public (it is in the proof header) and the multiplication, the
/// additions and the doublings are all constant-time point operations, so the
/// walk serves the prover as well as the verifier. Every `j·4ⁱ·scale` stays
/// below `2⁶⁴` (see [`member_offset`]), so these points agree with the
/// integer offsets.
fn first_step(generator: &ProjectivePoint, scale: u64) -> ProjectivePoint {
    generator.mul_bits::<64>(&value_scalar(scale))
}

/// `4·step`, the next ring's member spacing.
fn next_step(step: &ProjectivePoint) -> ProjectivePoint {
    step.double().double()
}

/// The prover's ring point `s·G + e·K` for a member `K = member` it can open
/// as `share·G + t·H` (`t = (dᵢ − j)·4ⁱ·scale`, see [`member_offset`]).
///
/// When the generator has a comb table (`use_comb`, public: it says which
/// generator is in use, never anything about the value) both terms are
/// fixed-base: `(s + e·share)·G + (e·t)·H` — two doubling-free combs
/// instead of a comb plus a variable-base ladder, the same group element
/// and hence the same proof bytes. Otherwise the member point is
/// multiplied directly. The scalar arithmetic is constant time, and the
/// zkp provers' secrets (`share`, `t`, `e` at the known member) never
/// select a branch.
fn prover_ring_point(
    generator: &Generator,
    use_comb: bool,
    member: &ProjectivePoint,
    s: &Scalar,
    e: &Scalar,
    share: &Scalar,
    t: &Scalar,
) -> ProjectivePoint {
    if use_comb {
        ProjectivePoint::mul_generator(&s.add(&e.mul(share))).add(&generator.mul_scalar(&e.mul(t)))
    } else {
        ProjectivePoint::mul_generator(s).add(&member.mul(e))
    }
}

/// Recovers the first `count` digit commitments from a proof body into
/// `points`, along with their 33-byte hash encodings in `encs`.
///
/// `body` is the proof from the end of the header to the start of `e₀`.
fn parse_digit_commitments(
    body: &[u8],
    count: usize,
    sign_bytes: usize,
    points: &mut [ProjectivePoint; MAX_RINGS],
    encs: &mut [[u8; 33]; MAX_RINGS],
) -> Result<(), Error> {
    for i in 0..count {
        let bit = (body[i / 8] >> (i % 8)) & 1;
        let mut tagged = [0u8; 33];
        tagged[0] = 0x08 | bit;
        tagged[1..].copy_from_slice(&body[sign_bytes + 32 * i..sign_bytes + 32 * (i + 1)]);
        points[i] = Commitment::parse(&tagged)?.as_point();
        encs[i] = point_enc(&tagged);
    }
    Ok(())
}

/// The pieces of a parsed proof that both [`verify`] and [`rewind`] need.
///
/// The ring member public keys are *not* stored: 128 of them would be 12 KiB,
/// and every one is `Cᵢ − j·stepᵢ`, derivable from its ring's digit
/// commitment by walking the ring (see [`first_step`]). The ring scalars
/// likewise stay in the caller's proof buffer rather than being copied out.
struct Parsed<'a> {
    params: Params,
    layout: Layout,
    /// The per-ring digit commitments `Cᵢ`, the last one recovered rather than
    /// carried by the proof.
    digit_commits: [ProjectivePoint; MAX_RINGS],
    /// The proof's generator, as a point.
    gen_point: ProjectivePoint,
    /// The bound message every hash covers.
    message: [u8; 32],
    /// The shared Borromean challenge.
    e0: [u8; 32],
    /// The ring scalars, flat and ring-major: `32·npub` bytes of the proof.
    s: &'a [u8],
    /// The header bytes, for reseeding the DRBG on a rewind.
    header_len: usize,
}

impl Parsed<'_> {
    /// The flat ring scalar at `slot`, `0 <= slot < layout.npub`.
    fn scalar(&self, slot: usize) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.s[32 * slot..32 * (slot + 1)]);
        out
    }
}

/// Parses and structurally validates a proof, without checking the signature.
fn parse<'a>(
    commit: &Commitment,
    proof: &'a [u8],
    extra_commit: &[u8],
    generator: &Generator,
) -> Result<Parsed<'a>, Error> {
    let (params, header_len) = read_header(proof)?;
    let layout = Layout::new(params.mantissa);
    let (ncommit, sign_bytes) = layout.commitments();

    // Every peer-driven length is bounded here, before anything is allocated:
    // `mantissa <= 64` caps `ncommit` at 31 and `npub` at 128.
    let body_len = sign_bytes + 32 * ncommit;
    let total = header_len
        .checked_add(body_len)
        .and_then(|n| n.checked_add(32))
        .and_then(|n| n.checked_add(32 * layout.npub))
        .ok_or(Error::Malformed)?;
    if proof.len() != total {
        return Err(Error::Malformed);
    }

    let body = &proof[header_len..header_len + body_len];
    // The unused high bits of the last sign-bit byte are neither hashed nor
    // read, so they must be clear or a proof would have up to 2^7 accepted
    // encodings.
    if !ncommit.is_multiple_of(8) && body[sign_bytes - 1] >> (ncommit % 8) != 0 {
        return Err(Error::Malformed);
    }
    // `ncommit <= MAX_RINGS - 1`, so the last ring's recovered commitment
    // always has a slot.
    let mut digit_commits = [ProjectivePoint::identity(); MAX_RINGS];
    let mut encs = [[0u8; 33]; MAX_RINGS];
    parse_digit_commitments(body, ncommit, sign_bytes, &mut digit_commits, &mut encs)?;

    let message = proof_message(
        &point_enc(&commit.serialize()),
        &point_enc(&generator.serialize()),
        &proof[..header_len],
        &encs[..ncommit],
        extra_commit,
    );

    // The last ring's commitment is C − min_value·H − Σ Cᵢ.
    let gen_point = generator.as_point();
    let mut last = commit.as_point();
    if params.min_value != 0 {
        last = last.add(
            &gen_point
                .mul_bits::<64>(&value_scalar(params.min_value))
                .negate(),
        );
    }
    for point in &digit_commits[..ncommit] {
        last = last.add(&point.negate());
    }

    if ncommit + 1 != layout.rings {
        return Err(Error::Malformed);
    }
    // A recovered commitment on infinity makes the last ring's first member
    // key the identity, whose "signature" R = s·G + e·O ignores the challenge
    // and lets anyone close that ring without a secret. The reference refuses
    // it before running the ring signature; so do we, which also keeps the
    // structure `rewind` works from honest.
    if bool::from(last.is_identity()) {
        return Err(Error::Verification);
    }
    digit_commits[ncommit] = last;

    let sig = &proof[header_len + body_len..];
    let e0: [u8; 32] = sig[..32].try_into().map_err(|_| Error::Malformed)?;
    let s = &sig[32..32 + 32 * layout.npub];
    for i in 0..layout.npub {
        let chunk: [u8; 32] = s[32 * i..32 * (i + 1)]
            .try_into()
            .map_err(|_| Error::Malformed)?;
        // Reject over-large scalars rather than reducing them, so a proof has
        // exactly one encoding.
        Scalar::from_bytes_be(&chunk).map_err(|_| Error::Malformed)?;
    }

    Ok(Parsed {
        params,
        layout,
        digit_commits,
        gen_point,
        message,
        e0,
        s,
        header_len,
    })
}

/// Replays the Borromean ring signature.
///
/// Writes the per-member challenges `e_{i,j}` into `challenges` when one is
/// supplied — [`rewind`] needs them to solve for the last ring's blinding
/// share, [`verify`] does not and passes `None` rather than reserving 4 KiB
/// for them. Public data only, so this is variable time.
fn borromean_verify(
    parsed: &Parsed,
    mut challenges: Option<&mut [[u8; 32]; MAX_NPUB]>,
) -> Result<(), Error> {
    let layout = &parsed.layout;
    let mut e0h = Sha256::new();
    let mut step = first_step(&parsed.gen_point, parsed.params.scale);
    for i in 0..layout.rings {
        let start = layout.starts[i];
        let mut e = borromean_hash(&parsed.message, &parsed.e0, i as u32, 0);
        if i > 0 {
            step = next_step(&step);
        }
        let neg_step = step.negate();
        let mut member = parsed.digit_commits[i];
        for j in 0..layout.rsizes[i] {
            if let Some(out) = challenges.as_deref_mut() {
                out[start + j] = e;
            }
            let s =
                Scalar::from_bytes_be(&parsed.scalar(start + j)).map_err(|_| Error::Malformed)?;
            let scalar = Scalar::from_bytes_be_reduce(&e);
            if j > 0 {
                member = member.add(&neg_step);
            }
            // The reference's Borromean verifier refuses a zero ring scalar
            // and a ring key on infinity. Neither comes from an honest prover
            // except with negligible probability, and an identity key makes
            // R = s·G independent of the challenge. Public data, so plain
            // branches are fine.
            if bool::from(s.is_zero()) || bool::from(member.is_identity()) {
                return Err(Error::Verification);
            }
            let r = ProjectivePoint::mul_generator_double_vartime(&s, &scalar, &member);
            let affine = r.to_affine().ok_or(Error::Verification)?;
            let ser = affine.to_sec1_compressed();
            if j + 1 < layout.rsizes[i] {
                e = borromean_hash(&parsed.message, &ser, i as u32, (j + 1) as u32);
            } else {
                e0h.update(&ser);
            }
        }
    }
    e0h.update(&parsed.message);
    let recomputed = e0h.finalize();
    if !bool::from(recomputed.ct_eq(&parsed.e0)) {
        return Err(Error::Verification);
    }
    Ok(())
}

// =====================================================================
// Public API
// =====================================================================

/// Reads a proof's header without verifying it.
///
/// Returns `(exp, mantissa, min_value, max_value)`: the base-10 exponent
/// (`-1` when the value is public), the number of private mantissa bits (`0`
/// when the value is public), and the interval the proof *claims*. Nothing
/// here is authenticated — a header is just bytes until [`verify`] accepts the
/// proof. Never panics.
pub fn info(proof: &[u8]) -> Result<(i32, u32, u64, u64), Error> {
    let (params, _) = read_header(proof)?;
    Ok((
        params.exp,
        params.mantissa,
        params.min_value,
        params.max_value,
    ))
}

/// The number of message bytes [`sign`] can embed in a proof of the shape the
/// given parameters produce.
///
/// Returns an error for parameters [`sign`] itself would reject.
#[cfg_attr(not(feature = "alloc"), doc = "", doc = "[`sign`]: crate#no_std")]
pub fn message_capacity(
    value: u64,
    min_value: u64,
    exp: i32,
    min_bits: u32,
) -> Result<usize, Error> {
    let (params, _) = choose_params(value, min_value, exp, min_bits)?;
    Ok(max_message_len(&Layout::new(params.mantissa)))
}

/// Verifies a range proof and returns the interval it proves.
///
/// On success the committed value is guaranteed to lie in `[min, max]`.
/// `extra_commit` and `generator` must be exactly what the prover used.
///
/// This runs on public data and is deliberately variable time. It never
/// panics: any byte string, truncated or adversarial, returns an error.
pub fn verify(
    commit: &Commitment,
    proof: &[u8],
    extra_commit: &[u8],
    generator: &Generator,
) -> Result<(u64, u64), Error> {
    let parsed = parse(commit, proof, extra_commit, generator)?;
    borromean_verify(&parsed, None)?;
    Ok((parsed.params.min_value, parsed.params.max_value))
}

/// Creates a range proof for `commit = value·generator + blind·G`.
///
/// * `nonce` seeds every random choice in the proof. It **must be unique per
///   proof** and secret from anyone who should not learn the value: whoever
///   holds it can [`rewind`] the proof. Reusing it across proofs can leak
///   `blind`. "Per proof" includes `extra_commit` and `message`, not only the
///   commitment: as in the reference implementation the seed covers neither,
///   so proving the same commitment again with either one changed (a new
///   script, a new memo) needs a fresh `nonce`. Under the old one the two
///   published proofs together can give away `value` and `blind`.
/// * `exp` is the base-10 exponent, `-1..=18`. `-1` publishes the value; `0`
///   is the most private. Larger exponents shrink the proof by making the
///   low decimal digits public.
/// * `min_bits` is the minimum number of private mantissa bits, `0..=64`,
///   with `0` meaning "just enough for this value". A larger value hides how
///   big the amount is at the cost of size.
/// * `message` is embedded in the proof and recovered by [`rewind`]. See
///   [`message_capacity`] for how much fits; [`MAX_MESSAGE_LEN`] bounds every
///   shape.
/// * `extra_commit` is bound into the proof but not carried by it; the
///   verifier must supply the same bytes.
///
/// `exp` and `min_bits` are requests: both are reduced as needed so the proven
/// interval fits in a `u64`. Use [`info`] on the result to see what was
/// actually proven.
///
/// Runs in time independent of `value`, `blind` and `nonce`, with two
/// qualifications: the argument checks fail closed (that `min_value <= value`,
/// that `commit` opens to `(value, blind)`, that a shifted proof stays below
/// `2⁶³`) and so reveal that the arguments were invalid; and the chosen `exp`/`mantissa`/`min_value` depend on
/// `value`, but the proof header publishes them anyway.
///
/// # Errors
/// [`Error::InvalidInput`] if the parameters are out of range, if `blind` is
/// not a canonical scalar, if `commit` is not `value·generator + blind·G`, or
/// if `message` exceeds [`message_capacity`].
// The argument list mirrors `secp256k1_rangeproof_sign`; keeping the same
// shape is what makes the interop corpus a line-for-line translation.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "alloc")]
pub fn sign(
    commit: &Commitment,
    blind: &[u8; 32],
    nonce: &[u8; 32],
    value: u64,
    min_value: u64,
    exp: i32,
    min_bits: u32,
    message: &[u8],
    extra_commit: &[u8],
    generator: &Generator,
) -> Result<Vec<u8>, Error> {
    let mut out = alloc::vec![0u8; MAX_PROOF_LEN];
    let len = sign_into(
        commit,
        blind,
        nonce,
        value,
        min_value,
        exp,
        min_bits,
        message,
        extra_commit,
        generator,
        &mut out,
    )?;
    out.truncate(len);
    Ok(out)
}

/// [`sign`] writing into a caller-supplied buffer instead of allocating.
///
/// The same rule applies to `nonce`: it must be fresh for every distinct
/// combination of commitment, `extra_commit` and `message`, or the proofs
/// sharing it can give away `value` and `blind`.
///
/// `out` must be at least [`MAX_PROOF_LEN`] bytes — the proof's exact length
/// depends on the shape [`sign`] picks, which is not known until it has run —
/// and the number of bytes actually written is returned. Trailing bytes of
/// `out` are left alone.
///
/// On any error `out` is left in an unspecified state. It never receives
/// anything secret: what lands there is the proof, which is published.
///
/// # Errors
/// As [`sign`], plus [`Error::InvalidInput`] if `out` is shorter than
/// [`MAX_PROOF_LEN`].
#[cfg_attr(not(feature = "alloc"), doc = "", doc = "[`sign`]: crate#no_std")]
#[allow(clippy::too_many_arguments)]
pub fn sign_into(
    commit: &Commitment,
    blind: &[u8; 32],
    nonce: &[u8; 32],
    value: u64,
    min_value: u64,
    exp: i32,
    min_bits: u32,
    message: &[u8],
    extra_commit: &[u8],
    generator: &Generator,
    out: &mut [u8],
) -> Result<usize, Error> {
    if out.len() < MAX_PROOF_LEN {
        return Err(Error::InvalidInput);
    }
    let (params, mut mantissa_value) = choose_params(value, min_value, exp, min_bits)?;

    // Everything below that would reveal the value, the blinding factor or
    // the embedded message lives outside the single-exit body, so one wipe
    // covers the error returns too.
    let mut sec = [[0u8; 32]; MAX_RINGS];
    let mut raw = [[0u8; 32]; MAX_NPUB];
    let mut prep_buf = [0u8; 32 * MAX_NPUB];
    let mut digits = [0u64; MAX_RINGS];
    let mut s = [[0u8; 32]; MAX_NPUB];
    let mut nonces = [[0u8; 32]; MAX_RINGS];

    let result = (|| -> Result<usize, Error> {
        let layout = Layout::new(params.mantissa);
        let (ncommit, sign_bytes) = layout.commitments();
        if message.len() > max_message_len(&layout) {
            return Err(Error::InvalidInput);
        }
        let blind_scalar = Scalar::from_bytes_be(blind)?;
        // Fail closed if the opening does not match the commitment: a proof made
        // from a mismatched opening can only ever fail verification.
        // Declassified (Valgrind harness): the verdict is returned as an error.
        if !Commitment::with_generator(value, blind, generator)?
            .ct_eq(commit)
            .declassify()
        {
            return Err(Error::InvalidInput);
        }

        let (header_buf, header_len) = write_header(&params);
        let header = &header_buf[..header_len];

        let commit_enc = point_enc(&commit.serialize());
        let generator_enc = point_enc(&generator.serialize());
        let (mut seed, seed_len) = drbg_seed(nonce, &commit_enc, &generator_enc, header);
        let mut rng = Drbg::new(&seed[..seed_len]);
        // The seed's first 32 bytes are the nonce.
        seed.zeroize();

        // --- the prover's randomness -------------------------------------
        //
        // Per ring, in order: two draws whose second is the ring's blinding share
        // (the last ring's share is whatever balances the total), then one draw
        // per ring member. The draw at the member the prover knows becomes that
        // ring's Borromean nonce k; the rest are the forged scalars.
        let mut acc = Scalar::ZERO;
        let mut slot = 0;
        for (i, share) in sec.iter_mut().enumerate().take(layout.rings) {
            if i + 1 < layout.rings {
                let mut tmp = [0u8; 32];
                rng.generate(&mut tmp);
                rng.generate(&mut tmp);
                *share = tmp;
                acc = acc.add(&Scalar::from_bytes_be_reduce(&tmp));
                tmp.zeroize();
            }
            for _ in 0..layout.rsizes[i] {
                rng.generate(&mut raw[slot]);
                slot += 1;
            }
        }
        sec[layout.rings - 1] = blind_scalar.sub(&acc).to_bytes_be();

        // --- the embedded data -------------------------------------------
        //
        // `prep` is XORed into the DRBG stream slot by slot. The caller's message
        // occupies the leading slots; the last slot that is not the final ring's
        // known member carries the mantissa value, which is how `rewind` learns
        // the top digit it cannot derive from the digit commitments.
        let prep = &mut prep_buf[..32 * layout.npub];
        // The embedded message is secret, and so is its length (the proof is
        // fixed-size): every byte of every slot goes through the same
        // branch-free step — a read at an index clamped into the message
        // (`i` itself while `i < len`, the last byte after), masked to zero
        // past the end — rather than a `message.len()`-byte copy or a
        // bounds-checked `get` whose branch flips at `len`. (`idx ≤ last`
        // always, so the indexing check is never taken.) The only
        // length-dependent branch is the one-off empty-message fallback,
        // outside the loop.
        //
        // The reads stay inside the caller's slice, so the addresses
        // touched still reflect the length at cache-line granularity; what
        // this removes is the per-byte, length-dependent control flow.
        let src: &[u8] = if message.is_empty() { &[0] } else { message };
        let len = message.len();
        let last = src.len() - 1;
        for (i, slot) in prep.iter_mut().enumerate() {
            // All-ones iff i < len (both far below 2^(BITS−1)).
            let in_range = 0usize.wrapping_sub(i.wrapping_sub(len) >> (usize::BITS - 1));
            let idx = (i & in_range) | (last & !in_range);
            *slot = src[idx] & (in_range as u8);
        }
        let last_ring = layout.rings - 1;
        for (i, digit) in digits.iter_mut().enumerate().take(layout.rings) {
            *digit = (mantissa_value >> (2 * i)) & 3;
        }
        if layout.npub >= 2 {
            let mut marker = [0u8; 32];
            marker[0] = 0x80;
            for chunk in 1..4 {
                marker[8 * chunk..8 * (chunk + 1)].copy_from_slice(&mantissa_value.to_be_bytes());
            }
            let mut known = (layout.starts[last_ring] as u64) + digits[last_ring];
            let at_end = known.ct_eq(&((layout.npub - 1) as u64));
            let mut tail: [u8; 32] = prep[32 * (layout.npub - 1)..].try_into().unwrap();
            let mut prev: [u8; 32] = prep[32 * (layout.npub - 2)..32 * (layout.npub - 1)]
                .try_into()
                .unwrap();
            // When the final ring's known member is the very last slot, the marker
            // moves one slot earlier; both writes always happen.
            let mut new_tail = <[u8; 32]>::conditional_select(&tail, &marker, at_end);
            let mut new_prev = <[u8; 32]>::conditional_select(&marker, &prev, at_end);
            prep[32 * (layout.npub - 1)..].copy_from_slice(&new_tail);
            prep[32 * (layout.npub - 2)..32 * (layout.npub - 1)].copy_from_slice(&new_prev);
            // All of these carry the mantissa value or the known-member position.
            marker.zeroize();
            tail.zeroize();
            prev.zeroize();
            new_tail.zeroize();
            new_prev.zeroize();
            known.zeroize();
        }

        for i in 0..layout.npub {
            for b in 0..32 {
                s[i][b] = raw[i][b] ^ prep[32 * i + b];
            }
        }
        // k_i is the draw at the member the prover knows, chosen without a
        // secret-dependent index.
        for i in 0..layout.rings {
            let mut k = [0u8; 32];
            for j in 0..layout.rsizes[i] {
                let is_known = (j as u64).ct_eq(&digits[i]);
                k = <[u8; 32]>::conditional_select(&s[layout.starts[i] + j], &k, is_known);
            }
            nonces[i] = k;
        }

        // --- digit commitments and ring public keys ----------------------
        let gen_point = generator.as_point();
        let mut digit_commits = [ProjectivePoint::identity(); MAX_RINGS];
        for i in 0..layout.rings {
            let offset = value_scalar(member_offset(digits[i], i, params.scale));
            let share = Scalar::from_bytes_be_reduce(&sec[i]);
            // The offset is secret (it carries the digit) but its 64-bit width
            // is public, so the public-width multiplication applies.
            digit_commits[i] = generator
                .mul_value(&offset)
                .add(&ProjectivePoint::mul_generator(&share));
        }
        let mut encs = [[0u8; 33]; MAX_RINGS];
        let mut body_buf = [0u8; MAX_BODY_LEN];
        let body = &mut body_buf[..sign_bytes + 32 * ncommit];
        for (i, digit_commit) in digit_commits.iter().enumerate().take(ncommit) {
            let tagged = Commitment::from_point(digit_commit)?.serialize();
            body[i / 8] |= (tagged[0] & 1) << (i % 8);
            body[sign_bytes + 32 * i..sign_bytes + 32 * (i + 1)].copy_from_slice(&tagged[1..]);
            encs[i] = point_enc(&tagged);
        }

        // Ring member keys are walked per ring rather than kept in a 128-entry
        // table; see `first_step` (the same trade the verifier makes).
        let step0 = first_step(&gen_point, params.scale);
        // Whether the generator has a comb table (public: see `prover_ring_point`).
        let use_comb = generator.has_comb();

        let m = proof_message(
            &commit_enc,
            &generator_enc,
            header,
            &encs[..ncommit],
            extra_commit,
        );

        // --- Borromean signature, forward pass ---------------------------
        //
        // Each ring is walked from member 0 to the end. Before the known member
        // the running point is a fixed dummy whose chain is discarded; at the
        // known member it is replaced by k·G with a constant-time select; after it
        // the real chain runs. The work is identical whatever the digit is.
        let mut e0h = Sha256::new();
        let mut step = step0;
        for i in 0..layout.rings {
            let start = layout.starts[i];
            let k = Scalar::from_bytes_be_reduce(&nonces[i]);
            let kg = ProjectivePoint::mul_generator(&k);
            let mut r = ProjectivePoint::generator();
            if i > 0 {
                step = next_step(&step);
            }
            let neg_step = step.negate();
            let mut member = digit_commits[i];
            // The prover's opening of the walked member: `share·G + t·H` with
            // `t` stepping down by `4ⁱ·scale` alongside the point.
            let share = Scalar::from_bytes_be_reduce(&sec[i]);
            let unit = value_scalar(member_offset(1, i, params.scale));
            let mut t = value_scalar(member_offset(digits[i], i, params.scale));
            for j in 0..layout.rsizes[i] {
                let is_known = (j as u64).ct_eq(&digits[i]);
                r = ProjectivePoint::conditional_select(&kg, &r, is_known);
                if j + 1 < layout.rsizes[i] {
                    let e = borromean_hash(&m, &sec1(&r), i as u32, (j + 1) as u32);
                    let e = Scalar::from_bytes_be_reduce(&e);
                    let sj = Scalar::from_bytes_be_reduce(&s[start + j + 1]);
                    // Member j + 1.
                    member = member.add(&neg_step);
                    t = t.sub(&unit);
                    r = prover_ring_point(generator, use_comb, &member, &sj, &e, &share, &t);
                }
            }
            let affine = r.to_affine().ok_or(Error::InvalidInput)?;
            e0h.update(&affine.to_sec1_compressed());
        }
        e0h.update(&m);
        let e0 = e0h.finalize();

        // --- Borromean signature, closing pass ---------------------------
        let mut step = step0;
        for i in 0..layout.rings {
            let start = layout.starts[i];
            let mut e = borromean_hash(&m, &e0, i as u32, 0);
            let mut e_known = [0u8; 32];
            if i > 0 {
                step = next_step(&step);
            }
            let neg_step = step.negate();
            let mut member = digit_commits[i];
            let share = Scalar::from_bytes_be_reduce(&sec[i]);
            let unit = value_scalar(member_offset(1, i, params.scale));
            let mut t = value_scalar(member_offset(digits[i], i, params.scale));
            for j in 0..layout.rsizes[i] {
                let is_known = (j as u64).ct_eq(&digits[i]);
                e_known = <[u8; 32]>::conditional_select(&e, &e_known, is_known);
                if j + 1 < layout.rsizes[i] {
                    let scalar = Scalar::from_bytes_be_reduce(&e);
                    let sj = Scalar::from_bytes_be_reduce(&s[start + j]);
                    if j > 0 {
                        member = member.add(&neg_step);
                        t = t.sub(&unit);
                    }
                    let r =
                        prover_ring_point(generator, use_comb, &member, &sj, &scalar, &share, &t);
                    e = borromean_hash(&m, &sec1(&r), i as u32, (j + 1) as u32);
                }
            }
            // s = k − e·rᵢ at the known member.
            let k = Scalar::from_bytes_be_reduce(&nonces[i]);
            let share = Scalar::from_bytes_be_reduce(&sec[i]);
            let closing = k
                .sub(&Scalar::from_bytes_be_reduce(&e_known).mul(&share))
                .to_bytes_be();
            for j in 0..layout.rsizes[i] {
                let is_known = (j as u64).ct_eq(&digits[i]);
                s[start + j] = <[u8; 32]>::conditional_select(&closing, &s[start + j], is_known);
            }
            // The challenge at the known member identifies the digit.
            e_known.zeroize();
        }

        let total = header.len() + body.len() + 32 + 32 * layout.npub;
        // `MAX_PROOF_LEN` bounds every shape, and `out` was checked against it.
        debug_assert!(total <= MAX_PROOF_LEN);
        out[..header.len()].copy_from_slice(header);
        let mut at = header.len();
        out[at..at + body.len()].copy_from_slice(body);
        at += body.len();
        out[at..at + 32].copy_from_slice(&e0);
        at += 32;
        for chunk in &s[..layout.npub] {
            out[at..at + 32].copy_from_slice(chunk);
            at += 32;
        }

        Ok(at)
    })();

    for buf in sec
        .iter_mut()
        .chain(raw.iter_mut())
        .chain(s.iter_mut())
        .chain(nonces.iter_mut())
    {
        buf.zeroize();
    }
    prep_buf.zeroize();
    digits.zeroize();
    mantissa_value.zeroize();
    result
}

/// What [`rewind`] recovers from a proof.
///
/// Everything but the interval bounds is secret: the [`Debug`] rendering
/// redacts `value`, `blind` and `message`, and dropping the struct wipes them.
#[derive(Clone)]
pub struct Rewound {
    /// The exact committed value.
    pub value: u64,
    /// The blinding factor `r` with `commit = value·generator + r·G`.
    pub blind: [u8; 32],
    /// The lower end of the proven interval, as [`verify`] reports it.
    pub min_value: u64,
    /// The upper end of the proven interval, as [`verify`] reports it.
    pub max_value: u64,
    /// The embedded message, zero-padded to the proof's recoverable capacity.
    ///
    /// Read it through [`Rewound::message`] rather than touching this: only
    /// the first `message_len` bytes are meaningful. It is a fixed
    /// `MAX_REWOUND_LEN`-byte array so that rewinding needs no allocator.
    message: [u8; MAX_REWOUND_LEN],
    /// How much of `message` the proof's shape actually carries.
    message_len: usize,
}

impl Rewound {
    /// The embedded message, zero-padded to the proof's recoverable capacity.
    ///
    /// This is the reference's `message_out[..outlen]`: bytes past the message
    /// the prover supplied are zero, so a caller that knows its own framing can
    /// trim it.
    pub fn message(&self) -> &[u8] {
        &self.message[..self.message_len]
    }
}

impl core::fmt::Debug for Rewound {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rewound")
            .field("value", &"<redacted>")
            .field("blind", &"<redacted>")
            .field("message", &"<redacted>")
            .field("min_value", &self.min_value)
            .field("max_value", &self.max_value)
            .finish()
    }
}

impl Drop for Rewound {
    fn drop(&mut self) {
        self.value.zeroize();
        self.blind.zeroize();
        self.message.zeroize();
    }
}

/// Verifies a proof and, using the prover's `nonce`, recovers the value, the
/// blinding factor and the embedded message.
///
/// The proof is fully verified first, so a `Ok` result is also a successful
/// [`verify`]. Fails if the proof is invalid, if the nonce is wrong, or if the
/// recovered opening does not match `commit` — so a caller can trust the
/// returned `value`/`blind` pair without re-deriving the commitment.
///
/// Runs in time independent of the recovered value and blinding factor.
pub fn rewind(
    commit: &Commitment,
    proof: &[u8],
    nonce: &[u8; 32],
    extra_commit: &[u8],
    generator: &Generator,
) -> Result<Rewound, Error> {
    let parsed = parse(commit, proof, extra_commit, generator)?;
    let mut challenges = [[0u8; 32]; MAX_NPUB];
    borromean_verify(&parsed, Some(&mut challenges))?;
    let layout = &parsed.layout;
    let params = &parsed.params;

    let commit_enc = point_enc(&commit.serialize());
    let generator_enc = point_enc(&generator.serialize());
    let (mut seed, seed_len) = drbg_seed(
        nonce,
        &commit_enc,
        &generator_enc,
        &proof[..parsed.header_len],
    );
    let mut rng = Drbg::new(&seed[..seed_len]);
    // The seed's first 32 bytes are the nonce.
    seed.zeroize();

    // Every buffer below carries the value, the blinding factor, the
    // embedded message or the DRBG stream that reveals them. They live
    // outside the single-exit body so that one wipe covers every return
    // path — the verification failures included, which a caller probing
    // with a wrong nonce or a mismatched commitment can trigger at will.
    let mut sec = [[0u8; 32]; MAX_RINGS];
    let mut raw = [[0u8; 32]; MAX_NPUB];
    let mut folded = [[0u8; 32]; MAX_NPUB];
    let mut digits = [0u64; MAX_RINGS];
    let mut mantissa_value = 0u64;
    let mut value = 0u64;
    let mut known = 0u64;
    let mut marker_slot = 0u64;
    let mut k_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    let mut e_bytes = [0u8; 32];
    let mut blind = [0u8; 32];
    let mut message = [0u8; MAX_REWOUND_LEN];

    let result = (|| -> Result<Rewound, Error> {
        let mut acc = Scalar::ZERO;
        let mut slot = 0;
        for (i, share) in sec.iter_mut().enumerate().take(layout.rings) {
            if i + 1 < layout.rings {
                let mut tmp = [0u8; 32];
                rng.generate(&mut tmp);
                rng.generate(&mut tmp);
                *share = tmp;
                acc = acc.add(&Scalar::from_bytes_be_reduce(&tmp));
                tmp.zeroize();
            }
            for _ in 0..layout.rsizes[i] {
                rng.generate(&mut raw[slot]);
                slot += 1;
            }
        }

        // The digits of every ring but the last follow from its blinding share:
        // Cᵢ − rᵢ·G must be dᵢ·4ⁱ·scale·H.
        let mut step = first_step(&parsed.gen_point, params.scale);
        for i in 0..layout.rings - 1 {
            if i > 0 {
                step = next_step(&step);
            }
            let share = Scalar::from_bytes_be_reduce(&sec[i]);
            let target =
                parsed.digit_commits[i].add(&ProjectivePoint::mul_generator(&share).negate());
            let mut found = Choice::from(0u8);
            // Candidates j·stepᵢ, walked by addition from the identity.
            let mut candidate = ProjectivePoint::identity();
            for j in 0..layout.rsizes[i] {
                if j > 0 {
                    candidate = candidate.add(&step);
                }
                let hit = target.ct_eq(&candidate);
                digits[i] = u64::conditional_select(&(j as u64), &digits[i], hit);
                found |= hit;
            }
            if !bool::from(found) {
                return Err(Error::Verification);
            }
        }

        // The last ring's digit comes from the marker slot: the mantissa value the
        // prover folded into the stream. It sits in the final slot unless that is
        // the ring's known member, in which case it sits one slot earlier. Both
        // candidates are examined, so which one carried it stays secret.
        let last_ring = layout.rings - 1;
        let mut have_marker = Choice::from(0u8);
        if layout.npub >= 2 {
            for slot in [layout.npub - 1, layout.npub - 2] {
                let mut folded = parsed.scalar(slot);
                for b in 0..32 {
                    folded[b] ^= raw[slot][b];
                }
                let mut first = u64::from_be_bytes(folded[8..16].try_into().unwrap());
                let mut second = u64::from_be_bytes(folded[16..24].try_into().unwrap());
                let mut third = u64::from_be_bytes(folded[24..32].try_into().unwrap());
                let shaped = folded[0].ct_eq(&0x80)
                    & folded[1..8].ct_eq(&[0u8; 7][..])
                    & first.ct_eq(&second)
                    & second.ct_eq(&third);
                let take = shaped & !have_marker;
                mantissa_value = u64::conditional_select(&first, &mantissa_value, take);
                have_marker |= shaped;
                folded.zeroize();
                first.zeroize();
                second.zeroize();
                third.zeroize();
            }
        }
        if params.mantissa != 0 && !bool::from(have_marker) {
            return Err(Error::Verification);
        }
        digits[last_ring] = (mantissa_value >> (2 * last_ring)) & 3;
        value = params
            .min_value
            .checked_add(
                mantissa_value
                    .checked_mul(params.scale)
                    .ok_or(Error::Verification)?,
            )
            .ok_or(Error::Verification)?;

        // The last ring's blinding share falls out of its closing scalar,
        // `s = k − e·r`, with `k` the raw draw at the known member. That member is
        // read by scanning the ring rather than indexing it.
        let last_start = layout.starts[last_ring];
        let last_size = layout.rsizes[last_ring];
        known = (last_start as u64) + digits[last_ring];
        for j in 0..last_size {
            let slot = last_start + j;
            let hit = (j as u64).ct_eq(&digits[last_ring]);
            k_bytes = <[u8; 32]>::conditional_select(&raw[slot], &k_bytes, hit);
            s_bytes = <[u8; 32]>::conditional_select(&parsed.scalar(slot), &s_bytes, hit);
            e_bytes = <[u8; 32]>::conditional_select(&challenges[slot], &e_bytes, hit);
        }
        let e = Scalar::from_bytes_be_reduce(&e_bytes);
        if bool::from(e.is_zero()) {
            return Err(Error::Verification);
        }
        let last_share = Scalar::from_bytes_be_reduce(&k_bytes)
            .sub(&Scalar::from_bytes_be_reduce(&s_bytes))
            .mul(&e.invert());
        let mut blind_scalar = Scalar::from_bytes_be_reduce(&last_share.to_bytes_be());
        for share in sec.iter().take(last_ring) {
            blind_scalar = blind_scalar.add(&Scalar::from_bytes_be_reduce(share));
        }
        blind = blind_scalar.to_bytes_be();
        sec[last_ring] = last_share.to_bytes_be();

        // Undo the stream fold on every slot. A forged scalar carries its embedded
        // bytes directly; the known member of a ring carries them inside its
        // closing equation. Both forms are computed and one is selected.
        for i in 0..layout.rings {
            let share = Scalar::from_bytes_be_reduce(&sec[i]);
            for j in 0..layout.rsizes[i] {
                let slot = layout.starts[i] + j;
                let s = Scalar::from_bytes_be_reduce(&parsed.scalar(slot));
                let e = Scalar::from_bytes_be_reduce(&challenges[slot]);
                let closing = s.add(&e.mul(&share)).to_bytes_be();
                let is_known = (j as u64).ct_eq(&digits[i]);
                let chosen =
                    <[u8; 32]>::conditional_select(&closing, &parsed.scalar(slot), is_known);
                for b in 0..32 {
                    folded[slot][b] = chosen[b] ^ raw[slot][b];
                }
            }
        }

        // Every slot but the last ring's known member and the marker is
        // recoverable. Which two those are is secret, so the last ring's chunks
        // are emitted by a constant-time scan rather than an indexed skip.
        marker_slot = u64::conditional_select(
            &(layout.npub.saturating_sub(2) as u64),
            &(layout.npub.saturating_sub(1) as u64),
            known.ct_eq(&(layout.npub.saturating_sub(1) as u64)),
        );
        let mut message_len = 0;
        for chunk in folded.iter().take(last_start) {
            message[message_len..message_len + 32].copy_from_slice(chunk);
            message_len += 32;
        }
        for p in 0..last_size.saturating_sub(2) {
            let mut out = [0u8; 32];
            let mut rank = 0u64;
            for j in 0..last_size {
                let slot = (last_start + j) as u64;
                let excluded = slot.ct_eq(&known) | slot.ct_eq(&marker_slot);
                let hit = !excluded & rank.ct_eq(&(p as u64));
                out = <[u8; 32]>::conditional_select(&folded[last_start + j], &out, hit);
                rank = u64::conditional_select(&(rank + 1), &rank, !excluded);
            }
            message[message_len..message_len + 32].copy_from_slice(&out);
            message_len += 32;
        }

        // The recovered opening must actually open the commitment.
        let reopened = Commitment::with_generator(value, &blind, generator)?;
        if !bool::from(reopened.ct_eq(commit)) {
            return Err(Error::Verification);
        }

        Ok(Rewound {
            value,
            blind,
            min_value: params.min_value,
            max_value: params.max_value,
            message,
            message_len,
        })
    })();

    for buf in sec
        .iter_mut()
        .chain(raw.iter_mut())
        .chain(folded.iter_mut())
    {
        buf.zeroize();
    }
    digits.zeroize();
    k_bytes.zeroize();
    s_bytes.zeroize();
    e_bytes.zeroize();
    mantissa_value.zeroize();
    value.zeroize();
    known.zeroize();
    marker_slot.zeroize();
    blind.zeroize();
    message.zeroize();
    result
}

// =====================================================================
// Tests
// =====================================================================

// The Borromean signer (`sign`) and the JSON interop corpus reader are both
// `Vec`-based; the verifier under test is not.
#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::test_util::{from_hex, from_hex_vec};
    use alloc::vec;
    use alloc::vec::Vec;

    /// The oracle-generated interop corpus. See `tools/zkp-interop/README.md`.
    const VECTORS: &str = include_str!("../../tools/zkp-interop/vectors/rangeproof.json");

    // --- minimal JSON reading ---

    fn section<'a>(src: &'a str, name: &str) -> &'a str {
        let key = alloc::format!("\"{name}\": [");
        let start = src.find(&key).expect("section") + key.len();
        let rest = &src[start..];
        let end = rest.find("\n  ]").expect("section end");
        &rest[..end]
    }

    fn objects(section: &str) -> impl Iterator<Item = &str> {
        section
            .split('{')
            .skip(1)
            .map(|o| o.split('}').next().unwrap())
    }

    fn raw<'a>(obj: &'a str, key: &str) -> &'a str {
        let needle = alloc::format!("\"{key}\":");
        let i = obj.find(&needle).expect("key") + needle.len();
        obj[i..].trim_start()
    }

    fn text<'a>(obj: &'a str, key: &str) -> &'a str {
        let v = raw(obj, key);
        let v = v.strip_prefix('"').expect("string value");
        &v[..v.find('"').expect("string end")]
    }

    fn number(obj: &str, key: &str) -> i64 {
        let v = raw(obj, key);
        let end = v
            .find(|c: char| !c.is_ascii_digit() && c != '-')
            .unwrap_or(v.len());
        v[..end].parse().expect("number")
    }

    fn unsigned(obj: &str, key: &str) -> u64 {
        let v = raw(obj, key);
        let end = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
        v[..end].parse().expect("number")
    }

    fn h() -> Generator {
        Generator::h()
    }

    fn blind_of(seed: u8) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = 0x11;
        b[31] = seed;
        b
    }

    fn nonce_of(seed: u8) -> [u8; 32] {
        let mut n = [0xABu8; 32];
        n[0] = seed;
        n
    }

    // --- round trips ---

    #[test]
    fn round_trip_over_a_range_of_parameters() {
        let cases: &[(u64, u64, i32, u32)] = &[
            (0, 0, 0, 0),
            (1, 0, 0, 0),
            (0, 0, 0, 1),
            (1, 0, 0, 1),
            (5, 0, 0, 0),
            (255, 0, 0, 0),
            (256, 0, 0, 0),
            (3, 0, 0, 5),
            (42, 0, 0, 32),
            (42, 0, 0, 64),
            (u64::MAX, 0, 0, 0),
            (i64::MAX as u64, 0, 0, 0),
            (1000, 0, 1, 0),
            (1000, 0, 2, 0),
            (1234, 0, 2, 0),
            (1000000000, 0, 6, 0),
            (1000, 0, -1, 0),
            (0, 0, -1, 0),
            (u64::MAX, 0, -1, 0),
            (1000, 500, 0, 0),
            (1000, 1000, 0, 0),
            (7, 7, 0, 0),
            (1000, 500, 1, 0),
            (4294967295, 1, 0, 0),
        ];
        for (idx, &(value, min_value, exp, min_bits)) in cases.iter().enumerate() {
            let blind = blind_of(idx as u8 + 1);
            let nonce = nonce_of(idx as u8 + 1);
            let commit = Commitment::new(value, &blind).unwrap();
            let proof = sign(
                &commit,
                &blind,
                &nonce,
                value,
                min_value,
                exp,
                min_bits,
                &[],
                &[],
                &h(),
            )
            .unwrap_or_else(|e| panic!("sign {idx}: {e}"));
            let (min, max) =
                verify(&commit, &proof, &[], &h()).unwrap_or_else(|e| panic!("verify {idx}: {e}"));
            assert!(min <= value && value <= max, "case {idx}: {min}..{max}");
            let (iexp, imant, imin, imax) = info(&proof).unwrap();
            assert_eq!((imin, imax), (min, max));
            if exp == -1 {
                assert_eq!((iexp, imant), (-1, 0));
                assert_eq!((min, max), (value, value));
            }
        }
    }

    #[test]
    fn single_bit_proof_is_tight() {
        let blind = blind_of(9);
        let nonce = nonce_of(9);
        for value in [0u64, 1] {
            let commit = Commitment::new(value, &blind).unwrap();
            let proof = sign(&commit, &blind, &nonce, value, 0, 0, 1, &[], &[], &h()).unwrap();
            assert_eq!(verify(&commit, &proof, &[], &h()).unwrap(), (0, 1));
            assert_eq!(proof.len(), 98);
        }
    }

    /// The allocator-free entry point must produce exactly the bytes `sign`
    /// does, over every shape, and must refuse a buffer that could not hold
    /// the largest proof.
    #[test]
    fn sign_into_matches_sign_byte_for_byte() {
        for (i, &(value, min_value, exp, min_bits, msg)) in [
            (0u64, 0u64, 0i32, 0u32, &b""[..]),
            (1, 0, 0, 1, b""),
            (u64::MAX, 0, 0, 64, b"msg"),
            (12345, 12345, -1, 0, b""),
            (1_000_000, 1000, 3, 32, b"msg"),
        ]
        .iter()
        .enumerate()
        {
            let blind = blind_of(90 + i as u8);
            let nonce = nonce_of(90 + i as u8);
            let commit = Commitment::new(value, &blind).unwrap();
            let want = sign(
                &commit,
                &blind,
                &nonce,
                value,
                min_value,
                exp,
                min_bits,
                msg,
                b"aad",
                &h(),
            )
            .unwrap();

            let mut buf = [0xaau8; MAX_PROOF_LEN];
            let n = sign_into(
                &commit,
                &blind,
                &nonce,
                value,
                min_value,
                exp,
                min_bits,
                msg,
                b"aad",
                &h(),
                &mut buf,
            )
            .unwrap();
            assert_eq!(n, want.len());
            assert_eq!(&buf[..n], &want[..]);

            let mut short = [0u8; MAX_PROOF_LEN - 1];
            assert_eq!(
                sign_into(
                    &commit,
                    &blind,
                    &nonce,
                    value,
                    min_value,
                    exp,
                    min_bits,
                    msg,
                    b"aad",
                    &h(),
                    &mut short,
                ),
                Err(Error::InvalidInput)
            );
        }
    }

    /// The fixed scratch arrays are the whole cost of dropping `alloc`; keep
    /// them honest so a future layout change cannot quietly blow up an
    /// embedded caller's stack.
    #[test]
    fn parsed_and_rewound_stay_small() {
        assert_eq!(MAX_NPUB, 128);
        assert_eq!(MAX_REWOUND_LEN, 4032);
        // `Parsed` holds 32 digit commitments, the generator and the layout:
        // no 128-entry point table.
        assert!(
            core::mem::size_of::<Parsed>() < 5 * 1024,
            "Parsed grew to {}",
            core::mem::size_of::<Parsed>()
        );
        assert!(
            core::mem::size_of::<Rewound>() < 5 * 1024,
            "Rewound grew to {}",
            core::mem::size_of::<Rewound>()
        );
    }

    #[test]
    fn exact_value_proof_reveals_the_value() {
        let blind = blind_of(11);
        let nonce = nonce_of(11);
        let commit = Commitment::new(12345, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 12345, 12345, 0, 0, &[], &[], &h()).unwrap();
        let (min, max) = verify(&commit, &proof, &[], &h()).unwrap();
        assert_eq!(min, 12345);
        assert!(max >= 12345);
    }

    #[test]
    fn rewind_recovers_value_blind_and_message() {
        let blind = blind_of(21);
        let nonce = nonce_of(21);
        let value = 4242u64;
        let commit = Commitment::new(value, &blind).unwrap();
        let msg = b"the quick brown fox jumps over the lazy dog";
        let proof = sign(&commit, &blind, &nonce, value, 0, 0, 32, msg, b"aad", &h()).unwrap();
        let out = rewind(&commit, &proof, &nonce, b"aad", &h()).unwrap();
        assert_eq!(out.value, value);
        assert_eq!(out.blind, blind);
        assert_eq!(&out.message()[..msg.len()], msg);
        assert!(out.message()[msg.len()..].iter().all(|&b| b == 0));
        assert!(out.min_value <= value && value <= out.max_value);
    }

    #[test]
    fn rewind_with_the_wrong_nonce_fails() {
        let blind = blind_of(22);
        let nonce = nonce_of(22);
        let commit = Commitment::new(7, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 7, 0, 0, 16, &[], &[], &h()).unwrap();
        assert!(rewind(&commit, &proof, &nonce_of(23), &[], &h()).is_err());
    }

    #[test]
    fn rewind_covers_every_proof_shape() {
        let cases: &[(u64, u64, i32, u32)] = &[
            (0, 0, 0, 0),
            (1, 0, 0, 1),
            (u64::MAX, 0, 0, 0),
            (1000, 0, 2, 0),
            (1000, 500, 1, 0),
            (1000, 0, -1, 0),
            (0, 0, -1, 0),
            (12345, 0, 0, 64),
        ];
        for (idx, &(value, min_value, exp, min_bits)) in cases.iter().enumerate() {
            let blind = blind_of(idx as u8 + 40);
            let nonce = nonce_of(idx as u8 + 40);
            let commit = Commitment::new(value, &blind).unwrap();
            let proof = sign(
                &commit,
                &blind,
                &nonce,
                value,
                min_value,
                exp,
                min_bits,
                &[],
                &[],
                &h(),
            )
            .unwrap();
            let out = rewind(&commit, &proof, &nonce, &[], &h())
                .unwrap_or_else(|e| panic!("rewind {idx}: {e}"));
            assert_eq!(out.value, value, "case {idx}");
            assert_eq!(out.blind, blind, "case {idx}");
        }
    }

    #[test]
    fn messages_fill_the_declared_capacity() {
        let blind = blind_of(31);
        let nonce = nonce_of(31);
        let commit = Commitment::new(9, &blind).unwrap();
        let cap = message_capacity(9, 0, 0, 32).unwrap();
        let msg: Vec<u8> = (0..cap).map(|i| (i % 251) as u8).collect();
        let proof = sign(&commit, &blind, &nonce, 9, 0, 0, 32, &msg, &[], &h()).unwrap();
        let out = rewind(&commit, &proof, &nonce, &[], &h()).unwrap();
        assert_eq!(&out.message()[..cap], &msg[..]);
        // One byte more must be refused rather than silently truncated.
        let mut over = msg.clone();
        over.push(0);
        assert!(sign(&commit, &blind, &nonce, 9, 0, 0, 32, &over, &[], &h()).is_err());
    }

    /// The clamped, masked message fill embeds every length exactly —
    /// including the empty message (the one-byte fallback source must not
    /// leak into the proof) and the slot boundaries — and zero-pads the rest.
    #[test]
    fn message_fill_is_exact_at_every_boundary() {
        let blind = blind_of(33);
        let nonce = nonce_of(33);
        let commit = Commitment::new(9, &blind).unwrap();
        let cap = message_capacity(9, 0, 0, 32).unwrap();
        for len in [0, 1, 31, 32, 33, 64, cap - 1, cap] {
            let msg: Vec<u8> = (0..len).map(|i| 0xa5 ^ (i as u8)).collect();
            let proof = sign(&commit, &blind, &nonce, 9, 0, 0, 32, &msg, &[], &h()).unwrap();
            let out = rewind(&commit, &proof, &nonce, &[], &h()).unwrap();
            assert_eq!(&out.message()[..len], &msg[..], "len {len}");
            assert!(
                out.message()[len..].iter().all(|&b| b == 0),
                "padding after len {len}"
            );
        }
    }

    #[test]
    fn message_capacity_matches_the_documented_maximum() {
        assert_eq!(message_capacity(0, 0, 0, 64).unwrap(), MAX_MESSAGE_LEN);
        assert_eq!(message_capacity(0, 0, 0, 1).unwrap(), 0);
    }

    // --- soundness ---

    #[test]
    fn a_proof_does_not_verify_against_another_commitment() {
        let blind = blind_of(51);
        let nonce = nonce_of(51);
        let commit = Commitment::new(100, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 100, 0, 0, 16, &[], &[], &h()).unwrap();
        let other = Commitment::new(100, &blind_of(52)).unwrap();
        assert!(verify(&other, &proof, &[], &h()).is_err());
        let same_blind_other_value = Commitment::new(101, &blind).unwrap();
        assert!(verify(&same_blind_other_value, &proof, &[], &h()).is_err());
    }

    #[test]
    fn a_tampered_proof_fails() {
        // mantissa 3: two rings (4 + 2 members), one transmitted digit
        // commitment and a sign byte with seven unused bits, so every byte
        // class of the layout is present at the smallest size.
        let blind = blind_of(53);
        let nonce = nonce_of(53);
        let commit = Commitment::new(5, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 5, 0, 0, 3, &[], &[], &h()).unwrap();
        assert!(verify(&commit, &proof, &[], &h()).is_ok());
        for i in 0..proof.len() {
            for bit in 0..8 {
                let mut bad = proof.clone();
                bad[i] ^= 1 << bit;
                assert!(
                    verify(&commit, &bad, &[], &h()).is_err(),
                    "byte {i} bit {bit} flip verified"
                );
            }
        }
    }

    #[test]
    fn unused_sign_bits_are_rejected() {
        // The packed sign-bit bytes carry one bit per transmitted digit
        // commitment; the padding bits of the last byte are never read or
        // hashed, so they must be refused or a proof has 2^k encodings.
        for (idx, mantissa) in [3u32, 8, 9, 16, 21, 64].into_iter().enumerate() {
            let blind = blind_of(idx as u8 + 70);
            let nonce = nonce_of(idx as u8 + 70);
            let commit = Commitment::new(1, &blind).unwrap();
            let proof = sign(&commit, &blind, &nonce, 1, 0, 0, mantissa, &[], &[], &h()).unwrap();
            assert!(verify(&commit, &proof, &[], &h()).is_ok());
            assert!(rewind(&commit, &proof, &nonce, &[], &h()).is_ok());
            let (params, header_len) = read_header(&proof).unwrap();
            assert_eq!(params.mantissa, mantissa);
            let (ncommit, sign_bytes) = Layout::new(mantissa).commitments();
            assert!(sign_bytes > 0 && !ncommit.is_multiple_of(8));
            let last = header_len + sign_bytes - 1;
            assert_eq!(
                proof[last] >> (ncommit % 8),
                0,
                "sign() must leave the padding bits clear"
            );
            let unused: Vec<u32> = (0..8).filter(|&b| b >= (ncommit % 8) as u32).collect();
            for bit in unused {
                let mut bad = proof.clone();
                bad[last] |= 1 << bit;
                assert_eq!(
                    verify(&commit, &bad, &[], &h()),
                    Err(Error::Malformed),
                    "mantissa {mantissa}: padding bit {bit} verified"
                );
                assert_eq!(
                    rewind(&commit, &bad, &nonce, &[], &h()).unwrap_err(),
                    Error::Malformed,
                    "mantissa {mantissa}: padding bit {bit} rewound"
                );
            }
        }
    }

    #[test]
    fn extra_commit_and_generator_are_bound() {
        let blind = blind_of(54);
        let nonce = nonce_of(54);
        let commit = Commitment::new(5, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 5, 0, 0, 8, &[], b"context", &h()).unwrap();
        assert!(verify(&commit, &proof, b"context", &h()).is_ok());
        assert!(verify(&commit, &proof, b"contexT", &h()).is_err());
        assert!(verify(&commit, &proof, &[], &h()).is_err());

        let asset = Generator::from_asset_tag(&[7u8; 32]).unwrap();
        let acommit = Commitment::with_generator(5, &blind, &asset).unwrap();
        let aproof = sign(&acommit, &blind, &nonce, 5, 0, 0, 8, &[], &[], &asset).unwrap();
        assert!(verify(&acommit, &aproof, &[], &asset).is_ok());
        assert!(verify(&acommit, &aproof, &[], &h()).is_err());
        let out = rewind(&acommit, &aproof, &nonce, &[], &asset).unwrap();
        assert_eq!(out.value, 5);
        assert_eq!(out.blind, blind);
    }

    #[test]
    fn the_claimed_interval_bounds_the_value() {
        let blind = blind_of(55);
        let nonce = nonce_of(55);
        for &(value, min_value, exp, min_bits) in &[
            (0u64, 0u64, 0i32, 0u32),
            (1, 0, 0, 0),
            (999, 0, 1, 0),
            (999, 0, 2, 0),
            (123456789, 0, 4, 0),
            (500, 500, 0, 0),
            (1024, 512, 0, 0),
            (u64::MAX, 0, 0, 0),
        ] {
            let commit = Commitment::new(value, &blind).unwrap();
            let proof = sign(
                &commit,
                &blind,
                &nonce,
                value,
                min_value,
                exp,
                min_bits,
                &[],
                &[],
                &h(),
            )
            .unwrap();
            let (min, max) = verify(&commit, &proof, &[], &h()).unwrap();
            assert!(min <= value, "{value} < min {min}");
            assert!(value <= max, "{value} > max {max}");
            assert!(min >= min_value);
        }
    }

    #[test]
    fn sign_rejects_impossible_parameters() {
        let blind = blind_of(56);
        let nonce = nonce_of(56);
        let commit = Commitment::new(10, &blind).unwrap();
        // min_value above the value.
        assert!(sign(&commit, &blind, &nonce, 10, 11, 0, 0, &[], &[], &h()).is_err());
        // Out-of-range exponent and min_bits.
        assert!(sign(&commit, &blind, &nonce, 10, 0, 19, 0, &[], &[], &h()).is_err());
        assert!(sign(&commit, &blind, &nonce, 10, 0, -2, 0, &[], &[], &h()).is_err());
        assert!(sign(&commit, &blind, &nonce, 10, 0, 0, 65, &[], &[], &h()).is_err());
        // A shifted proof of a value at or above 2^63 with a nonzero minimum.
        let big = Commitment::new(u64::MAX, &blind).unwrap();
        assert!(sign(&big, &blind, &nonce, u64::MAX, 1, 0, 0, &[], &[], &h()).is_err());
        // An offset proof whose minimum reaches 2^63 - 1 is refused by the
        // reference even when it equals the value...
        let edge = i64::MAX as u64;
        let at_edge = Commitment::new(edge, &blind).unwrap();
        assert_eq!(
            sign(&at_edge, &blind, &nonce, edge, edge, 0, 0, &[], &[], &h()),
            Err(Error::InvalidInput)
        );
        // ...while one just below it, and the same statement as an exact
        // proof, are fine.
        let below = Commitment::new(edge - 1, &blind).unwrap();
        let proof = sign(
            &below,
            &blind,
            &nonce,
            edge - 1,
            edge - 1,
            0,
            0,
            &[],
            &[],
            &h(),
        )
        .unwrap();
        assert_eq!(verify(&below, &proof, &[], &h()).unwrap(), (edge - 1, edge));
        assert!(sign(&at_edge, &blind, &nonce, edge, edge, -1, 0, &[], &[], &h()).is_ok());
    }

    #[test]
    fn min_value_at_u64_max_is_an_exact_value_proof() {
        // min_value == value == 2^64 - 1 leaves no mantissa at all; like the
        // reference, any requested exponent collapses to the exact-value
        // shape instead of failing.
        let blind = blind_of(57);
        let nonce = nonce_of(57);
        let commit = Commitment::new(u64::MAX, &blind).unwrap();
        let exact = sign(
            &commit,
            &blind,
            &nonce,
            u64::MAX,
            u64::MAX,
            -1,
            0,
            &[],
            &[],
            &h(),
        )
        .unwrap();
        for exp in [0, 3, MAX_EXP] {
            let proof = sign(
                &commit,
                &blind,
                &nonce,
                u64::MAX,
                u64::MAX,
                exp,
                64,
                &[],
                &[],
                &h(),
            )
            .unwrap();
            assert_eq!(info(&proof).unwrap(), (-1, 0, u64::MAX, u64::MAX));
            assert_eq!(
                verify(&commit, &proof, &[], &h()).unwrap(),
                (u64::MAX, u64::MAX)
            );
            assert_eq!(proof, exact, "exp={exp}");
            assert_eq!(message_capacity(u64::MAX, u64::MAX, exp, 64), Ok(0));
        }
    }

    #[test]
    fn a_ring_key_on_infinity_is_rejected() {
        // An exact-value proof of C = 5·H with a zero blinding factor: the
        // verifier recovers the single ring key C − 5·H = O, whose
        // "signature" R = s·G + e·O = s·G never depends on the challenge, so
        // e0 = SHA-256(ser(G) ‖ m) with s = 1 closes the ring without any
        // secret. The reference refuses the identity key; so must we.
        let commit = Commitment::new(5, &[0u8; 32]).unwrap();
        let mut proof = vec![0x20u8];
        proof.extend_from_slice(&5u64.to_be_bytes());
        let m = proof_message(
            &point_enc(&commit.serialize()),
            &point_enc(&h().serialize()),
            &proof,
            &[],
            &[],
        );
        let g = ProjectivePoint::mul_generator(&Scalar::ONE)
            .to_affine()
            .unwrap()
            .to_sec1_compressed();
        let mut e0h = Sha256::new();
        e0h.update(&g);
        e0h.update(&m);
        proof.extend_from_slice(&e0h.finalize());
        proof.extend_from_slice(&Scalar::ONE.to_bytes_be());
        assert_eq!(verify(&commit, &proof, &[], &h()), Err(Error::Verification));
        assert_eq!(
            rewind(&commit, &proof, &nonce_of(58), &[], &h()).map(|_| ()),
            Err(Error::Verification)
        );

        // The same shape with a nonzero blinding factor is an honest exact
        // proof, so the rejection is specific to the identity key...
        let blind = blind_of(58);
        let honest = Commitment::new(5, &blind).unwrap();
        let mut proof = sign(&honest, &blind, &nonce_of(58), 5, 5, -1, 0, &[], &[], &h()).unwrap();
        assert_eq!(verify(&honest, &proof, &[], &h()).unwrap(), (5, 5));
        // ...and a zero ring scalar is refused outright as well.
        let n = proof.len();
        proof[n - 32..].fill(0);
        assert_eq!(verify(&honest, &proof, &[], &h()), Err(Error::Verification));
    }

    #[test]
    fn rewound_debug_redacts_the_secrets() {
        fn hex(bytes: &[u8]) -> alloc::string::String {
            bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
        }
        let blind = blind_of(59);
        let nonce = nonce_of(59);
        let value = 4242u64;
        let commit = Commitment::new(value, &blind).unwrap();
        let msg = b"do not print me";
        let proof = sign(&commit, &blind, &nonce, value, 0, 0, 32, msg, &[], &h()).unwrap();
        let out = rewind(&commit, &proof, &nonce, &[], &h()).unwrap();
        assert_eq!(out.blind, blind);
        let rendered = alloc::format!("{out:?}");
        assert!(rendered.contains("Rewound"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&hex(&blind)));
        assert!(!rendered.contains(&hex(&blind).to_uppercase()));
        assert!(!rendered.contains("4242"));
        assert!(!rendered.contains("0x11"));
        assert!(!rendered.contains("do not print me"));
        assert!(rendered.contains(&alloc::format!("min_value: {}", out.min_value)));
    }

    // --- parameter selection ---

    #[test]
    fn ct_divrem_matches_hardware_division() {
        let mut state = 0x243F6A8885A308D3u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for exp in 0..=MAX_EXP {
            let scale = pow10(exp);
            let mut values = vec![
                0u64,
                1,
                scale - 1,
                scale,
                scale + 1,
                2 * scale - 1,
                2 * scale,
                i64::MAX as u64,
                1 << 63,
                u64::MAX - 1,
                u64::MAX,
            ];
            for _ in 0..64 {
                let v = next();
                values.push(v);
                values.push(v % (scale.saturating_mul(4)).max(1));
            }
            for v in values {
                assert_eq!(ct_divrem(v, scale), (v / scale, v % scale), "{v} / {scale}");
            }
        }
    }

    /// The reference's parameter selection, written the obvious (variable
    /// time) way; `choose_params` must agree with it everywhere.
    fn choose_params_plain(
        value: u64,
        min_value: u64,
        exp: i32,
        min_bits: u32,
    ) -> Result<(Params, u64), Error> {
        if !(-1..=MAX_EXP).contains(&exp) || min_bits > 64 || min_value > value {
            return Err(Error::InvalidInput);
        }
        let exp = if min_value == u64::MAX { -1 } else { exp };
        if exp == -1 {
            return Ok((
                Params {
                    exp: -1,
                    mantissa: 0,
                    min_value: value,
                    scale: 1,
                    max_value: value,
                },
                0,
            ));
        }
        if (min_value != 0 && value > i64::MAX as u64)
            || (value != 0 && min_value >= i64::MAX as u64)
        {
            return Err(Error::InvalidInput);
        }
        let mut exp = exp;
        if value > i64::MAX as u64 {
            exp = 0;
        }
        let max_bits = 64 - bit_len(min_value);
        let min_bits = min_bits.min(max_bits);
        let delta = value - min_value;
        loop {
            let scale = pow10(exp);
            let mantissa_value = delta / scale;
            let effective_min = min_value + (delta - mantissa_value * scale);
            let mantissa = bit_len(mantissa_value).max(min_bits).max(1);
            if let Some(max_value) = span(effective_min, mantissa, scale) {
                return Ok((
                    Params {
                        exp,
                        mantissa,
                        min_value: effective_min,
                        scale,
                        max_value,
                    },
                    mantissa_value,
                ));
            }
            if exp == 0 {
                return Err(Error::InvalidInput);
            }
            exp -= 1;
        }
    }

    #[test]
    fn choose_params_agrees_with_the_plain_selection() {
        let mut state = 0x13198A2E03707344u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut values = vec![
            0u64,
            1,
            2,
            3,
            9,
            10,
            99,
            100,
            1000,
            12345,
            999_999_999_999_999_999,
            1_000_000_000_000_000_000,
            (i64::MAX as u64) - 1,
            i64::MAX as u64,
            1 << 63,
            (1 << 63) + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        for _ in 0..32 {
            values.push(next());
            values.push(next() >> 32);
            values.push(next() >> 50);
        }
        let mins = [
            0u64,
            1,
            7,
            500,
            1000,
            1 << 32,
            1 << 62,
            (i64::MAX as u64) - 1,
            i64::MAX as u64,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        let mut checked = 0;
        for &value in &values {
            for &min_value in &mins {
                for exp in -2..=MAX_EXP + 1 {
                    for min_bits in [0u32, 1, 3, 8, 32, 63, 64, 65] {
                        assert_eq!(
                            choose_params(value, min_value, exp, min_bits),
                            choose_params_plain(value, min_value, exp, min_bits),
                            "value={value} min={min_value} exp={exp} min_bits={min_bits}"
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked > 10_000);
    }

    #[test]
    fn sign_rejects_a_mismatched_opening() {
        let blind = blind_of(57);
        let nonce = nonce_of(57);
        let commit = Commitment::new(100, &blind).unwrap();
        // Wrong value.
        assert_eq!(
            sign(&commit, &blind, &nonce, 101, 0, 0, 8, &[], &[], &h()).unwrap_err(),
            Error::InvalidInput
        );
        // Wrong blinding factor.
        assert_eq!(
            sign(&commit, &blind_of(58), &nonce, 100, 0, 0, 8, &[], &[], &h()).unwrap_err(),
            Error::InvalidInput
        );
        // Wrong generator.
        let asset = Generator::from_asset_tag(&[3u8; 32]).unwrap();
        assert_eq!(
            sign(&commit, &blind, &nonce, 100, 0, 0, 8, &[], &[], &asset).unwrap_err(),
            Error::InvalidInput
        );
        // The matching opening still signs.
        assert!(sign(&commit, &blind, &nonce, 100, 0, 0, 8, &[], &[], &h()).is_ok());
    }

    // --- no panics on hostile input ---

    #[test]
    fn truncations_never_panic() {
        let blind = blind_of(61);
        let nonce = nonce_of(61);
        let commit = Commitment::new(4242, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 4242, 7, 1, 16, b"hi", b"x", &h()).unwrap();
        for cut in 0..proof.len() {
            assert!(verify(&commit, &proof[..cut], b"x", &h()).is_err());
            assert!(rewind(&commit, &proof[..cut], &nonce, b"x", &h()).is_err());
            let _ = info(&proof[..cut]);
        }
        // Trailing bytes are refused too.
        let mut longer = proof.clone();
        longer.push(0);
        assert!(verify(&commit, &longer, b"x", &h()).is_err());
    }

    #[test]
    fn adversarial_byte_strings_never_panic() {
        let blind = blind_of(62);
        let commit = Commitment::new(1, &blind).unwrap();
        // Headers claiming absurd shapes, plus a deterministic pseudo-random
        // sweep. Nothing may panic; everything must return an error.
        let mut state = 0x9E3779B97F4A7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in [0usize, 1, 2, 3, 9, 10, 33, 65, 97, 98, 200, 1000, 5200] {
            for _ in 0..24 {
                let mut buf = vec![0u8; len];
                for chunk in buf.chunks_mut(8) {
                    let word = next().to_le_bytes();
                    chunk.copy_from_slice(&word[..chunk.len()]);
                }
                let _ = info(&buf);
                let _ = verify(&commit, &buf, &[], &h());
                let _ = rewind(&commit, &buf, &nonce_of(1), &[], &h());
            }
        }
        for flags in 0u16..256 {
            for second in [0u8, 0x3f, 0xff] {
                let mut buf = vec![flags as u8, second];
                buf.extend_from_slice(&[0xffu8; 16]);
                let _ = info(&buf);
                let _ = verify(&commit, &buf, &[], &h());
                let mut big = vec![flags as u8, second];
                big.resize(5200, 0xAA);
                let _ = info(&big);
                let _ = verify(&commit, &big, &[], &h());
                let _ = rewind(&commit, &big, &nonce_of(2), &[], &h());
            }
        }
    }

    #[test]
    fn reserved_header_bits_are_rejected() {
        let blind = blind_of(63);
        let nonce = nonce_of(63);
        let commit = Commitment::new(42, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 42, 0, 0, 8, &[], &[], &h()).unwrap();
        assert!(verify(&commit, &proof, &[], &h()).is_ok());
        for (index, mask) in [(0usize, 0x80u8), (1, 0x40), (1, 0x80)] {
            let mut bad = proof.clone();
            bad[index] |= mask;
            assert!(info(&bad).is_err(), "byte {index} | {mask:#x} parsed");
            assert!(verify(&commit, &bad, &[], &h()).is_err());
        }
        // The exponent field only runs to 18.
        for exp in 19u8..32 {
            let mut bad = proof.clone();
            bad[0] = (bad[0] & 0xe0) | exp;
            assert!(info(&bad).is_err(), "exp {exp} parsed");
            assert!(verify(&commit, &bad, &[], &h()).is_err());
        }
    }

    /// Without the exponent flag (`0x40`) there is no exponent, so the
    /// exponent bits of the flags byte must be clear: the header of an
    /// exact-value proof has exactly one encoding.
    #[test]
    fn exponent_bits_without_exponent_flag_are_rejected() {
        let blind = blind_of(64);
        let nonce = nonce_of(64);
        let commit = Commitment::new(12345, &blind).unwrap();
        let proof = sign(&commit, &blind, &nonce, 12345, 12345, -1, 0, &[], &[], &h()).unwrap();
        assert_eq!(proof[0] & 0x5f, 0, "expected an exact-value header");
        assert!(verify(&commit, &proof, &[], &h()).is_ok());
        for bit in [0x01u8, 0x02, 0x04, 0x08, 0x10] {
            let mut bad = proof.clone();
            bad[0] |= bit;
            assert!(info(&bad).is_err(), "flags | {bit:#x} parsed");
            assert!(verify(&commit, &bad, &[], &h()).is_err());
        }
    }

    #[test]
    fn info_never_accepts_an_overflowing_header() {
        // exp = 18, mantissa = 64, min_value = 2^64-1: the claimed interval
        // cannot be represented, so the header is malformed.
        let mut proof = vec![0x40 | 0x20 | 18, 63];
        proof.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(info(&proof).is_err());
    }

    // --- interop against the oracle corpus ---

    #[test]
    fn interop_sign_reproduces_the_oracle_byte_for_byte() {
        let mut count = 0;
        for obj in objects(section(VECTORS, "proofs")) {
            let value = unsigned(obj, "value");
            let min_value = unsigned(obj, "min_value");
            let exp = number(obj, "exp") as i32;
            let min_bits = unsigned(obj, "min_bits") as u32;
            let blind = from_hex::<32>(text(obj, "blind"));
            let nonce = from_hex::<32>(text(obj, "nonce"));
            let generator = Generator::parse(&from_hex::<33>(text(obj, "generator"))).unwrap();
            let commit = Commitment::parse(&from_hex::<33>(text(obj, "commitment"))).unwrap();
            let message = from_hex_vec(text(obj, "message"));
            let extra = from_hex_vec(text(obj, "extra_commit"));
            let expected = from_hex_vec(text(obj, "proof"));

            let proof = sign(
                &commit, &blind, &nonce, value, min_value, exp, min_bits, &message, &extra,
                &generator,
            )
            .unwrap_or_else(|e| panic!("sign v={value} min={min_value} exp={exp}: {e}"));
            assert_eq!(
                proof, expected,
                "proof mismatch for value={value} min={min_value} exp={exp} min_bits={min_bits}"
            );
            count += 1;
        }
        assert!(count >= 55, "expected the full corpus, got {count}");
    }

    #[test]
    fn interop_verify_and_info_match_the_oracle() {
        for obj in objects(section(VECTORS, "proofs")) {
            let generator = Generator::parse(&from_hex::<33>(text(obj, "generator"))).unwrap();
            let commit = Commitment::parse(&from_hex::<33>(text(obj, "commitment"))).unwrap();
            let extra = from_hex_vec(text(obj, "extra_commit"));
            let proof = from_hex_vec(text(obj, "proof"));
            let min = unsigned(obj, "min");
            let max = unsigned(obj, "max");
            assert_eq!(
                verify(&commit, &proof, &extra, &generator).unwrap(),
                (min, max)
            );
            let (exp, mantissa, imin, imax) = info(&proof).unwrap();
            assert_eq!(exp, number(obj, "info_exp") as i32);
            assert_eq!(mantissa, unsigned(obj, "info_mantissa") as u32);
            assert_eq!((imin, imax), (min, max));
        }
    }

    #[test]
    fn interop_rewind_matches_the_oracle() {
        for obj in objects(section(VECTORS, "proofs")) {
            let generator = Generator::parse(&from_hex::<33>(text(obj, "generator"))).unwrap();
            let commit = Commitment::parse(&from_hex::<33>(text(obj, "commitment"))).unwrap();
            let nonce = from_hex::<32>(text(obj, "nonce"));
            let extra = from_hex_vec(text(obj, "extra_commit"));
            let proof = from_hex_vec(text(obj, "proof"));
            let out = rewind(&commit, &proof, &nonce, &extra, &generator).unwrap();
            assert_eq!(out.value, unsigned(obj, "rewind_value"));
            assert_eq!(out.blind, from_hex::<32>(text(obj, "rewind_blind")));
            assert_eq!(out.message().len(), unsigned(obj, "rewind_outlen") as usize);
            assert_eq!(
                out.message(),
                &from_hex_vec(text(obj, "rewind_message"))[..]
            );
        }
    }

    #[test]
    fn interop_rejections_match_the_oracle() {
        let mut count = 0;
        for obj in objects(section(VECTORS, "rejects")) {
            let generator = Generator::parse(&from_hex::<33>(text(obj, "generator"))).unwrap();
            let commit = Commitment::parse(&from_hex::<33>(text(obj, "commitment"))).unwrap();
            let proof = from_hex_vec(text(obj, "proof"));
            assert!(
                verify(&commit, &proof, &[], &generator).is_err(),
                "accepted a proof the oracle rejects ({})",
                text(obj, "why")
            );
            count += 1;
        }
        assert!(count > 10, "expected the reject corpus, got {count}");
    }
}
