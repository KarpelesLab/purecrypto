//! SQIsign — isogeny-based post-quantum signatures (NIST additional
//! signatures, round 3): key generation, signing and verification for the
//! three parameter sets.
//!
//! Implements the SQIsign specification **version 3.0 (2026-09-01)**, the
//! round-3 submission, as a port of its reference implementation
//! (`the-sqisign`, tag `nist-v3`, commit `6d01770`, 2026-09-01). From the
//! same seed, keys and signatures are byte-identical to the reference: the
//! tests reproduce all 3 × 100 official `PQCgenKAT_sign` vectors (key
//! generation, signing and verification) from the NIST KAT DRBG.
//!
//! | Type | NIST level | prime `p` | public key | secret key | signature |
//! |---|---|---|---|---|---|
//! | [`SqisignL1PrivateKey`] / [`SqisignL1PublicKey`] | I | `3·2^324 − 1` | 83 | 270 | 200 |
//! | [`SqisignL3PrivateKey`] / [`SqisignL3PublicKey`] | III | `27·2^500 − 1` | 129 | 417 | 306 |
//! | [`SqisignL5PrivateKey`] / [`SqisignL5PublicKey`] | V | `17·2^664 − 1` | 169 | 549 | 406 |
//!
//! Verification computes a `2^n`-isogeny from the public curve (the
//! challenge) and a `(2^n, 2^n)`-isogeny between elliptic products in the
//! theta model, recovering the commitment curve and re-hashing it. Signing
//! additionally needs the quaternion side: random ideals of given norm,
//! small equivalent ideals via constant-time lattice reduction, the Qlapoty
//! norm-equation solver, and the ideal-to-isogeny translation through
//! dimension-2 isogenies.
//!
//! # Example
//!
//! ```ignore
//! use purecrypto::sqisign::SqisignL1PrivateKey;
//! let (sk, pk) = SqisignL1PrivateKey::generate(&mut rng);
//! let sig = sk.sign(&mut rng, b"message")?;
//! assert!(pk.verify(b"message", &sig));
//! ```
//!
//! # Randomness
//!
//! Exactly like the reference, key generation and every signature draw one
//! 48-byte seed from the RNG (`prng_seed()`), from which domain-separated
//! SHAKE-256 streams are derived. [`SqisignL1PrivateKey::from_seed`] exposes
//! the key-generation derivation; there is deliberately no deterministic
//! signing API, since reusing signing randomness reuses the commitment.
//!
//! Signing is *hedged*, which the reference's is not: the seed it uses is
//! derived from the RNG output together with the private key and the message
//! (see [`SqisignL1PrivateKey::sign`]), so a repeated RNG output across two
//! messages does not reuse the commitment. The KAT tests drive the unhedged
//! core directly and still match byte for byte.
//!
//! # Side channels
//!
//! Key generation and signing run in constant time in secret data **except
//! for the verdicts of their search loops**, which are made public one per
//! trial, as listed below. How this was reached, step by step, is recorded
//! in `docs/sqisign-constant-time.md`; the state today:
//!
//! * `GF(p²)` arithmetic (Montgomery, fully reduced, mask-based selects),
//!   the curve ladders and bi-ladders, the torsion-basis hints, the pairings
//!   and their discrete logarithms, the theta-model isogeny chains and the
//!   lattice-reduction package are constant time in secret data.
//!   Degenerate-input checks on secret points are computed as masks and
//!   only the final abort verdict is made public (it fails only on
//!   malformed input). The curves whose coefficient is published — the
//!   public-key curve, the auxiliary curve and the challenge curve — are
//!   treated as public once normalised; the commitment curve is not.
//! * The big-integer layer is constant time in the values given public
//!   bit-length bounds: comparisons and bit-size scans, division and
//!   remainders, gcd, extended gcd and modular inversion (Bernstein–Yang
//!   divsteps), Jacobi symbols, the Montgomery arithmetic and modular
//!   exponentiation, the integer square root and the square root modulo
//!   the protocol's (public) prime norms, and the stages of the primality
//!   test, each of which makes only its verdict public (a failing
//!   candidate is discarded). Where the reference draws a number of random
//!   bytes that depends on a secret value's bit size (the extra
//!   Miller–Rabin witnesses, the response sampler, the norm-equation
//!   coefficients), the same bytes are drawn without branching on, or
//!   indexing memory with, that length or the resulting stream position.
//! * The quaternion and ideal layer, the norm-equation solver (Qlapoty)
//!   and the ideal-to-isogeny translation are constant time in the values:
//!   case splits on secret parities, signs and norms are masked selects,
//!   the Gaussian-integer Euclid runs a fixed number of masked steps, and
//!   bounds are public. What they make public is control flow the
//!   reference's random draws or iteration counts depend on: one verdict
//!   per trial of each search (the prime-norm sampling, the
//!   small-equivalent enumeration, the ball sampler, the representation
//!   search, the two Qlapoty loops), plus abort verdicts that only
//!   malformed input triggers. A rejected trial is discarded, so a verdict
//!   says nothing about the accepted value beyond the number of trials it
//!   took; for most searches that number depends on secret, per-signature
//!   values only through the density of primes (or of coprime values)
//!   near them, which is an argument rather than a proof
//!   (`docs/validation.md` lists every verdict and its argument). Two
//!   verdicts rest on measurement rather than a worst-case bound (the
//!   Gaussian Euclid's step budget and the entry of an ideal-reduction
//!   loop that a minimal-norm ideal never needs); if either assumption
//!   failed, the reference's variable-time code would finish the job with
//!   the same output.
//! * Checked: the Valgrind harness (`tests/ct_valgrind.rs`) runs a full
//!   key generation and signature at level I on every CI target (x86_64,
//!   aarch64, i686, armv7) and at levels III and V on x86_64 and aarch64;
//!   in the optimized binary nothing else branches on, or indexes memory
//!   with, secret data. Paths one run does not reach (rare search
//!   branches, degenerate-input fallbacks) are built from the same masked
//!   primitives and tested against the reference's routines.
//! * Verification handles only public data.
//!
//! The private key (encoded and decoded), the seeds and the buffers of the
//! random streams are zeroized; intermediate values on the stack of the
//! (large, fixed-size) big-integer computations are not.
//!
//! # Deviations from the reference
//!
//! Non-canonical field-element encodings in public keys and signatures
//! (values `≥ p`) are rejected; the reference silently maps them to zero,
//! which would add yet another way to re-encode a signature. Every honestly
//! generated key and signature is unaffected.
//!
//! The torsion-basis hint searches stop after a fixed number of candidates
//! and verification then rejects; the reference's are unbounded, and some
//! curve coefficients make them run forever. An honest key or signature
//! needs more candidates only with negligible probability.
//!
//! Private keys are checked for structural validity on import (see
//! [`SqisignL1PrivateKey::from_bytes`]), and the randomised searches of
//! signing are capped, so a corrupted private key makes signing return
//! [`Error::SigningFailed`] instead of panicking or looping forever. Every
//! signature is verified under the public key embedded in the private key
//! before it is returned; one that does not verify (a mismatched key, a
//! computation fault) is discarded and reported the same way.
//!
//! # Signatures are malleable (not SUF-CMA)
//!
//! SQIsign signatures are **not strongly unforgeable**: one signature has
//! several distinct encodings that all verify. In the basis-change matrix
//! the top bit (`2^(RESPONSE_BITS + 1)`) of every entry after the first
//! nonzero one is unconstrained; flipping it moves the kernel generator by a
//! point of order 2 without changing the kernel, so the recovered commitment
//! and challenge are identical. The reference verifier accepts these
//! encodings and honest reference signers emit either value of that bit, so
//! this implementation accepts them too (rejecting them would break
//! interoperability with the official KATs and with reference signers).
//!
//! Anyone holding a valid signature can therefore produce a different valid
//! signature on the same message without the key. Do **not** use SQIsign
//! signature bytes as unique identifiers (transaction IDs, replay-protection
//! or deduplication keys, …); bind such identifiers to the signed message
//! instead. Plain existential unforgeability (EUF-CMA) is unaffected.
//!
//! No allocator is needed. Key generation and signing work on large
//! fixed-width integers on the stack (as the reference does); they run
//! within Rust's default 2 MiB thread stack but are not suited to small
//! embedded stacks.

// The per-level modules include the same level-generic sources (`common/`)
// once per parameter set, mirroring the reference's `lvlx` build; the ported
// routines keep the reference's argument lists and naming.
#![allow(
    clippy::needless_range_loop,
    clippy::duplicate_mod,
    clippy::too_many_arguments,
    clippy::wrong_self_convention
)]

use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::Zeroizing;

#[cfg(feature = "key")]
mod key_impl;
#[path = "common/params_util.rs"]
mod params_util;
mod prng;

pub(crate) mod lvl1;
pub(crate) mod lvl3;
pub(crate) mod lvl5;

#[cfg(all(test, feature = "alloc"))]
mod tests;

/// Byte length of the secret input of [`ct_check_lvl1`]: two 48-byte
/// scalars and one encoded `GF(p²)` element.
#[cfg(feature = "__ct-check")]
pub(crate) const CT_CHECK_LVL1_INPUT: usize = 2 * 8 * lvl1::params::NWORDS_ORDER + 82;

/// Byte length of the output of [`ct_check_lvl1`].
#[cfg(feature = "__ct-check")]
pub(crate) const CT_CHECK_LVL1_OUTPUT: usize = 3 * lvl1::params::FP2_ENCODED_BYTES;

/// Runs the level-I building blocks this module documents as constant time
/// on secret inputs, for the Valgrind harness (`ct::hooks`): `GF(p²)`
/// multiplication, squaring, inversion, square root and quadratic-residue
/// test, the Montgomery ladder `[k]P` and the bi-ladder `[a]P + [b]Q` on the
/// public `E0[2^f]` basis, and point normalisation. Key generation and
/// signing as a whole (the quaternion layer included) are covered by the
/// opt-in `sqisign_lvl1_full` case instead.
#[cfg(feature = "__ct-check")]
pub(crate) fn ct_check_lvl1(secret: &[u8; CT_CHECK_LVL1_INPUT]) -> [u8; CT_CHECK_LVL1_OUTPUT] {
    use lvl1::consts::BASIS_EVEN;
    use lvl1::ec::{ec_biscalar_mul, ec_mul, ec_normalize_point};
    use lvl1::fp2::Fp2;
    use lvl1::id2iso::CURVE_E0;
    use lvl1::params::{FP2_ENCODED_BYTES, NWORDS_ORDER, TORSION_EVEN_POWER};

    let mut a = [0u64; NWORDS_ORDER];
    let mut b = [0u64; NWORDS_ORDER];
    for (i, chunk) in secret[..16 * NWORDS_ORDER].chunks_exact(8).enumerate() {
        let w = u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
        if i < NWORDS_ORDER {
            a[i] = w;
        } else {
            b[i - NWORDS_ORDER] = w;
        }
    }
    // Clear the top bits of both halves so the element decodes canonically
    // (a non-canonical encoding decodes to zero).
    let mut enc = [0u8; FP2_ENCODED_BYTES];
    enc.copy_from_slice(&secret[16 * NWORDS_ORDER..]);
    enc[FP2_ENCODED_BYTES / 2 - 1] &= 0x0f;
    enc[FP2_ENCODED_BYTES - 1] &= 0x0f;
    let (x, _) = Fp2::decode(&enc);
    let y = x.mul(&BASIS_EVEN.p.x).sqr().add(&Fp2::ONE);
    let inv = y.inv();
    let root = y.sqr().sqrt();
    let flag = root.is_square();
    let field = Fp2::select(&inv, &root, flag);

    let mut curve = CURVE_E0;
    let mut k = ec_mul(&BASIS_EVEN.p, &a, TORSION_EVEN_POWER, &mut curve);
    ec_normalize_point(&mut k);
    let mut r = ec_biscalar_mul(&a, &b, TORSION_EVEN_POWER, &BASIS_EVEN, &CURVE_E0)
        .expect("the E0 basis is valid");
    ec_normalize_point(&mut r);

    let mut out = [0u8; CT_CHECK_LVL1_OUTPUT];
    field.encode(&mut out[..FP2_ENCODED_BYTES]);
    k.x.encode(&mut out[FP2_ENCODED_BYTES..2 * FP2_ENCODED_BYTES]);
    r.x.encode(&mut out[2 * FP2_ENCODED_BYTES..]);
    out
}

/// Errors returned by SQIsign key and signature handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature had the wrong length.
    InvalidLength,
    /// An encoding was structurally invalid (e.g. a non-canonical field
    /// element).
    Malformed,
    /// Signing failed. The reference implementation treats this as an
    /// internal error that "should never happen" (a negligible-probability
    /// event for a valid key); retrying with fresh randomness is safe. A
    /// private key whose secret part does not match its public key always
    /// fails this way.
    SigningFailed,
}

/// Size of the randomness drawn per key generation and per signature (the
/// reference's single `randombytes(48)` call in `prng_seed()`).
pub const SEED_SIZE: usize = prng::PRNG_SEED_BYTES;

/// The seed of one signature:
/// `SHAKE256(label ‖ rnd ‖ secret ‖ len(msg) ‖ msg)`, the length as 8
/// little-endian bytes. `label` names the level, which fixes the length of
/// `secret`, the secret part of the encoded private key.
fn hedged_seed(
    label: &str,
    rnd: &[u8; SEED_SIZE],
    secret: &[u8],
    msg: &[u8],
) -> Zeroizing<[u8; SEED_SIZE]> {
    let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
    let mut x = Shake256::new();
    x.update(label.as_bytes());
    x.update(rnd);
    x.update(secret);
    x.update(&(msg.len() as u64).to_le_bytes());
    x.update(msg);
    x.finalize_xof().read(&mut seed[..]);
    seed
}

macro_rules! sqisign_level {
    ($lvl:ident, $sk:ident, $pk:ident, $name:literal, $label:literal) => {
        #[doc = concat!("A ", $name, " private (signing) key.")]
        ///
        /// Holds the reference encoding (the public key followed by the
        /// secret ideal and basis-change matrix); it is wiped on drop.
        #[derive(Clone)]
        pub struct $sk([u8; $lvl::params::SECRETKEY_BYTES]);

        impl Drop for $sk {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
            }
        }

        impl core::fmt::Debug for $sk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($sk), "(..)"))
            }
        }

        impl $sk {
            /// Encoded private-key length in bytes.
            pub const LEN: usize = $lvl::params::SECRETKEY_BYTES;

            /// Deterministically derives a key pair from the 48 bytes the
            /// reference draws in `prng_seed()` (this reproduces the official
            /// KATs). Use [`Self::generate`] unless you need that.
            pub fn from_seed(seed: &[u8; SEED_SIZE]) -> ($sk, $pk) {
                // Written in place: a copy made into the wiping type would
                // leave the original behind.
                let mut sk = $sk([0u8; $lvl::params::SECRETKEY_BYTES]);
                let mut pk = $pk([0u8; $lvl::params::PUBLICKEY_BYTES]);
                $lvl::sign::keygen(seed, &mut pk.0, &mut sk.0);
                (sk, pk)
            }

            /// Generates a fresh key pair. The RNG must be a cryptographically
            /// secure CSPRNG.
            pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> ($sk, $pk) {
                let mut seed = [0u8; SEED_SIZE];
                rng.fill_bytes(&mut seed);
                let pair = Self::from_seed(&seed);
                crate::zeroize::Zeroize::zeroize(&mut seed);
                pair
            }

            /// Signs `msg`, drawing 48 bytes `rnd` of fresh randomness from
            /// `rng`.
            ///
            /// SQIsign signing is randomised and a commitment must never be
            /// used twice (it would answer two challenges), so there is
            /// deliberately no deterministic signing entry point.
            ///
            /// Signing is also *hedged*: the 48-byte seed the reference takes
            /// from `randombytes` is derived as
            #[doc = concat!("`SHAKE256(\"", $label, "\" ‖ rnd ‖ sk ‖ len(msg) ‖ msg)`,")]
            /// with `sk` the secret part of the private key. A repeated or
            /// predictable RNG output (a forked process, a restored VM
            /// snapshot) therefore no longer reuses the commitment across two
            /// different messages, which would compromise the key. With a healthy
            /// RNG the output distribution is that of the specification, and
            /// the signatures verify under any SQIsign verifier.
            pub fn sign<R: RngCore + CryptoRng>(
                &self,
                rng: &mut R,
                msg: &[u8],
            ) -> Result<[u8; $lvl::params::SIGNATURE_BYTES], Error> {
                let mut rnd = Zeroizing::new([0u8; SEED_SIZE]);
                rng.fill_bytes(&mut rnd[..]);
                let secret = &self.0[$lvl::params::PUBLICKEY_BYTES..];
                self.sign_with_seed(&hedged_seed($label, &rnd, secret, msg), msg)
            }

            /// The reference's signing core, with the 48 bytes of its
            /// `prng_seed()` used verbatim (the KAT tests drive it with the
            /// reference's `randombytes` output).
            fn sign_with_seed(
                &self,
                seed: &[u8; SEED_SIZE],
                msg: &[u8],
            ) -> Result<[u8; $lvl::params::SIGNATURE_BYTES], Error> {
                let mut sig = [0u8; $lvl::params::SIGNATURE_BYTES];
                if $lvl::sign::sign(seed, &self.0, msg, &mut sig) {
                    Ok(sig)
                } else {
                    Err(Error::SigningFailed)
                }
            }

            /// The public key embedded in this private key.
            pub fn public_key(&self) -> $pk {
                let mut pk = [0u8; $lvl::params::PUBLICKEY_BYTES];
                pk.copy_from_slice(&self.0[..$lvl::params::PUBLICKEY_BYTES]);
                $pk(pk)
            }

            /// The encoded private key.
            pub fn to_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Parses an encoded private key. The length, the embedded
            /// public key's canonicity and the secret part's structure (a
            /// well-formed secret ideal of odd norm and an invertible
            /// basis-change matrix) are checked; whether the secret matches
            /// the public key is not (signing fails if it does not).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != Self::LEN {
                    return Err(Error::InvalidLength);
                }
                let mut decoded = $lvl::sign::SecretKey::empty();
                $lvl::sign::secret_key_from_bytes(bytes, &mut decoded).ok_or(Error::Malformed)?;
                let mut sk = $sk([0u8; $lvl::params::SECRETKEY_BYTES]);
                sk.0.copy_from_slice(bytes);
                Ok(sk)
            }
        }

        #[doc = concat!("A ", $name, " public (verification) key.")]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $pk([u8; $lvl::params::PUBLICKEY_BYTES]);

        impl core::fmt::Debug for $pk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($pk)).field(&&self.0[..]).finish()
            }
        }

        impl $pk {
            /// Encoded public-key length in bytes.
            pub const LEN: usize = $lvl::params::PUBLICKEY_BYTES;
            /// Signature length in bytes.
            pub const SIGNATURE_LEN: usize = $lvl::params::SIGNATURE_BYTES;

            /// Parses an encoded public key, rejecting non-canonical curve
            /// coefficients.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != Self::LEN {
                    return Err(Error::InvalidLength);
                }
                $lvl::verify::public_key_from_bytes(bytes).ok_or(Error::Malformed)?;
                let mut b = [0u8; $lvl::params::PUBLICKEY_BYTES];
                b.copy_from_slice(bytes);
                Ok($pk(b))
            }

            /// The encoded public key.
            pub fn to_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Verifies a detached signature over `msg`.
            pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
                if sig.len() != Self::SIGNATURE_LEN {
                    return false;
                }
                let pk = match $lvl::verify::public_key_from_bytes(&self.0) {
                    Some(pk) => pk,
                    None => return false,
                };
                let s = match $lvl::verify::signature_from_bytes(sig) {
                    Some(s) => s,
                    None => return false,
                };
                $lvl::verify::protocols_verify(&s, &pk, msg)
            }
        }
    };
}

sqisign_level!(
    lvl1,
    SqisignL1PrivateKey,
    SqisignL1PublicKey,
    "SQIsign NIST level I",
    "purecrypto/SQIsign-I/hedge/v1"
);
sqisign_level!(
    lvl3,
    SqisignL3PrivateKey,
    SqisignL3PublicKey,
    "SQIsign NIST level III",
    "purecrypto/SQIsign-III/hedge/v1"
);
sqisign_level!(
    lvl5,
    SqisignL5PrivateKey,
    SqisignL5PublicKey,
    "SQIsign NIST level V",
    "purecrypto/SQIsign-V/hedge/v1"
);
