//! Classic McEliece — the conservative code-based key-encapsulation
//! mechanism built on binary Goppa codes (Niederreiter form), in all ten
//! parameter sets of the round-4 specification:
//!
//! | set | `m` | `n` | `t` | public key | secret key | ciphertext |
//! |---|---|---|---|---|---|---|
//! | [`McEliece348864`] / `f` | 12 | 3488 | 64 | 261 120 | 6 492 | 96 |
//! | [`McEliece460896`] / `f` | 13 | 4608 | 96 | 524 160 | 13 608 | 156 |
//! | [`McEliece6688128`] / `f` | 13 | 6688 | 128 | 1 044 992 | 13 932 | 208 |
//! | [`McEliece6960119`] / `f` | 13 | 6960 | 119 | 1 047 319 | 13 948 | 194 |
//! | [`McEliece8192128`] / `f` | 13 | 8192 | 128 | 1 357 824 | 14 120 | 208 |
//!
//! Each set has a secret-key type (`McEliece348864SecretKey`, ...), a
//! public-key type (`...PublicKey`) and a ciphertext type
//! (`...Ciphertext`); the shared secret is always 32 bytes. The `f`
//! variants (`McEliece348864f`, ...) produce keys in *semi-systematic* form
//! (`(μ, ν) = (32, 64)`), which makes key generation succeed more often
//! (hence faster on average) at the price of a slightly more involved
//! algorithm; their public keys, ciphertexts and secret-key layout have the
//! same sizes and are interoperable only with the same `f` set.
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::mceliece::McEliece348864SecretKey;
//! use purecrypto::rng::OsRng;
//!
//! let (sk, pk) = McEliece348864SecretKey::generate(&mut OsRng);
//! let (ct, ss_sender) = pk.encapsulate(&mut OsRng);
//! let ss_receiver = sk.decapsulate(&ct);
//! assert_eq!(ss_sender, ss_receiver);
//! # }
//! ```
//!
//! # Specification
//!
//! This implements *Classic McEliece: conservative code-based cryptography:
//! cryptosystem specification*, round-4 version of 2022-10-23
//! (`mceliece-spec-20221023.pdf`, NIST PQC round-4 submission package
//! `mceliece-20221023`), with the official byte encodings of keys and
//! ciphertexts. ISO standardized Classic McEliece in June 2026 in a form
//! compatible with that specification (see the team's draft
//! `iso-mceliece-20230419.pdf`); the ISO text covers the `460896`, `6688128`,
//! `6960119` and `8192128` sets (and their `f` / plaintext-confirmation
//! variants) but not `348864`. The plaintext-confirmation (`pc`) variants
//! are not implemented.
//!
//! # Implementation notes
//!
//! Every operation on secret data runs in constant time, following the
//! reference implementation: field arithmetic is table-free; the field
//! ordering uses a sorting network; the Gaussian elimination uses masked
//! row operations (only the public "this seed gives no systematic form,
//! retry" outcome is branched on); the error vector is spread without
//! secret indexing; decoding computes syndromes with a transposed additive
//! FFT, runs a branch-free Berlekamp–Massey and finds the locator's roots
//! with an additive FFT over the whole field, moving between field order
//! and support order through the secret key's Beneš network (masked swaps);
//! and the implicit-rejection key is selected with masks. Secrets are wiped
//! after use.
//!
//! Rough single-core timings (x86-64, release): key generation 25–75 ms
//! for `348864`/`f` up to 120–340 ms for `8192128`/`f` (the `f` variants
//! are faster), encapsulation 35–190 µs, decapsulation 0.35–1 ms.
//!
//! Public keys are large (up to 1.36 MB) and live on the heap, as do the
//! key-generation work buffers; encapsulation and decapsulation keep their
//! (tens of KiB of) scratch on the stack.
//!
//! # Test-vector coverage
//!
//! The official round-4 KATs (`mceliece-kat-20221023`, ten `count`s per
//! set) are reproduced byte for byte from the PQCgenKAT DRBG seeds: key
//! generation, encapsulation and decapsulation for every set. The checked-in
//! vectors (`testdata/mceliece_kat.txt`) hold SHA3-256 digests of the
//! (huge) keys and the full ciphertexts and session keys.

// A line-by-line port of index-heavy reference code: keep its loop shapes.
#![allow(clippy::needless_range_loop)]

mod controlbits;
mod decrypt;
mod encrypt;
mod fft;
mod gf;
mod kem;
mod keygen;
mod params;
mod sort;

#[cfg(feature = "key")]
mod key_impl;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::rng::RngCore;
use crate::zeroize::{Zeroize, Zeroizing};
use params::Params;

/// Size in bytes of a Classic McEliece shared secret (every set).
pub const SHARED_SECRET_BYTES: usize = 32;

/// Errors from decoding Classic McEliece keys and ciphertexts.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input has the wrong length for this parameter set.
    InvalidLength,
    /// The input has the right length but is not a valid encoding (non-zero
    /// padding bits, or a secret key with a malformed pivot field).
    InvalidEncoding,
    /// The error vector passed to `encapsulate_deterministic` does not have
    /// weight exactly `t`.
    InvalidErrorVector,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "Classic McEliece: input has the wrong length",
            Error::InvalidEncoding => "Classic McEliece: invalid encoding",
            Error::InvalidErrorVector => "Classic McEliece: error vector does not have weight t",
        })
    }
}

impl core::error::Error for Error {}

/// Emits the marker, key and ciphertext types of one parameter set.
macro_rules! mceliece_set {
    (
        $set_doc:literal, $p:ty,
        $marker:ident, $sk:ident, $pk:ident, $ct:ident
    ) => {
        #[doc = concat!("Marker for the ", $set_doc, " parameter set; carries the sizes.")]
        pub struct $marker;

        impl $marker {
            /// Public-key size in bytes.
            pub const PUBLIC_KEY_BYTES: usize = <$p as Params>::PK_BYTES;
            /// Secret-key size in bytes.
            pub const SECRET_KEY_BYTES: usize = <$p as Params>::SK_BYTES;
            /// Ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = <$p as Params>::CT_BYTES;
            /// Shared-secret size in bytes.
            pub const SHARED_SECRET_BYTES: usize = SHARED_SECRET_BYTES;
        }

        #[doc = concat!("A ", $set_doc, " secret (decapsulation) key, wiped on drop.")]
        #[derive(Clone)]
        pub struct $sk(Box<[u8]>);

        #[doc = concat!("A ", $set_doc, " public (encapsulation) key.")]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $pk(Box<[u8]>);

        #[doc = concat!("A ", $set_doc, " ciphertext.")]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $ct([u8; <$p as Params>::CT_BYTES]);

        impl $sk {
            /// Secret-key size in bytes.
            pub const BYTES: usize = <$p as Params>::SK_BYTES;

            /// Generates a fresh key pair, drawing the 32-byte seed `δ` from
            /// `rng` (one `fill_bytes` call), which should be a
            /// cryptographically secure generator such as
            /// `OsRng`.
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> ($sk, $pk) {
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                let pair = Self::from_seed(&seed);
                seed.zeroize();
                pair
            }

            /// Deterministically derives the key pair from the 32-byte seed
            /// `δ` (SeededKeyGen). The secret key records the seed that
            /// finally produced it.
            pub fn from_seed(seed: &[u8; 32]) -> ($sk, $pk) {
                let mut pk = vec![0u8; <$p as Params>::PK_BYTES].into_boxed_slice();
                let mut sk = vec![0u8; <$p as Params>::SK_BYTES].into_boxed_slice();
                keygen::keypair::<$p>(&mut pk, &mut sk, seed);
                ($sk(sk), $pk(pk))
            }

            /// Decapsulates `ct`, returning the 32-byte shared secret.
            ///
            /// Implicit rejection: a ciphertext that does not decode yields a
            /// pseudorandom key derived from the secret string `s`, chosen in
            /// constant time; no error is reported.
            pub fn decapsulate(&self, ct: &$ct) -> [u8; SHARED_SECRET_BYTES] {
                kem::decap::<$p>(&self.0, &ct.0)
            }

            /// Parses the official encoding `δ ‖ c ‖ g ‖ α ‖ s`. Checks the
            /// length and the pivot field `c`; the remaining fields are not
            /// (and cannot cheaply be) validated.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != <$p as Params>::SK_BYTES {
                    return Err(Error::InvalidLength);
                }
                let c = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
                let ok = if <$p as Params>::SEMI {
                    c.count_ones() == 32
                } else {
                    c == 0xFFFF_FFFF
                };
                if !ok {
                    return Err(Error::InvalidEncoding);
                }
                Ok($sk(bytes.to_vec().into_boxed_slice()))
            }

            /// The official encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// The official encoding, in a buffer wiped on drop.
            pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
                Zeroizing::new(self.0.to_vec())
            }
        }

        impl Drop for $sk {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl core::fmt::Debug for $sk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($sk), "([REDACTED])"))
            }
        }

        impl $pk {
            /// Public-key size in bytes.
            pub const BYTES: usize = <$p as Params>::PK_BYTES;

            /// Encapsulates a fresh shared secret: draws a random weight-`t`
            /// error vector from `rng` (FixedWeight, with the reference
            /// implementation's call pattern) and returns
            /// `(ciphertext, shared_secret)`.
            pub fn encapsulate<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
            ) -> ($ct, [u8; SHARED_SECRET_BYTES]) {
                let mut ct = [0u8; <$p as Params>::CT_BYTES];
                let ss = kem::encap::<$p, R>(&mut ct, &self.0, rng);
                ($ct(ct), ss)
            }

            /// Deterministic encapsulation with a caller-chosen error vector
            /// `e` (`n/8` bytes, bit `i` of byte `i/8` LSB-first being
            /// position `i`). Intended for testing; `e` must have weight
            /// exactly `t`.
            pub fn encapsulate_deterministic(
                &self,
                e: &[u8],
            ) -> Result<($ct, [u8; SHARED_SECRET_BYTES]), Error> {
                const N: usize = <$p as Params>::N;
                if e.len() != N / 8 {
                    return Err(Error::InvalidLength);
                }
                // Constant-time weight; only the verdict is revealed.
                let mut w = 0u32;
                for &b in e {
                    let mut x = b as u32;
                    x = x - ((x >> 1) & 0x55);
                    x = (x & 0x33) + ((x >> 2) & 0x33);
                    w += (x + (x >> 4)) & 0x0F;
                }
                if !crate::ct::ConstantTimeEq::ct_eq(&w, &(<$p as Params>::T as u32)).declassify() {
                    return Err(Error::InvalidErrorVector);
                }
                let mut ct = [0u8; <$p as Params>::CT_BYTES];
                let ss = kem::encap_with_e::<$p>(&mut ct, &self.0, e);
                Ok(($ct(ct), ss))
            }

            /// Parses the official encoding (the `mt × (n - mt)` matrix `T`,
            /// row by row). Rejects a wrong length and, where `n - mt` is
            /// not a multiple of 8, non-zero padding bits.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != <$p as Params>::PK_BYTES {
                    return Err(Error::InvalidLength);
                }
                if !kem::pk_padding_ok::<$p>(bytes) {
                    return Err(Error::InvalidEncoding);
                }
                Ok($pk(bytes.to_vec().into_boxed_slice()))
            }

            /// The official encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// The official encoding.
            pub fn to_bytes(&self) -> Vec<u8> {
                self.0.to_vec()
            }
        }

        impl core::fmt::Debug for $pk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                // The full key is up to 1.36 MB; show a prefix only.
                f.debug_struct(stringify!($pk))
                    .field("len", &self.0.len())
                    .field("prefix", &&self.0[..16])
                    .finish()
            }
        }

        impl $ct {
            /// Ciphertext size in bytes.
            pub const BYTES: usize = <$p as Params>::CT_BYTES;

            /// Parses a ciphertext. Rejects a wrong length and, where `mt`
            /// is not a multiple of 8, non-zero padding bits.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; <$p as Params>::CT_BYTES] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                if !kem::ct_padding_ok::<$p>(&arr) {
                    return Err(Error::InvalidEncoding);
                }
                Ok($ct(arr))
            }

            /// The encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// The encoding.
            pub fn to_bytes(&self) -> [u8; <$p as Params>::CT_BYTES] {
                self.0
            }
        }
    };
}

mceliece_set!(
    "mceliece348864",
    params::P348864,
    McEliece348864,
    McEliece348864SecretKey,
    McEliece348864PublicKey,
    McEliece348864Ciphertext
);
mceliece_set!(
    "mceliece348864f",
    params::P348864f,
    McEliece348864f,
    McEliece348864fSecretKey,
    McEliece348864fPublicKey,
    McEliece348864fCiphertext
);
mceliece_set!(
    "mceliece460896",
    params::P460896,
    McEliece460896,
    McEliece460896SecretKey,
    McEliece460896PublicKey,
    McEliece460896Ciphertext
);
mceliece_set!(
    "mceliece460896f",
    params::P460896f,
    McEliece460896f,
    McEliece460896fSecretKey,
    McEliece460896fPublicKey,
    McEliece460896fCiphertext
);
mceliece_set!(
    "mceliece6688128",
    params::P6688128,
    McEliece6688128,
    McEliece6688128SecretKey,
    McEliece6688128PublicKey,
    McEliece6688128Ciphertext
);
mceliece_set!(
    "mceliece6688128f",
    params::P6688128f,
    McEliece6688128f,
    McEliece6688128fSecretKey,
    McEliece6688128fPublicKey,
    McEliece6688128fCiphertext
);
mceliece_set!(
    "mceliece6960119",
    params::P6960119,
    McEliece6960119,
    McEliece6960119SecretKey,
    McEliece6960119PublicKey,
    McEliece6960119Ciphertext
);
mceliece_set!(
    "mceliece6960119f",
    params::P6960119f,
    McEliece6960119f,
    McEliece6960119fSecretKey,
    McEliece6960119fPublicKey,
    McEliece6960119fCiphertext
);
mceliece_set!(
    "mceliece8192128",
    params::P8192128,
    McEliece8192128,
    McEliece8192128SecretKey,
    McEliece8192128PublicKey,
    McEliece8192128Ciphertext
);
mceliece_set!(
    "mceliece8192128f",
    params::P8192128f,
    McEliece8192128f,
    McEliece8192128fSecretKey,
    McEliece8192128fPublicKey,
    McEliece8192128fCiphertext
);

#[cfg(test)]
mod tests;
