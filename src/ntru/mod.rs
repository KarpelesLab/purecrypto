//! NTRU — the lattice key-encapsulation mechanism that was a NIST PQC
//! round-3 finalist, in its four round-3 parameter sets:
//!
//! | set | type | `n` | `q` | public key | secret key | ciphertext |
//! | --- | --- | --- | --- | --- | --- | --- |
//! | [`NtruHps2048509`] | HPS  | 509 | 2048 | 699  | 935  | 699  |
//! | [`NtruHps2048677`] | HPS  | 677 | 2048 | 930  | 1234 | 930  |
//! | [`NtruHps4096821`] | HPS  | 821 | 4096 | 1230 | 1590 | 1230 |
//! | [`NtruHrss701`]    | HRSS | 701 | 8192 | 1138 | 1450 | 1138 |
//!
//! Each set has a decapsulation (secret) key, an encapsulation (public) key
//! and a ciphertext type, e.g. [`NtruHps2048677DecapsKey`],
//! [`NtruHps2048677EncapsKey`] and [`NtruHps2048677Ciphertext`]. The shared
//! secret is always 32 bytes.
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use purecrypto::ntru::NtruHps2048677DecapsKey;
//! use purecrypto::rng::OsRng;
//!
//! let (dk, ek) = NtruHps2048677DecapsKey::generate(&mut OsRng);
//! let (ct, ss_sender) = ek.encapsulate(&mut OsRng);
//! assert_eq!(dk.decapsulate(&ct), ss_sender);
//! # }
//! ```
//!
//! # Specification
//!
//! This follows *NTRU — Algorithm Specifications and Supporting
//! Documentation*, round-3 version dated September 30, 2020 (C. Chen,
//! O. Danba, J. Hoffstein, A. Hülsing, J. Rijneveld, J. M. Schanck,
//! T. Saito, P. Schwabe, W. Whyte, K. Xagawa, T. Yamakawa, Z. Zhang), as
//! shipped in the NIST round-3 submission package
//! `NIST-PQ-Submission-NTRU-20201016`, and is byte-compatible with that
//! package's reference implementation (also
//! <https://github.com/jschanck/ntru>). Keys and ciphertexts use the official
//! encodings, and the randomness is consumed exactly as the reference
//! consumes `randombytes()`, so [`generate`](NtruHps2048509DecapsKey::generate)
//! and [`encapsulate`](NtruHps2048509EncapsKey::encapsulate) reproduce the
//! official KATs when driven by the NIST KAT DRBG.
//!
//! NTRU was not selected for standardization; prefer
//! [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) for new designs. The
//! extra round-3 sets ntruhps40961229 and ntruhrss1373 (which the submission
//! package ships no KATs for) are not provided.
//!
//! # Security properties
//!
//! - `no_std` and allocation-free: polynomials are fixed `[u16; n]` arrays
//!   on the stack.
//! - Constant time with respect to secrets: polynomial inversion mod 2 and
//!   mod 3 uses the Bernstein–Yang constant-time divstep loop of the
//!   reference, inversion mod q is a fixed Newton lift, fixed-weight
//!   sampling sorts with a data-oblivious sorting network (djbsort), and
//!   decapsulation validates the decrypted `(r, m)` with branch-free checks
//!   (equivalent to re-encryption, Proposition 1 of
//!   [Sch18](https://eprint.iacr.org/2018/1174)) before selecting the shared
//!   secret or the implicit-rejection value by mask.
//! - Secret intermediates and secret keys are zeroized on drop.
//!
//! # Test-vector coverage
//!
//! The official round-3 KAT files (`PQCkemKAT_{935,1234,1590,1450}.rsp`,
//! 100 entries each) are reproduced byte-for-byte: the first entries in
//! full, and every entry through per-count SHA3-256 digests of
//! `pk`/`sk`/`ct`/`ss` (`testdata/ntru/`).

mod kem;
mod poly;

#[cfg(feature = "key")]
mod key_impl;

#[cfg(test)]
mod tests;

use crate::rng::RngCore;

/// Size in bytes of an NTRU shared secret (all parameter sets).
pub const SHARED_SECRET_BYTES: usize = 32;

/// Size in bytes of the implicit-rejection PRF key passed to the per-set
/// `from_seed` constructors.
pub const PRF_KEY_BYTES: usize = kem::PRF_KEY_BYTES;

/// Errors from parsing NTRU keys and ciphertexts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input has the wrong length for this parameter set.
    InvalidLength,
    /// The input is not a canonical encoding (non-zero padding bits, or an
    /// out-of-range packed trinary byte).
    InvalidEncoding,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "NTRU: input has the wrong length",
            Error::InvalidEncoding => "NTRU: input is not a canonical encoding",
        })
    }
}

impl core::error::Error for Error {}

/// `true` iff the bits past `LOGQ * (n - 1)` in the final byte are zero.
fn q_padding_is_zero(bytes: &[u8], n: usize, logq: u32) -> bool {
    let rem = (logq as usize * (n - 1)) & 7;
    rem == 0 || bytes[bytes.len() - 1] >> rem == 0
}

/// `true` iff every packed trinary byte is a valid base-3 encoding. Scans
/// every byte branch-free (the input is secret-key material); only the
/// overall verdict is revealed.
fn trinary_is_canonical(bytes: &[u8], n: usize) -> bool {
    let deg = n - 1;
    let mut bad = 0u32;
    for (i, &b) in bytes.iter().enumerate() {
        let limit = 3u32.pow((deg - 5 * i).min(5) as u32);
        // Top bit set iff b >= limit (both < 2^8).
        bad |= limit.wrapping_sub(1).wrapping_sub(b as u32);
    }
    bad >> 31 == 0
}

/// Emits the marker type, key types and ciphertext type of one parameter set.
macro_rules! ntru_set {
    (
        $set_doc:literal,
        $marker:ident, $dk_name:ident, $ek_name:ident, $ct_name:ident,
        $n:expr, $logq:expr, $hps:expr
    ) => {
        #[doc = concat!("Marker for the ", $set_doc, " parameter set; carries no data.")]
        #[derive(Clone, Copy, Debug)]
        pub struct $marker;

        impl $marker {
            /// Encapsulation-key size in bytes.
            pub const ENCAPS_KEY_BYTES: usize = kem::pk_bytes($n, $logq);
            /// Decapsulation-key size in bytes.
            pub const DECAPS_KEY_BYTES: usize = kem::sk_bytes($n, $logq);
            /// Ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = kem::ct_bytes($n, $logq);
            /// Bytes of randomness consumed by key generation (for `f`, `g`)
            /// and by encapsulation (for `r`, `m`).
            pub const SEED_BYTES: usize = kem::sample_bytes($n, $hps);
        }

        #[doc = concat!("An ", $set_doc, " encapsulation (public) key.")]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $ek_name([u8; kem::pk_bytes($n, $logq)]);

        #[doc = concat!("An ", $set_doc, " decapsulation (secret) key; wiped on drop.")]
        #[derive(Clone)]
        pub struct $dk_name([u8; kem::sk_bytes($n, $logq)]);

        #[doc = concat!("An ", $set_doc, " ciphertext.")]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $ct_name([u8; kem::ct_bytes($n, $logq)]);

        impl core::fmt::Debug for $dk_name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($dk_name), "(<redacted>)"))
            }
        }

        impl Drop for $dk_name {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
            }
        }

        impl $dk_name {
            /// Decapsulation-key size in bytes.
            pub const BYTES: usize = kem::sk_bytes($n, $logq);

            /// Generates a fresh key pair.
            ///
            /// Draws [`SEED_BYTES`]($marker::SEED_BYTES) for `(f, g)` and then
            /// [`PRF_KEY_BYTES`] for the implicit-rejection key, in two
            /// `fill_bytes` calls exactly like the reference
            /// `crypto_kem_keypair`. `rng` should be a cryptographically
            /// secure generator (see [`CryptoRng`](crate::rng::CryptoRng)).
            pub fn generate<R: RngCore>(rng: &mut R) -> ($dk_name, $ek_name) {
                let mut seed = [0u8; kem::sample_bytes($n, $hps)];
                let mut prf = [0u8; PRF_KEY_BYTES];
                rng.fill_bytes(&mut seed);
                rng.fill_bytes(&mut prf);
                let pair = Self::from_seed(&seed, &prf);
                crate::zeroize::Zeroize::zeroize(&mut seed);
                crate::zeroize::Zeroize::zeroize(&mut prf);
                pair
            }

            /// Deterministically derives a key pair from the `(f, g)`
            /// sampling bytes and the implicit-rejection PRF key. Intended for
            /// testing.
            pub fn from_seed(
                seed: &[u8; kem::sample_bytes($n, $hps)],
                prf: &[u8; PRF_KEY_BYTES],
            ) -> ($dk_name, $ek_name) {
                let mut pk = [0u8; kem::pk_bytes($n, $logq)];
                let mut sk = $dk_name([0u8; kem::sk_bytes($n, $logq)]);
                kem::keypair::<$n, $logq, $hps>(&mut pk, &mut sk.0, seed, prf);
                (sk, $ek_name(pk))
            }

            /// Decapsulates `ct`, returning the 32-byte shared secret. An
            /// invalid ciphertext yields a pseudo-random value derived from
            /// the secret PRF key (implicit rejection), not an error.
            pub fn decapsulate(&self, ct: &$ct_name) -> [u8; SHARED_SECRET_BYTES] {
                kem::decaps::<$n, $logq, $hps>(&self.0, &ct.0)
            }

            /// Restores a decapsulation key from its byte encoding without
            /// validation (see [`from_slice`](Self::from_slice)).
            pub fn from_bytes(bytes: [u8; kem::sk_bytes($n, $logq)]) -> Self {
                $dk_name(bytes)
            }

            /// Parses a decapsulation key, checking its length and that the
            /// packed polynomials are canonical encodings.
            pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; kem::sk_bytes($n, $logq)] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                let key = $dk_name(arr);
                let tb = kem::trinary_bytes($n);
                let invh = &key.0[2 * tb..2 * tb + kem::pk_bytes($n, $logq)];
                if !trinary_is_canonical(&key.0[..tb], $n)
                    || !trinary_is_canonical(&key.0[tb..2 * tb], $n)
                    || !q_padding_is_zero(invh, $n, $logq)
                {
                    return Err(Error::InvalidEncoding);
                }
                Ok(key)
            }

            /// The byte encoding (`f ‖ f⁻¹ mod 3 ‖ h⁻¹ mod q ‖ prf_key`).
            pub fn to_bytes(&self) -> [u8; kem::sk_bytes($n, $logq)] {
                self.0
            }
        }

        impl $ek_name {
            /// Encapsulation-key size in bytes.
            pub const BYTES: usize = kem::pk_bytes($n, $logq);

            /// Encapsulates to a fresh shared secret, returning
            /// `(ciphertext, secret)`.
            ///
            /// Draws [`SEED_BYTES`]($marker::SEED_BYTES) for `(r, m)` in one
            /// `fill_bytes` call, as the reference `crypto_kem_enc`. `rng`
            /// should be a cryptographically secure generator: the shared
            /// secret is a function of these bytes.
            pub fn encapsulate<R: RngCore>(
                &self,
                rng: &mut R,
            ) -> ($ct_name, [u8; SHARED_SECRET_BYTES]) {
                let mut seed = [0u8; kem::sample_bytes($n, $hps)];
                rng.fill_bytes(&mut seed);
                let out = self.encapsulate_deterministic(&seed);
                crate::zeroize::Zeroize::zeroize(&mut seed);
                out
            }

            /// Encapsulates with explicit `(r, m)` sampling bytes. Intended for
            /// testing.
            pub fn encapsulate_deterministic(
                &self,
                seed: &[u8; kem::sample_bytes($n, $hps)],
            ) -> ($ct_name, [u8; SHARED_SECRET_BYTES]) {
                let mut ct = [0u8; kem::ct_bytes($n, $logq)];
                let ss = kem::encaps::<$n, $logq, $hps>(&mut ct, &self.0, seed);
                ($ct_name(ct), ss)
            }

            /// Restores an encapsulation key from its byte encoding without
            /// validation (see [`from_slice`](Self::from_slice)).
            pub fn from_bytes(bytes: [u8; kem::pk_bytes($n, $logq)]) -> Self {
                $ek_name(bytes)
            }

            /// Parses an encapsulation key, checking its length and that the
            /// padding bits of the final byte are zero.
            pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; kem::pk_bytes($n, $logq)] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                if !q_padding_is_zero(&arr, $n, $logq) {
                    return Err(Error::InvalidEncoding);
                }
                Ok($ek_name(arr))
            }

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; kem::pk_bytes($n, $logq)] {
                self.0
            }
        }

        impl $ct_name {
            /// Ciphertext size in bytes.
            pub const BYTES: usize = kem::ct_bytes($n, $logq);

            /// Restores a ciphertext from its byte encoding.
            pub fn from_bytes(bytes: [u8; kem::ct_bytes($n, $logq)]) -> Self {
                $ct_name(bytes)
            }

            /// Parses a ciphertext, checking only its length: malformed
            /// contents are handled by implicit rejection at decapsulation.
            pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
                bytes
                    .try_into()
                    .map($ct_name)
                    .map_err(|_| Error::InvalidLength)
            }

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; kem::ct_bytes($n, $logq)] {
                self.0
            }
        }
    };
}

ntru_set!(
    "ntruhps2048509",
    NtruHps2048509,
    NtruHps2048509DecapsKey,
    NtruHps2048509EncapsKey,
    NtruHps2048509Ciphertext,
    509,
    11,
    true
);
ntru_set!(
    "ntruhps2048677",
    NtruHps2048677,
    NtruHps2048677DecapsKey,
    NtruHps2048677EncapsKey,
    NtruHps2048677Ciphertext,
    677,
    11,
    true
);
ntru_set!(
    "ntruhps4096821",
    NtruHps4096821,
    NtruHps4096821DecapsKey,
    NtruHps4096821EncapsKey,
    NtruHps4096821Ciphertext,
    821,
    12,
    true
);
ntru_set!(
    "ntruhrss701",
    NtruHrss701,
    NtruHrss701DecapsKey,
    NtruHrss701EncapsKey,
    NtruHrss701Ciphertext,
    701,
    13,
    false
);
