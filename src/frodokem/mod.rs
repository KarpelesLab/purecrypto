//! FrodoKEM — the conservative, unstructured-lattice (plain LWE)
//! key-encapsulation mechanism, in all twelve parameter sets:
//!
//! | Set | `A` from | Public key | Secret key | Ciphertext | Shared secret |
//! |-----|----------|-----------:|-----------:|-----------:|--------------:|
//! | [`FrodoKem640Aes`] / [`FrodoKem640Shake`]   | AES-128 / SHAKE128 |  9 616 | 19 888 |  9 752 | 16 |
//! | [`FrodoKem976Aes`] / [`FrodoKem976Shake`]   | AES-128 / SHAKE128 | 15 632 | 31 296 | 15 792 | 24 |
//! | [`FrodoKem1344Aes`] / [`FrodoKem1344Shake`] | AES-128 / SHAKE128 | 21 520 | 43 088 | 21 696 | 32 |
//! | [`EFrodoKem640Aes`] / [`EFrodoKem640Shake`]   | AES-128 / SHAKE128 |  9 616 | 19 888 |  9 720 | 16 |
//! | [`EFrodoKem976Aes`] / [`EFrodoKem976Shake`]   | AES-128 / SHAKE128 | 15 632 | 31 296 | 15 744 | 24 |
//! | [`EFrodoKem1344Aes`] / [`EFrodoKem1344Shake`] | AES-128 / SHAKE128 | 21 520 | 43 088 | 21 632 | 32 |
//!
//! Each marker type names a set; the key and ciphertext types carry its name
//! as a prefix (e.g. [`FrodoKem640AesDecapsKey`], [`FrodoKem640AesEncapsKey`],
//! [`FrodoKem640AesCiphertext`]).
//!
//! # Standard vs. ephemeral
//!
//! **FrodoKEM** (the `FrodoKem*` sets) is the standard variant: its
//! encapsulation draws a fresh 2·`len_sec` salt that is hashed into the
//! coins and appended to the ciphertext, and its `seedSE` is twice as long.
//! These countermeasures against multi-ciphertext attacks make it safe to
//! encapsulate an unbounded number of times to one public key.
//!
//! **eFrodoKEM** (the `EFrodoKem*` sets) drops the salt and uses the shorter
//! seed. It is intended for **ephemeral** keys — e.g. a key pair generated
//! per handshake — where only a few ciphertexts are ever produced per public
//! key. Do not use it with long-lived public keys.
//!
//! # Specification
//!
//! Implements *FrodoKEM: Learning With Errors Key Encapsulation —
//! Preliminary Standardization Proposal*, version of **2025-09-29**
//! (frodokem.org), the text that became FrodoKEM's part of
//! ISO/IEC 18033-2:2006/Amd 2:2026. Byte encodings (keys, ciphertexts, the
//! `s ‖ seedSE ‖ z` key-generation and `μ ‖ salt` encapsulation randomness)
//! follow the reference implementation, `microsoft/PQCrypto-LWEKE` (commit
//! `e1edeb3a`, 2026-09-15), byte for byte.
//!
//! # Implementation
//!
//! `no_std` and allocation-free. The public matrix `A` is regenerated one
//! row at a time and never stored, as are `E`, `B` and `B'`; peak stack use
//! is two `8 × n` matrices of `u16` plus a row of `A` (≈ 48 KiB for the
//! 1344 sets), on top of the key and ciphertext arrays themselves, which
//! the types below hold inline (up to 43 KiB for a 1344 secret key).
//!
//! Everything that touches secret data is constant time: the noise sampler
//! scans its whole CDF table with branch-free comparisons, the
//! re-encryption check ORs together every byte difference, and the
//! implicit-rejection key `s` replaces `k'` through a masked select.
//! Secret intermediates and secret keys are zeroized when dropped.
//!
//! # Test-vector coverage
//!
//! All 100 counts of all twelve official KAT files
//! (`{FrodoKEM,eFrodoKEM}/KAT/PQCkemKAT_*.rsp` in the reference repository)
//! are reproduced byte for byte by driving key generation and encapsulation
//! from the NIST `PQCgenKAT` CTR-DRBG. `testdata/frodokem_kat_digests.txt`
//! pins SHA3-256 digests of every `pk`, `sk` and `ct` plus each `ss`; two
//! complete entries are kept verbatim. The default test run checks a few
//! counts per set; the `#[ignore]`d `kat_all_counts` test checks them all.

pub(crate) mod kem;

#[cfg(feature = "key")]
mod key_impl;

use crate::rng::RngCore;

/// Errors from the FrodoKEM byte-level constructors.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input has the wrong length for the parameter set.
    InvalidLength,
    /// A secret key is internally inconsistent: its stored `pkh` does not
    /// hash-match its embedded public key, or its `S` matrix holds a value
    /// the noise sampler can never produce.
    InvalidKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "FrodoKEM: input has the wrong length",
            Error::InvalidKey => "FrodoKEM: inconsistent secret key",
        })
    }
}

impl core::error::Error for Error {}

const FRODO640_AES: kem::Params = kem::Params::new(640, false, true);
const FRODO640_SHAKE: kem::Params = kem::Params::new(640, false, false);
const FRODO976_AES: kem::Params = kem::Params::new(976, false, true);
const FRODO976_SHAKE: kem::Params = kem::Params::new(976, false, false);
const FRODO1344_AES: kem::Params = kem::Params::new(1344, false, true);
const FRODO1344_SHAKE: kem::Params = kem::Params::new(1344, false, false);
const EFRODO640_AES: kem::Params = kem::Params::new(640, true, true);
const EFRODO640_SHAKE: kem::Params = kem::Params::new(640, true, false);
const EFRODO976_AES: kem::Params = kem::Params::new(976, true, true);
const EFRODO976_SHAKE: kem::Params = kem::Params::new(976, true, false);
const EFRODO1344_AES: kem::Params = kem::Params::new(1344, true, true);
const EFRODO1344_SHAKE: kem::Params = kem::Params::new(1344, true, false);

/// Emits the marker, key and ciphertext types for one parameter set.
///
/// `$n` repeats the dimension of `$p` as a literal so it can be the const
/// generic of the core functions; every byte size is derived from `$p`.
macro_rules! frodo_set {
    (
        $name:literal, $marker:ident, $dk:ident, $ek:ident, $ct:ident, $p:ident, $n:literal
    ) => {
        #[doc = concat!("Marker for ", $name, "; carries no data.")]
        #[derive(Clone, Copy, Debug)]
        pub struct $marker;

        impl $marker {
            /// The parameter set's name, as in the specification.
            pub const NAME: &'static str = $name;
        }

        #[doc = concat!("A ", $name, " encapsulation (public) key.")]
        #[derive(Clone)]
        // Field 1 caches `pkh = SHAKE(pk)`, a pure function of field 0, so
        // encapsulation does not rehash the whole key every time.
        pub struct $ek([u8; $p.pk_bytes()], [u8; $p.sec]);

        impl PartialEq for $ek {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl Eq for $ek {}

        impl core::fmt::Debug for $ek {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($ek)).field(&&self.0[..]).finish()
            }
        }

        #[doc = concat!("A ", $name, " decapsulation (secret) key: `s ‖ pk ‖ Sᵀ ‖ pkh`.")]
        #[derive(Clone)]
        pub struct $dk([u8; $p.sk_bytes()]);

        impl core::fmt::Debug for $dk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($dk), "(..)"))
            }
        }

        #[doc = concat!("A ", $name, " ciphertext.")]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $ct([u8; $p.ct_bytes()]);

        impl core::fmt::Debug for $ct {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($ct)).field(&&self.0[..]).finish()
            }
        }

        impl $dk {
            /// Encapsulation-key size in bytes.
            pub const ENCAPS_KEY_BYTES: usize = $p.pk_bytes();
            /// Decapsulation-key size in bytes.
            pub const DECAPS_KEY_BYTES: usize = $p.sk_bytes();
            /// Ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = $p.ct_bytes();
            /// Shared-secret size in bytes.
            pub const SHARED_SECRET_BYTES: usize = $p.sec;
            /// Randomness consumed by key generation: `s ‖ seedSE ‖ z`.
            pub const KEYGEN_SEED_BYTES: usize = $p.keygen_seed_bytes();

            /// Generates a fresh key pair, drawing
            /// [`KEYGEN_SEED_BYTES`](Self::KEYGEN_SEED_BYTES) from `rng` in a
            /// single call.
            ///
            /// `rng` must be a cryptographically secure generator (see
            /// [`CryptoRng`](crate::rng::CryptoRng)).
            pub fn generate<R: RngCore>(rng: &mut R) -> ($dk, $ek) {
                let mut seed = [0u8; $p.keygen_seed_bytes()];
                rng.fill_bytes(&mut seed);
                let pair = Self::from_seed(&seed);
                crate::zeroize::Zeroize::zeroize(&mut seed);
                pair
            }

            /// Deterministically derives a key pair from the key-generation
            /// randomness `s ‖ seedSE ‖ z` (`len_sec`, `len_seedSE` and 16
            /// bytes). The seed is as sensitive as the secret key.
            pub fn from_seed(seed: &[u8; $p.keygen_seed_bytes()]) -> ($dk, $ek) {
                let mut pk = [0u8; $p.pk_bytes()];
                let mut sk = [0u8; $p.sk_bytes()];
                kem::keygen::<$n>(&$p, seed, &mut pk, &mut sk);
                let mut pkh = [0u8; $p.sec];
                pkh.copy_from_slice(&sk[$p.sk_pkh_offset()..]);
                ($dk(sk), $ek(pk, pkh))
            }

            /// The matching encapsulation key (embedded in the secret key).
            pub fn encapsulation_key(&self) -> $ek {
                let mut pk = [0u8; $p.pk_bytes()];
                pk.copy_from_slice(&self.0[$p.sec..$p.sec + $p.pk_bytes()]);
                // Hashed afresh rather than copied: `from_bytes` does not
                // check the stored `pkh`.
                $ek::from_bytes(pk)
            }

            /// Decapsulates `ct`. An invalid ciphertext yields a
            /// pseudo-random secret (implicit rejection), not an error;
            /// the two cases are indistinguishable in timing.
            pub fn decapsulate(&self, ct: &$ct) -> [u8; $p.sec] {
                let mut ss = [0u8; $p.sec];
                kem::decaps::<$n>(&$p, &self.0, &ct.0, &mut ss);
                ss
            }

            /// Restores a secret key from its encoding. **No validation**;
            /// see [`from_bytes_validated`](Self::from_bytes_validated).
            pub fn from_bytes(bytes: [u8; $p.sk_bytes()]) -> Self {
                $dk(bytes)
            }

            /// Restores a secret key, checking that its stored `pkh` is the
            /// hash of its embedded public key and that every entry of `S`
            /// is in the noise sampler's range.
            pub fn from_bytes_validated(bytes: [u8; $p.sk_bytes()]) -> Result<Self, Error> {
                let key = $dk(bytes);
                if kem::sk_is_consistent(&$p, &key.0) {
                    Ok(key)
                } else {
                    Err(Error::InvalidKey)
                }
            }

            /// [`from_bytes_validated`](Self::from_bytes_validated) from a
            /// slice, which must be exactly
            /// [`DECAPS_KEY_BYTES`](Self::DECAPS_KEY_BYTES) long.
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; $p.sk_bytes()] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                Self::from_bytes_validated(arr)
            }

            /// The encoding `s ‖ pk ‖ Sᵀ ‖ pkh`.
            pub fn to_bytes(&self) -> [u8; $p.sk_bytes()] {
                self.0
            }

            /// The encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8; $p.sk_bytes()] {
                &self.0
            }
        }

        impl Drop for $dk {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
            }
        }

        impl crate::zeroize::ZeroizeOnDrop for $dk {}

        impl $ek {
            /// Encapsulation-key size in bytes.
            pub const BYTES: usize = $p.pk_bytes();
            /// Randomness consumed by encapsulation: `μ ‖ salt`.
            pub const ENCAPS_SEED_BYTES: usize = $p.encaps_seed_bytes();

            /// Encapsulates to a fresh shared secret, returning
            /// `(ciphertext, shared_secret)`. Draws
            /// [`ENCAPS_SEED_BYTES`](Self::ENCAPS_SEED_BYTES) from `rng` in a
            /// single call.
            ///
            /// `rng` must be a cryptographically secure generator: the shared
            /// secret is derived from its output.
            pub fn encapsulate<R: RngCore>(&self, rng: &mut R) -> ($ct, [u8; $p.sec]) {
                let mut seed = [0u8; $p.encaps_seed_bytes()];
                rng.fill_bytes(&mut seed);
                let out = self.encapsulate_deterministic(&seed);
                crate::zeroize::Zeroize::zeroize(&mut seed);
                out
            }

            /// Encapsulates with explicit randomness `μ ‖ salt` (the salt is
            /// empty for eFrodoKEM). Intended for testing; reusing the
            /// randomness reproduces the shared secret.
            pub fn encapsulate_deterministic(
                &self,
                seed: &[u8; $p.encaps_seed_bytes()],
            ) -> ($ct, [u8; $p.sec]) {
                let mut ct = [0u8; $p.ct_bytes()];
                let mut ss = [0u8; $p.sec];
                kem::encaps::<$n>(&$p, &self.0, &self.1, seed, &mut ct, &mut ss);
                ($ct(ct), ss)
            }

            /// Restores an encapsulation key from its encoding
            /// `seedA ‖ pack(B)`. Every byte string of the right length is a
            /// valid key.
            pub fn from_bytes(bytes: [u8; $p.pk_bytes()]) -> Self {
                let mut pkh = [0u8; $p.sec];
                kem::hash_pk(&$p, &bytes, &mut pkh);
                $ek(bytes, pkh)
            }

            /// [`from_bytes`](Self::from_bytes) from a slice, which must be
            /// exactly [`BYTES`](Self::BYTES) long.
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; $p.pk_bytes()] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                Ok(Self::from_bytes(arr))
            }

            /// The encoding.
            pub fn to_bytes(&self) -> [u8; $p.pk_bytes()] {
                self.0
            }

            /// The encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8; $p.pk_bytes()] {
                &self.0
            }
        }

        impl $ct {
            /// Ciphertext size in bytes.
            pub const BYTES: usize = $p.ct_bytes();

            /// Restores a ciphertext from its encoding.
            pub fn from_bytes(bytes: [u8; $p.ct_bytes()]) -> Self {
                $ct(bytes)
            }

            /// [`from_bytes`](Self::from_bytes) from a slice, which must be
            /// exactly [`BYTES`](Self::BYTES) long.
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; $p.ct_bytes()] =
                    bytes.try_into().map_err(|_| Error::InvalidLength)?;
                Ok($ct(arr))
            }

            /// The encoding `c1 ‖ c2 ‖ salt`.
            pub fn to_bytes(&self) -> [u8; $p.ct_bytes()] {
                self.0
            }

            /// The encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8; $p.ct_bytes()] {
                &self.0
            }
        }
    };
}

frodo_set!(
    "FrodoKEM-640-AES",
    FrodoKem640Aes,
    FrodoKem640AesDecapsKey,
    FrodoKem640AesEncapsKey,
    FrodoKem640AesCiphertext,
    FRODO640_AES,
    640
);
frodo_set!(
    "FrodoKEM-640-SHAKE",
    FrodoKem640Shake,
    FrodoKem640ShakeDecapsKey,
    FrodoKem640ShakeEncapsKey,
    FrodoKem640ShakeCiphertext,
    FRODO640_SHAKE,
    640
);
frodo_set!(
    "FrodoKEM-976-AES",
    FrodoKem976Aes,
    FrodoKem976AesDecapsKey,
    FrodoKem976AesEncapsKey,
    FrodoKem976AesCiphertext,
    FRODO976_AES,
    976
);
frodo_set!(
    "FrodoKEM-976-SHAKE",
    FrodoKem976Shake,
    FrodoKem976ShakeDecapsKey,
    FrodoKem976ShakeEncapsKey,
    FrodoKem976ShakeCiphertext,
    FRODO976_SHAKE,
    976
);
frodo_set!(
    "FrodoKEM-1344-AES",
    FrodoKem1344Aes,
    FrodoKem1344AesDecapsKey,
    FrodoKem1344AesEncapsKey,
    FrodoKem1344AesCiphertext,
    FRODO1344_AES,
    1344
);
frodo_set!(
    "FrodoKEM-1344-SHAKE",
    FrodoKem1344Shake,
    FrodoKem1344ShakeDecapsKey,
    FrodoKem1344ShakeEncapsKey,
    FrodoKem1344ShakeCiphertext,
    FRODO1344_SHAKE,
    1344
);
frodo_set!(
    "eFrodoKEM-640-AES",
    EFrodoKem640Aes,
    EFrodoKem640AesDecapsKey,
    EFrodoKem640AesEncapsKey,
    EFrodoKem640AesCiphertext,
    EFRODO640_AES,
    640
);
frodo_set!(
    "eFrodoKEM-640-SHAKE",
    EFrodoKem640Shake,
    EFrodoKem640ShakeDecapsKey,
    EFrodoKem640ShakeEncapsKey,
    EFrodoKem640ShakeCiphertext,
    EFRODO640_SHAKE,
    640
);
frodo_set!(
    "eFrodoKEM-976-AES",
    EFrodoKem976Aes,
    EFrodoKem976AesDecapsKey,
    EFrodoKem976AesEncapsKey,
    EFrodoKem976AesCiphertext,
    EFRODO976_AES,
    976
);
frodo_set!(
    "eFrodoKEM-976-SHAKE",
    EFrodoKem976Shake,
    EFrodoKem976ShakeDecapsKey,
    EFrodoKem976ShakeEncapsKey,
    EFrodoKem976ShakeCiphertext,
    EFRODO976_SHAKE,
    976
);
frodo_set!(
    "eFrodoKEM-1344-AES",
    EFrodoKem1344Aes,
    EFrodoKem1344AesDecapsKey,
    EFrodoKem1344AesEncapsKey,
    EFrodoKem1344AesCiphertext,
    EFRODO1344_AES,
    1344
);
frodo_set!(
    "eFrodoKEM-1344-SHAKE",
    EFrodoKem1344Shake,
    EFrodoKem1344ShakeDecapsKey,
    EFrodoKem1344ShakeEncapsKey,
    EFrodoKem1344ShakeCiphertext,
    EFRODO1344_SHAKE,
    1344
);

#[cfg(test)]
mod tests;
