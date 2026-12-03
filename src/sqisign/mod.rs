//! SQIsign — isogeny-based post-quantum signatures (NIST additional
//! signatures, round 3).
//!
//! Work in progress: verification for all three parameter sets.

// The per-level modules include the same level-generic sources (`common/`)
// once per parameter set, mirroring the reference's `lvlx` build; the ported
// routines keep the reference's argument lists and naming.
#![allow(
    clippy::needless_range_loop,
    clippy::duplicate_mod,
    clippy::too_many_arguments,
    clippy::wrong_self_convention
)]

#[path = "common/params_util.rs"]
mod params_util;
mod prng;

pub(crate) mod lvl1;
pub(crate) mod lvl3;
pub(crate) mod lvl5;

#[cfg(all(test, feature = "alloc"))]
mod tests;

/// Errors returned by SQIsign key and signature handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature had the wrong length.
    InvalidLength,
    /// An encoding was structurally invalid (e.g. a non-canonical field
    /// element).
    Malformed,
}

macro_rules! sqisign_level {
    ($lvl:ident, $pk:ident, $name:literal) => {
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

sqisign_level!(lvl1, SqisignL1PublicKey, "SQIsign NIST level I");
sqisign_level!(lvl3, SqisignL3PublicKey, "SQIsign NIST level III");
sqisign_level!(lvl5, SqisignL5PublicKey, "SQIsign NIST level V");
