//! Composite ML-DSA signatures (RFC 10073): ML-DSA paired with ECDSA or
//! EdDSA under a single algorithm identifier.
//!
//! A composite key holds an ML-DSA key **and** a traditional key; a
//! composite signature holds one signature from each, and verifies only
//! if **both** do. Forging one therefore needs a break of ML-DSA *and* of
//! the classical algorithm: the construction stays secure while either
//! component does. That is the property to want while ML-DSA is young and
//! the classical curves face quantum attackers.
//!
//! # Construction (RFC 10073 §2–4)
//!
//! Both components sign the same message representative
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || PH(M)
//! ```
//!
//! where `Prefix` is the ASCII string `"CompositeAlgorithmSignatures2025"`,
//! `Label` the per-algorithm string (`"COMPSIG-MLDSA65-ECDSA-P384-SHA512"`,
//! …), `len(ctx)` a single byte, `ctx` the caller's context string (at most
//! 255 bytes, empty in X.509) and `PH` the algorithm's pre-hash. ML-DSA
//! signs `M'` with `Label` as its FIPS 204 context string; ECDSA signs `M'`
//! with the hash matched to its curve, EdDSA signs `M'` as PureEdDSA.
//!
//! Encodings are concatenations with the fixed-length ML-DSA part first:
//! public key `mldsaPK || tradPK`, signature `mldsaSig || tradSig`,
//! private key `mldsaSeed || tradSK`. The traditional parts are an
//! uncompressed SEC1 point, a DER `Ecdsa-Sig-Value` and an RFC 5915
//! `ECPrivateKey` (named curve, no public key) for ECDSA, and the raw
//! RFC 8032 strings for EdDSA. Every encoding is parsed strictly: an input
//! that would not re-encode to itself is refused.
//!
//! # Supported combinations
//!
//! The ten RFC 10073 algorithms with an elliptic-curve component; see
//! [`CompositeAlgorithm`]. For new keys prefer
//! [`MlDsa65EcdsaP384Sha512`](CompositeAlgorithm::MlDsa65EcdsaP384Sha512)
//! or, for long-lived keys such as roots,
//! [`MlDsa87EcdsaP384Sha512`](CompositeAlgorithm::MlDsa87EcdsaP384Sha512) /
//! [`MlDsa87Ed448Shake256`](CompositeAlgorithm::MlDsa87Ed448Shake256). The
//! combinations with a 256-bit curve exist for interoperability. The eight
//! RSA combinations of RFC 10073 are not implemented.
//!
//! # Example
//!
//! This uses `OsRng` with `std`. On a `no_std` target, supply the platform's
//! random generator implementing [`CryptoRng`] and [`RngCore`].
//!
//! ```
//! use purecrypto::mldsa::composite::{CompositeAlgorithm, CompositePrivateKey};
//! # #[cfg(feature = "std")]
//! use purecrypto::rng::OsRng;
//!
//! # #[cfg(feature = "std")]
//! let mut rng = OsRng;
//! # #[cfg(not(feature = "std"))]
//! # let mut rng = purecrypto::rng::HmacDrbg::<purecrypto::hash::Sha256>::new(&[7; 32], b"doctest", &[]);
//! let sk = CompositePrivateKey::generate(CompositeAlgorithm::MlDsa65EcdsaP384Sha512, &mut rng);
//! let pk = sk.public_key();
//! let sig = sk.sign(&mut rng, b"hello", b"").unwrap();
//! assert!(pk.verify(b"hello", b"", &sig).is_ok());
//! ```

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::der::{
    Reader, encode_context, encode_integer, encode_octet_string, encode_sequence, oid_tlv,
    parse_oid, pem_decode, pem_encode,
};
use crate::ec::{
    BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId, Ed448PrivateKey,
    Ed448PublicKey, Ed448Signature, Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature,
};
use crate::hash::{Digest, ExtendableOutput, Sha256, Sha384, Sha512, Shake256};
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::{Zeroize, Zeroizing};

use super::{
    MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa87PrivateKey,
    MlDsa87PublicKey, SEED_SIZE,
};

/// The RFC 10073 §2.2 domain-separation prefix,
/// `"CompositeAlgorithmSignatures2025"`.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// Errors from composite ML-DSA operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature encoding was malformed or had the wrong length.
    Malformed,
    /// A key component was out of range (an ECDSA scalar outside
    /// `[1, n-1]`, a point off the curve, an ML-DSA key that does not
    /// decode).
    InvalidKey,
    /// The context string exceeded 255 bytes.
    ContextTooLong,
    /// The signature did not verify (either component).
    Verification,
    /// A component signer failed (the ML-DSA rejection loop or ECDSA nonce
    /// derivation gave up; cryptographically negligible).
    SigningFailed,
    /// The algorithm identifier is not one of the supported composites, or
    /// does not match the key.
    UnsupportedAlgorithm,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "malformed composite ML-DSA encoding",
            Error::InvalidKey => "invalid composite ML-DSA key component",
            Error::ContextTooLong => "context string longer than 255 bytes",
            Error::Verification => "composite ML-DSA signature verification failed",
            Error::SigningFailed => "composite ML-DSA signing failed",
            Error::UnsupportedAlgorithm => "unsupported composite ML-DSA algorithm",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// A composite ML-DSA algorithm (RFC 10073 §6): one ML-DSA parameter set,
/// one traditional algorithm and a pre-hash.
///
/// The names follow the RFC (`id-MLDSA65-ECDSA-P384-SHA512` is
/// [`MlDsa65EcdsaP384Sha512`](Self::MlDsa65EcdsaP384Sha512)); the suffix is
/// the pre-hash `PH`, not the ECDSA hash, which always matches the curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompositeAlgorithm {
    /// `id-MLDSA44-Ed25519-SHA512` (OID `1.3.6.1.5.5.7.6.39`).
    MlDsa44Ed25519Sha512,
    /// `id-MLDSA44-ECDSA-P256-SHA256` (OID `1.3.6.1.5.5.7.6.40`).
    MlDsa44EcdsaP256Sha256,
    /// `id-MLDSA65-ECDSA-P256-SHA512` (OID `1.3.6.1.5.5.7.6.45`).
    MlDsa65EcdsaP256Sha512,
    /// `id-MLDSA65-ECDSA-P384-SHA512` (OID `1.3.6.1.5.5.7.6.46`). The
    /// recommended default.
    MlDsa65EcdsaP384Sha512,
    /// `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` (OID `1.3.6.1.5.5.7.6.47`).
    MlDsa65EcdsaBrainpoolP256r1Sha512,
    /// `id-MLDSA65-Ed25519-SHA512` (OID `1.3.6.1.5.5.7.6.48`).
    MlDsa65Ed25519Sha512,
    /// `id-MLDSA87-ECDSA-P384-SHA512` (OID `1.3.6.1.5.5.7.6.49`).
    MlDsa87EcdsaP384Sha512,
    /// `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (OID `1.3.6.1.5.5.7.6.50`).
    MlDsa87EcdsaBrainpoolP384r1Sha512,
    /// `id-MLDSA87-Ed448-SHAKE256` (OID `1.3.6.1.5.5.7.6.51`); the pre-hash
    /// is SHAKE256 with 64 bytes of output.
    MlDsa87Ed448Shake256,
    /// `id-MLDSA87-ECDSA-P521-SHA512` (OID `1.3.6.1.5.5.7.6.54`).
    MlDsa87EcdsaP521Sha512,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    L44,
    L65,
    L87,
}

impl Level {
    const fn pk_len(self) -> usize {
        match self {
            Level::L44 => 1312,
            Level::L65 => 1952,
            Level::L87 => 2592,
        }
    }
    const fn sig_len(self) -> usize {
        match self {
            Level::L44 => 2420,
            Level::L65 => 3309,
            Level::L87 => 4627,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trad {
    Ecdsa(CurveId),
    Ed25519,
    Ed448,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreHash {
    Sha256,
    Sha512,
    Shake256,
}

impl CompositeAlgorithm {
    /// Every supported composite, in RFC 10073 OID order.
    pub const ALL: [CompositeAlgorithm; 10] = [
        CompositeAlgorithm::MlDsa44Ed25519Sha512,
        CompositeAlgorithm::MlDsa44EcdsaP256Sha256,
        CompositeAlgorithm::MlDsa65EcdsaP256Sha512,
        CompositeAlgorithm::MlDsa65EcdsaP384Sha512,
        CompositeAlgorithm::MlDsa65EcdsaBrainpoolP256r1Sha512,
        CompositeAlgorithm::MlDsa65Ed25519Sha512,
        CompositeAlgorithm::MlDsa87EcdsaP384Sha512,
        CompositeAlgorithm::MlDsa87EcdsaBrainpoolP384r1Sha512,
        CompositeAlgorithm::MlDsa87Ed448Shake256,
        CompositeAlgorithm::MlDsa87EcdsaP521Sha512,
    ];

    /// The RFC 10073 name without the `id-` prefix, e.g.
    /// `"MLDSA65-ECDSA-P384-SHA512"`.
    pub const fn name(self) -> &'static str {
        match self {
            CompositeAlgorithm::MlDsa44Ed25519Sha512 => "MLDSA44-Ed25519-SHA512",
            CompositeAlgorithm::MlDsa44EcdsaP256Sha256 => "MLDSA44-ECDSA-P256-SHA256",
            CompositeAlgorithm::MlDsa65EcdsaP256Sha512 => "MLDSA65-ECDSA-P256-SHA512",
            CompositeAlgorithm::MlDsa65EcdsaP384Sha512 => "MLDSA65-ECDSA-P384-SHA512",
            CompositeAlgorithm::MlDsa65EcdsaBrainpoolP256r1Sha512 => {
                "MLDSA65-ECDSA-brainpoolP256r1-SHA512"
            }
            CompositeAlgorithm::MlDsa65Ed25519Sha512 => "MLDSA65-Ed25519-SHA512",
            CompositeAlgorithm::MlDsa87EcdsaP384Sha512 => "MLDSA87-ECDSA-P384-SHA512",
            CompositeAlgorithm::MlDsa87EcdsaBrainpoolP384r1Sha512 => {
                "MLDSA87-ECDSA-brainpoolP384r1-SHA512"
            }
            CompositeAlgorithm::MlDsa87Ed448Shake256 => "MLDSA87-Ed448-SHAKE256",
            CompositeAlgorithm::MlDsa87EcdsaP521Sha512 => "MLDSA87-ECDSA-P521-SHA512",
        }
    }

    /// Looks an algorithm up by its RFC 10073 name, ignoring ASCII case and
    /// an optional `id-` prefix (`"MLDSA65-ECDSA-P384-SHA512"`,
    /// `"id-mldsa65-ecdsa-p384-sha512"`).
    pub fn from_name(name: &str) -> Option<Self> {
        let name = name
            .get(..3)
            .filter(|p| p.eq_ignore_ascii_case("id-"))
            .map_or(name, |_| &name[3..]);
        Self::ALL
            .into_iter()
            .find(|a| a.name().eq_ignore_ascii_case(name))
    }

    /// The `id-…` algorithm OID arcs (RFC 10073 §6), used for both the
    /// public key and the signature `AlgorithmIdentifier`.
    pub const fn oid(self) -> &'static [u64] {
        const fn arc(n: u64) -> [u64; 9] {
            [1, 3, 6, 1, 5, 5, 7, 6, n]
        }
        const A39: [u64; 9] = arc(39);
        const A40: [u64; 9] = arc(40);
        const A45: [u64; 9] = arc(45);
        const A46: [u64; 9] = arc(46);
        const A47: [u64; 9] = arc(47);
        const A48: [u64; 9] = arc(48);
        const A49: [u64; 9] = arc(49);
        const A50: [u64; 9] = arc(50);
        const A51: [u64; 9] = arc(51);
        const A54: [u64; 9] = arc(54);
        match self {
            CompositeAlgorithm::MlDsa44Ed25519Sha512 => &A39,
            CompositeAlgorithm::MlDsa44EcdsaP256Sha256 => &A40,
            CompositeAlgorithm::MlDsa65EcdsaP256Sha512 => &A45,
            CompositeAlgorithm::MlDsa65EcdsaP384Sha512 => &A46,
            CompositeAlgorithm::MlDsa65EcdsaBrainpoolP256r1Sha512 => &A47,
            CompositeAlgorithm::MlDsa65Ed25519Sha512 => &A48,
            CompositeAlgorithm::MlDsa87EcdsaP384Sha512 => &A49,
            CompositeAlgorithm::MlDsa87EcdsaBrainpoolP384r1Sha512 => &A50,
            CompositeAlgorithm::MlDsa87Ed448Shake256 => &A51,
            CompositeAlgorithm::MlDsa87EcdsaP521Sha512 => &A54,
        }
    }

    /// The algorithm with OID `arcs`, if it is a supported composite.
    pub fn from_oid(arcs: &[u64]) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.oid() == arcs)
    }

    /// The RFC 10073 label, `"COMPSIG-" || name`: domain separation in
    /// `M'`, and the ML-DSA context string.
    pub fn label(self) -> &'static [u8] {
        match self {
            CompositeAlgorithm::MlDsa44Ed25519Sha512 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
            CompositeAlgorithm::MlDsa44EcdsaP256Sha256 => b"COMPSIG-MLDSA44-ECDSA-P256-SHA256",
            CompositeAlgorithm::MlDsa65EcdsaP256Sha512 => b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
            CompositeAlgorithm::MlDsa65EcdsaP384Sha512 => b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
            CompositeAlgorithm::MlDsa65EcdsaBrainpoolP256r1Sha512 => {
                b"COMPSIG-MLDSA65-ECDSA-BP256-SHA512"
            }
            CompositeAlgorithm::MlDsa65Ed25519Sha512 => b"COMPSIG-MLDSA65-Ed25519-SHA512",
            CompositeAlgorithm::MlDsa87EcdsaP384Sha512 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            CompositeAlgorithm::MlDsa87EcdsaBrainpoolP384r1Sha512 => {
                b"COMPSIG-MLDSA87-ECDSA-BP384-SHA512"
            }
            CompositeAlgorithm::MlDsa87Ed448Shake256 => b"COMPSIG-MLDSA87-Ed448-SHAKE256",
            CompositeAlgorithm::MlDsa87EcdsaP521Sha512 => b"COMPSIG-MLDSA87-ECDSA-P521-SHA512",
        }
    }

    /// The traditional component's elliptic curve for the ECDSA
    /// combinations, `None` for EdDSA.
    pub const fn ecdsa_curve(self) -> Option<CurveId> {
        match self.trad() {
            Trad::Ecdsa(c) => Some(c),
            Trad::Ed25519 | Trad::Ed448 => None,
        }
    }

    /// The ML-DSA parameter set as a FIPS 204 level number: 44, 65 or 87.
    pub const fn mldsa_level(self) -> u16 {
        match self.level() {
            Level::L44 => 44,
            Level::L65 => 65,
            Level::L87 => 87,
        }
    }

    const fn level(self) -> Level {
        match self {
            CompositeAlgorithm::MlDsa44Ed25519Sha512
            | CompositeAlgorithm::MlDsa44EcdsaP256Sha256 => Level::L44,
            CompositeAlgorithm::MlDsa65EcdsaP256Sha512
            | CompositeAlgorithm::MlDsa65EcdsaP384Sha512
            | CompositeAlgorithm::MlDsa65EcdsaBrainpoolP256r1Sha512
            | CompositeAlgorithm::MlDsa65Ed25519Sha512 => Level::L65,
            CompositeAlgorithm::MlDsa87EcdsaP384Sha512
            | CompositeAlgorithm::MlDsa87EcdsaBrainpoolP384r1Sha512
            | CompositeAlgorithm::MlDsa87Ed448Shake256
            | CompositeAlgorithm::MlDsa87EcdsaP521Sha512 => Level::L87,
        }
    }

    const fn trad(self) -> Trad {
        match self {
            CompositeAlgorithm::MlDsa44Ed25519Sha512 | CompositeAlgorithm::MlDsa65Ed25519Sha512 => {
                Trad::Ed25519
            }
            CompositeAlgorithm::MlDsa87Ed448Shake256 => Trad::Ed448,
            CompositeAlgorithm::MlDsa44EcdsaP256Sha256
            | CompositeAlgorithm::MlDsa65EcdsaP256Sha512 => Trad::Ecdsa(CurveId::P256),
            CompositeAlgorithm::MlDsa65EcdsaP384Sha512
            | CompositeAlgorithm::MlDsa87EcdsaP384Sha512 => Trad::Ecdsa(CurveId::P384),
            CompositeAlgorithm::MlDsa65EcdsaBrainpoolP256r1Sha512 => {
                Trad::Ecdsa(CurveId::BrainpoolP256r1)
            }
            CompositeAlgorithm::MlDsa87EcdsaBrainpoolP384r1Sha512 => {
                Trad::Ecdsa(CurveId::BrainpoolP384r1)
            }
            CompositeAlgorithm::MlDsa87EcdsaP521Sha512 => Trad::Ecdsa(CurveId::P521),
        }
    }

    const fn pre_hash(self) -> PreHash {
        match self {
            CompositeAlgorithm::MlDsa44EcdsaP256Sha256 => PreHash::Sha256,
            CompositeAlgorithm::MlDsa87Ed448Shake256 => PreHash::Shake256,
            _ => PreHash::Sha512,
        }
    }

    /// `M' = Prefix || Label || len(ctx) || ctx || PH(M)` (RFC 10073 §2.2).
    fn message_representative(self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::ContextTooLong)?;
        let label = self.label();
        let mut out = Vec::with_capacity(PREFIX.len() + label.len() + 1 + ctx.len() + 64);
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(label);
        out.push(ctx_len);
        out.extend_from_slice(ctx);
        match self.pre_hash() {
            PreHash::Sha256 => out.extend_from_slice(Sha256::digest(msg).as_ref()),
            PreHash::Sha512 => out.extend_from_slice(Sha512::digest(msg).as_ref()),
            PreHash::Shake256 => {
                let mut ph = [0u8; 64];
                Shake256::xof(msg, &mut ph);
                out.extend_from_slice(&ph);
            }
        }
        Ok(out)
    }
}

impl core::fmt::Display for CompositeAlgorithm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

// ---------------------------------------------------------------------------
// Components
// ---------------------------------------------------------------------------

// The ML-DSA keys are multi-kilobyte inline arrays; boxing keeps the
// composite types (and the `AnyPublicKey` / `AnyPrivateKey` variants that
// carry them) small.
#[derive(Clone)]
enum MlDsaSk {
    L44(Box<MlDsa44PrivateKey>),
    L65(Box<MlDsa65PrivateKey>),
    L87(Box<MlDsa87PrivateKey>),
}

#[derive(Clone)]
enum MlDsaPk {
    L44(Box<MlDsa44PublicKey>),
    L65(Box<MlDsa65PublicKey>),
    L87(Box<MlDsa87PublicKey>),
}

impl MlDsaSk {
    /// Derives the key pair from the 32-byte seed ξ (FIPS 204 Algorithm 6).
    fn from_seed(level: Level, seed: &[u8; SEED_SIZE]) -> (Self, MlDsaPk) {
        match level {
            Level::L44 => {
                let (sk, pk) = MlDsa44PrivateKey::from_seed_boxed(seed);
                (MlDsaSk::L44(sk), MlDsaPk::L44(pk))
            }
            Level::L65 => {
                let (sk, pk) = MlDsa65PrivateKey::from_seed_boxed(seed);
                (MlDsaSk::L65(sk), MlDsaPk::L65(pk))
            }
            Level::L87 => {
                let (sk, pk) = MlDsa87PrivateKey::from_seed_boxed(seed);
                (MlDsaSk::L87(sk), MlDsaPk::L87(pk))
            }
        }
    }

    fn sign(&self, rnd: Option<&mut dyn RngCore>, m: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        macro_rules! go {
            ($k:expr) => {
                match rnd {
                    Some(mut rng) => $k.sign(&mut rng, m, ctx).map(|s| s.to_vec()),
                    None => $k.sign_deterministic(m, ctx).map(|s| s.to_vec()),
                }
            };
        }
        match self {
            MlDsaSk::L44(k) => go!(k),
            MlDsaSk::L65(k) => go!(k),
            MlDsaSk::L87(k) => go!(k),
        }
        .map_err(|_| Error::SigningFailed)
    }
}

impl MlDsaPk {
    fn from_bytes(level: Level, bytes: &[u8]) -> Result<Self, Error> {
        Ok(match level {
            Level::L44 => MlDsaPk::L44(Box::new(
                MlDsa44PublicKey::from_bytes(bytes).map_err(|_| Error::Malformed)?,
            )),
            Level::L65 => MlDsaPk::L65(Box::new(
                MlDsa65PublicKey::from_bytes(bytes).map_err(|_| Error::Malformed)?,
            )),
            Level::L87 => MlDsaPk::L87(Box::new(
                MlDsa87PublicKey::from_bytes(bytes).map_err(|_| Error::Malformed)?,
            )),
        })
    }

    fn to_bytes(&self) -> &[u8] {
        match self {
            MlDsaPk::L44(k) => k.to_bytes(),
            MlDsaPk::L65(k) => k.to_bytes(),
            MlDsaPk::L87(k) => k.to_bytes(),
        }
    }

    fn verify(&self, sig: &[u8], m: &[u8], ctx: &[u8]) -> bool {
        match self {
            MlDsaPk::L44(k) => k.verify(sig, m, ctx),
            MlDsaPk::L65(k) => k.verify(sig, m, ctx),
            MlDsaPk::L87(k) => k.verify(sig, m, ctx),
        }
    }
}

#[derive(Clone)]
enum TradSk {
    Ecdsa(BoxedEcdsaPrivateKey),
    Ed25519(Ed25519PrivateKey),
    Ed448(Box<Ed448PrivateKey>),
}

#[derive(Clone)]
enum TradPk {
    Ecdsa(BoxedEcdsaPublicKey),
    Ed25519(Ed25519PublicKey),
    Ed448(Box<Ed448PublicKey>),
}

/// The ECDSA hash the RFC pairs with each curve (the component's
/// `ecdsa-with-SHAxxx`), which is independent of the composite pre-hash.
fn ecdsa_sign(k: &BoxedEcdsaPrivateKey, m: &[u8]) -> Result<Vec<u8>, Error> {
    let curve = k.curve();
    let sig = match curve {
        CurveId::P384 | CurveId::BrainpoolP384r1 => k.sign::<Sha384>(m),
        CurveId::P521 => k.sign::<Sha512>(m),
        _ => k.sign::<Sha256>(m),
    }
    .map_err(|_| Error::SigningFailed)?;
    Ok(sig.to_der(curve))
}

fn ecdsa_verify(k: &BoxedEcdsaPublicKey, m: &[u8], der: &[u8]) -> bool {
    let curve = k.curve();
    let Ok(sig) = BoxedEcdsaSignature::from_der_for_curve(der, curve) else {
        return false;
    };
    match curve {
        CurveId::P384 | CurveId::BrainpoolP384r1 => k.verify::<Sha384>(m, &sig),
        CurveId::P521 => k.verify::<Sha512>(m, &sig),
        _ => k.verify::<Sha256>(m, &sig),
    }
    .is_ok()
}

impl TradSk {
    fn generate<R: RngCore + CryptoRng>(trad: Trad, rng: &mut R) -> Self {
        match trad {
            Trad::Ecdsa(c) => TradSk::Ecdsa(BoxedEcdsaPrivateKey::generate(c, rng)),
            Trad::Ed25519 => TradSk::Ed25519(Ed25519PrivateKey::generate(rng)),
            Trad::Ed448 => TradSk::Ed448(Box::new(Ed448PrivateKey::generate(rng))),
        }
    }

    /// Parses `tradSK` strictly (RFC 10073 §4.2): the raw RFC 8032 seed for
    /// EdDSA, and for ECDSA an RFC 5915 `ECPrivateKey` with version 1, the
    /// scalar at the curve-order width, the named curve as `parameters`,
    /// and no `publicKey`.
    fn from_bytes(trad: Trad, bytes: &[u8]) -> Result<Self, Error> {
        match trad {
            Trad::Ed25519 => {
                let mut seed: Zeroizing<[u8; 32]> =
                    Zeroizing::new(bytes.try_into().map_err(|_| Error::Malformed)?);
                let k = Ed25519PrivateKey::from_bytes(*seed);
                seed.zeroize();
                Ok(TradSk::Ed25519(k))
            }
            Trad::Ed448 => {
                let mut seed: Zeroizing<[u8; 57]> =
                    Zeroizing::new(bytes.try_into().map_err(|_| Error::Malformed)?);
                let k = Ed448PrivateKey::from_bytes(*seed);
                seed.zeroize();
                Ok(TradSk::Ed448(Box::new(k)))
            }
            Trad::Ecdsa(curve) => {
                let mut r = Reader::new(bytes);
                let mut seq = r.read_sequence().map_err(|_| Error::Malformed)?;
                r.finish().map_err(|_| Error::Malformed)?;
                if seq.read_integer_bytes().map_err(|_| Error::Malformed)? != [1] {
                    return Err(Error::Malformed);
                }
                let d = seq.read_octet_string().map_err(|_| Error::Malformed)?;
                let order_len = crate::ec::BoxedCurve::from(curve).order_len();
                if d.len() != order_len {
                    return Err(Error::Malformed);
                }
                let params = seq.read_tlv(0xA0).map_err(|_| Error::Malformed)?;
                let mut pr = Reader::new(params);
                let arcs = parse_oid(pr.read_oid().map_err(|_| Error::Malformed)?)
                    .map_err(|_| Error::Malformed)?;
                pr.finish().map_err(|_| Error::Malformed)?;
                if arcs.as_slice() != curve.named_curve_oid() {
                    return Err(Error::Malformed);
                }
                // No `publicKey [1]` (RFC 10073 §4.2), nothing else either.
                seq.finish().map_err(|_| Error::Malformed)?;
                Ok(TradSk::Ecdsa(
                    BoxedEcdsaPrivateKey::from_bytes(curve, d).map_err(|_| Error::InvalidKey)?,
                ))
            }
        }
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            TradSk::Ed25519(k) => Zeroizing::new(k.to_bytes().to_vec()),
            TradSk::Ed448(k) => Zeroizing::new(k.to_bytes().to_vec()),
            TradSk::Ecdsa(k) => {
                let d = k.to_bytes();
                let oct = Zeroizing::new(encode_octet_string(&d));
                let version = encode_integer(&[1]);
                let params = encode_context(0, &oid_tlv(k.curve().named_curve_oid()));
                let mut body =
                    Zeroizing::new(Vec::with_capacity(version.len() + oct.len() + params.len()));
                body.extend_from_slice(&version);
                body.extend_from_slice(&oct);
                body.extend_from_slice(&params);
                Zeroizing::new(encode_sequence(&body))
            }
        }
    }

    fn public_key(&self) -> TradPk {
        match self {
            TradSk::Ecdsa(k) => TradPk::Ecdsa(k.public_key()),
            TradSk::Ed25519(k) => TradPk::Ed25519(k.public_key()),
            TradSk::Ed448(k) => TradPk::Ed448(Box::new(k.public_key())),
        }
    }

    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            TradSk::Ecdsa(k) => ecdsa_sign(k, m),
            TradSk::Ed25519(k) => Ok(k.sign(m).to_bytes().to_vec()),
            TradSk::Ed448(k) => Ok(k.sign(m).to_bytes().to_vec()),
        }
    }
}

impl TradPk {
    /// Parses `tradPK` strictly: the uncompressed SEC1 point for ECDSA
    /// (RFC 10073 §4.1 — a compressed point does not re-encode to itself),
    /// the raw RFC 8032 key for EdDSA.
    fn from_bytes(trad: Trad, bytes: &[u8]) -> Result<Self, Error> {
        match trad {
            Trad::Ecdsa(curve) => {
                if bytes.first() != Some(&0x04) {
                    return Err(Error::Malformed);
                }
                Ok(TradPk::Ecdsa(
                    BoxedEcdsaPublicKey::from_sec1(curve, bytes).map_err(|_| Error::InvalidKey)?,
                ))
            }
            Trad::Ed25519 => Ok(TradPk::Ed25519(Ed25519PublicKey::from_bytes(
                bytes.try_into().map_err(|_| Error::Malformed)?,
            ))),
            Trad::Ed448 => Ok(TradPk::Ed448(Box::new(Ed448PublicKey::from_bytes(
                bytes.try_into().map_err(|_| Error::Malformed)?,
            )))),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        match self {
            TradPk::Ecdsa(k) => k.to_sec1(),
            TradPk::Ed25519(k) => k.to_bytes().to_vec(),
            TradPk::Ed448(k) => k.to_bytes().to_vec(),
        }
    }

    fn verify(&self, m: &[u8], sig: &[u8]) -> bool {
        match self {
            TradPk::Ecdsa(k) => ecdsa_verify(k, m, sig),
            TradPk::Ed25519(k) => match <[u8; 64]>::try_from(sig) {
                Ok(s) => k.verify(m, &Ed25519Signature::from_bytes(s)).is_ok(),
                Err(_) => false,
            },
            TradPk::Ed448(k) => match <[u8; 114]>::try_from(sig) {
                Ok(s) => k.verify(m, &Ed448Signature::from_bytes(s)).is_ok(),
                Err(_) => false,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A composite ML-DSA public (verification) key.
///
/// Equality compares the algorithm and the encoding.
#[derive(Clone)]
pub struct CompositePublicKey {
    alg: CompositeAlgorithm,
    mldsa: MlDsaPk,
    trad: TradPk,
}

impl PartialEq for CompositePublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for CompositePublicKey {}

impl core::fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompositePublicKey")
            .field("alg", &self.alg)
            .field("key", &crate::der::base64_encode(&self.to_bytes()))
            .finish()
    }
}

impl CompositePublicKey {
    /// The key's algorithm.
    pub fn algorithm(&self) -> CompositeAlgorithm {
        self.alg
    }

    /// Parses the raw composite public key `mldsaPK || tradPK`
    /// (RFC 10073 §4.1), the content of the SPKI `subjectPublicKey`.
    pub fn from_bytes(alg: CompositeAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let split = alg.level().pk_len();
        if bytes.len() <= split {
            return Err(Error::Malformed);
        }
        let (m, t) = bytes.split_at(split);
        Ok(CompositePublicKey {
            alg,
            mldsa: MlDsaPk::from_bytes(alg.level(), m)?,
            trad: TradPk::from_bytes(alg.trad(), t)?,
        })
    }

    /// The raw composite public key `mldsaPK || tradPK`.
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.mldsa.to_bytes(), &self.trad.to_bytes()].concat()
    }

    /// Verifies `sig` over `msg` with context string `ctx` (empty for
    /// X.509). Both components must verify.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let m = self.alg.message_representative(msg, ctx)?;
        let split = self.alg.level().sig_len();
        if sig.len() <= split {
            return Err(Error::Verification);
        }
        let (ms, ts) = sig.split_at(split);
        // Evaluate both before deciding: the outcome is public, but there is
        // no reason to tell a forger which half failed.
        let ok_m = self.mldsa.verify(ms, &m, self.alg.label());
        let ok_t = self.trad.verify(&m, ts);
        if ok_m & ok_t {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    /// Encodes the key as a PKIX `SubjectPublicKeyInfo` (RFC 10073 §5:
    /// the composite OID with parameters absent, the raw key in the BIT
    /// STRING).
    pub fn to_spki_der(&self) -> Vec<u8> {
        let algid = encode_sequence(&oid_tlv(self.alg.oid()));
        encode_sequence(&[algid, crate::der::encode_bit_string(&self.to_bytes())].concat())
    }

    /// Encodes the key as a PEM `PUBLIC KEY` document.
    pub fn to_spki_pem(&self) -> String {
        pem_encode("PUBLIC KEY", &self.to_spki_der())
    }

    /// Parses a PKIX `SubjectPublicKeyInfo` carrying a composite key.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut spki = r.read_sequence().map_err(|_| Error::Malformed)?;
        r.finish().map_err(|_| Error::Malformed)?;
        let mut algid = spki.read_sequence().map_err(|_| Error::Malformed)?;
        let arcs = parse_oid(algid.read_oid().map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        let alg = CompositeAlgorithm::from_oid(&arcs).ok_or(Error::UnsupportedAlgorithm)?;
        algid.finish().map_err(|_| Error::Malformed)?;
        let key = spki.read_bit_string().map_err(|_| Error::Malformed)?;
        spki.finish().map_err(|_| Error::Malformed)?;
        Self::from_bytes(alg, key)
    }

    /// Parses a PEM `PUBLIC KEY` document carrying a composite key.
    pub fn from_spki_pem(pem: &str) -> Result<Self, Error> {
        Self::from_spki_der(&pem_decode(pem, "PUBLIC KEY").map_err(|_| Error::Malformed)?)
    }
}

/// A composite ML-DSA private (signing) key.
///
/// Holds the 32-byte ML-DSA seed, the expanded ML-DSA key derived from it,
/// and the traditional key. Every secret is wiped when the key is dropped.
#[derive(Clone)]
pub struct CompositePrivateKey {
    alg: CompositeAlgorithm,
    seed: Zeroizing<[u8; SEED_SIZE]>,
    mldsa: MlDsaSk,
    mldsa_pk: MlDsaPk,
    trad: TradSk,
}

impl core::fmt::Debug for CompositePrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompositePrivateKey({}, <redacted>)", self.alg)
    }
}

impl CompositePrivateKey {
    /// Generates a fresh key pair. The RNG must be a cryptographically
    /// secure CSPRNG.
    pub fn generate<R: RngCore + CryptoRng>(alg: CompositeAlgorithm, rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
        rng.fill_bytes(&mut seed[..]);
        let (mldsa, mldsa_pk) = MlDsaSk::from_seed(alg.level(), &seed);
        let trad = TradSk::generate(alg.trad(), rng);
        CompositePrivateKey {
            alg,
            // Copied, not moved: the local is then dropped here, and wiped.
            seed: seed.clone(),
            mldsa,
            mldsa_pk,
            trad,
        }
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> CompositeAlgorithm {
        self.alg
    }

    /// Parses the raw composite private key `mldsaSeed || tradSK`
    /// (RFC 10073 §4.2), the content of the PKCS#8 `privateKey`.
    pub fn from_bytes(alg: CompositeAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() <= SEED_SIZE {
            return Err(Error::Malformed);
        }
        let (s, t) = bytes.split_at(SEED_SIZE);
        let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
        seed.copy_from_slice(s);
        let trad = TradSk::from_bytes(alg.trad(), t)?;
        let (mldsa, mldsa_pk) = MlDsaSk::from_seed(alg.level(), &seed);
        Ok(CompositePrivateKey {
            alg,
            // Copied, not moved: the local is then dropped here, and wiped.
            seed: seed.clone(),
            mldsa,
            mldsa_pk,
            trad,
        })
    }

    /// The raw composite private key `mldsaSeed || tradSK`, in a buffer
    /// that wipes itself on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let t = self.trad.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(SEED_SIZE + t.len()));
        out.extend_from_slice(&self.seed[..]);
        out.extend_from_slice(&t);
        out
    }

    /// The matching public key.
    pub fn public_key(&self) -> CompositePublicKey {
        CompositePublicKey {
            alg: self.alg,
            mldsa: self.mldsa_pk.clone(),
            trad: self.trad.public_key(),
        }
    }

    /// Signs `msg` with context string `ctx` (at most 255 bytes; empty for
    /// X.509), hedging the ML-DSA component with randomness from `rng`.
    /// The ECDSA component derives its nonce per RFC 6979; EdDSA is
    /// deterministic.
    pub fn sign<R: RngCore>(&self, rng: &mut R, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_inner(Some(rng), msg, ctx)
    }

    /// Signs `msg` deterministically: the ML-DSA component uses the FIPS
    /// 204 deterministic variant, so the whole signature is a function of
    /// the key and the message. This is what certificate issuance uses.
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_inner(None, msg, ctx)
    }

    /// `rng: None` selects deterministic ML-DSA signing.
    fn sign_inner(
        &self,
        rng: Option<&mut dyn RngCore>,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let m = self.alg.message_representative(msg, ctx)?;
        let ms = self.mldsa.sign(rng, &m, self.alg.label())?;
        let ts = self.trad.sign(&m)?;
        Ok([ms, ts].concat())
    }

    /// Encodes the key as a PKCS#8 `PrivateKeyInfo` (RFC 10073 §5.2:
    /// version 0, the composite OID with parameters absent, the raw private
    /// key in the `privateKey` OCTET STRING).
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let raw = self.to_bytes();
        let key = Zeroizing::new(encode_octet_string(&raw));
        let version = encode_integer(&[0]);
        let algid = encode_sequence(&oid_tlv(self.alg.oid()));
        let mut body = Zeroizing::new(Vec::with_capacity(version.len() + algid.len() + key.len()));
        body.extend_from_slice(&version);
        body.extend_from_slice(&algid);
        body.extend_from_slice(&key);
        Zeroizing::new(encode_sequence(&body))
    }

    /// Encodes the key as a PEM `PRIVATE KEY` document.
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(pem_encode("PRIVATE KEY", &self.to_pkcs8_der()))
    }

    /// Parses a PKCS#8 `PrivateKeyInfo` (version 0 or 1, no attributes,
    /// no public key) carrying a composite key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut seq = r.read_sequence().map_err(|_| Error::Malformed)?;
        r.finish().map_err(|_| Error::Malformed)?;
        match seq.read_integer_bytes().map_err(|_| Error::Malformed)? {
            [0x00] | [0x01] => {}
            _ => return Err(Error::Malformed),
        }
        let mut algid = seq.read_sequence().map_err(|_| Error::Malformed)?;
        let arcs = parse_oid(algid.read_oid().map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        let alg = CompositeAlgorithm::from_oid(&arcs).ok_or(Error::UnsupportedAlgorithm)?;
        algid.finish().map_err(|_| Error::Malformed)?;
        let key = seq.read_octet_string().map_err(|_| Error::Malformed)?;
        seq.finish().map_err(|_| Error::Malformed)?;
        Self::from_bytes(alg, key)
    }

    /// Parses a PEM `PRIVATE KEY` document carrying a composite key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        let der = Zeroizing::new(pem_decode(pem, "PRIVATE KEY").map_err(|_| Error::Malformed)?);
        Self::from_pkcs8_der(&der)
    }
}

// ---------------------------------------------------------------------------
// Unified `key` facade
// ---------------------------------------------------------------------------

#[cfg(feature = "key")]
mod key_impl {
    //! [`key`](crate::key) facade impls. Like plain ML-DSA, only the
    //! `context` and `deterministic` [`SignParams`] fields apply; any other
    //! is rejected.

    use super::{CompositePrivateKey, CompositePublicKey};
    use crate::key::{Algorithm, Error, PrivateKey, PublicKey, SignParams};
    use crate::rng::CryptoRngCore;
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    impl PrivateKey for CompositePrivateKey {
        fn algorithm(&self) -> Algorithm {
            Algorithm::CompositeMlDsa
        }
        fn public_key(&self) -> Result<Box<dyn PublicKey>, Error> {
            Ok(Box::new(CompositePrivateKey::public_key(self)))
        }
        fn sign(
            &self,
            msg: &[u8],
            params: &SignParams<'_>,
            rng: &mut dyn CryptoRngCore,
        ) -> Result<Vec<u8>, Error> {
            let mut p = params.reader();
            let context = p.context();
            let deterministic = p.deterministic();
            p.finish()?;
            if deterministic {
                self.sign_deterministic(msg, context)
            } else {
                let mut rng = rng;
                CompositePrivateKey::sign(self, &mut rng, msg, context)
            }
            .map_err(|_| Error::Signature)
        }
    }

    impl PublicKey for CompositePublicKey {
        fn algorithm(&self) -> Algorithm {
            Algorithm::CompositeMlDsa
        }
        fn as_any(&self) -> &dyn core::any::Any {
            self
        }
        fn verify(&self, msg: &[u8], sig: &[u8], params: &SignParams<'_>) -> Result<(), Error> {
            let mut p = params.reader();
            let context = p.context();
            p.finish()?;
            CompositePublicKey::verify(self, msg, context, sig).map_err(|_| Error::Signature)
        }
    }
}

#[cfg(feature = "x509")]
pub(crate) mod registry;

#[cfg(test)]
mod tests;
