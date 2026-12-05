//! Composite ML-DSA (RFC 10073) entries in the signature registry.
//!
//! One zero-sized entry per supported composite. Each is keyed by the
//! composite OID (the same OID names the key and the signature) and has no
//! TLS `SignatureScheme` code point, so the entries serve X.509 chains,
//! CSRs, CRLs and OCSP responses. X.509 signs with the empty context
//! string (RFC 10073 §5).

use super::{CompositeAlgorithm, CompositePublicKey, Error as CompositeError};
use crate::der::{Reader, parse_oid};
use crate::signature_registry::SignatureAlgorithm;
use crate::x509::{AnyPublicKey, Error};

/// `true` if `spki`'s AlgorithmIdentifier is `alg`'s OID. Cheap: reads
/// the OID only, without decoding (and validating) the key.
fn spki_names(spki: &[u8], alg: CompositeAlgorithm) -> bool {
    let read = || -> Result<bool, crate::der::Error> {
        let mut outer = Reader::new(spki).read_sequence()?;
        let mut algid = outer.read_sequence()?;
        Ok(parse_oid(algid.read_oid()?)?.as_slice() == alg.oid())
    };
    read().unwrap_or(false)
}

fn verify_composite(
    alg: CompositeAlgorithm,
    key: &CompositePublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if key.algorithm() != alg {
        return Err(Error::UnsupportedAlgorithm);
    }
    key.verify(message, b"", signature).map_err(|e| match e {
        CompositeError::Verification => Error::Verification,
        _ => Error::Malformed,
    })
}

macro_rules! composite_entry {
    ($name:ident, $id:literal, $alg:expr) => {
        #[doc = concat!("`", $id, "` (RFC 10073).")]
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> &'static str {
                $id
            }
            fn x509_oids(&self) -> &'static [&'static [u64]] {
                const OIDS: &[&[u64]] = &[$alg.oid()];
                OIDS
            }
            fn tls_schemes(&self) -> &'static [u16] {
                &[]
            }
            fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
                let key = CompositePublicKey::from_spki_der(spki).map_err(|e| match e {
                    CompositeError::UnsupportedAlgorithm => Error::UnsupportedAlgorithm,
                    _ => Error::Malformed,
                })?;
                verify_composite($alg, &key, message, signature)
            }
            fn verify_key(
                &self,
                key: &AnyPublicKey,
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), Error> {
                match key {
                    AnyPublicKey::CompositeMlDsa(k) => {
                        verify_composite($alg, k, message, signature)
                    }
                    _ => Err(Error::UnsupportedAlgorithm),
                }
            }
            /// The ECDSA component's group-order size, so
            /// [`SignaturePolicy::min_ec_bits`](crate::signature_registry::SignaturePolicy::min_ec_bits)
            /// floors a composite key's curve as it does a plain ECDSA one.
            fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
                use crate::ec::CurveId;
                let bits = match $alg.ecdsa_curve()? {
                    CurveId::P256 | CurveId::BrainpoolP256r1 => 256,
                    CurveId::P384 | CurveId::BrainpoolP384r1 => 384,
                    CurveId::P521 => 521,
                    _ => return None,
                };
                spki_names(spki, $alg).then_some(bits)
            }
        }
    };
}

composite_entry!(
    MlDsa44Ed25519Sha512,
    "mldsa44-ed25519-sha512",
    CompositeAlgorithm::MlDsa44Ed25519Sha512
);
composite_entry!(
    MlDsa44EcdsaP256Sha256,
    "mldsa44-ecdsa-p256-sha256",
    CompositeAlgorithm::MlDsa44EcdsaP256Sha256
);
composite_entry!(
    MlDsa65EcdsaP256Sha512,
    "mldsa65-ecdsa-p256-sha512",
    CompositeAlgorithm::MlDsa65EcdsaP256Sha512
);
composite_entry!(
    MlDsa65EcdsaP384Sha512,
    "mldsa65-ecdsa-p384-sha512",
    CompositeAlgorithm::MlDsa65EcdsaP384Sha512
);
composite_entry!(
    MlDsa65EcdsaBrainpoolP256r1Sha512,
    "mldsa65-ecdsa-brainpoolP256r1-sha512",
    CompositeAlgorithm::MlDsa65EcdsaBrainpoolP256r1Sha512
);
composite_entry!(
    MlDsa65Ed25519Sha512,
    "mldsa65-ed25519-sha512",
    CompositeAlgorithm::MlDsa65Ed25519Sha512
);
composite_entry!(
    MlDsa87EcdsaP384Sha512,
    "mldsa87-ecdsa-p384-sha512",
    CompositeAlgorithm::MlDsa87EcdsaP384Sha512
);
composite_entry!(
    MlDsa87EcdsaBrainpoolP384r1Sha512,
    "mldsa87-ecdsa-brainpoolP384r1-sha512",
    CompositeAlgorithm::MlDsa87EcdsaBrainpoolP384r1Sha512
);
composite_entry!(
    MlDsa87Ed448Shake256,
    "mldsa87-ed448-shake256",
    CompositeAlgorithm::MlDsa87Ed448Shake256
);
composite_entry!(
    MlDsa87EcdsaP521Sha512,
    "mldsa87-ecdsa-p521-sha512",
    CompositeAlgorithm::MlDsa87EcdsaP521Sha512
);
