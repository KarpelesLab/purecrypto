//! Generic PKCS#8 private-key loading — the private-key mirror of
//! [`AnyPublicKey`](super::AnyPublicKey).
//!
//! PKCS#8 `PrivateKeyInfo` (RFC 5958) is self-describing: the
//! `privateKeyAlgorithm` OID names the key type. [`AnyPrivateKey::from_pkcs8_der`]
//! reads that OID and dispatches to the concrete key type's own parser, so a
//! caller can load "whatever key is in this file" without knowing its type up
//! front. Encrypted keys (PBES2 `EncryptedPrivateKeyInfo`) are decrypted
//! transparently when a password is supplied via [`Pkcs8ReadOptions`].

use super::{Error, oid};
use crate::der::{Reader, parse_oid, pem_decode, tag};
use crate::ec::{
    BoxedEcdsaPrivateKey, Ed448PrivateKey, Ed25519PrivateKey, X448PrivateKey, X25519PrivateKey,
};
#[cfg(feature = "mldsa")]
use crate::mldsa::{MlDsa44PrivateKey, MlDsa65PrivateKey, MlDsa87PrivateKey};
use crate::rsa::BoxedRsaPrivateKey;
#[cfg(feature = "slhdsa")]
use crate::slhdsa;
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;

/// A private key of any algorithm this crate supports — the value returned by
/// [`AnyPrivateKey::from_pkcs8_der`]. Mirrors [`AnyPublicKey`](super::AnyPublicKey).
///
/// `#[non_exhaustive]`: new key algorithms are added over time. A `Debug` is
/// provided but deliberately redacts the secret key material.
#[derive(Clone)]
#[non_exhaustive]
// ML-DSA keys are fixed-size inline arrays (that is what makes ML-DSA usable
// without an allocator), so the PQ variants dwarf the classical ones. Boxing
// them would trade this for a heap indirection on every key; the enum is only
// ever built by the `alloc`-gated X.509 parsers and moved rarely.
#[allow(clippy::large_enum_variant)]
pub enum AnyPrivateKey {
    /// An RSA private key (runtime-sized).
    Rsa(BoxedRsaPrivateKey),
    /// An ECDSA private key on one of the supported curves.
    Ecdsa(BoxedEcdsaPrivateKey),
    /// An ECDSA / ECDH private key on a binary-field curve (SEC 2 `sect*`,
    /// X9.62 `c2pnb*` / `c2tnb*`, WTLS). Requires the `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    EcBinary(crate::ec::binary::BinaryPrivateKey),
    /// An Ed25519 private key.
    Ed25519(Ed25519PrivateKey),
    /// An Ed448 private key.
    Ed448(Ed448PrivateKey),
    /// An X25519 key-agreement private key.
    X25519(X25519PrivateKey),
    /// An X448 key-agreement private key.
    X448(X448PrivateKey),
    /// An ML-DSA-44 (FIPS 204) private key.
    #[cfg(feature = "mldsa")]
    MlDsa44(MlDsa44PrivateKey),
    /// An ML-DSA-65 (FIPS 204) private key.
    #[cfg(feature = "mldsa")]
    MlDsa65(MlDsa65PrivateKey),
    /// An ML-DSA-87 (FIPS 204) private key.
    #[cfg(feature = "mldsa")]
    MlDsa87(MlDsa87PrivateKey),
    /// An SLH-DSA (FIPS 205) private key. The parameter set is carried inside
    /// the [`slhdsa::PrivateKey`].
    #[cfg(feature = "slhdsa")]
    SlhDsa(slhdsa::PrivateKey),
    /// A composite ML-DSA (RFC 10073) private key. Requires the
    /// `mldsa-composite` feature.
    #[cfg(feature = "mldsa-composite")]
    CompositeMlDsa(crate::mldsa::composite::CompositePrivateKey),
}

impl core::fmt::Debug for AnyPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print key material.
        let kind = match self {
            AnyPrivateKey::Rsa(_) => "Rsa",
            AnyPrivateKey::Ecdsa(_) => "Ecdsa",
            #[cfg(feature = "legacy-ec")]
            AnyPrivateKey::EcBinary(_) => "EcBinary",
            AnyPrivateKey::Ed25519(_) => "Ed25519",
            AnyPrivateKey::Ed448(_) => "Ed448",
            AnyPrivateKey::X25519(_) => "X25519",
            AnyPrivateKey::X448(_) => "X448",
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa44(_) => "MlDsa44",
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa65(_) => "MlDsa65",
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa87(_) => "MlDsa87",
            #[cfg(feature = "slhdsa")]
            AnyPrivateKey::SlhDsa(_) => "SlhDsa",
            #[cfg(feature = "mldsa-composite")]
            AnyPrivateKey::CompositeMlDsa(_) => "CompositeMlDsa",
        };
        write!(f, "AnyPrivateKey::{kind}(<redacted>)")
    }
}

/// Options controlling how a PKCS#8 private key is read — currently the
/// password used to decrypt a PBES2 `EncryptedPrivateKeyInfo`. Build with
/// [`Pkcs8ReadOptions::new`] and the chained setters.
#[derive(Clone, Default)]
pub struct Pkcs8ReadOptions<'a> {
    password: Option<&'a [u8]>,
}

impl<'a> Pkcs8ReadOptions<'a> {
    /// Default options: no password (plaintext keys only).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the password used to decrypt an encrypted PKCS#8 key. Ignored for a
    /// plaintext key.
    pub fn password(mut self, password: &'a [u8]) -> Self {
        self.password = Some(password);
        self
    }
}

impl AnyPrivateKey {
    /// Borrows this key as a [`CertSigner`] for issuing certificates, CRLs, and
    /// OCSP responses (e.g. via [`Certificate::self_signed_with_sans`] or
    /// [`Certificate::self_signed_general`]).
    ///
    /// The signature variants (RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA) map directly;
    /// the key-agreement variants (X25519, X448) cannot produce signatures and
    /// return [`Error::UnsupportedAlgorithm`].
    ///
    /// [`CertSigner`]: crate::x509::CertSigner
    /// [`Certificate::self_signed_with_sans`]: crate::x509::Certificate::self_signed_with_sans
    /// [`Certificate::self_signed_general`]: crate::x509::Certificate::self_signed_general
    pub fn cert_signer(&self) -> Result<super::CertSigner<'_>, Error> {
        use super::CertSigner;
        Ok(match self {
            AnyPrivateKey::Rsa(k) => CertSigner::Rsa(k),
            AnyPrivateKey::Ecdsa(k) => CertSigner::Ecdsa(k),
            #[cfg(feature = "legacy-ec")]
            AnyPrivateKey::EcBinary(k) => CertSigner::EcBinary(k),
            AnyPrivateKey::Ed25519(k) => CertSigner::Ed25519(k),
            AnyPrivateKey::Ed448(k) => CertSigner::Ed448(k),
            AnyPrivateKey::X25519(_) | AnyPrivateKey::X448(_) => {
                return Err(Error::UnsupportedAlgorithm);
            }
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa44(k) => CertSigner::MlDsa44(k),
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa65(k) => CertSigner::MlDsa65(k),
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa87(k) => CertSigner::MlDsa87(k),
            #[cfg(feature = "slhdsa")]
            AnyPrivateKey::SlhDsa(k) => CertSigner::SlhDsa(k),
            #[cfg(feature = "mldsa-composite")]
            AnyPrivateKey::CompositeMlDsa(k) => CertSigner::CompositeMlDsa(k),
        })
    }

    /// Parses a PKCS#8 private key from DER, returning the algorithm-specific
    /// variant. Handles both plaintext `PrivateKeyInfo` and PBES2
    /// `EncryptedPrivateKeyInfo` — the latter requires
    /// `opts.`[`password`](Pkcs8ReadOptions::password) (else
    /// [`Error::PasswordRequired`]); a plaintext key ignores any supplied
    /// password.
    ///
    /// Decryption needs the `kdf` feature; without it, an encrypted input
    /// yields [`Error::UnsupportedAlgorithm`]. A wrong password (or otherwise
    /// undecryptable blob) yields [`Error::Malformed`]. An algorithm this crate
    /// does not support yields [`Error::UnsupportedAlgorithm`].
    pub fn from_pkcs8_der(der: &[u8], opts: Pkcs8ReadOptions) -> Result<Self, Error> {
        // The decrypted PrivateKeyInfo is secret: keep it in a wiped buffer
        // for the per-type parser and let nothing of it outlive this call.
        let decrypted: Zeroizing<Vec<u8>>;
        let plain: &[u8] = if is_encrypted_pkcs8(der)? {
            let password = opts.password.ok_or(Error::PasswordRequired)?;
            decrypted = decrypt_pkcs8(der, password)?;
            &decrypted
        } else {
            der
        };

        // Read the privateKeyAlgorithm OID, then hand the whole (plaintext)
        // PKCS#8 to the matching per-type parser.
        let mut reader = Reader::new(plain);
        let mut seq = reader.read_sequence()?;
        // RFC 5958 §2: `version INTEGER { v1(0), v2(1) }` — v1 is the
        // PKCS#8 form, v2 the OneAsymmetricKey form that may add a
        // `publicKey [1]`. Anything else is not a PrivateKeyInfo this crate
        // knows how to read; reject it here rather than let the per-type
        // parsers each decide.
        match seq.read_integer_bytes()? {
            [0x00] | [0x01] => {}
            _ => return Err(Error::Malformed),
        }
        let mut algid = seq.read_sequence()?;
        let arcs = parse_oid(algid.read_oid()?)?;
        let alg = arcs.as_slice();

        if alg == oid::RSA_ENCRYPTION {
            Ok(AnyPrivateKey::Rsa(
                BoxedRsaPrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
            ))
        } else if alg == oid::EC_PUBLIC_KEY {
            // A binary-field named curve goes to its own key type.
            #[cfg(feature = "legacy-ec")]
            if algid.peek_tag() == Some(crate::der::tag::OID)
                && let Ok(curve) = parse_oid(algid.read_oid()?)
                && crate::ec::binary::BinaryCurveId::from_named_curve_oid(&curve).is_some()
            {
                return Ok(AnyPrivateKey::EcBinary(
                    crate::ec::binary::BinaryPrivateKey::from_pkcs8_der(plain)
                        .map_err(|_| Error::Malformed)?,
                ));
            }
            Ok(AnyPrivateKey::Ecdsa(
                BoxedEcdsaPrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
            ))
        } else if alg == oid::ID_ED25519 {
            Ok(AnyPrivateKey::Ed25519(
                Ed25519PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
            ))
        } else if alg == oid::ID_ED448 {
            Ok(AnyPrivateKey::Ed448(
                Ed448PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
            ))
        } else if alg == oid::ID_X25519 {
            Ok(AnyPrivateKey::X25519(
                X25519PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
            ))
        } else if alg == oid::ID_X448 {
            Ok(AnyPrivateKey::X448(
                X448PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
            ))
        } else {
            #[cfg(feature = "mldsa")]
            {
                if alg == oid::ID_ML_DSA_44 {
                    return Ok(AnyPrivateKey::MlDsa44(
                        MlDsa44PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
                    ));
                } else if alg == oid::ID_ML_DSA_65 {
                    return Ok(AnyPrivateKey::MlDsa65(
                        MlDsa65PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
                    ));
                } else if alg == oid::ID_ML_DSA_87 {
                    return Ok(AnyPrivateKey::MlDsa87(
                        MlDsa87PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
                    ));
                }
            }
            #[cfg(feature = "mldsa-composite")]
            {
                if crate::mldsa::composite::CompositeAlgorithm::from_oid(alg).is_some() {
                    return Ok(AnyPrivateKey::CompositeMlDsa(
                        crate::mldsa::composite::CompositePrivateKey::from_pkcs8_der(plain)
                            .map_err(|_| Error::Malformed)?,
                    ));
                }
            }
            #[cfg(feature = "slhdsa")]
            {
                if slhdsa::ParamSet::from_oid(alg).is_some() {
                    return Ok(AnyPrivateKey::SlhDsa(
                        slhdsa::PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::Malformed)?,
                    ));
                }
            }
            Err(Error::UnsupportedAlgorithm)
        }
    }

    /// Parses a PKCS#8 private key from PEM, accepting both the
    /// `-----BEGIN PRIVATE KEY-----` and `-----BEGIN ENCRYPTED PRIVATE KEY-----`
    /// labels. See [`Self::from_pkcs8_der`].
    pub fn from_pkcs8_pem(pem: &str, opts: Pkcs8ReadOptions) -> Result<Self, Error> {
        // A plaintext PEM decodes straight to the secret PrivateKeyInfo, so
        // the DER buffer is wiped on drop either way.
        let der = Zeroizing::new(if pem.contains("ENCRYPTED PRIVATE KEY") {
            pem_decode(pem, "ENCRYPTED PRIVATE KEY")?
        } else {
            pem_decode(pem, "PRIVATE KEY")?
        });
        Self::from_pkcs8_der(&der, opts)
    }
}

#[cfg(feature = "key")]
impl AnyPrivateKey {
    /// Converts this key into a boxed unified [`key::PrivateKey`] trait object,
    /// so a parsed-by-OID key can be operated on polymorphically (sign /
    /// decrypt / agree) without matching on the variant.
    ///
    /// [`key::PrivateKey`]: crate::key::PrivateKey
    pub fn into_dyn(self) -> alloc::boxed::Box<dyn crate::key::PrivateKey> {
        use alloc::boxed::Box;
        match self {
            AnyPrivateKey::Rsa(k) => Box::new(k),
            AnyPrivateKey::Ecdsa(k) => Box::new(k),
            #[cfg(feature = "legacy-ec")]
            AnyPrivateKey::EcBinary(k) => Box::new(k),
            AnyPrivateKey::Ed25519(k) => Box::new(k),
            AnyPrivateKey::Ed448(k) => Box::new(k),
            AnyPrivateKey::X25519(k) => Box::new(k),
            AnyPrivateKey::X448(k) => Box::new(k),
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa44(k) => Box::new(k),
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa65(k) => Box::new(k),
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa87(k) => Box::new(k),
            #[cfg(feature = "slhdsa")]
            AnyPrivateKey::SlhDsa(k) => Box::new(k),
            #[cfg(feature = "mldsa-composite")]
            AnyPrivateKey::CompositeMlDsa(k) => Box::new(k),
        }
    }

    /// Borrows the matched variant as a [`key::PrivateKey`](crate::key::PrivateKey).
    fn inner(&self) -> &dyn crate::key::PrivateKey {
        match self {
            AnyPrivateKey::Rsa(k) => k,
            AnyPrivateKey::Ecdsa(k) => k,
            #[cfg(feature = "legacy-ec")]
            AnyPrivateKey::EcBinary(k) => k,
            AnyPrivateKey::Ed25519(k) => k,
            AnyPrivateKey::Ed448(k) => k,
            AnyPrivateKey::X25519(k) => k,
            AnyPrivateKey::X448(k) => k,
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa44(k) => k,
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa65(k) => k,
            #[cfg(feature = "mldsa")]
            AnyPrivateKey::MlDsa87(k) => k,
            #[cfg(feature = "slhdsa")]
            AnyPrivateKey::SlhDsa(k) => k,
            #[cfg(feature = "mldsa-composite")]
            AnyPrivateKey::CompositeMlDsa(k) => k,
        }
    }
}

/// `AnyPrivateKey` is itself a [`key::PrivateKey`](crate::key::PrivateKey): each
/// operation delegates to the matched variant. So a parsed-by-OID key is usable
/// both ways — `match` on it for the concrete algorithm-specific API, or call
/// the facade operations on it directly without erasing the type.
#[cfg(feature = "key")]
impl crate::key::PrivateKey for AnyPrivateKey {
    fn algorithm(&self) -> crate::key::Algorithm {
        self.inner().algorithm()
    }
    fn public_key(
        &self,
    ) -> Result<alloc::boxed::Box<dyn crate::key::PublicKey>, crate::key::Error> {
        self.inner().public_key()
    }
    fn sign(
        &self,
        msg: &[u8],
        params: &crate::key::SignParams<'_>,
        rng: &mut dyn crate::rng::CryptoRngCore,
    ) -> Result<alloc::vec::Vec<u8>, crate::key::Error> {
        self.inner().sign(msg, params, rng)
    }
    fn decrypt(
        &self,
        ct: &[u8],
        params: &crate::key::DecryptParams<'_>,
    ) -> Result<crate::key::Secret, crate::key::Error> {
        self.inner().decrypt(ct, params)
    }
    fn agree(
        &self,
        peer: &dyn crate::key::PublicKey,
    ) -> Result<crate::key::Secret, crate::key::Error> {
        self.inner().agree(peer)
    }
}

/// Distinguishes a plaintext `PrivateKeyInfo` (first inner element is the
/// version `INTEGER`) from an `EncryptedPrivateKeyInfo` (first inner element is
/// the PBES2 `AlgorithmIdentifier` `SEQUENCE`).
fn is_encrypted_pkcs8(der: &[u8]) -> Result<bool, Error> {
    let mut reader = Reader::new(der);
    let seq = reader.read_sequence()?;
    match seq.peek_tag() {
        Some(tag::INTEGER) => Ok(false),
        Some(tag::SEQUENCE) => Ok(true),
        _ => Err(Error::Malformed),
    }
}

/// Decrypts a PBES2 `EncryptedPrivateKeyInfo` to its inner PKCS#8 DER. Requires
/// the `kdf` feature; otherwise encrypted keys are unsupported.
#[cfg(feature = "kdf")]
fn decrypt_pkcs8(der: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    crate::kdf::pbes2::decrypt(der, password)
        .map(Zeroizing::new)
        .map_err(|_| Error::Malformed)
}

#[cfg(not(feature = "kdf"))]
fn decrypt_pkcs8(_der: &[u8], _password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    Err(Error::UnsupportedAlgorithm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::CurveId;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn rng(seed: &[u8]) -> HmacDrbg<Sha256> {
        HmacDrbg::<Sha256>::new(seed, b"nonce", &[])
    }

    #[test]
    fn dispatch_ecdsa() {
        let mut r = rng(b"any-ec");
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut r);
        let der = sk.to_pkcs8_der();
        match AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new()).unwrap() {
            AnyPrivateKey::Ecdsa(k) => {
                assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1())
            }
            other => panic!("wrong variant: {other:?}"),
        }
        // PEM path too.
        let pem = sk.to_pkcs8_pem();
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, Pkcs8ReadOptions::new()).unwrap(),
            AnyPrivateKey::Ecdsa(_)
        ));
    }

    #[test]
    fn dispatch_ed25519() {
        let mut r = rng(b"any-ed");
        let sk = Ed25519PrivateKey::generate(&mut r);
        let der = sk.to_pkcs8_der();
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new()).unwrap(),
            AnyPrivateKey::Ed25519(_)
        ));
    }

    #[test]
    fn dispatch_rsa() {
        let key = crate::test_util::rsa_test_key_a();
        let sk = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let der = sk.to_pkcs8_der();
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new()).unwrap(),
            AnyPrivateKey::Rsa(_)
        ));
    }

    #[cfg(feature = "kdf")]
    #[test]
    fn encrypted_roundtrip_and_password_errors() {
        let mut r = rng(b"any-enc");
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut r);
        let params = crate::kdf::pbes2::Pbes2Params {
            kdf: crate::kdf::pbes2::KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: crate::kdf::pbes2::CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let pem = sk.to_pkcs8_pem_encrypted(b"swordfish", &params, &mut r);

        // Correct password decrypts and dispatches.
        let opts = Pkcs8ReadOptions::new().password(b"swordfish");
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, opts).unwrap(),
            AnyPrivateKey::Ecdsa(_)
        ));
        // Missing password is reported distinctly.
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, Pkcs8ReadOptions::new()),
            Err(Error::PasswordRequired)
        ));
        // Wrong password fails to decrypt.
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, Pkcs8ReadOptions::new().password(b"wrong")),
            Err(Error::Malformed)
        ));
    }

    /// OpenSSL 3.x interop (same fixtures as the EC PKCS#8 issue #24): load the
    /// plaintext and PBES2 (PBKDF2-SHA256/AES-256-CBC) P-256 keys through the
    /// generic entry point.
    #[cfg(feature = "kdf")]
    #[test]
    fn openssl_interop() {
        const PLAIN: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPWfLPOd/TFwWJTCr\n\
E5f4wo4KaaIPIAZWZMFAqEMjTfKhRANCAAQ2q5yE2IGZsOoMACF7A+349UNU4/bo\n\
HCwXnzad7AT3M3i/cpHzz4hQ5SamPVsiQHh79RPMIhptanrHl+IqHnZW\n\
-----END PRIVATE KEY-----\n";
        const ENC: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
MIH1MGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBCY+UTuXFns/MwLo3Ki\n\
xoqQAgMBhqAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEED21Z94FK0DiNUk7\n\
kyKSLr4EgZBQ3Gv8EdxHAbYJW4EQErkkR2BQcDXl94uMRcxb9grTUueECvaCoOJ\n\
FN7ev05ViuIhHs4Nf8urHf8E9mS7xW18RnHM0LqbtkLBpFgOCM7v0JXWsyacSGg\n\
E2aHEj9+RUM5NRAvRB/ggKn1BUHMrJ1RRFpTJHBmL+XV9GJ8KiIeIyiCcogoils\n\
x2dqVh/sT12MnE=\n\
-----END ENCRYPTED PRIVATE KEY-----\n";
        let a = AnyPrivateKey::from_pkcs8_pem(PLAIN, Pkcs8ReadOptions::new()).unwrap();
        let b = AnyPrivateKey::from_pkcs8_pem(ENC, Pkcs8ReadOptions::new().password(b"swordfish"))
            .unwrap();
        for k in [a, b] {
            match k {
                AnyPrivateKey::Ecdsa(ec) => assert_eq!(ec.curve(), CurveId::P256),
                other => panic!("expected ECDSA, got {other:?}"),
            }
        }
    }

    #[cfg(feature = "mldsa")]
    #[test]
    fn dispatch_mldsa() {
        let mut r = rng(b"any-mldsa");
        let (sk, _pk) = MlDsa65PrivateKey::generate(&mut r);
        let der = sk.to_pkcs8_der();
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new()).unwrap(),
            AnyPrivateKey::MlDsa65(_)
        ));
    }

    #[cfg(feature = "slhdsa")]
    #[test]
    fn dispatch_slhdsa() {
        let mut r = rng(b"any-slhdsa");
        let (sk, _pk) = slhdsa::PrivateKey::generate(slhdsa::ParamSet::Sha2_128f, &mut r);
        let der = sk.to_pkcs8_der();
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new()).unwrap(),
            AnyPrivateKey::SlhDsa(_)
        ));
    }

    #[test]
    fn unsupported_algorithm_is_reported() {
        // PKCS#8 with a bogus privateKeyAlgorithm OID (1.2.3): version INTEGER 0,
        // algid SEQUENCE { OID 1.2.3 }, empty privateKey OCTET STRING.
        let der: &[u8] = &[
            0x30, 0x0b, // SEQUENCE (11 content bytes)
            0x02, 0x01, 0x00, // version 0
            0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, // SEQUENCE { OID 1.2.3 }
            0x04, 0x00, // privateKey OCTET STRING (empty)
        ];
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(der, Pkcs8ReadOptions::new()),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    /// RFC 5958 §2: only v1 (0) and v2 (1) exist. Any other version is
    /// Malformed before the algorithm is even looked at; the two defined
    /// values get past the version gate (and then trip on the bogus OID).
    #[test]
    fn pkcs8_version_must_be_v1_or_v2() {
        let with_version = |v: u8| -> alloc::vec::Vec<u8> {
            alloc::vec![
                0x30, 0x0b, // SEQUENCE (11 content bytes)
                0x02, 0x01, v, // version
                0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, // SEQUENCE { OID 1.2.3 }
                0x04, 0x00, // privateKey OCTET STRING (empty)
            ]
        };
        for v in [0u8, 1] {
            assert!(matches!(
                AnyPrivateKey::from_pkcs8_der(&with_version(v), Pkcs8ReadOptions::new()),
                Err(Error::UnsupportedAlgorithm)
            ));
        }
        for v in [2u8, 3, 0x7f] {
            assert!(matches!(
                AnyPrivateKey::from_pkcs8_der(&with_version(v), Pkcs8ReadOptions::new()),
                Err(Error::Malformed)
            ));
        }
    }
}
