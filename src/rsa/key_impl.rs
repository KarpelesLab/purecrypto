//! Unified [`key`](crate::key) facade impls for the RSA keys.
//!
//! Each key implements [`PrivateKey`]/[`PublicKey`] directly for the operations
//! it supports; unsupported operations fall through to the facade defaults
//! ([`Error::Unsupported`](crate::key::Error)). Per-call parameters are read
//! through the consume-tracking
//! [`SignParamsReader`](crate::key::SignParamsReader) /
//! [`CryptParamsReader`](crate::key::CryptParamsReader) so that any parameter
//! the algorithm does not honour is rejected loudly.
//!
//! Both the runtime-sized [`BoxedRsaPrivateKey`]/[`BoxedRsaPublicKey`] and the
//! const-generic [`RsaPrivateKey`]/[`RsaPublicKey`] are covered; they share the
//! same dispatch logic since they expose the same PKCS#1 / PSS / OAEP method
//! surface.
//!
//! RSA honours `hash` + `padding` (a [`RsaSigPadding`]) for signing and
//! verification, and `padding` (a [`RsaEncPadding`]) + `label` for encryption
//! and decryption; `label` only belongs to OAEP, so setting one together with
//! PKCS#1 v1.5 is rejected. It does not read `prehashed`, `context`, `deterministic`, or
//! `sig_encoding`, so the reader's `finish()` rejects them if the caller set
//! them. [`SaltLen::Max`] has no signing API here and maps to
//! [`Error::InvalidParams`].
//!
//! # PKCS#1 v1.5 decryption is implicitly rejecting
//!
//! [`RsaEncPadding::Pkcs1v15`] decryption through this facade routes to
//! `decrypt_pkcs1v15_implicit`, **not** to the plain `decrypt_pkcs1v15`: bad
//! padding yields a key-bound pseudo-random plaintext of pseudo-random length
//! rather than [`Error::Decryption`]. A `Box<dyn PrivateKey>` is handed to
//! protocol code that has no way to know the padding outcome is secret, so the
//! error-vs-success distinction would be a ready-made Bleichenbacher / ROBOT
//! oracle (the ciphertext is attacker-chosen by definition). Callers that
//! genuinely want the failure reported — and that have audited their own
//! behaviour for the oracle — can call
//! [`BoxedRsaPrivateKey::decrypt_pkcs1v15`] directly.
//!
//! OAEP honours the `mgf1` hash only when it equals the label hash (the
//! profile PKCS#1 v2.2 and every real deployment use); any other combination
//! is rejected with [`Error::UnsupportedParam`] rather than silently
//! decrypting with the wrong mask generator. (The RSA keys themselves can do
//! it — `encrypt_oaep_mgf` / `decrypt_oaep_mgf` — but the facade keeps the
//! single-profile policy.)

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::key::{
    Algorithm, CryptParams, DecryptParams, EncryptParams, Error, Hash, PrivateKey, PublicKey,
    RsaEncPadding, RsaSigPadding, SaltLen, Secret, SignParams,
};
use crate::rng::CryptoRngCore;

use super::boxed::{BoxedRsaPrivateKey, BoxedRsaPublicKey};
use super::keys::{RsaPrivateKey, RsaPublicKey};

// The runtime-hash -> concrete-digest bridge, and the facade's accepted-digest
// policy, live once in `key::params`.
use crate::key::dispatch_key_hash as dispatch_hash;

/// The facade drives OAEP with one digest for both the label hash and MGF1
/// (the `encrypt_oaep` / `decrypt_oaep` methods; the `_mgf` twins exist but
/// are deliberately not dispatched here). A caller asking for a different
/// MGF1 digest must be told so rather than silently getting an incompatible
/// ciphertext / a decryption failure.
fn check_oaep_mgf1(hash: Hash, mgf1: Hash) -> Result<(), Error> {
    if hash == mgf1 {
        Ok(())
    } else {
        Err(Error::UnsupportedParam { param: "mgf1" })
    }
}

/// Reads the parameters of an encryption or decryption call. `label` is only
/// read for OAEP: PKCS#1 v1.5 has nothing to bind it to, and leaving it unread
/// makes `finish` refuse it instead of dropping it silently.
fn read_crypt_params<'a>(params: &CryptParams<'a>) -> Result<(RsaEncPadding, &'a [u8]), Error> {
    let mut p = params.reader();
    let padding = p.padding();
    let label: &[u8] = match padding {
        RsaEncPadding::Oaep { .. } => p.label(),
        RsaEncPadding::Pkcs1v15 => &[],
    };
    p.finish()?;
    Ok((padding, label))
}

// ----------------------------------------------------------------------------
// BoxedRsaPrivateKey
// ----------------------------------------------------------------------------

impl PrivateKey for BoxedRsaPrivateKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Rsa
    }
    fn public_key(&self) -> Result<Box<dyn PublicKey>, Error> {
        Ok(Box::new(self.public_key()))
    }
    fn sign(
        &self,
        msg: &[u8],
        params: &SignParams<'_>,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Vec<u8>, Error> {
        let mut p = params.reader();
        let hash = p.hash();
        let padding = p.padding();
        p.finish()?;
        let mut rng = rng;
        match padding {
            RsaSigPadding::Pss { salt_len } => dispatch_hash!(hash, |D| {
                match salt_len {
                    SaltLen::DigestLength => self.sign_pss::<D, _>(msg, &mut rng),
                    SaltLen::Fixed(n) => self.sign_pss_with_salt_len::<D, _>(msg, n, &mut rng),
                    SaltLen::Max => return Err(Error::InvalidParams),
                }
            })
            .map_err(|_| Error::Signature),
            RsaSigPadding::Pkcs1v15 => dispatch_hash!(hash, |D| { self.sign_pkcs1v15::<D>(msg) })
                .map_err(|_| Error::Signature),
        }
    }
    fn decrypt(&self, ct: &[u8], params: &DecryptParams<'_>) -> Result<Secret, Error> {
        let (padding, label) = read_crypt_params(params)?;
        let pt = match padding {
            RsaEncPadding::Oaep { hash, mgf1 } => {
                check_oaep_mgf1(hash, mgf1)?;
                dispatch_hash!(hash, |D| { self.decrypt_oaep::<D>(ct, label) })
            }
            // Implicit rejection, never the error-reporting variant: see the
            // module docs.
            RsaEncPadding::Pkcs1v15 => self.decrypt_pkcs1v15_implicit(ct),
        }
        .map_err(|_| Error::Decryption)?;
        Ok(Secret::from_bytes(pt))
    }
}

// ----------------------------------------------------------------------------
// BoxedRsaPublicKey
// ----------------------------------------------------------------------------

impl PublicKey for BoxedRsaPublicKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Rsa
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn verify(&self, msg: &[u8], sig: &[u8], params: &SignParams<'_>) -> Result<(), Error> {
        let mut p = params.reader();
        let hash = p.hash();
        let padding = p.padding();
        p.finish()?;
        match padding {
            RsaSigPadding::Pss { salt_len } => dispatch_hash!(hash, |D| {
                match salt_len {
                    SaltLen::DigestLength => self.verify_pss::<D>(msg, sig),
                    SaltLen::Fixed(n) => self.verify_pss_with_salt_len::<D>(msg, sig, n),
                    SaltLen::Max => return Err(Error::InvalidParams),
                }
            })
            .map_err(|_| Error::Signature),
            RsaSigPadding::Pkcs1v15 => {
                dispatch_hash!(hash, |D| { self.verify_pkcs1v15::<D>(msg, sig) })
                    .map_err(|_| Error::Signature)
            }
        }
    }
    fn encrypt(
        &self,
        pt: &[u8],
        params: &EncryptParams<'_>,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Vec<u8>, Error> {
        let (padding, label) = read_crypt_params(params)?;
        let mut rng = rng;
        match padding {
            RsaEncPadding::Oaep { hash, mgf1 } => {
                check_oaep_mgf1(hash, mgf1)?;
                dispatch_hash!(hash, |D| { self.encrypt_oaep::<D, _>(pt, label, &mut rng) })
            }
            RsaEncPadding::Pkcs1v15 => self.encrypt_pkcs1v15(pt, &mut rng),
        }
        .map_err(|_| Error::Encryption)
    }
}

// ----------------------------------------------------------------------------
// RsaPrivateKey<LIMBS>
// ----------------------------------------------------------------------------

impl<const LIMBS: usize> PrivateKey for RsaPrivateKey<LIMBS> {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Rsa
    }
    fn public_key(&self) -> Result<Box<dyn PublicKey>, Error> {
        Ok(Box::new(self.public_key()))
    }
    fn sign(
        &self,
        msg: &[u8],
        params: &SignParams<'_>,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Vec<u8>, Error> {
        let mut p = params.reader();
        let hash = p.hash();
        let padding = p.padding();
        p.finish()?;
        let mut rng = rng;
        match padding {
            RsaSigPadding::Pss { salt_len } => dispatch_hash!(hash, |D| {
                match salt_len {
                    SaltLen::DigestLength => self.sign_pss::<D, _>(msg, &mut rng),
                    SaltLen::Fixed(n) => self.sign_pss_with_salt_len::<D, _>(msg, n, &mut rng),
                    SaltLen::Max => return Err(Error::InvalidParams),
                }
            })
            .map_err(|_| Error::Signature),
            RsaSigPadding::Pkcs1v15 => dispatch_hash!(hash, |D| { self.sign_pkcs1v15::<D>(msg) })
                .map_err(|_| Error::Signature),
        }
    }
    fn decrypt(&self, ct: &[u8], params: &DecryptParams<'_>) -> Result<Secret, Error> {
        let (padding, label) = read_crypt_params(params)?;
        let pt = match padding {
            RsaEncPadding::Oaep { hash, mgf1 } => {
                check_oaep_mgf1(hash, mgf1)?;
                dispatch_hash!(hash, |D| { self.decrypt_oaep::<D>(ct, label) })
            }
            // Implicit rejection, never the error-reporting variant: see the
            // module docs.
            RsaEncPadding::Pkcs1v15 => self.decrypt_pkcs1v15_implicit(ct),
        }
        .map_err(|_| Error::Decryption)?;
        Ok(Secret::from_bytes(pt))
    }
}

// ----------------------------------------------------------------------------
// RsaPublicKey<LIMBS>
// ----------------------------------------------------------------------------

impl<const LIMBS: usize> PublicKey for RsaPublicKey<LIMBS> {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Rsa
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn verify(&self, msg: &[u8], sig: &[u8], params: &SignParams<'_>) -> Result<(), Error> {
        let mut p = params.reader();
        let hash = p.hash();
        let padding = p.padding();
        p.finish()?;
        match padding {
            RsaSigPadding::Pss { salt_len } => dispatch_hash!(hash, |D| {
                match salt_len {
                    SaltLen::DigestLength => self.verify_pss::<D>(msg, sig),
                    SaltLen::Fixed(n) => self.verify_pss_with_salt_len::<D>(msg, sig, n),
                    SaltLen::Max => return Err(Error::InvalidParams),
                }
            })
            .map_err(|_| Error::Signature),
            RsaSigPadding::Pkcs1v15 => {
                dispatch_hash!(hash, |D| { self.verify_pkcs1v15::<D>(msg, sig) })
                    .map_err(|_| Error::Signature)
            }
        }
    }
    fn encrypt(
        &self,
        pt: &[u8],
        params: &EncryptParams<'_>,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Vec<u8>, Error> {
        let (padding, label) = read_crypt_params(params)?;
        let mut rng = rng;
        match padding {
            RsaEncPadding::Oaep { hash, mgf1 } => {
                check_oaep_mgf1(hash, mgf1)?;
                dispatch_hash!(hash, |D| { self.encrypt_oaep::<D, _>(pt, label, &mut rng) })
            }
            RsaEncPadding::Pkcs1v15 => self.encrypt_pkcs1v15(pt, &mut rng),
        }
        .map_err(|_| Error::Encryption)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    /// Encrypts and decrypts through the facade with and without a label.
    fn check_label(sk: &dyn PrivateKey, pk: &dyn PublicKey) {
        let mut rng = HmacDrbg::<Sha256>::new(b"rsa key_impl label", b"nonce", b"");
        // PKCS#1 v1.5 has no label: one that is set is refused, not dropped.
        let plain = CryptParams::new().padding(RsaEncPadding::Pkcs1v15);
        let refused = Error::UnsupportedParam { param: "label" };
        let ct = pk.encrypt(b"msg", &plain, &mut rng).unwrap();
        assert_eq!(sk.decrypt(&ct, &plain).unwrap().as_bytes(), b"msg");
        for label in [&b"context"[..], b""] {
            let labelled = plain.label(label);
            assert_eq!(
                pk.encrypt(b"msg", &labelled, &mut rng).unwrap_err(),
                refused
            );
            assert!(matches!(sk.decrypt(&ct, &labelled), Err(e) if e == refused));
        }
        // OAEP binds it.
        let oaep = CryptParams::new().label(b"context");
        let ct = pk.encrypt(b"msg", &oaep, &mut rng).unwrap();
        assert_eq!(sk.decrypt(&ct, &oaep).unwrap().as_bytes(), b"msg");
        let other = CryptParams::new().label(b"other");
        assert!(matches!(sk.decrypt(&ct, &other), Err(Error::Decryption)));
    }

    #[test]
    fn label_is_refused_with_pkcs1v15() {
        let sk = crate::test_util::rsa_test_key_a();
        check_label(&sk, &sk.public_key());
        let sk =
            BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../../testdata/rsa2048_test_a.pem"))
                .unwrap();
        check_label(&sk, &sk.public_key());
    }
}
