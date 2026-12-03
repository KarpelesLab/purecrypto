//! Unified [`key`](crate::key) facade impls for the GOST R 34.10-2012 keys.
//!
//! [`Gost256PrivateKey`]/[`Gost256PublicKey`] report [`Algorithm::Gost256`]
//! and the 512-bit keys [`Algorithm::Gost512`], whatever their parameter set.
//!
//! # Signatures
//!
//! `sign` hashes the message with Streebog-256 / Streebog-512 (the hash the
//! standard pairs with each curve size) and signs it with a fresh random
//! nonce from `rng`. The signature bytes are the RFC 4491 §2.2.2 / RFC 9215
//! §2 wire format of [`Gost256Signature::to_bytes`]: `s ‖ r`, each
//! big-endian and 32 (or 64) bytes. `verify` takes the same encoding and
//! rejects any other length.
//!
//! The only [`SignParams`] field honoured is `prehashed`: when set, `msg` is
//! the 32- (or 64-) byte Streebog hash code itself, signed or verified via
//! `sign_digest` / `verify_digest` (any other length is
//! [`Error::InvalidParams`]). GOST fixes its hash per curve size, so setting
//! `hash` (or `context`, `padding`, `deterministic`, `sig_encoding`) is
//! rejected with [`Error::UnsupportedParam`].
//!
//! # Key agreement
//!
//! The facade's `agree` has no slot for VKO's user keying material, so it
//! computes the UKM-free shared secret GOST TLS 1.3 uses: the RFC 9367
//! §6.1.1 ECDHE value — the x-coordinate of `[h·d]Q`, little-endian, 32 (or
//! 64) bytes ([`Gost256PrivateKey::ecdhe`]). It is *not* a VKO KEK; callers
//! that need `VKO_GOSTR3410_2012_256/512` with a UKM use the concrete
//! `vko_256` / `vko_512` methods. The peer must be the same size
//! ([`Error::AlgorithmMismatch`] otherwise) and on the same parameter set
//! ([`Error::KeyAgreement`] otherwise).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::key::{Algorithm, Error, PrivateKey, PublicKey, Secret, SignParams, downcast_peer};
use crate::rng::CryptoRngCore;

use super::{
    Gost256PrivateKey, Gost256PublicKey, Gost256Signature, Gost512PrivateKey, Gost512PublicKey,
    Gost512Signature,
};

macro_rules! gost_key_impl {
    ($sk:ty, $pk:ty, $sig:ty, $alg:expr, $n:literal, $n2:literal) => {
        impl PrivateKey for $sk {
            fn algorithm(&self) -> Algorithm {
                $alg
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
                let prehashed = p.prehashed();
                p.finish()?;
                let mut rng = rng;
                let sig = if prehashed {
                    let digest: &[u8; $n] = msg.try_into().map_err(|_| Error::InvalidParams)?;
                    self.sign_digest(digest, &mut rng)
                } else {
                    self.sign(msg, &mut rng)
                };
                sig.map(|s| s.to_bytes().to_vec())
                    .map_err(|_| Error::Signature)
            }
            fn agree(&self, peer: &dyn PublicKey) -> Result<Secret, Error> {
                let peer = downcast_peer::<$pk>(peer, $alg)?;
                let shared = self.ecdhe(peer).map_err(|_| Error::KeyAgreement)?;
                Ok(Secret::from_bytes(shared.to_vec()))
            }
        }

        impl PublicKey for $pk {
            fn algorithm(&self) -> Algorithm {
                $alg
            }
            fn as_any(&self) -> &dyn core::any::Any {
                self
            }
            fn verify(&self, msg: &[u8], sig: &[u8], params: &SignParams<'_>) -> Result<(), Error> {
                let mut p = params.reader();
                let prehashed = p.prehashed();
                p.finish()?;
                let sig: &[u8; $n2] = sig.try_into().map_err(|_| Error::Signature)?;
                let sig = <$sig>::from_bytes(sig);
                let res = if prehashed {
                    let digest: &[u8; $n] = msg.try_into().map_err(|_| Error::InvalidParams)?;
                    self.verify_digest(digest, &sig)
                } else {
                    self.verify(msg, &sig)
                };
                res.map_err(|_| Error::Signature)
            }
        }
    };
}

gost_key_impl!(
    Gost256PrivateKey,
    Gost256PublicKey,
    Gost256Signature,
    Algorithm::Gost256,
    32,
    64
);
gost_key_impl!(
    Gost512PrivateKey,
    Gost512PublicKey,
    Gost512Signature,
    Algorithm::Gost512,
    64,
    128
);

#[cfg(test)]
mod tests {
    use super::super::{ParamSet256, ParamSet512};
    use super::*;
    use crate::hash::{Sha256, streebog256, streebog512};
    use crate::rng::HmacDrbg;

    fn rng() -> HmacDrbg<Sha256> {
        HmacDrbg::new(b"gost key facade", b"nonce", &[])
    }

    #[test]
    fn gost256_sign_verify_all_sets() {
        let mut r = rng();
        let msg = b"GOST facade message";
        for &set in ParamSet256::ALL {
            let sk = Gost256PrivateKey::generate(set, &mut r);
            let dyn_sk: &dyn PrivateKey = &sk;
            assert_eq!(dyn_sk.algorithm(), Algorithm::Gost256);
            let pk = dyn_sk.public_key().unwrap();
            assert_eq!(pk.algorithm(), Algorithm::Gost256);

            // Facade -> native.
            let sig = dyn_sk.sign(msg, &SignParams::new(), &mut r).unwrap();
            assert_eq!(sig.len(), 64);
            let native_sig = Gost256Signature::from_bytes(sig.as_slice().try_into().unwrap());
            sk.public_key().verify(msg, &native_sig).unwrap();
            pk.verify(msg, &sig, &SignParams::new()).unwrap();

            // Native -> facade.
            let native = sk.sign(msg, &mut r).unwrap();
            pk.verify(msg, &native.to_bytes(), &SignParams::new())
                .unwrap();

            // Tampering.
            let mut bad = sig.clone();
            bad[5] ^= 1;
            assert_eq!(
                pk.verify(msg, &bad, &SignParams::new()),
                Err(Error::Signature)
            );
            assert_eq!(
                pk.verify(b"other", &sig, &SignParams::new()),
                Err(Error::Signature)
            );
            assert_eq!(
                pk.verify(msg, &sig[1..], &SignParams::new()),
                Err(Error::Signature)
            );
        }
    }

    #[test]
    fn gost512_sign_verify_all_sets() {
        let mut r = rng();
        let msg = b"GOST-512 facade message";
        for &set in ParamSet512::ALL {
            let sk = Gost512PrivateKey::generate(set, &mut r);
            let dyn_sk: &dyn PrivateKey = &sk;
            assert_eq!(dyn_sk.algorithm(), Algorithm::Gost512);
            let pk = dyn_sk.public_key().unwrap();
            let sig = dyn_sk.sign(msg, &SignParams::new(), &mut r).unwrap();
            assert_eq!(sig.len(), 128);
            let native_sig = Gost512Signature::from_bytes(sig.as_slice().try_into().unwrap());
            sk.public_key().verify(msg, &native_sig).unwrap();
            let native = sk.sign(msg, &mut r).unwrap();
            pk.verify(msg, &native.to_bytes(), &SignParams::new())
                .unwrap();
            let mut bad = sig.clone();
            bad[100] ^= 0x80;
            assert_eq!(
                pk.verify(msg, &bad, &SignParams::new()),
                Err(Error::Signature)
            );
        }
    }

    #[test]
    fn prehashed_and_rejected_params() {
        let mut r = rng();
        let msg = b"prehash me";
        let sk = Gost256PrivateKey::generate(ParamSet256::B, &mut r);
        let pk = sk.public_key();
        let pre = SignParams::new().prehashed(true);
        let digest = streebog256(msg);
        let sig = PrivateKey::sign(&sk, &digest, &pre, &mut r).unwrap();
        // A prehashed signature is a plain signature over the message.
        PublicKey::verify(&pk, msg, &sig, &SignParams::new()).unwrap();
        PublicKey::verify(&pk, &digest, &sig, &pre).unwrap();
        assert_eq!(
            PrivateKey::sign(&sk, msg, &pre, &mut r),
            Err(Error::InvalidParams)
        );
        assert_eq!(
            PrivateKey::sign(
                &sk,
                msg,
                &SignParams::new().hash(crate::key::Hash::Sha256),
                &mut r
            ),
            Err(Error::UnsupportedParam { param: "hash" })
        );
        assert_eq!(
            PublicKey::verify(&pk, msg, &sig, &SignParams::new().context(b"x")),
            Err(Error::UnsupportedParam { param: "context" })
        );

        let sk = Gost512PrivateKey::generate(ParamSet512::A, &mut r);
        let digest = streebog512(msg);
        let sig = PrivateKey::sign(&sk, &digest, &pre, &mut r).unwrap();
        PublicKey::verify(&sk.public_key(), msg, &sig, &SignParams::new()).unwrap();
    }

    #[test]
    fn agree_is_rfc9367_ecdhe() {
        let mut r = rng();
        let a = Gost256PrivateKey::generate(ParamSet256::A, &mut r);
        let b = Gost256PrivateKey::generate(ParamSet256::A, &mut r);
        let ab = PrivateKey::agree(&a, &b.public_key()).unwrap();
        let ba = PrivateKey::agree(&b, &a.public_key()).unwrap();
        assert_eq!(ab.as_bytes(), ba.as_bytes());
        assert_eq!(ab.as_bytes(), &a.ecdhe(&b.public_key()).unwrap()[..]);
        assert_eq!(ab.len(), 32);

        // Different parameter set: same Algorithm, but refused.
        let c = Gost256PrivateKey::generate(ParamSet256::B, &mut r);
        assert_eq!(
            PrivateKey::agree(&a, &c.public_key()).unwrap_err(),
            Error::KeyAgreement
        );
        // Different size: algorithm mismatch.
        let d = Gost512PrivateKey::generate(ParamSet512::A, &mut r);
        assert_eq!(
            PrivateKey::agree(&a, &d.public_key()).unwrap_err(),
            Error::AlgorithmMismatch {
                expected: Algorithm::Gost256,
                found: Algorithm::Gost512
            }
        );

        let e = Gost512PrivateKey::generate(ParamSet512::A, &mut r);
        let de = PrivateKey::agree(&d, &e.public_key()).unwrap();
        let ed = PrivateKey::agree(&e, &d.public_key()).unwrap();
        assert_eq!(de.as_bytes(), ed.as_bytes());
        assert_eq!(de.len(), 64);
    }
}
