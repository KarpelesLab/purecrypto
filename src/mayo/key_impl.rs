//! Unified [`key`](crate::key) facade impls for the MAYO keys.
//!
//! Each per-level key implements [`PrivateKey`]/[`PublicKey`] directly and
//! reports its own [`Algorithm`] (`Mayo1` … `Mayo5`). Signatures are the
//! specification's `Encode_vec(s) ‖ salt` bytes, exactly as the concrete
//! `sign` returns them.
//!
//! # `SignParams` usage
//!
//! MAYO fixes its own hashing and has no context string, so the only
//! [`SignParams`] field honoured is `deterministic`, which selects the
//! `R = 0` variant ([`Mayo1PrivateKey::sign_deterministic`]); otherwise the
//! randomiser `R` is drawn from `rng`. Every other field is rejected.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::key::{Algorithm, Error, PrivateKey, PublicKey, SignParams};
use crate::rng::CryptoRngCore;

use super::{
    Mayo1PrivateKey, Mayo1PublicKey, Mayo2PrivateKey, Mayo2PublicKey, Mayo3PrivateKey,
    Mayo3PublicKey, Mayo5PrivateKey, Mayo5PublicKey,
};

macro_rules! mayo_key_impl {
    ($sk:ty, $pk:ty, $alg:expr) => {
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
                let deterministic = p.deterministic();
                p.finish()?;
                let sig = if deterministic {
                    self.sign_deterministic(msg)
                } else {
                    let mut rng = rng;
                    self.sign(&mut rng, msg)
                };
                sig.map(|s| s.to_vec()).map_err(|_| Error::Signature)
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
                params.reader().finish()?;
                if self.verify(sig, msg) {
                    Ok(())
                } else {
                    Err(Error::Signature)
                }
            }
        }
    };
}

mayo_key_impl!(Mayo1PrivateKey, Mayo1PublicKey, Algorithm::Mayo1);
mayo_key_impl!(Mayo2PrivateKey, Mayo2PublicKey, Algorithm::Mayo2);
mayo_key_impl!(Mayo3PrivateKey, Mayo3PublicKey, Algorithm::Mayo3);
mayo_key_impl!(Mayo5PrivateKey, Mayo5PublicKey, Algorithm::Mayo5);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    macro_rules! round_trip {
        ($sk:ident, $alg:expr) => {{
            let mut r =
                HmacDrbg::<Sha256>::new(b"mayo key facade", stringify!($sk).as_bytes(), &[]);
            let msg = b"MAYO facade message";
            let (sk, native_pk) = $sk::generate(&mut r);
            let dyn_sk: &dyn PrivateKey = &sk;
            assert_eq!(dyn_sk.algorithm(), $alg);
            let pk = dyn_sk.public_key().unwrap();
            assert_eq!(pk.algorithm(), $alg);

            // Facade -> native, and the facade verifies it too.
            let sig = dyn_sk.sign(msg, &SignParams::new(), &mut r).unwrap();
            assert!(native_pk.verify(&sig, msg));
            pk.verify(msg, &sig, &SignParams::new()).unwrap();

            // Deterministic: same bytes as the native R = 0 signer.
            let det = SignParams::new().deterministic(true);
            let sig_det = dyn_sk.sign(msg, &det, &mut r).unwrap();
            assert_eq!(sig_det, sk.sign_deterministic(msg).unwrap().to_vec());

            // Native -> facade.
            let native = sk.sign(&mut r, msg).unwrap();
            pk.verify(msg, &native, &SignParams::new()).unwrap();

            // Tampering and rejected parameters.
            let mut bad = sig.clone();
            bad[3] ^= 1;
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
            assert_eq!(
                dyn_sk.sign(msg, &SignParams::new().context(b"ctx"), &mut r),
                Err(Error::UnsupportedParam { param: "context" })
            );
            assert_eq!(
                pk.verify(msg, &sig, &det),
                Err(Error::UnsupportedParam {
                    param: "deterministic"
                })
            );
        }};
    }

    #[test]
    fn mayo1_facade() {
        round_trip!(Mayo1PrivateKey, Algorithm::Mayo1);
    }

    #[test]
    fn mayo2_facade() {
        round_trip!(Mayo2PrivateKey, Algorithm::Mayo2);
    }

    #[test]
    fn mayo3_facade() {
        round_trip!(Mayo3PrivateKey, Algorithm::Mayo3);
    }

    #[test]
    fn mayo5_facade() {
        round_trip!(Mayo5PrivateKey, Algorithm::Mayo5);
    }
}
