//! Unified [`key`](crate::key) facade impls for the SQIsign keys.
//!
//! Each per-level key implements [`PrivateKey`]/[`PublicKey`] directly and
//! reports its own [`Algorithm`] (`SqisignL1`, `SqisignL3`, `SqisignL5`).
//! Signatures are the reference implementation's detached encoding, exactly
//! as the concrete `sign` returns them.
//!
//! # `SignParams` usage
//!
//! SQIsign fixes its own hashing, has no context string and deliberately no
//! deterministic variant (a reused commitment leaks the key), so it honours
//! *no* [`SignParams`] field: setting any of them is rejected with
//! [`Error::UnsupportedParam`](crate::key::Error::UnsupportedParam). Each
//! signature draws 48 bytes from `rng`.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::key::{Algorithm, Error, PrivateKey, PublicKey, SignParams};
use crate::rng::CryptoRngCore;

use super::{
    SqisignL1PrivateKey, SqisignL1PublicKey, SqisignL3PrivateKey, SqisignL3PublicKey,
    SqisignL5PrivateKey, SqisignL5PublicKey,
};

macro_rules! sqisign_key_impl {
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
                params.reader().finish()?;
                let mut rng = rng;
                self.sign(&mut rng, msg)
                    .map(|s| s.to_vec())
                    .map_err(|_| Error::Signature)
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
                if self.verify(msg, sig) {
                    Ok(())
                } else {
                    Err(Error::Signature)
                }
            }
        }
    };
}

sqisign_key_impl!(
    SqisignL1PrivateKey,
    SqisignL1PublicKey,
    Algorithm::SqisignL1
);
sqisign_key_impl!(
    SqisignL3PrivateKey,
    SqisignL3PublicKey,
    Algorithm::SqisignL3
);
sqisign_key_impl!(
    SqisignL5PrivateKey,
    SqisignL5PublicKey,
    Algorithm::SqisignL5
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    /// The first official KAT private key of a level (skips key generation).
    fn kat_sk(kat: &str) -> Vec<u8> {
        let line = kat
            .lines()
            .find(|l| !l.starts_with('#') && !l.is_empty())
            .unwrap();
        let hex = line.split(' ').next().unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    macro_rules! round_trip {
        ($kat:literal, $sk:ident, $alg:expr) => {{
            let mut r = HmacDrbg::<Sha256>::new(b"sqisign key facade", $kat.as_bytes(), &[]);
            let msg = b"SQIsign facade message";
            let sk = $sk::from_bytes(&kat_sk(include_str!($kat))).unwrap();
            let native_pk = sk.public_key();
            let dyn_sk: &dyn PrivateKey = &sk;
            assert_eq!(dyn_sk.algorithm(), $alg);
            let pk = dyn_sk.public_key().unwrap();
            assert_eq!(pk.algorithm(), $alg);

            // Facade -> native and facade (the facade path is the native
            // signer, so this also stands for native -> facade).
            let sig = dyn_sk.sign(msg, &SignParams::new(), &mut r).unwrap();
            assert!(native_pk.verify(msg, &sig));
            pk.verify(msg, &sig, &SignParams::new()).unwrap();

            // Tampering and rejected parameters.
            let mut bad = sig.clone();
            bad[sig.len() - 3] ^= 1;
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
                dyn_sk.sign(msg, &SignParams::new().deterministic(true), &mut r),
                Err(Error::UnsupportedParam {
                    param: "deterministic"
                })
            );
        }};
    }

    #[test]
    fn facade_l1() {
        round_trip!(
            "../../testdata/sqisign/lvl1.kat",
            SqisignL1PrivateKey,
            Algorithm::SqisignL1
        );
    }

    #[test]
    fn facade_l3() {
        round_trip!(
            "../../testdata/sqisign/lvl3.kat",
            SqisignL3PrivateKey,
            Algorithm::SqisignL3
        );
    }

    #[test]
    fn facade_l5() {
        round_trip!(
            "../../testdata/sqisign/lvl5.kat",
            SqisignL5PrivateKey,
            Algorithm::SqisignL5
        );
    }
}
