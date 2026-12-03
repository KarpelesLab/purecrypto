//! Unified [`key`](crate::key) facade impls for the FAEST keys.
//!
//! The run-time-parameterised [`PrivateKey`](super::PrivateKey) /
//! [`PublicKey`](super::PublicKey) implement the [`key`](crate::key) facade
//! directly; all 12 parameter sets map to the single [`Algorithm::Faest`]
//! discriminant (query the concrete key's `parameter_set()` for the set).
//! Signatures are the specification's byte layout, exactly as the concrete
//! `sign` returns them.
//!
//! # `SignParams` usage
//!
//! FAEST fixes its own hashing and has no context string, so the only
//! [`SignParams`] field honoured is `deterministic`, which selects
//! [`sign_deterministic`](super::PrivateKey::sign_deterministic) (no `rho`);
//! otherwise `λ/8` bytes of hedging randomness are drawn from `rng`. Every
//! other field is rejected with
//! [`Error::UnsupportedParam`](crate::key::Error::UnsupportedParam).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::key::{
    Algorithm, Error, PrivateKey as KeyPrivateKey, PublicKey as KeyPublicKey, SignParams,
};
use crate::rng::CryptoRngCore;

use super::{PrivateKey, PublicKey};

impl KeyPrivateKey for PrivateKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Faest
    }
    fn public_key(&self) -> Result<Box<dyn KeyPublicKey>, Error> {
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
        Ok(if deterministic {
            self.sign_deterministic(msg)
        } else {
            let mut rng = rng;
            self.sign(&mut rng, msg)
        })
    }
}

impl KeyPublicKey for PublicKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Faest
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

#[cfg(test)]
mod tests {
    use super::super::ParamSet;
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn check(set: ParamSet) {
        let mut r = HmacDrbg::<Sha256>::new(b"faest key facade", set.name().as_bytes(), &[]);
        let msg = b"FAEST facade message";
        let (sk, native_pk) = PrivateKey::generate(set, &mut r);
        let dyn_sk: &dyn KeyPrivateKey = &sk;
        assert_eq!(dyn_sk.algorithm(), Algorithm::Faest);
        let pk = dyn_sk.public_key().unwrap();
        assert_eq!(pk.algorithm(), Algorithm::Faest);

        // Facade -> native and facade.
        let sig = dyn_sk.sign(msg, &SignParams::new(), &mut r).unwrap();
        assert_eq!(sig.len(), set.signature_size());
        assert!(native_pk.verify(msg, &sig));
        pk.verify(msg, &sig, &SignParams::new()).unwrap();

        // Deterministic: the native deterministic signature, byte for byte.
        let det = SignParams::new().deterministic(true);
        assert_eq!(
            dyn_sk.sign(msg, &det, &mut r).unwrap(),
            sk.sign_deterministic(msg)
        );

        // Native -> facade.
        let native = sk.sign(&mut r, msg);
        pk.verify(msg, &native, &SignParams::new()).unwrap();

        // Tampering and rejected parameters.
        let mut bad = sig.clone();
        bad[sig.len() / 2] ^= 1;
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
            dyn_sk.sign(msg, &SignParams::new().context(b"c"), &mut r),
            Err(Error::UnsupportedParam { param: "context" })
        );
    }

    /// Every parameter set.
    #[test]
    fn facade_all_sets() {
        for set in ParamSet::ALL {
            check(set);
        }
    }
}
