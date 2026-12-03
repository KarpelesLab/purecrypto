//! Unified [`key`](crate::key) facade impls for the SNOVA keys.
//!
//! The run-time-parameterised [`PrivateKey`](super::PrivateKey) /
//! [`PublicKey`](super::PublicKey) implement the [`key`](crate::key) facade
//! directly; all 18 parameter sets map to the single [`Algorithm::Snova`]
//! discriminant (query the concrete key's `parameter_set()` for the set).
//! Signatures are the reference encoding `pack(s) ‖ salt`, exactly as the
//! concrete `sign` returns them.
//!
//! # `SignParams` usage
//!
//! SNOVA fixes its own hashing and has neither a context string nor a
//! deterministic variant (the salt is always drawn from `rng`), so it
//! honours *no* [`SignParams`] field: setting any of them is rejected with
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
        Algorithm::Snova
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
        params.reader().finish()?;
        let mut rng = rng;
        let mut sig = alloc::vec![0u8; self.signature_len()];
        self.sign_into(&mut rng, msg, &mut sig)
            .map_err(|_| Error::Signature)?;
        Ok(sig)
    }
}

impl KeyPublicKey for PublicKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Snova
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

#[cfg(test)]
mod tests {
    use super::super::ParamSet;
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn check(set: ParamSet) {
        let mut r = HmacDrbg::<Sha256>::new(b"snova key facade", set.name().as_bytes(), &[]);
        let msg = b"SNOVA facade message";
        let (sk, native_pk) = PrivateKey::generate(set, &mut r);
        let dyn_sk: &dyn KeyPrivateKey = &sk;
        assert_eq!(dyn_sk.algorithm(), Algorithm::Snova);
        let pk = dyn_sk.public_key().unwrap();
        assert_eq!(pk.algorithm(), Algorithm::Snova);
        assert_eq!(pk.as_any().downcast_ref::<PublicKey>(), Some(&native_pk));

        // Facade -> native and facade.
        let sig = dyn_sk.sign(msg, &SignParams::new(), &mut r).unwrap();
        assert_eq!(sig.len(), set.signature_size());
        assert!(native_pk.verify(&sig, msg));
        pk.verify(msg, &sig, &SignParams::new()).unwrap();

        // Native -> facade.
        let native = sk.sign(&mut r, msg).unwrap();
        pk.verify(msg, native.as_bytes(), &SignParams::new())
            .unwrap();

        // Tampering and rejected parameters.
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last / 2] ^= 1;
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
        assert_eq!(
            pk.verify(msg, &sig, &SignParams::new().context(b"ctx")),
            Err(Error::UnsupportedParam { param: "context" })
        );
    }

    #[test]
    fn facade_some_sets() {
        for set in [ParamSet::IK, ParamSet::IIISAes, ParamSet::VB] {
            check(set);
        }
    }
}
