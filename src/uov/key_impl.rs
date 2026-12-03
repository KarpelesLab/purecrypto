//! Unified [`key`](crate::key) facade impls for the UOV keys.
//!
//! The run-time-parameterised [`PrivateKey`](super::PrivateKey) /
//! [`PublicKey`](super::PublicKey) implement the [`key`](crate::key) facade
//! directly; all 12 instances map to the single [`Algorithm::Uov`]
//! discriminant (query the concrete key's `parameter_set()` for the
//! instance). Signatures are the reference layout `w ‖ salt`, exactly as the
//! concrete `sign` returns them.
//!
//! # `SignParams` usage
//!
//! UOV fixes its own hashing and has no context string; the salt is always
//! drawn from `rng`. It honours *no* [`SignParams`] field: setting any of them
//! is rejected with [`Error::UnsupportedParam`](crate::key::Error::UnsupportedParam).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::key::{
    Algorithm, Error, PrivateKey as KeyPrivateKey, PublicKey as KeyPublicKey, SignParams,
};
use crate::rng::CryptoRngCore;

use super::{PrivateKey, PublicKey};

impl KeyPrivateKey for PrivateKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Uov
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
        self.sign(&mut rng, msg).map_err(|_| Error::Signature)
    }
}

impl KeyPublicKey for PublicKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Uov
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
        let mut r = HmacDrbg::<Sha256>::new(b"uov key facade", set.name().as_bytes(), &[]);
        let msg = b"UOV facade message";
        let (sk, native_pk) = PrivateKey::generate(set, &mut r);
        let dyn_sk: &dyn KeyPrivateKey = &sk;
        assert_eq!(dyn_sk.algorithm(), Algorithm::Uov);
        let pk = dyn_sk.public_key().unwrap();
        assert_eq!(pk.algorithm(), Algorithm::Uov);
        let concrete = pk.as_any().downcast_ref::<PublicKey>().unwrap();
        assert_eq!(concrete, &native_pk);

        // Facade -> native and facade.
        let sig = dyn_sk.sign(msg, &SignParams::new(), &mut r).unwrap();
        assert_eq!(sig.len(), set.signature_size());
        assert!(native_pk.verify(&sig, msg));
        pk.verify(msg, &sig, &SignParams::new()).unwrap();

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
            dyn_sk.sign(msg, &SignParams::new().deterministic(true), &mut r),
            Err(Error::UnsupportedParam {
                param: "deterministic"
            })
        );
    }

    /// One instance per key variant and field.
    #[test]
    fn facade_round_trip() {
        for set in [ParamSet::IsClassic, ParamSet::IpPkc, ParamSet::IpPkcSkc] {
            check(set);
        }
    }
}
