//! Unified [`key`](crate::key) trait impls for the BIKE keys: the
//! encapsulation keys implement [`Encapsulator`], the decapsulation keys
//! [`Decapsulator`], for the v5.2 sets and the [`v51`](super::v51) ones
//! alike. Like ML-KEM's, they are not facade
//! [`PrivateKey`](crate::key::PrivateKey) / [`PublicKey`](crate::key::PublicKey)
//! keys.

use alloc::vec::Vec;

use crate::key::{Decapsulator, Encapsulator, Error, Secret};
use crate::rng::CryptoRngCore;
use crate::zeroize::Zeroize;

use super::{
    BikeL1Ciphertext, BikeL1DecapsKey, BikeL1EncapsKey, BikeL3Ciphertext, BikeL3DecapsKey,
    BikeL3EncapsKey, BikeL5Ciphertext, BikeL5DecapsKey, BikeL5EncapsKey, v51,
};

/// Emits the unified-key impls for one BIKE parameter set.
macro_rules! bike_key_impls {
    ($dk:ty, $ek:ty, $ct:ty) => {
        impl Decapsulator for $dk {
            fn decapsulate(&self, ct: &[u8]) -> Result<Secret, Error> {
                // A wrong length or non-canonical padding is a malformed
                // ciphertext (public information), reported as a failure.
                let bytes: [u8; <$ct>::BYTES] = ct.try_into().map_err(|_| Error::Decapsulation)?;
                let ct = <$ct>::from_bytes(bytes).map_err(|_| Error::Decapsulation)?;
                let mut ss = self.decapsulate(&ct);
                let secret = Secret::from_bytes(ss.to_vec());
                ss.zeroize();
                Ok(secret)
            }
        }

        impl Encapsulator for $ek {
            fn encapsulate(&self, rng: &mut dyn CryptoRngCore) -> Result<(Vec<u8>, Secret), Error> {
                let mut rng = rng;
                let (ct, mut ss) = self.encapsulate(&mut rng);
                let secret = Secret::from_bytes(ss.to_vec());
                ss.zeroize();
                Ok((ct.to_bytes().to_vec(), secret))
            }
        }
    };
}

bike_key_impls!(BikeL1DecapsKey, BikeL1EncapsKey, BikeL1Ciphertext);
bike_key_impls!(BikeL3DecapsKey, BikeL3EncapsKey, BikeL3Ciphertext);
bike_key_impls!(BikeL5DecapsKey, BikeL5EncapsKey, BikeL5Ciphertext);
bike_key_impls!(
    v51::BikeL1DecapsKey,
    v51::BikeL1EncapsKey,
    v51::BikeL1Ciphertext
);
bike_key_impls!(
    v51::BikeL3DecapsKey,
    v51::BikeL3EncapsKey,
    v51::BikeL3Ciphertext
);
bike_key_impls!(
    v51::BikeL5DecapsKey,
    v51::BikeL5EncapsKey,
    v51::BikeL5Ciphertext
);
