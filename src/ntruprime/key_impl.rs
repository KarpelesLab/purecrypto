//! Unified [`key`](crate::key) trait impls for the NTRU Prime KEM keys: the
//! encapsulation keys implement [`Encapsulator`], the decapsulation keys
//! [`Decapsulator`] (as for ML-KEM, they are not facade
//! `PrivateKey` / `PublicKey` keys).

use alloc::vec::Vec;

use crate::key::{Decapsulator, Encapsulator, Error, Secret};
use crate::rng::CryptoRngCore;
use crate::zeroize::Zeroize;

use super::*;

macro_rules! ntruprime_key_impls {
    ($($dk:ident, $ek:ident, $ct:ident;)*) => {$(
        impl Decapsulator for $dk {
            fn decapsulate(&self, ct: &[u8]) -> Result<Secret, Error> {
                // A wrong length is a decapsulation failure; any
                // right-length ciphertext goes through implicit rejection.
                let ct = $ct::from_bytes(ct).map_err(|_| Error::Decapsulation)?;
                let mut ss = self.decapsulate(&ct);
                let secret = Secret::from_bytes(ss.to_vec());
                ss.zeroize();
                Ok(secret)
            }
        }

        impl Encapsulator for $ek {
            fn encapsulate(&self, rng: &mut dyn CryptoRngCore) -> Result<(Vec<u8>, Secret), Error> {
                let (ct, mut ss) = self.encapsulate(rng);
                let secret = Secret::from_bytes(ss.to_vec());
                ss.zeroize();
                Ok((ct.to_bytes().to_vec(), secret))
            }
        }
    )*};
}

ntruprime_key_impls! {
    Sntrup653DecapsKey, Sntrup653EncapsKey, Sntrup653Ciphertext;
    Sntrup761DecapsKey, Sntrup761EncapsKey, Sntrup761Ciphertext;
    Sntrup857DecapsKey, Sntrup857EncapsKey, Sntrup857Ciphertext;
    Sntrup953DecapsKey, Sntrup953EncapsKey, Sntrup953Ciphertext;
    Sntrup1013DecapsKey, Sntrup1013EncapsKey, Sntrup1013Ciphertext;
    Sntrup1277DecapsKey, Sntrup1277EncapsKey, Sntrup1277Ciphertext;
    Ntrulpr653DecapsKey, Ntrulpr653EncapsKey, Ntrulpr653Ciphertext;
    Ntrulpr761DecapsKey, Ntrulpr761EncapsKey, Ntrulpr761Ciphertext;
    Ntrulpr857DecapsKey, Ntrulpr857EncapsKey, Ntrulpr857Ciphertext;
    Ntrulpr953DecapsKey, Ntrulpr953EncapsKey, Ntrulpr953Ciphertext;
    Ntrulpr1013DecapsKey, Ntrulpr1013EncapsKey, Ntrulpr1013Ciphertext;
    Ntrulpr1277DecapsKey, Ntrulpr1277EncapsKey, Ntrulpr1277Ciphertext;
}
