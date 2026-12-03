//! Unified [`key`](crate::key) trait impls for the Classic McEliece keys.
//!
//! Like ML-KEM, Classic McEliece is a KEM: public keys implement
//! [`Encapsulator`] and secret keys [`Decapsulator`]. They are not
//! [`PrivateKey`](crate::key::PrivateKey) / [`PublicKey`](crate::key::PublicKey)
//! facade keys (there is no standard PKCS#8 / SPKI encoding for them).

use alloc::vec::Vec;

use crate::key::{Decapsulator, Encapsulator, Error, Secret};
use crate::rng::CryptoRngCore;
use crate::zeroize::Zeroize;

use super::*;

macro_rules! mceliece_key_impls {
    ($($sk:ident, $pk:ident, $ct:ident;)*) => {$(
        impl Decapsulator for $sk {
            fn decapsulate(&self, ct: &[u8]) -> Result<Secret, Error> {
                // A ciphertext of the wrong length or with non-zero padding
                // bits is a decapsulation failure.
                let ct = <$ct>::from_bytes(ct).map_err(|_| Error::Decapsulation)?;
                let mut ss = self.decapsulate(&ct);
                let secret = Secret::from_bytes(ss.to_vec());
                ss.zeroize();
                Ok(secret)
            }
        }

        impl Encapsulator for $pk {
            fn encapsulate(&self, rng: &mut dyn CryptoRngCore) -> Result<(Vec<u8>, Secret), Error> {
                let (ct, mut ss) = self.encapsulate(rng);
                let secret = Secret::from_bytes(ss.to_vec());
                ss.zeroize();
                Ok((ct.as_bytes().to_vec(), secret))
            }
        }
    )*};
}

mceliece_key_impls! {
    McEliece348864SecretKey, McEliece348864PublicKey, McEliece348864Ciphertext;
    McEliece348864fSecretKey, McEliece348864fPublicKey, McEliece348864fCiphertext;
    McEliece460896SecretKey, McEliece460896PublicKey, McEliece460896Ciphertext;
    McEliece460896fSecretKey, McEliece460896fPublicKey, McEliece460896fCiphertext;
    McEliece6688128SecretKey, McEliece6688128PublicKey, McEliece6688128Ciphertext;
    McEliece6688128fSecretKey, McEliece6688128fPublicKey, McEliece6688128fCiphertext;
    McEliece6960119SecretKey, McEliece6960119PublicKey, McEliece6960119Ciphertext;
    McEliece6960119fSecretKey, McEliece6960119fPublicKey, McEliece6960119fCiphertext;
    McEliece8192128SecretKey, McEliece8192128PublicKey, McEliece8192128Ciphertext;
    McEliece8192128fSecretKey, McEliece8192128fPublicKey, McEliece8192128fCiphertext;
}
