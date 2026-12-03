//! Unified [`key`](crate::key) trait impls for the HQC keys.
//!
//! As with ML-KEM, the encapsulation keys implement [`Encapsulator`] and the
//! decapsulation keys implement [`Decapsulator`]; they are deliberately not
//! [`PrivateKey`](crate::key::PrivateKey) / [`PublicKey`](crate::key::PublicKey)
//! facade keys.

use alloc::vec::Vec;

use crate::key::{Decapsulator, Encapsulator, Error, Secret};
use crate::rng::CryptoRngCore;
use crate::zeroize::Zeroize;

use super::{
    Hqc1Ciphertext, Hqc1DecapsKey, Hqc1EncapsKey, Hqc3Ciphertext, Hqc3DecapsKey, Hqc3EncapsKey,
    Hqc5Ciphertext, Hqc5DecapsKey, Hqc5EncapsKey,
};

macro_rules! hqc_key_impls {
    ($dk:ident, $ek:ident, $ct:ident) => {
        impl Decapsulator for $dk {
            fn decapsulate(&self, ct: &[u8]) -> Result<Secret, Error> {
                let ct = <$ct>::from_slice(ct).map_err(|_| Error::Decapsulation)?;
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
                Ok((ct.as_bytes().to_vec(), secret))
            }
        }
    };
}

hqc_key_impls!(Hqc1DecapsKey, Hqc1EncapsKey, Hqc1Ciphertext);
hqc_key_impls!(Hqc3DecapsKey, Hqc3EncapsKey, Hqc3Ciphertext);
hqc_key_impls!(Hqc5DecapsKey, Hqc5EncapsKey, Hqc5Ciphertext);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facade_roundtrip() {
        let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"hqc key facade", b"", b"");
        let (dk, ek) = Hqc1DecapsKey::generate(&mut rng);
        let enc: &dyn Encapsulator = &ek;
        let dec: &dyn Decapsulator = &dk;
        let (ct, ss) = enc.encapsulate(&mut rng).unwrap();
        assert_eq!(dec.decapsulate(&ct).unwrap().as_bytes(), ss.as_bytes());
        assert!(dec.decapsulate(&ct[1..]).is_err());
    }
}
