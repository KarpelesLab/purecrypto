//! Unified [`key`](crate::key) trait impls for the FrodoKEM keys.
//!
//! As with ML-KEM, encapsulation keys implement [`Encapsulator`] and
//! decapsulation keys implement [`Decapsulator`]; they are not
//! [`PrivateKey`](crate::key::PrivateKey) / [`PublicKey`](crate::key::PublicKey)
//! facade keys.

use alloc::vec::Vec;

use crate::key::{Decapsulator, Encapsulator, Error, Secret};
use crate::rng::CryptoRngCore;
use crate::zeroize::Zeroize;

use super::*;

/// Emits the unified-key impls for one parameter set.
macro_rules! frodo_key_impls {
    ($dk:ident, $ek:ident, $ct:ident) => {
        impl Decapsulator for $dk {
            fn decapsulate(&self, ct: &[u8]) -> Result<Secret, Error> {
                let ct = <$ct>::try_from_slice(ct).map_err(|_| Error::Decapsulation)?;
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

frodo_key_impls!(
    FrodoKem640AesDecapsKey,
    FrodoKem640AesEncapsKey,
    FrodoKem640AesCiphertext
);
frodo_key_impls!(
    FrodoKem640ShakeDecapsKey,
    FrodoKem640ShakeEncapsKey,
    FrodoKem640ShakeCiphertext
);
frodo_key_impls!(
    FrodoKem976AesDecapsKey,
    FrodoKem976AesEncapsKey,
    FrodoKem976AesCiphertext
);
frodo_key_impls!(
    FrodoKem976ShakeDecapsKey,
    FrodoKem976ShakeEncapsKey,
    FrodoKem976ShakeCiphertext
);
frodo_key_impls!(
    FrodoKem1344AesDecapsKey,
    FrodoKem1344AesEncapsKey,
    FrodoKem1344AesCiphertext
);
frodo_key_impls!(
    FrodoKem1344ShakeDecapsKey,
    FrodoKem1344ShakeEncapsKey,
    FrodoKem1344ShakeCiphertext
);
frodo_key_impls!(
    EFrodoKem640AesDecapsKey,
    EFrodoKem640AesEncapsKey,
    EFrodoKem640AesCiphertext
);
frodo_key_impls!(
    EFrodoKem640ShakeDecapsKey,
    EFrodoKem640ShakeEncapsKey,
    EFrodoKem640ShakeCiphertext
);
frodo_key_impls!(
    EFrodoKem976AesDecapsKey,
    EFrodoKem976AesEncapsKey,
    EFrodoKem976AesCiphertext
);
frodo_key_impls!(
    EFrodoKem976ShakeDecapsKey,
    EFrodoKem976ShakeEncapsKey,
    EFrodoKem976ShakeCiphertext
);
frodo_key_impls!(
    EFrodoKem1344AesDecapsKey,
    EFrodoKem1344AesEncapsKey,
    EFrodoKem1344AesCiphertext
);
frodo_key_impls!(
    EFrodoKem1344ShakeDecapsKey,
    EFrodoKem1344ShakeEncapsKey,
    EFrodoKem1344ShakeCiphertext
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facade_round_trip() {
        let mut rng = crate::rng::nist_kat::NistKatDrbg::new(&[3; 48]);
        let (dk, ek) = EFrodoKem640AesDecapsKey::generate(&mut rng);
        let (ct, ss) = Encapsulator::encapsulate(&ek, &mut rng).unwrap();
        let ss2 = Decapsulator::decapsulate(&dk, &ct).unwrap();
        assert_eq!(ss.as_bytes(), ss2.as_bytes());
        assert!(Decapsulator::decapsulate(&dk, &ct[1..]).is_err());
    }
}
