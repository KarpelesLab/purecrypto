//! Unified [`key`](crate::key) trait impls for the NTRU KEM keys: the
//! encapsulation keys implement [`Encapsulator`] and the decapsulation keys
//! [`Decapsulator`] (as for ML-KEM, they are not facade
//! [`PrivateKey`](crate::key::PrivateKey) / [`PublicKey`](crate::key::PublicKey)
//! keys).

use alloc::vec::Vec;

use crate::key::{Decapsulator, Encapsulator, Error, Secret};
use crate::rng::CryptoRngCore;
use crate::zeroize::Zeroize;

use super::{
    NtruHps2048509Ciphertext, NtruHps2048509DecapsKey, NtruHps2048509EncapsKey,
    NtruHps2048677Ciphertext, NtruHps2048677DecapsKey, NtruHps2048677EncapsKey,
    NtruHps4096821Ciphertext, NtruHps4096821DecapsKey, NtruHps4096821EncapsKey,
    NtruHrss701Ciphertext, NtruHrss701DecapsKey, NtruHrss701EncapsKey,
};

/// Emits the unified-key impls for one NTRU parameter set.
macro_rules! ntru_key_impls {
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
                Ok((ct.to_bytes().to_vec(), secret))
            }
        }
    };
}

ntru_key_impls!(
    NtruHps2048509DecapsKey,
    NtruHps2048509EncapsKey,
    NtruHps2048509Ciphertext
);
ntru_key_impls!(
    NtruHps2048677DecapsKey,
    NtruHps2048677EncapsKey,
    NtruHps2048677Ciphertext
);
ntru_key_impls!(
    NtruHps4096821DecapsKey,
    NtruHps4096821EncapsKey,
    NtruHps4096821Ciphertext
);
ntru_key_impls!(
    NtruHrss701DecapsKey,
    NtruHrss701EncapsKey,
    NtruHrss701Ciphertext
);
