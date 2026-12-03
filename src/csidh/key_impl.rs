//! Unified [`key`](crate::key) facade impls for the CSIDH keys.
//!
//! Each private key implements [`PrivateKey`] with
//! [`agree`](PrivateKey::agree) (the shared secret, the canonical encoding of
//! the common curve); each public key implements [`PublicKey`]. CSIDH supports
//! neither signing nor encryption, so those operations fall through to
//! [`Error::Unsupported`](crate::key::Error). Peer keys reach `agree` already
//! validated (a CSIDH public key can only be constructed validated).

use alloc::boxed::Box;

use crate::key::{Algorithm, Error, PrivateKey, PublicKey, Secret, downcast_peer};

use super::{Csidh512PrivateKey, Csidh512PublicKey, Csidh1024PrivateKey, Csidh1024PublicKey};

macro_rules! csidh_key_impl {
    ($sk:ty, $pk:ty, $alg:expr) => {
        impl PrivateKey for $sk {
            fn algorithm(&self) -> Algorithm {
                $alg
            }
            fn public_key(&self) -> Result<Box<dyn PublicKey>, Error> {
                Ok(Box::new(self.public_key()))
            }
            fn agree(&self, peer: &dyn PublicKey) -> Result<Secret, Error> {
                let peer = downcast_peer::<$pk>(peer, $alg)?;
                let ss = self.agree(peer).map_err(|_| Error::KeyAgreement)?;
                Ok(Secret::from_bytes(ss.as_bytes().to_vec()))
            }
        }

        impl PublicKey for $pk {
            fn algorithm(&self) -> Algorithm {
                $alg
            }
            fn as_any(&self) -> &dyn core::any::Any {
                self
            }
        }
    };
}

csidh_key_impl!(Csidh512PrivateKey, Csidh512PublicKey, Algorithm::Csidh512);
csidh_key_impl!(
    Csidh1024PrivateKey,
    Csidh1024PublicKey,
    Algorithm::Csidh1024
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facade_roundtrip_512() {
        let mut ea = [0i8; 74];
        ea[0] = 1;
        let mut eb = [0i8; 74];
        eb[1] = -1;
        let a = Csidh512PrivateKey::from_exponents(&ea).unwrap();
        let b = Csidh512PrivateKey::from_exponents(&eb).unwrap();
        let pa = PrivateKey::public_key(&a).unwrap();
        let pb = PrivateKey::public_key(&b).unwrap();
        assert_eq!(pa.algorithm(), Algorithm::Csidh512);
        let s1 = PrivateKey::agree(&a, pb.as_ref()).unwrap();
        let s2 = PrivateKey::agree(&b, pa.as_ref()).unwrap();
        assert_eq!(s1.as_bytes(), s2.as_bytes());
        // Facade and native agree on the same value.
        let native = a.agree(&b.public_key()).unwrap();
        assert_eq!(s1.as_bytes(), native.as_bytes());
        // Unsupported operations and mismatched peers fail loudly.
        let c = Csidh1024PrivateKey::from_exponents(&[0i8; 130]).unwrap();
        let pc = PrivateKey::public_key(&c).unwrap();
        assert!(matches!(
            PrivateKey::agree(&a, pc.as_ref()),
            Err(Error::AlgorithmMismatch { .. })
        ));
        assert!(matches!(
            a.decrypt(b"ct", &crate::key::DecryptParams::default()),
            Err(Error::Unsupported { .. })
        ));
    }
}
