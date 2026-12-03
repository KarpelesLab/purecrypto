//! RSA-KEM behind the [`key`](crate::key) facade's [`Encapsulator`] /
//! [`Decapsulator`] traits.
//!
//! Those traits take no parameters, but RSA-KEM is parameterised by its KDF,
//! the KDF's hash and the shared-secret length. The wrappers here pin the
//! three at construction ([`RsaKemParams`]), so a
//! `Box<dyn Encapsulator>` built from an RSA key behaves like any other KEM.
//! [`RsaKemParams::rfc9690`] gives the profile RFC 9690 makes mandatory to
//! implement (KDF3 over SHA-256); the shared-secret length stays the
//! caller's choice, as in RFC 9690 where it is the key-encryption key's
//! length (16 octets for AES-128 key wrap, 32 for AES-256).

use alloc::vec::Vec;

use super::kem::RsaKemKdf;
use super::{BoxedRsaPrivateKey, BoxedRsaPublicKey};
use crate::key::{Decapsulator, Encapsulator, Error, Hash, Secret};
use crate::rng::CryptoRngCore;

/// Runs `$body` with `$d` aliased to the digest named by an RSA-KEM
/// [`Hash`]. The set is SHA-1, SHA-2 (224/256/384/512) and SHA-3
/// (224/256/384/512); [`RsaKemParams::new`] refuses anything else, so the
/// fallback arm is unreachable for a constructed wrapper.
macro_rules! with_kem_digest {
    ($h:expr, $err:expr, |$d:ident| $body:block) => {
        match $h {
            Hash::Sha1 => {
                type $d = crate::hash::Sha1;
                $body
            }
            Hash::Sha224 => {
                type $d = crate::hash::Sha224;
                $body
            }
            Hash::Sha256 => {
                type $d = crate::hash::Sha256;
                $body
            }
            Hash::Sha384 => {
                type $d = crate::hash::Sha384;
                $body
            }
            Hash::Sha512 => {
                type $d = crate::hash::Sha512;
                $body
            }
            Hash::Sha3_224 => {
                type $d = crate::hash::Sha3_224;
                $body
            }
            Hash::Sha3_256 => {
                type $d = crate::hash::Sha3_256;
                $body
            }
            Hash::Sha3_384 => {
                type $d = crate::hash::Sha3_384;
                $body
            }
            Hash::Sha3_512 => {
                type $d = crate::hash::Sha3_512;
                $body
            }
            _ => return Err($err),
        }
    };
}

/// The RSA-KEM parameters a facade wrapper pins: the KDF, its hash, and the
/// shared-secret length in octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsaKemParams {
    kdf: RsaKemKdf,
    hash: Hash,
    key_len: usize,
}

impl RsaKemParams {
    /// Pins `kdf` over `hash`, deriving `key_len`-octet shared secrets.
    ///
    /// # Errors
    /// * [`Error::UnsupportedParam`] (`"hash"`) unless `hash` is SHA-1,
    ///   SHA-224/256/384/512 or SHA3-224/256/384/512.
    /// * [`Error::InvalidParams`] if `key_len` is zero, or so long that the
    ///   KDF's 32-bit counter would wrap.
    pub fn new(kdf: RsaKemKdf, hash: Hash, key_len: usize) -> Result<Self, Error> {
        let out_len = with_kem_digest!(hash, Error::UnsupportedParam { param: "hash" }, |D| {
            <D as crate::hash::Digest>::OUTPUT_LEN
        });
        // KDF1 counts from 0, KDF2/KDF3 from 1: at most 2^32 − 1 blocks keeps
        // every variant's counter in range.
        if key_len == 0 || key_len.div_ceil(out_len) as u64 > u64::from(u32::MAX) {
            return Err(Error::InvalidParams);
        }
        Ok(Self { kdf, hash, key_len })
    }

    /// The RFC 9690 mandatory-to-implement profile: KDF3 over SHA-256,
    /// deriving `key_len`-octet shared secrets.
    ///
    /// # Errors
    /// [`Error::InvalidParams`] if `key_len` is zero.
    pub fn rfc9690(key_len: usize) -> Result<Self, Error> {
        Self::new(RsaKemKdf::Kdf3, Hash::Sha256, key_len)
    }

    /// The key-derivation function.
    pub fn kdf(&self) -> RsaKemKdf {
        self.kdf
    }

    /// The KDF's hash.
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// The shared-secret length in octets.
    pub fn key_len(&self) -> usize {
        self.key_len
    }
}

/// An RSA public key bound to [`RsaKemParams`]: the RSA-KEM encapsulation
/// key of the [`key`](crate::key) facade ([`Encapsulator`]). Ciphertexts are
/// `nLen` octets; see
/// [`BoxedRsaPublicKey::kem_encapsulate`].
#[derive(Clone, Debug)]
pub struct RsaKemEncapsulationKey {
    key: BoxedRsaPublicKey,
    params: RsaKemParams,
}

impl RsaKemEncapsulationKey {
    /// Binds `key` to `params`.
    pub fn new(key: BoxedRsaPublicKey, params: RsaKemParams) -> Self {
        Self { key, params }
    }

    /// The RSA public key.
    pub fn key(&self) -> &BoxedRsaPublicKey {
        &self.key
    }

    /// The pinned RSA-KEM parameters.
    pub fn params(&self) -> RsaKemParams {
        self.params
    }
}

impl Encapsulator for RsaKemEncapsulationKey {
    fn encapsulate(&self, rng: &mut dyn CryptoRngCore) -> Result<(Vec<u8>, Secret), Error> {
        let p = self.params;
        let mut rng = rng;
        let (ct, mut ss) = with_kem_digest!(p.hash, Error::Encapsulation, |D| {
            self.key
                .kem_encapsulate::<D, _>(p.kdf, p.key_len, &mut rng)
                .map_err(|_| Error::Encapsulation)?
        });
        Ok((ct, Secret::from_bytes(core::mem::take(&mut *ss))))
    }
}

/// An RSA private key bound to [`RsaKemParams`]: the RSA-KEM decapsulation
/// key of the [`key`](crate::key) facade ([`Decapsulator`]); see
/// [`BoxedRsaPrivateKey::kem_decapsulate`].
///
/// The wrapped key should be dedicated to RSA-KEM: RFC 9690 advises
/// against reusing an RSA-KEM key pair for signatures or other RSA
/// encryption schemes (see the key-separation note on
/// [`BoxedRsaPrivateKey::kem_decapsulate`]). This type does not, and cannot,
/// enforce that.
#[derive(Clone, Debug)]
pub struct RsaKemDecapsulationKey {
    key: BoxedRsaPrivateKey,
    params: RsaKemParams,
}

impl RsaKemDecapsulationKey {
    /// Binds `key` to `params`.
    pub fn new(key: BoxedRsaPrivateKey, params: RsaKemParams) -> Self {
        Self { key, params }
    }

    /// The RSA private key.
    pub fn key(&self) -> &BoxedRsaPrivateKey {
        &self.key
    }

    /// The pinned RSA-KEM parameters.
    pub fn params(&self) -> RsaKemParams {
        self.params
    }

    /// The matching encapsulation key, with the same parameters.
    pub fn encapsulation_key(&self) -> RsaKemEncapsulationKey {
        RsaKemEncapsulationKey::new(self.key.public_key(), self.params)
    }
}

impl Decapsulator for RsaKemDecapsulationKey {
    /// Recovers the shared secret. Fails with [`Error::Decapsulation`] when
    /// `ct` is not `nLen` octets or encodes an integer `≥ n` (the only
    /// public checks; any in-range ciphertext decapsulates to some key).
    fn decapsulate(&self, ct: &[u8]) -> Result<Secret, Error> {
        let p = self.params;
        let mut ss = with_kem_digest!(p.hash, Error::Decapsulation, |D| {
            self.key
                .kem_decapsulate::<D>(p.kdf, ct, p.key_len)
                .map_err(|_| Error::Decapsulation)?
        });
        Ok(Secret::from_bytes(core::mem::take(&mut *ss)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{Sha256, Sha384};
    use crate::rng::HmacDrbg;
    use crate::test_util::from_hex_vec;

    const DATA: &str = include_str!("../../testdata/rsa_kem.txt");

    /// RFC 9690 Appendix D: Bob's key (from `(n, e, d)`), the ciphertext and
    /// the 16-octet KDF3-SHA-256 shared secret.
    fn rfc9690() -> (BoxedRsaPrivateKey, Vec<u8>, Vec<u8>) {
        let line = DATA.lines().find(|l| l.starts_with("rfc9690 ")).unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!((f[1], f[2]), ("kdf3", "sha256"));
        let uint = |h: &str| crate::bignum::BoxedUint::from_be_bytes(&from_hex_vec(h));
        let key = BoxedRsaPrivateKey::from_components(uint(f[3]), uint(f[4]), uint(f[5]));
        (key, from_hex_vec(f[7]), from_hex_vec(f[8]))
    }

    #[test]
    fn rfc9690_vector_through_the_facade() {
        let (key, ct, ss) = rfc9690();
        let params = RsaKemParams::rfc9690(ss.len()).unwrap();
        let dk = RsaKemDecapsulationKey::new(key, params);
        let dyn_dk: &dyn Decapsulator = &dk;
        assert_eq!(dyn_dk.decapsulate(&ct).unwrap().as_bytes(), ss.as_slice());
        // A different KDF over the same key does not match.
        let kdf2 = RsaKemDecapsulationKey::new(
            dk.key().clone(),
            RsaKemParams::new(RsaKemKdf::Kdf2, Hash::Sha256, ss.len()).unwrap(),
        );
        assert_ne!(kdf2.decapsulate(&ct).unwrap().as_bytes(), ss.as_slice());
    }

    #[test]
    fn facade_matches_native() {
        let (key, _, _) = rfc9690();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-kem facade", b"nonce", &[]);
        let params = RsaKemParams::new(RsaKemKdf::Kdf2, Hash::Sha384, 48).unwrap();
        let dk = RsaKemDecapsulationKey::new(key.clone(), params);
        let ek = dk.encapsulation_key();
        assert_eq!(ek.params(), params);
        let dyn_ek: &dyn Encapsulator = &ek;

        // Facade encapsulation -> native and facade decapsulation.
        let (ct, ss) = dyn_ek.encapsulate(&mut r).unwrap();
        assert_eq!((ct.len(), ss.len()), (384, 48));
        let native = key
            .kem_decapsulate::<Sha384>(RsaKemKdf::Kdf2, &ct, 48)
            .unwrap();
        assert_eq!(native.as_slice(), ss.as_bytes());
        assert_eq!(dk.decapsulate(&ct).unwrap().as_bytes(), ss.as_bytes());

        // Native encapsulation -> facade decapsulation.
        let (ct2, ss2) = key
            .public_key()
            .kem_encapsulate::<Sha384, _>(RsaKemKdf::Kdf2, 48, &mut r)
            .unwrap();
        assert_eq!(dk.decapsulate(&ct2).unwrap().as_bytes(), ss2.as_slice());

        // Malformed ciphertexts.
        assert_eq!(dk.decapsulate(&ct[1..]).unwrap_err(), Error::Decapsulation);
        let n = key.modulus().to_be_bytes(384);
        assert_eq!(dk.decapsulate(&n).unwrap_err(), Error::Decapsulation);
        // A flipped bit decapsulates (no oracle) but to another key.
        let mut bad = ct.clone();
        bad[100] ^= 1;
        assert_ne!(dk.decapsulate(&bad).unwrap().as_bytes(), ss.as_bytes());
    }

    #[test]
    fn params_validation() {
        assert_eq!(
            RsaKemParams::new(RsaKemKdf::Kdf3, Hash::Md5, 16),
            Err(Error::UnsupportedParam { param: "hash" })
        );
        assert_eq!(RsaKemParams::rfc9690(0), Err(Error::InvalidParams));
        let p = RsaKemParams::new(RsaKemKdf::Kdf1, Hash::Sha3_256, 32).unwrap();
        assert_eq!(
            (p.kdf(), p.hash(), p.key_len()),
            (RsaKemKdf::Kdf1, Hash::Sha3_256, 32)
        );
    }
}
