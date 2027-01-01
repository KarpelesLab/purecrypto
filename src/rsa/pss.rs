//! RSA-PSS signatures (RFC 8017 §8.1, EMSA-PSS with MGF1).
//!
//! The default salt length equals the digest length (the common profile, used
//! by TLS 1.3 and the X.509 PSS parameter set); the `*_with_salt_len` /
//! `*_any_salt` variants relax that for general interop. Gated on `alloc`. The
//! encoding logic lives in [`super::emsa`]; these are thin wrappers over the
//! const-generic keys.
//!
//! Every method comes in two forms: the single-digest one (`D` for both the
//! message hash and MGF1 — the TLS 1.3 / X.509 profile and by far the common
//! case) and a `_mgf` twin taking a separate MGF1 digest `M`, which RFC 8017
//! §8.1 permits and which OpenSSL and the Wycheproof vectors exercise
//! (`RSASSA-PSS-params` names `maskGenAlgorithm` independently of
//! `hashAlgorithm`). The single-digest form is exactly the `_mgf` form with
//! `M == D`.
//!
//! The `_shake` methods are RSASSA-PSS with SHAKE (RFC 8702,
//! `id-RSASSA-PSS-SHAKE128` / `-SHAKE256`): the [`PssShake`] XOF is both
//! the message hash (32 / 64 octets) and the mask generation function
//! (squeezed directly, not through MGF1), and the profile salt length is
//! the hash length.

use alloc::vec;
use alloc::vec::Vec;

use super::emsa;
use super::{Error, PssShake, RsaPrivateKey, RsaPublicKey};
use crate::hash::Digest;
use crate::rng::RngCore;

impl<const LIMBS: usize> RsaPrivateKey<LIMBS> {
    /// Signs `msg` with RSA-PSS, hashing with `D` and a salt of `D`'s output
    /// length (the TLS 1.3 / X.509 profile).
    pub fn sign_pss<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_mgf::<D, D, R>(msg, rng)
    }

    /// [`sign_pss`](Self::sign_pss) with a distinct MGF1 hash: `D` hashes
    /// the message and sets the salt length, `M` is the digest MGF1 masks
    /// the data block with. RFC 8017 §8.1 allows `M` to differ from `D`; the
    /// common case is `M == D`, which is [`sign_pss`](Self::sign_pss).
    pub fn sign_pss_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; LIMBS * 8];
        emsa::sign_pss::<D, M, _, R>(self, msg, rng, &mut out)?;
        Ok(out)
    }

    /// Signs `msg` with RSA-PSS using an explicit salt length (in octets).
    /// `salt_len == 0` is permitted; the maximum is bounded by the modulus
    /// size (`Error::MessageTooLong` otherwise).
    pub fn sign_pss_with_salt_len<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_with_salt_len_mgf::<D, D, R>(msg, salt_len, rng)
    }

    /// [`sign_pss_with_salt_len`](Self::sign_pss_with_salt_len) with a
    /// distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the
    /// message hash `D`). The common case is `M == D`, which is
    /// [`sign_pss_with_salt_len`](Self::sign_pss_with_salt_len).
    pub fn sign_pss_with_salt_len_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; LIMBS * 8];
        emsa::sign_pss_with_salt_len::<D, M, _, R>(self, msg, salt_len, rng, &mut out)?;
        Ok(out)
    }

    /// Signs `msg` with RSASSA-PSS-SHAKE (RFC 8702): `X` (SHAKE128 or
    /// SHAKE256) is the hash and the mask generation function, the salt is
    /// `X::OUTPUT_LEN` octets (the RFC 8702 §3.1 profile).
    pub fn sign_pss_shake<X: PssShake, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_shake_with_salt_len::<X, R>(msg, X::OUTPUT_LEN, rng)
    }

    /// [`sign_pss_shake`](Self::sign_pss_shake) with an explicit salt length
    /// (in octets; `0` is permitted, the maximum is bounded by the modulus
    /// size — `Error::MessageTooLong` otherwise).
    pub fn sign_pss_shake_with_salt_len<X: PssShake, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; LIMBS * 8];
        emsa::sign_pss_shake::<X, _, R>(self, msg, salt_len, rng, &mut out)?;
        Ok(out)
    }
}

impl<const LIMBS: usize> RsaPublicKey<LIMBS> {
    /// Verifies an RSASSA-PSS-SHAKE signature (RFC 8702) over `msg`: `X`
    /// (SHAKE128 or SHAKE256) is the hash and the mask generation function,
    /// and the salt must be `X::OUTPUT_LEN` octets (the RFC 8702 §3.1
    /// profile).
    pub fn verify_pss_shake<X: PssShake>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_shake_with_salt_len::<X>(msg, sig, X::OUTPUT_LEN)
    }

    /// [`verify_pss_shake`](Self::verify_pss_shake) requiring the salt to be
    /// exactly `salt_len` octets.
    pub fn verify_pss_shake_with_salt_len<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; LIMBS * 8], vec![0u8; LIMBS * 8]);
        emsa::verify_pss_shake::<X, _>(self, msg, sig, Some(salt_len), &mut em, &mut db)
    }

    /// [`verify_pss_shake`](Self::verify_pss_shake) recovering the salt
    /// length from the encoded message (accepts any valid salt length).
    pub fn verify_pss_shake_any_salt<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; LIMBS * 8], vec![0u8; LIMBS * 8]);
        emsa::verify_pss_shake::<X, _>(self, msg, sig, None, &mut em, &mut db)
    }

    /// Verifies an RSA-PSS signature over `msg`, hashing with `D` and
    /// requiring the salt length to equal `D`'s output length (the strict
    /// TLS 1.3 / X.509 profile).
    pub fn verify_pss<D: Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_mgf::<D, D>(msg, sig)
    }

    /// [`verify_pss`](Self::verify_pss) with a distinct MGF1 hash: `D`
    /// hashes the message and fixes the expected salt length, `M` is the
    /// digest MGF1 unmasks the data block with. RFC 8017 §8.1 allows `M` to
    /// differ from `D`; the common case is `M == D`, which is
    /// [`verify_pss`](Self::verify_pss).
    pub fn verify_pss_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; LIMBS * 8], vec![0u8; LIMBS * 8]);
        emsa::verify_pss::<D, M, _>(self, msg, sig, &mut em, &mut db)
    }

    /// Verifies an RSA-PSS signature over `msg`, requiring the salt to be
    /// exactly `salt_len` octets.
    pub fn verify_pss_with_salt_len<D: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        self.verify_pss_with_salt_len_mgf::<D, D>(msg, sig, salt_len)
    }

    /// [`verify_pss_with_salt_len`](Self::verify_pss_with_salt_len) with a
    /// distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the
    /// message hash `D`). The common case is `M == D`, which is
    /// [`verify_pss_with_salt_len`](Self::verify_pss_with_salt_len).
    pub fn verify_pss_with_salt_len_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; LIMBS * 8], vec![0u8; LIMBS * 8]);
        emsa::verify_pss_with_salt_len::<D, M, _>(self, msg, sig, salt_len, &mut em, &mut db)
    }

    /// Verifies an RSA-PSS signature over `msg`, recovering the salt length
    /// from the encoded message (accepts any valid salt length). Use this for
    /// interop with signers that do not use the salt-length == digest-length
    /// profile.
    pub fn verify_pss_any_salt<D: Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_any_salt_mgf::<D, D>(msg, sig)
    }

    /// [`verify_pss_any_salt`](Self::verify_pss_any_salt) with a distinct
    /// MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the message
    /// hash `D`). The common case is `M == D`, which is
    /// [`verify_pss_any_salt`](Self::verify_pss_any_salt).
    pub fn verify_pss_any_salt_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; LIMBS * 8], vec![0u8; LIMBS * 8]);
        emsa::verify_pss_any_salt::<D, M, _>(self, msg, sig, &mut em, &mut db)
    }
}

// The tests run on the embedded test keys, parsed from PEM fixtures.
#[cfg(all(test, feature = "der"))]
mod tests {
    use super::*;
    use crate::hash::{Sha1, Sha224, Sha256, Shake128, Shake256};
    use crate::rng::HmacDrbg;
    use crate::test_util::rsa_test_key_a;

    /// RFC 8702 round trip on the const-generic keys, for both SHAKEs: the
    /// profile signature verifies strictly, at its explicit salt length and
    /// with salt recovery; a wrong message, the other SHAKE, a wrong salt
    /// length and the MGF1 verifiers over the SHA-3 digests all reject it.
    /// Explicit salt lengths round-trip too.
    #[test]
    fn shake_pss_roundtrip() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-pss-shake", b"nonce", &[]);

        let sig = key.sign_pss_shake::<Shake128, _>(b"m", &mut r).unwrap();
        assert_eq!(sig.len(), 256);
        pk.verify_pss_shake::<Shake128>(b"m", &sig).unwrap();
        pk.verify_pss_shake_with_salt_len::<Shake128>(b"m", &sig, 32)
            .unwrap();
        pk.verify_pss_shake_any_salt::<Shake128>(b"m", &sig)
            .unwrap();
        assert_eq!(
            pk.verify_pss_shake::<Shake128>(b"other", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss_shake::<Shake256>(b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss_shake_any_salt::<Shake256>(b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss_shake_with_salt_len::<Shake128>(b"m", &sig, 20),
            Err(Error::Verification)
        );
        // SHAKE128-as-XOF is not SHA3-256 + MGF1-SHA3-256.
        assert_eq!(
            pk.verify_pss::<crate::hash::Sha3_256>(b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss_any_salt::<crate::hash::Sha3_256>(b"m", &sig),
            Err(Error::Verification)
        );

        let sig = key.sign_pss_shake::<Shake256, _>(b"m", &mut r).unwrap();
        pk.verify_pss_shake::<Shake256>(b"m", &sig).unwrap();
        pk.verify_pss_shake_with_salt_len::<Shake256>(b"m", &sig, 64)
            .unwrap();
        pk.verify_pss_shake_any_salt::<Shake256>(b"m", &sig)
            .unwrap();
        assert_eq!(
            pk.verify_pss_shake::<Shake128>(b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss::<crate::hash::Sha3_512>(b"m", &sig),
            Err(Error::Verification)
        );

        for &slen in &[0usize, 20, 64] {
            let sig = key
                .sign_pss_shake_with_salt_len::<Shake128, _>(b"m", slen, &mut r)
                .unwrap();
            pk.verify_pss_shake_with_salt_len::<Shake128>(b"m", &sig, slen)
                .unwrap();
            pk.verify_pss_shake_any_salt::<Shake128>(b"m", &sig)
                .unwrap();
            assert_eq!(
                pk.verify_pss_shake_with_salt_len::<Shake128>(b"m", &sig, slen + 1),
                Err(Error::Verification)
            );
            if slen != 32 {
                assert_eq!(
                    pk.verify_pss_shake::<Shake128>(b"m", &sig),
                    Err(Error::Verification)
                );
            }
        }
        // Oversized salt lengths are errors, never panics (as for MGF1).
        assert_eq!(
            key.sign_pss_shake_with_salt_len::<Shake256, _>(b"m", usize::MAX, &mut r),
            Err(Error::MessageTooLong)
        );
        assert_eq!(
            pk.verify_pss_shake_with_salt_len::<Shake256>(b"m", &sig, usize::MAX),
            Err(Error::Verification)
        );
    }

    /// `sign_pss_mgf::<D, D>` is the single-digest method: identically
    /// seeded DRBGs must yield byte-identical signatures, and the two verify
    /// forms must agree on them.
    #[test]
    fn mgf_with_equal_digests_matches_single_digest_api() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let drbg = || HmacDrbg::<Sha256>::new(b"rsa-pss-mgf-eq", b"nonce", &[]);
        let a = key.sign_pss::<Sha256, _>(b"m", &mut drbg()).unwrap();
        let b = key
            .sign_pss_mgf::<Sha256, Sha256, _>(b"m", &mut drbg())
            .unwrap();
        assert_eq!(a, b);
        let a = key
            .sign_pss_with_salt_len::<Sha256, _>(b"m", 20, &mut drbg())
            .unwrap();
        let b = key
            .sign_pss_with_salt_len_mgf::<Sha256, Sha256, _>(b"m", 20, &mut drbg())
            .unwrap();
        assert_eq!(a, b);
        pk.verify_pss_with_salt_len::<Sha256>(b"m", &a, 20).unwrap();
        pk.verify_pss_with_salt_len_mgf::<Sha256, Sha256>(b"m", &a, 20)
            .unwrap();
        pk.verify_pss_any_salt::<Sha256>(b"m", &a).unwrap();
        pk.verify_pss_any_salt_mgf::<Sha256, Sha256>(b"m", &a)
            .unwrap();
        let std = key.sign_pss::<Sha256, _>(b"m", &mut drbg()).unwrap();
        pk.verify_pss::<Sha256>(b"m", &std).unwrap();
        pk.verify_pss_mgf::<Sha256, Sha256>(b"m", &std).unwrap();
    }

    /// A `<SHA-256, MGF1-SHA-1>` signature (the OpenSSL / Wycheproof
    /// `sha256_mgf1sha1` profile) verifies under exactly that pair: the
    /// single-digest verifier and every other pairing must reject it.
    #[test]
    fn distinct_mgf_hash_binds_both_digests() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-pss-mgf-sha1", b"nonce", &[]);
        let sig = key.sign_pss_mgf::<Sha256, Sha1, _>(b"m", &mut r).unwrap();
        pk.verify_pss_mgf::<Sha256, Sha1>(b"m", &sig).unwrap();
        pk.verify_pss_with_salt_len_mgf::<Sha256, Sha1>(b"m", &sig, 32)
            .unwrap();
        pk.verify_pss_any_salt_mgf::<Sha256, Sha1>(b"m", &sig)
            .unwrap();
        assert_eq!(
            pk.verify_pss_mgf::<Sha256, Sha1>(b"other", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss::<Sha256>(b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(pk.verify_pss::<Sha1>(b"m", &sig), Err(Error::Verification));
        assert_eq!(
            pk.verify_pss_mgf::<Sha256, Sha224>(b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss_mgf::<Sha1, Sha256>(b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_pss_any_salt_mgf::<Sha256, Sha256>(b"m", &sig),
            Err(Error::Verification)
        );
        // The salt length still follows the message hash `D`, not `M`.
        assert_eq!(
            pk.verify_pss_with_salt_len_mgf::<Sha256, Sha1>(b"m", &sig, 20),
            Err(Error::Verification)
        );
    }

    #[test]
    fn sign_verify_roundtrip() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-pss", b"nonce", &[]);

        let sig = key.sign_pss::<Sha256, _>(b"pss message", &mut r).unwrap();
        pk.verify_pss::<Sha256>(b"pss message", &sig).unwrap();

        // Wrong message fails.
        assert_eq!(
            pk.verify_pss::<Sha256>(b"other", &sig),
            Err(Error::Verification)
        );
        // Tampered signature fails.
        let mut bad = sig.clone();
        bad[20] ^= 1;
        assert_eq!(
            pk.verify_pss::<Sha256>(b"pss message", &bad),
            Err(Error::Verification)
        );
    }

    #[test]
    fn pss_is_randomized() {
        // Two signatures over the same message differ (random salt).
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-pss-rand", b"nonce", &[]);
        let a = key.sign_pss::<Sha256, _>(b"m", &mut r).unwrap();
        let b = key.sign_pss::<Sha256, _>(b"m", &mut r).unwrap();
        assert_ne!(a, b);
        pk.verify_pss::<Sha256>(b"m", &a).unwrap();
        pk.verify_pss::<Sha256>(b"m", &b).unwrap();
    }

    #[test]
    fn explicit_salt_len_roundtrip() {
        // SHA-256 output is 32; exercise sLen = 0, 32 (default) and 56.
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-pss-salt", b"nonce", &[]);
        for &slen in &[0usize, 32, 56] {
            let sig = key
                .sign_pss_with_salt_len::<Sha256, _>(b"m", slen, &mut r)
                .unwrap();
            // Auto-recovery accepts any salt length.
            pk.verify_pss_any_salt::<Sha256>(b"m", &sig).unwrap();
            // Exact-length verify accepts only the matching length.
            pk.verify_pss_with_salt_len::<Sha256>(b"m", &sig, slen)
                .unwrap();
            assert_eq!(
                pk.verify_pss_with_salt_len::<Sha256>(b"m", &sig, slen + 1),
                Err(Error::Verification),
                "sLen={slen}: verify with wrong length must fail"
            );
        }
    }

    /// An oversized `salt_len` must be an error, never a panic. The bound
    /// checks used to be `em_len < h_len + s_len + 2` (sign) and
    /// `db_len < n + 1` (verify), both of which wrap for a `salt_len` near
    /// `usize::MAX` — the sign path then panicked slicing
    /// `em[db_len - s_len..]` and the verify path indexed `db[ps_len]` out of
    /// bounds. Both are reachable from caller-supplied parameters
    /// (`SaltLen::Fixed`, X.509 `RSASSA-PSS-params`).
    #[test]
    fn oversized_salt_len_errors_instead_of_panicking() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-pss-huge-salt", b"nonce", &[]);
        let sig = key.sign_pss::<Sha256, _>(b"m", &mut r).unwrap();
        let large = 1usize.checked_shl(40).unwrap_or(1 << 24);
        for &slen in &[usize::MAX, usize::MAX - 1, usize::MAX / 2, large, 300] {
            assert_eq!(
                key.sign_pss_with_salt_len::<Sha256, _>(b"m", slen, &mut r),
                Err(Error::MessageTooLong),
                "sign with sLen={slen}"
            );
            assert_eq!(
                pk.verify_pss_with_salt_len::<Sha256>(b"m", &sig, slen),
                Err(Error::Verification),
                "verify with sLen={slen}"
            );
        }
    }

    #[test]
    fn strict_verify_rejects_nonstandard_salt() {
        // A signature made with sLen != hLen must be rejected by the strict
        // default `verify_pss` (TLS 1.3 / X.509 mandate sLen == hLen), but
        // accepted by `verify_pss_any_salt`.
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::new(b"rsa-pss-strict", b"nonce", &[]);
        let sig = key
            .sign_pss_with_salt_len::<Sha256, _>(b"m", 16, &mut r)
            .unwrap();
        assert_eq!(
            pk.verify_pss::<Sha256>(b"m", &sig),
            Err(Error::Verification),
            "strict verify must reject sLen=16 (!= 32)"
        );
        pk.verify_pss_any_salt::<Sha256>(b"m", &sig).unwrap();

        // Conversely, the strict default still accepts a default (sLen=hLen)
        // signature, and any_salt agrees.
        let sig_std = key.sign_pss::<Sha256, _>(b"m", &mut r).unwrap();
        pk.verify_pss::<Sha256>(b"m", &sig_std).unwrap();
        pk.verify_pss_any_salt::<Sha256>(b"m", &sig_std).unwrap();
    }
}
