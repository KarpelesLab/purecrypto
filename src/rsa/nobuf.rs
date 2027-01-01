//! Allocator-free PKCS#1 v1.5, PSS and OAEP over the const-generic keys.
//!
//! These are the buffer-passing counterparts of the `Vec`-returning methods in
//! [`pkcs1`](super::pkcs1) and [`pss`](super::pss), and they share the single
//! constant-time implementation in [`emsa`](super::emsa) — nothing here
//! re-implements padding logic.
//!
//! The scratch each scheme needs is exactly `k = LIMBS * 8` octets, which is
//! known at compile time, so it lives on the stack as [`KeyScratch`]: `[u8;
//! LIMBS * 8]` cannot be written on stable, but `[[u8; 8]; LIMBS]` is the same
//! size and `as_flattened_mut` views it as `&mut [u8]` with no `unsafe`.
//!
//! Output length: signatures and ciphertexts are always exactly `k` octets, so
//! those methods take a `k`-octet `out` and return `()`. Decryption recovers a
//! variable-length plaintext, so it returns the number of octets written.
//!
//! As in the allocating API, every PSS and OAEP method has a `_mgf` twin
//! taking a separate MGF1 digest `M` (RFC 8017 §8.1 / §7.1); the
//! single-digest form is the twin with `M == D`. The `_shake` methods are
//! RSASSA-PSS with SHAKE as hash and MGF (RFC 8702, [`PssShake`]).

use super::keys::KeyScratch;
use super::{Error, Pkcs1Digest, PssShake, RsaPrivateKey, RsaPublicKey};
use crate::hash::Digest;
use crate::rng::{CryptoRng, RngCore};

impl<const LIMBS: usize> RsaPrivateKey<LIMBS> {
    /// Signs `msg` with PKCS#1 v1.5 into `out`, which must be exactly
    /// `LIMBS * 8` octets. Allocation-free counterpart of
    /// [`sign_pkcs1v15`][Self::sign_pkcs1v15].
    #[cfg_attr(
        not(feature = "alloc"),
        doc = "",
        doc = "[Self::sign_pkcs1v15]: crate#no_std"
    )]
    pub fn sign_pkcs1v15_into<D: Pkcs1Digest>(
        &self,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        super::emsa::sign_pkcs1v15::<D, _>(self, msg, out)
    }

    /// Signs `msg` with RSA-PSS into `out` (exactly `LIMBS * 8` octets), using a
    /// salt of `D`'s output length. Allocation-free counterpart of
    /// [`sign_pss`][Self::sign_pss].
    #[cfg_attr(
        not(feature = "alloc"),
        doc = "",
        doc = "[Self::sign_pss]: crate#no_std"
    )]
    pub fn sign_pss_into<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.sign_pss_into_mgf::<D, D, R>(msg, rng, out)
    }

    /// [`sign_pss_into`](Self::sign_pss_into) with a distinct MGF1 hash `M`
    /// (`D` hashes the message and sets the salt length). RFC 8017 §8.1
    /// allows `M` to differ from `D`; the common case is `M == D`, which is
    /// [`sign_pss_into`](Self::sign_pss_into).
    pub fn sign_pss_into_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        super::emsa::sign_pss::<D, M, _, R>(self, msg, rng, out)
    }

    /// Signs `msg` with RSA-PSS into `out` using an explicit salt length.
    pub fn sign_pss_with_salt_len_into<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.sign_pss_with_salt_len_into_mgf::<D, D, R>(msg, salt_len, rng, out)
    }

    /// [`sign_pss_with_salt_len_into`](Self::sign_pss_with_salt_len_into)
    /// with a distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from
    /// the message hash `D`). The common case is `M == D`, which is
    /// [`sign_pss_with_salt_len_into`](Self::sign_pss_with_salt_len_into).
    pub fn sign_pss_with_salt_len_into_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        super::emsa::sign_pss_with_salt_len::<D, M, _, R>(self, msg, salt_len, rng, out)
    }

    /// Signs `msg` with RSASSA-PSS-SHAKE (RFC 8702) into `out` (exactly
    /// `LIMBS * 8` octets): `X` is the hash and the mask generation function,
    /// the salt is `X::OUTPUT_LEN` octets.
    pub fn sign_pss_shake_into<X: PssShake, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.sign_pss_shake_with_salt_len_into::<X, R>(msg, X::OUTPUT_LEN, rng, out)
    }

    /// [`sign_pss_shake_into`](Self::sign_pss_shake_into) with an explicit
    /// salt length.
    pub fn sign_pss_shake_with_salt_len_into<X: PssShake, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        super::emsa::sign_pss_shake::<X, _, R>(self, msg, salt_len, rng, out)
    }

    /// Decrypts a PKCS#1 v1.5 ciphertext into `out`, returning the plaintext
    /// length. `out` must be at least `LIMBS * 8 - 11` octets to be sure of
    /// holding any valid plaintext.
    ///
    /// Carries the same padding-oracle caveat as
    /// [`decrypt_pkcs1v15`][Self::decrypt_pkcs1v15]: the returned length is
    /// observable. Prefer [`Self::decrypt_pkcs1v15_session_into`] where the
    /// plaintext length is known in advance.
    #[cfg_attr(
        not(feature = "alloc"),
        doc = "",
        doc = "[Self::decrypt_pkcs1v15]: crate#no_std"
    )]
    pub fn decrypt_pkcs1v15_into(&self, ct: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let mut scratch = KeyScratch::<LIMBS>::ZEROED;
        // The stack scratch holds the decrypted EM; wipe it before the frame
        // is reused, on every exit path.
        let res = super::emsa::decrypt_pkcs1v15(self, ct, scratch.as_flattened_mut(), out);
        super::wipe(scratch.as_flattened_mut());
        res
    }

    /// Constant-time PKCS#1 v1.5 decryption with implicit rejection, writing
    /// exactly `out.len()` octets: on padding failure `out` receives a
    /// key-bound synthetic plaintext instead of an error, so success and
    /// failure are indistinguishable to the caller.
    pub fn decrypt_pkcs1v15_session_into(&self, ct: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let mut scratch = KeyScratch::<LIMBS>::ZEROED;
        let res = super::emsa::decrypt_pkcs1v15_session(self, ct, scratch.as_flattened_mut(), out);
        super::wipe(scratch.as_flattened_mut());
        res
    }

    /// Constant-time PKCS#1 v1.5 decryption with implicit rejection **and** a
    /// pseudo-random output length, for callers that cannot pin an expected
    /// length: on padding failure `out` receives a key-bound pseudo-random
    /// message of pseudo-random length instead of an error, so neither the
    /// outcome nor the length is an oracle. `out` must be at least
    /// `LIMBS * 8 - 11` octets; the recovered length is returned.
    pub fn decrypt_pkcs1v15_implicit_into(
        &self,
        ct: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut scratch = KeyScratch::<LIMBS>::ZEROED;
        let res = super::emsa::decrypt_pkcs1v15_implicit(self, ct, scratch.as_flattened_mut(), out);
        super::wipe(scratch.as_flattened_mut());
        res
    }

    /// Decrypts an RSAES-OAEP ciphertext into `out`, returning the plaintext
    /// length.
    pub fn decrypt_oaep_into<D: Digest>(
        &self,
        ct: &[u8],
        label: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.decrypt_oaep_into_mgf::<D, D>(ct, label, out)
    }

    /// [`decrypt_oaep_into`](Self::decrypt_oaep_into) with a distinct MGF1
    /// hash `M` (`D` is the label hash). RFC 8017 §7.1 allows `M` to differ
    /// from `D`; the common case is `M == D`, which is
    /// [`decrypt_oaep_into`](Self::decrypt_oaep_into). Both must match the
    /// encryptor's pair.
    pub fn decrypt_oaep_into_mgf<D: Digest, M: Digest>(
        &self,
        ct: &[u8],
        label: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut scratch = KeyScratch::<LIMBS>::ZEROED;
        let res =
            super::emsa::decrypt_oaep::<D, M, _>(self, ct, label, scratch.as_flattened_mut(), out);
        super::wipe(scratch.as_flattened_mut());
        res
    }
}

impl<const LIMBS: usize> RsaPublicKey<LIMBS> {
    /// Verifies a PKCS#1 v1.5 signature over `msg`.
    ///
    /// Needs no caller buffer and no allocator: both `k`-octet scratch buffers
    /// are stack-allocated here, so this has the same signature as the
    /// `alloc` build's [`verify_pkcs1v15`][Self::verify_pkcs1v15] — that method
    /// is simply this one under a different name when `alloc` is on.
    #[cfg_attr(
        not(feature = "alloc"),
        doc = "",
        doc = "[Self::verify_pkcs1v15]: crate#no_std"
    )]
    pub fn verify_pkcs1v15_noalloc<D: Pkcs1Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut expected) = (KeyScratch::<LIMBS>::ZEROED, KeyScratch::<LIMBS>::ZEROED);
        super::emsa::verify_pkcs1v15::<D, _>(
            self,
            msg,
            sig,
            em.as_flattened_mut(),
            expected.as_flattened_mut(),
        )
    }

    /// Verifies an RSA-PSS signature over `msg`, requiring a salt of `D`'s
    /// output length. Stack-allocated scratch, no allocator.
    pub fn verify_pss_noalloc<D: Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_noalloc_mgf::<D, D>(msg, sig)
    }

    /// [`verify_pss_noalloc`](Self::verify_pss_noalloc) with a distinct MGF1
    /// hash `M` (`D` hashes the message and fixes the salt length). RFC 8017
    /// §8.1 allows `M` to differ from `D`; the common case is `M == D`, which
    /// is [`verify_pss_noalloc`](Self::verify_pss_noalloc).
    pub fn verify_pss_noalloc_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (KeyScratch::<LIMBS>::ZEROED, KeyScratch::<LIMBS>::ZEROED);
        super::emsa::verify_pss::<D, M, _>(
            self,
            msg,
            sig,
            em.as_flattened_mut(),
            db.as_flattened_mut(),
        )
    }

    /// Verifies an RSA-PSS signature requiring the salt to be exactly
    /// `salt_len` octets. Stack-allocated scratch, no allocator.
    pub fn verify_pss_with_salt_len_noalloc<D: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        self.verify_pss_with_salt_len_noalloc_mgf::<D, D>(msg, sig, salt_len)
    }

    /// [`verify_pss_with_salt_len_noalloc`](Self::verify_pss_with_salt_len_noalloc)
    /// with a distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from
    /// the message hash `D`). The common case is `M == D`, which is
    /// [`verify_pss_with_salt_len_noalloc`](Self::verify_pss_with_salt_len_noalloc).
    pub fn verify_pss_with_salt_len_noalloc_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (KeyScratch::<LIMBS>::ZEROED, KeyScratch::<LIMBS>::ZEROED);
        super::emsa::verify_pss_with_salt_len::<D, M, _>(
            self,
            msg,
            sig,
            salt_len,
            em.as_flattened_mut(),
            db.as_flattened_mut(),
        )
    }

    /// Verifies an RSA-PSS signature, recovering the salt length from the
    /// encoded message.
    pub fn verify_pss_any_salt_noalloc<D: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        self.verify_pss_any_salt_noalloc_mgf::<D, D>(msg, sig)
    }

    /// [`verify_pss_any_salt_noalloc`](Self::verify_pss_any_salt_noalloc)
    /// with a distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from
    /// the message hash `D`). The common case is `M == D`, which is
    /// [`verify_pss_any_salt_noalloc`](Self::verify_pss_any_salt_noalloc).
    pub fn verify_pss_any_salt_noalloc_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (KeyScratch::<LIMBS>::ZEROED, KeyScratch::<LIMBS>::ZEROED);
        super::emsa::verify_pss_any_salt::<D, M, _>(
            self,
            msg,
            sig,
            em.as_flattened_mut(),
            db.as_flattened_mut(),
        )
    }

    /// Verifies an RSASSA-PSS-SHAKE signature (RFC 8702; `X` is the hash
    /// and the mask generation function) with a salt of `X::OUTPUT_LEN`
    /// octets. Stack-allocated scratch, no allocator.
    pub fn verify_pss_shake_noalloc<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        self.verify_pss_shake_with_salt_len_noalloc::<X>(msg, sig, X::OUTPUT_LEN)
    }

    /// [`verify_pss_shake_noalloc`](Self::verify_pss_shake_noalloc)
    /// requiring the salt to be exactly `salt_len` octets.
    pub fn verify_pss_shake_with_salt_len_noalloc<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (KeyScratch::<LIMBS>::ZEROED, KeyScratch::<LIMBS>::ZEROED);
        super::emsa::verify_pss_shake::<X, _>(
            self,
            msg,
            sig,
            Some(salt_len),
            em.as_flattened_mut(),
            db.as_flattened_mut(),
        )
    }

    /// [`verify_pss_shake_noalloc`](Self::verify_pss_shake_noalloc)
    /// recovering the salt length from the encoded message.
    pub fn verify_pss_shake_any_salt_noalloc<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (KeyScratch::<LIMBS>::ZEROED, KeyScratch::<LIMBS>::ZEROED);
        super::emsa::verify_pss_shake::<X, _>(
            self,
            msg,
            sig,
            None,
            em.as_flattened_mut(),
            db.as_flattened_mut(),
        )
    }

    /// Encrypts `msg` with PKCS#1 v1.5 into `out` (exactly `LIMBS * 8` octets).
    ///
    /// `rng` must be a CSPRNG — the random padding is part of the security
    /// argument.
    pub fn encrypt_pkcs1v15_into<R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        super::emsa::encrypt_pkcs1v15(self, msg, rng, out)
    }

    /// Encrypts `msg` with RSAES-OAEP into `out` (exactly `LIMBS * 8` octets).
    pub fn encrypt_oaep_into<D: Digest, R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        label: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.encrypt_oaep_into_mgf::<D, D, R>(msg, label, rng, out)
    }

    /// [`encrypt_oaep_into`](Self::encrypt_oaep_into) with a distinct MGF1
    /// hash `M` (`D` hashes the label and sets the message capacity). RFC
    /// 8017 §7.1 allows `M` to differ from `D`; the common case is `M == D`,
    /// which is [`encrypt_oaep_into`](Self::encrypt_oaep_into).
    pub fn encrypt_oaep_into_mgf<D: Digest, M: Digest, R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        label: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        super::emsa::encrypt_oaep::<D, M, _, _>(self, msg, label, rng, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::Uint;
    use crate::hash::{Sha1, Sha256};
    use crate::rng::HmacDrbg;

    /// A 1024-bit key: quick to generate, yet large enough for PSS and OAEP
    /// with SHA-256, which need `2 * 32 + 2` octets of headroom.
    fn key() -> RsaPrivateKey<16> {
        let mut rng = HmacDrbg::<Sha256>::new(b"rsa-nobuf-tests", b"nonce", &[]);
        RsaPrivateKey::<16>::generate(Uint::from_u64(65537), &mut rng, 16)
    }

    #[test]
    fn pkcs1v15_sign_verify_roundtrip_no_alloc() {
        let sk = key();
        let pk = sk.public_key();
        let mut sig = [0u8; 128];
        sk.sign_pkcs1v15_into::<Sha256>(b"embedded", &mut sig)
            .unwrap();
        pk.verify_pkcs1v15_noalloc::<Sha256>(b"embedded", &sig)
            .unwrap();
        assert!(
            pk.verify_pkcs1v15_noalloc::<Sha256>(b"other", &sig)
                .is_err(),
            "signature must not verify over a different message"
        );
    }

    #[test]
    fn pss_sign_verify_roundtrip_no_alloc() {
        let sk = key();
        let pk = sk.public_key();
        let mut rng = HmacDrbg::<Sha256>::new(b"pss-salt", b"nonce", &[]);
        let mut sig = [0u8; 128];
        sk.sign_pss_into::<Sha256, _>(b"embedded", &mut rng, &mut sig)
            .unwrap();
        pk.verify_pss_noalloc::<Sha256>(b"embedded", &sig).unwrap();
        pk.verify_pss_any_salt_noalloc::<Sha256>(b"embedded", &sig)
            .unwrap();
        assert!(pk.verify_pss_noalloc::<Sha256>(b"other", &sig).is_err());
    }

    /// The `_mgf` twins: `<D, D>` is byte-identical to the single-digest
    /// form, and a `<SHA-256, MGF1-SHA-1>` signature / ciphertext is bound
    /// to that pair.
    #[test]
    fn mgf_twins_no_alloc() {
        let sk = key();
        let pk = sk.public_key();
        let drbg = || HmacDrbg::<Sha256>::new(b"nobuf-mgf", b"nonce", &[]);

        let (mut a, mut b) = ([0u8; 128], [0u8; 128]);
        sk.sign_pss_into::<Sha256, _>(b"m", &mut drbg(), &mut a)
            .unwrap();
        sk.sign_pss_into_mgf::<Sha256, Sha256, _>(b"m", &mut drbg(), &mut b)
            .unwrap();
        assert_eq!(a, b);
        sk.sign_pss_with_salt_len_into::<Sha256, _>(b"m", 16, &mut drbg(), &mut a)
            .unwrap();
        sk.sign_pss_with_salt_len_into_mgf::<Sha256, Sha256, _>(b"m", 16, &mut drbg(), &mut b)
            .unwrap();
        assert_eq!(a, b);
        pk.verify_pss_with_salt_len_noalloc_mgf::<Sha256, Sha256>(b"m", &a, 16)
            .unwrap();
        pk.verify_pss_any_salt_noalloc_mgf::<Sha256, Sha256>(b"m", &a)
            .unwrap();

        let mut sig = [0u8; 128];
        sk.sign_pss_into_mgf::<Sha256, Sha1, _>(b"m", &mut drbg(), &mut sig)
            .unwrap();
        pk.verify_pss_noalloc_mgf::<Sha256, Sha1>(b"m", &sig)
            .unwrap();
        pk.verify_pss_with_salt_len_noalloc_mgf::<Sha256, Sha1>(b"m", &sig, 32)
            .unwrap();
        pk.verify_pss_any_salt_noalloc_mgf::<Sha256, Sha1>(b"m", &sig)
            .unwrap();
        assert!(pk.verify_pss_noalloc::<Sha256>(b"m", &sig).is_err());
        assert!(
            pk.verify_pss_any_salt_noalloc_mgf::<Sha1, Sha256>(b"m", &sig)
                .is_err()
        );

        let (mut ca, mut cb) = ([0u8; 128], [0u8; 128]);
        pk.encrypt_oaep_into::<Sha256, _>(b"secret", b"l", &mut drbg(), &mut ca)
            .unwrap();
        pk.encrypt_oaep_into_mgf::<Sha256, Sha256, _>(b"secret", b"l", &mut drbg(), &mut cb)
            .unwrap();
        assert_eq!(ca, cb);
        let mut pt = [0u8; 128];
        let n = sk
            .decrypt_oaep_into_mgf::<Sha256, Sha256>(&ca, b"l", &mut pt)
            .unwrap();
        assert_eq!(&pt[..n], b"secret");

        let mut ct = [0u8; 128];
        pk.encrypt_oaep_into_mgf::<Sha256, Sha1, _>(b"secret", b"l", &mut drbg(), &mut ct)
            .unwrap();
        let n = sk
            .decrypt_oaep_into_mgf::<Sha256, Sha1>(&ct, b"l", &mut pt)
            .unwrap();
        assert_eq!(&pt[..n], b"secret");
        assert!(sk.decrypt_oaep_into::<Sha256>(&ct, b"l", &mut pt).is_err());
        assert!(
            sk.decrypt_oaep_into_mgf::<Sha256, Sha1>(&ct, b"x", &mut pt)
                .is_err()
        );
    }

    /// RFC 8702 SHAKE-PSS through the buffer-passing API, both SHAKEs.
    #[test]
    fn shake_pss_roundtrip_no_alloc() {
        use crate::hash::{Shake128, Shake256};
        let sk = key();
        let pk = sk.public_key();
        let mut rng = HmacDrbg::<Sha256>::new(b"nobuf-shake", b"nonce", &[]);
        let mut sig = [0u8; 128];
        sk.sign_pss_shake_into::<Shake128, _>(b"m", &mut rng, &mut sig)
            .unwrap();
        pk.verify_pss_shake_noalloc::<Shake128>(b"m", &sig).unwrap();
        pk.verify_pss_shake_with_salt_len_noalloc::<Shake128>(b"m", &sig, 32)
            .unwrap();
        pk.verify_pss_shake_any_salt_noalloc::<Shake128>(b"m", &sig)
            .unwrap();
        assert!(
            pk.verify_pss_shake_noalloc::<Shake128>(b"other", &sig)
                .is_err()
        );
        assert!(pk.verify_pss_shake_noalloc::<Shake256>(b"m", &sig).is_err());
        assert!(
            pk.verify_pss_noalloc::<crate::hash::Sha3_256>(b"m", &sig)
                .is_err()
        );

        // SHAKE256 (hLen = 64) still fits a 1024-bit modulus: 64 + 64 + 2 < 128.
        sk.sign_pss_shake_with_salt_len_into::<Shake256, _>(b"m", 16, &mut rng, &mut sig)
            .unwrap();
        pk.verify_pss_shake_with_salt_len_noalloc::<Shake256>(b"m", &sig, 16)
            .unwrap();
        pk.verify_pss_shake_any_salt_noalloc::<Shake256>(b"m", &sig)
            .unwrap();
        assert!(pk.verify_pss_shake_noalloc::<Shake256>(b"m", &sig).is_err());
        #[cfg(feature = "alloc")]
        pk.verify_pss_shake_with_salt_len::<Shake256>(b"m", &sig, 16)
            .unwrap();
    }

    #[test]
    fn pkcs1v15_encrypt_decrypt_roundtrip_no_alloc() {
        let sk = key();
        let pk = sk.public_key();
        let mut rng = HmacDrbg::<Sha256>::new(b"v15-pad", b"nonce", &[]);
        let mut ct = [0u8; 128];
        pk.encrypt_pkcs1v15_into(b"secret", &mut rng, &mut ct)
            .unwrap();
        let mut pt = [0u8; 128];
        let n = sk.decrypt_pkcs1v15_into(&ct, &mut pt).unwrap();
        assert_eq!(&pt[..n], b"secret");
    }

    #[test]
    fn oaep_encrypt_decrypt_roundtrip_no_alloc() {
        let sk = key();
        let pk = sk.public_key();
        let mut rng = HmacDrbg::<Sha256>::new(b"oaep-seed", b"nonce", &[]);
        let mut ct = [0u8; 128];
        pk.encrypt_oaep_into::<Sha256, _>(b"secret", b"label", &mut rng, &mut ct)
            .unwrap();
        let mut pt = [0u8; 128];
        let n = sk
            .decrypt_oaep_into::<Sha256>(&ct, b"label", &mut pt)
            .unwrap();
        assert_eq!(&pt[..n], b"secret");
        // A different label must not decrypt.
        assert!(
            sk.decrypt_oaep_into::<Sha256>(&ct, b"other", &mut pt)
                .is_err()
        );
    }

    /// RFC 8017 §7.2.2 step 1: a ciphertext representative outside `[0, n)`
    /// must be reported, not silently reduced mod `n` (release) or tripped
    /// over in `MontModulus::to_mont`'s debug assertion (debug builds).
    /// `0xff…ff` is `2^1024 − 1`, above every 1024-bit modulus.
    #[test]
    fn out_of_range_ciphertext_is_rejected() {
        // A key imported without primes: blinding is disabled, so the raw op
        // is a bare `modulus.pow(c, d)` and `c >= n` reaches `to_mont`
        // directly. `d` need not be the real exponent — the point is that the
        // range check fires before any modular arithmetic runs.
        let real = key();
        let sk = RsaPrivateKey::<16>::from_components(
            *real.public_key().modulus(),
            Uint::from_u64(65537),
            Uint::from_u64(3),
        );
        let ct = [0xffu8; 128];
        let mut pt = [0u8; 128];

        assert!(sk.decrypt_pkcs1v15_into(&ct, &mut pt).is_err());
        assert!(
            sk.decrypt_oaep_into::<Sha256>(&ct, b"label", &mut pt)
                .is_err()
        );

        // The session variant must preserve implicit rejection: an
        // out-of-range ciphertext looks exactly like bad padding, so it
        // returns the synthetic plaintext rather than an error.
        let mut out = [0u8; 48];
        sk.decrypt_pkcs1v15_session_into(&ct, &mut out).unwrap();
        assert!(out.iter().any(|&b| b != 0));
        let mut again = [0u8; 48];
        sk.decrypt_pkcs1v15_session_into(&ct, &mut again).unwrap();
        assert_eq!(out, again, "synthetic plaintext must be deterministic");

        // An in-range ciphertext still decrypts on a fully-formed key.
        let mut rng = HmacDrbg::<Sha256>::new(b"oor-inrange", b"nonce", &[]);
        let mut good = [0u8; 128];
        real.public_key()
            .encrypt_pkcs1v15_into(b"secret", &mut rng, &mut good)
            .unwrap();
        let n = real.decrypt_pkcs1v15_into(&good, &mut pt).unwrap();
        assert_eq!(&pt[..n], b"secret");

        // And a blinded (generated) key rejects the out-of-range ciphertext
        // just the same.
        assert!(real.decrypt_pkcs1v15_into(&ct, &mut pt).is_err());
        assert!(
            real.decrypt_oaep_into::<Sha256>(&ct, b"label", &mut pt)
                .is_err()
        );
    }

    /// A modulus that does not fill its type makes the `LIMBS * 8`-octet
    /// encoded messages wider than `n`, and the Montgomery kernels then drop
    /// their top limbs: PKCS#1 v1.5 encryption of a long message came out as
    /// deterministic textbook RSA of the message tail. Every scheme that
    /// sizes its block by the type must refuse such a key.
    #[test]
    fn modulus_narrower_than_the_type_is_refused() {
        // 1024-bit `n` in a 2048-bit type, a message longer than `n`.
        fn widen(v: &Uint<16>) -> Uint<32> {
            let mut l = [0u64; 32];
            l[..16].copy_from_slice(v.as_limbs());
            Uint::from_limbs(l)
        }
        let real = key();
        let (n, e) = (widen(real.modulus()), widen(real.exponent()));
        let pk = RsaPublicKey::<32>::new(n, e);
        let sk = RsaPrivateKey::<32>::from_components(n, e, widen(real.private_exponent()));
        let mut rng = HmacDrbg::<Sha256>::new(b"narrow-n", b"nonce", &[]);
        let err = Err(Error::InvalidKey);

        let mut out = [0u8; 256];
        let long = [0x5au8; 200];
        assert_eq!(pk.encrypt_pkcs1v15_into(&long, &mut rng, &mut out), err);
        assert_eq!(pk.encrypt_pkcs1v15_into(b"m", &mut rng, &mut out), err);
        assert_eq!(
            pk.encrypt_oaep_into::<Sha256, _>(b"m", b"", &mut rng, &mut out),
            err
        );
        assert_eq!(out, [0u8; 256], "nothing may be written for a refused key");
        assert_eq!(sk.sign_pkcs1v15_into::<Sha256>(b"m", &mut out), err);
        assert_eq!(pk.verify_pkcs1v15_noalloc::<Sha256>(b"m", &out), err);

        // 0 < ct < n, so only the width check can refuse it.
        let mut ct = [0u8; 256];
        ct[255] = 2;
        let mut pt = [0u8; 256];
        let err = Err(Error::InvalidKey);
        assert_eq!(sk.decrypt_pkcs1v15_into(&ct, &mut pt), err);
        assert_eq!(sk.decrypt_pkcs1v15_implicit_into(&ct, &mut pt), err);
        assert_eq!(sk.decrypt_oaep_into::<Sha256>(&ct, b"", &mut pt), err);
        assert_eq!(
            sk.decrypt_pkcs1v15_session_into(&ct, &mut pt[..48]),
            Err(Error::InvalidKey)
        );

        // PSS sizes its encoded message by the modulus: still usable.
        sk.sign_pss_into::<Sha256, _>(b"m", &mut rng, &mut out)
            .unwrap();
        pk.verify_pss_noalloc::<Sha256>(b"m", &out).unwrap();
    }

    /// The width bound is the octet length RFC 8017 calls `k`: a modulus that
    /// reaches into the top octet is usable, one bit less is not.
    #[test]
    fn modulus_width_bound_is_the_top_octet() {
        let mut rng = HmacDrbg::<Sha256>::new(b"narrow-n-bound", b"nonce", &[]);
        let mut out = [0u8; 32];
        for (top, want) in [(1u64 << 56, Ok(())), (1 << 55, Err(Error::InvalidKey))] {
            let pk = RsaPublicKey::<4>::new(
                Uint::from_limbs([0x1234_5679, 7, 9, top]),
                Uint::from_u64(65537),
            );
            assert_eq!(pk.encrypt_pkcs1v15_into(b"m", &mut rng, &mut out), want);
        }
    }

    #[test]
    fn implicit_rejection_fills_the_whole_buffer() {
        let sk = key();
        // Garbage ciphertext: the session variant must still return Ok and fill
        // `out` with the key-bound synthetic plaintext rather than erroring.
        let ct = [0x42u8; 128];
        let mut out = [0u8; 48];
        sk.decrypt_pkcs1v15_session_into(&ct, &mut out).unwrap();
        assert!(out.iter().any(|&b| b != 0), "fallback must be filled");
        // Deterministic for a given key and ciphertext.
        let mut again = [0u8; 48];
        sk.decrypt_pkcs1v15_session_into(&ct, &mut again).unwrap();
        assert_eq!(out, again);
    }

    /// The buffer-passing API and the allocating API must agree exactly — they
    /// share one implementation, and this pins that they stay wired to it.
    #[cfg(feature = "alloc")]
    #[test]
    fn into_api_matches_allocating_api() {
        let sk = key();
        let pk = sk.public_key();

        let mut sig = [0u8; 128];
        sk.sign_pkcs1v15_into::<Sha256>(b"agree", &mut sig).unwrap();
        // PKCS#1 v1.5 signing is deterministic, so the bytes must be identical.
        assert_eq!(
            sig.as_slice(),
            sk.sign_pkcs1v15::<Sha256>(b"agree").unwrap()
        );

        // PSS is randomized, so cross-verify instead of comparing bytes.
        pk.verify_pkcs1v15::<Sha256>(b"agree", &sig).unwrap();
        let mut rng = HmacDrbg::<Sha256>::new(b"x", b"n", &[]);
        let mut pss = [0u8; 128];
        sk.sign_pss_into::<Sha256, _>(b"agree", &mut rng, &mut pss)
            .unwrap();
        pk.verify_pss::<Sha256>(b"agree", &pss).unwrap();
    }
}
