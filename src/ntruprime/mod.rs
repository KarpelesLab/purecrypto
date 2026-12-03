//! NTRU Prime — Streamlined NTRU Prime (`sntrup`) and NTRU LPRime
//! (`ntrulpr`) key-encapsulation mechanisms, in all twelve parameter sets:
//!
//! | `p` | Streamlined NTRU Prime | NTRU LPRime |
//! |---|---|---|
//! | 653 | [`Sntrup653`] | [`Ntrulpr653`] |
//! | 761 | [`Sntrup761`] | [`Ntrulpr761`] |
//! | 857 | [`Sntrup857`] | [`Ntrulpr857`] |
//! | 953 | [`Sntrup953`] | [`Ntrulpr953`] |
//! | 1013 | [`Sntrup1013`] | [`Ntrulpr1013`] |
//! | 1277 | [`Sntrup1277`] | [`Ntrulpr1277`] |
//!
//! Each set has a decapsulation (secret) key type `…DecapsKey`, an
//! encapsulation (public) key type `…EncapsKey` and a `…Ciphertext` type,
//! all fixed-size byte arrays in the official encodings.
//!
//! # Specification
//!
//! This follows the NIST PQC **round-3** NTRU Prime submission, package
//! `ntruprime-20201007` (specification `ntruprime-20201007.pdf`, including
//! the round-3 parameter additions `p = 653, 857, 953, 1013, 1277`), from
//! <https://ntruprime.cr.yp.to/nist.html>: the round-3 KEM with the
//! plaintext-confirmation hash in the ciphertext, the `Encode`/`Decode`
//! radix encodings of `R/q` and rounded `R/q` elements, `Short_fromlist`
//! by sorting, SHA-512 based hashing with one-byte domain prefixes, and the
//! AES-256-CTR `Expand` of NTRU LPRime. `sntrup761` is the variant used by
//! OpenSSH's `sntrup761x25519-sha512` key exchange
//! (draft-ietf-sshm-ntruprime-ssh); its encodings and outputs are
//! byte-identical to OpenSSH's `sntrup761.c` and SUPERCOP's.
//!
//! # Security properties
//!
//! - Decapsulation uses implicit rejection: an invalid ciphertext yields a
//!   pseudo-random session key derived from the secret `rho`, never an
//!   error, and the re-encryption check and the selection run in constant
//!   time.
//! - Every operation on secret data is constant time: the reciprocals in
//!   `R/3` and `R/q` use the reference's fixed-iteration divstep
//!   algorithm, `Short_random` uses a data-oblivious sorting network, all
//!   reductions are branch-free multiplications, and comparisons and
//!   selections go through [`crate::ct`].
//! - Secret intermediates are wiped ([`crate::zeroize`]) and decapsulation
//!   keys are wiped on drop.
//! - The module is `no_std` and allocation-free: everything lives in
//!   fixed-size stack arrays (largest sets need roughly 40 KiB of stack).
//!
//! # Randomness
//!
//! Internally randomness is drawn in exactly the reference implementation's
//! `randombytes` call pattern, which is how the official NIST `PQCgenKAT`
//! known-answer files are reproduced. The public `generate` / `encapsulate`
//! entry points read the caller's RNG through a small buffer (a few large
//! reads instead of one 4-byte read per coefficient), so for a true random
//! source the output distribution is unchanged.
//!
//! # Test-vector coverage
//!
//! The official round-3 KAT files (`KAT/kem/*/kat_kem.rsp`, 100 entries per
//! set) are reproduced byte-for-byte with the NIST AES-256 CTR_DRBG: the
//! first entry of each set is checked in full and every entry through
//! per-field SHA3-256 digests (`testdata/ntruprime/`).

pub(crate) mod arith;
pub(crate) mod kem;
pub(crate) mod poly;

#[cfg(feature = "key")]
mod key_impl;

#[cfg(test)]
mod tests;

use crate::rng::RngCore;

/// Size in bytes of a shared secret (every NTRU Prime set).
pub const SHARED_SECRET_BYTES: usize = 32;

/// Errors from importing NTRU Prime keys and ciphertexts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The byte string has the wrong length for this parameter set.
    InvalidLength,
    /// The secret-key bytes are malformed: a small-polynomial field is out
    /// of range, or the cached public-key hash does not match the embedded
    /// public key.
    InvalidSecretKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidLength => f.write_str("NTRU Prime: wrong encoding length"),
            Error::InvalidSecretKey => f.write_str("NTRU Prime: malformed secret key"),
        }
    }
}

impl core::error::Error for Error {}

/// Serves small `fill_bytes` requests from large reads of the caller's RNG
/// (the reference asks for 4 bytes per coefficient). Wiped on drop.
struct BufferedRng<'a, R: RngCore + ?Sized> {
    inner: &'a mut R,
    buf: [u8; 512],
    pos: usize,
}

impl<'a, R: RngCore + ?Sized> BufferedRng<'a, R> {
    fn new(inner: &'a mut R) -> Self {
        BufferedRng {
            inner,
            buf: [0; 512],
            pos: 512,
        }
    }
}

impl<R: RngCore + ?Sized> RngCore for BufferedRng<'_, R> {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut off = 0;
        while off < dest.len() {
            if self.pos == self.buf.len() {
                self.inner.fill_bytes(&mut self.buf);
                self.pos = 0;
            }
            let n = (dest.len() - off).min(self.buf.len() - self.pos);
            dest[off..off + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            // Consumed randomness must not linger.
            crate::zeroize::Zeroize::zeroize(&mut self.buf[self.pos..self.pos + n]);
            self.pos += n;
            off += n;
        }
    }
}

impl<R: RngCore + ?Sized> Drop for BufferedRng<'_, R> {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.buf);
    }
}

/// Emits the marker and the key / ciphertext types shared by both families.
macro_rules! ntruprime_types {
    (
        $set_doc:literal, $marker:ident, $dk:ident, $ek:ident, $ct:ident,
        $pk_size:expr, $sk_size:expr, $ct_size:expr
    ) => {
        #[doc = concat!("Marker for the ", $set_doc, " parameter set; carries no data.")]
        #[derive(Clone, Copy, Debug)]
        pub struct $marker;

        impl $marker {
            /// Encapsulation (public) key size in bytes.
            pub const ENCAPS_KEY_BYTES: usize = $pk_size;
            /// Decapsulation (secret) key size in bytes.
            pub const DECAPS_KEY_BYTES: usize = $sk_size;
            /// Ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = $ct_size;
        }

        #[doc = concat!("An ", $set_doc, " encapsulation (public) key.")]
        #[derive(Clone, Copy)]
        // Field 1 caches `Hash4(pk)`, a pure function of field 0, so
        // encapsulation does not rehash the key every time.
        pub struct $ek([u8; $pk_size], [u8; 32]);

        impl PartialEq for $ek {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl Eq for $ek {}

        impl core::fmt::Debug for $ek {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($ek)).field(&self.0).finish()
            }
        }

        #[doc = concat!("An ", $set_doc, " decapsulation (secret) key, in the reference encoding")]
        /// (which embeds the public key, the implicit-rejection secret `rho`
        /// and the public-key hash). Wiped on drop.
        #[derive(Clone)]
        pub struct $dk([u8; $sk_size]);

        impl core::fmt::Debug for $dk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($dk), "(..)"))
            }
        }

        impl Drop for $dk {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
            }
        }

        impl crate::zeroize::ZeroizeOnDrop for $dk {}

        #[doc = concat!("An ", $set_doc, " ciphertext (including the 32-byte confirmation hash).")]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $ct([u8; $ct_size]);

        impl $ek {
            /// Encapsulation-key size in bytes.
            pub const BYTES: usize = $pk_size;

            /// Restores an encapsulation key from its encoding. Any byte
            /// string of the right length is accepted: `Decode` reduces every
            /// coefficient into range, exactly as the reference does.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; $pk_size] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
                Ok(Self::from_array(arr))
            }

            /// Restores an encapsulation key from a fixed-size encoding.
            pub fn from_array(bytes: [u8; $pk_size]) -> Self {
                let cache = kem::pk_cache(&bytes);
                $ek(bytes, cache)
            }

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; $pk_size] {
                self.0
            }

            /// The byte encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8; $pk_size] {
                &self.0
            }
        }

        impl $dk {
            /// Encapsulation-key size in bytes.
            pub const ENCAPS_KEY_BYTES: usize = $pk_size;
            /// Decapsulation-key size in bytes.
            pub const DECAPS_KEY_BYTES: usize = $sk_size;
            /// Ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = $ct_size;

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; $sk_size] {
                self.0
            }

            /// The matching encapsulation key (embedded in the secret key).
            pub fn encapsulation_key(&self) -> $ek {
                let mut pk = [0u8; $pk_size];
                pk.copy_from_slice(&self.0[Self::PK_OFFSET..Self::PK_OFFSET + $pk_size]);
                let mut cache = [0u8; 32];
                cache.copy_from_slice(&self.0[$sk_size - 32..]);
                $ek(pk, cache)
            }

            /// Restores a decapsulation key from its encoding, checking that
            /// every small-polynomial field is in range and that the cached
            /// public-key hash matches the embedded public key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let arr: [u8; $sk_size] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
                let key = $dk(arr);
                if !key.small_fields_canonical() {
                    return Err(Error::InvalidSecretKey);
                }
                let pk = &key.0[Self::PK_OFFSET..Self::PK_OFFSET + $pk_size];
                if kem::pk_cache(pk) != key.0[$sk_size - 32..] {
                    return Err(Error::InvalidSecretKey);
                }
                Ok(key)
            }
        }

        impl $ct {
            /// Ciphertext size in bytes.
            pub const BYTES: usize = $ct_size;

            /// Restores a ciphertext from its encoding (length check only;
            /// malformed ciphertexts are handled by implicit rejection).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                Ok($ct(bytes.try_into().map_err(|_| Error::InvalidLength)?))
            }

            /// Wraps a fixed-size ciphertext encoding.
            pub fn from_array(bytes: [u8; $ct_size]) -> Self {
                $ct(bytes)
            }

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; $ct_size] {
                self.0
            }

            /// The byte encoding, borrowed.
            pub fn as_bytes(&self) -> &[u8; $ct_size] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $ct {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $ek {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
    };
}

/// One Streamlined NTRU Prime parameter set.
macro_rules! sntrup_set {
    ($set_doc:literal, $marker:ident, $dk:ident, $ek:ident, $ct:ident, $p:expr, $q:expr, $w:expr) => {
        ntruprime_types!(
            $set_doc,
            $marker,
            $dk,
            $ek,
            $ct,
            { kem::sntrup_pk_bytes($p, $q) },
            { kem::sntrup_sk_bytes($p, $q) },
            { kem::sntrup_ct_bytes($p, $q) }
        );

        impl $dk {
            /// Offset of the embedded public key: after `f` and `1/g`.
            const PK_OFFSET: usize = 2 * arith::small_bytes($p);

            /// Generates a fresh key pair from `rng`, which must be a
            /// cryptographically secure generator.
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> ($dk, $ek) {
                let mut rng = BufferedRng::new(rng);
                Self::generate_unbuffered(&mut rng)
            }

            /// Key generation drawing randomness in the reference call
            /// pattern (for known-answer tests).
            pub(crate) fn generate_unbuffered<R: RngCore + ?Sized>(rng: &mut R) -> ($dk, $ek) {
                let mut pk = [0u8; $ek::BYTES];
                let mut sk = $dk([0u8; Self::DECAPS_KEY_BYTES]);
                kem::sntrup_keygen::<$p, $q, $w, R>(rng, &mut pk, &mut sk.0);
                let ek = $ek::from_array(pk);
                (sk, ek)
            }

            /// Decapsulates `ct`, returning the 32-byte shared secret. An
            /// invalid ciphertext yields a pseudo-random value (implicit
            /// rejection), never an error.
            pub fn decapsulate(&self, ct: &$ct) -> [u8; SHARED_SECRET_BYTES] {
                kem::sntrup_decap::<$p, $q, $w>(&ct.0, &self.0)
            }

            /// Marks the secret fields (`f`, `1/g`, `rho`) secret for the
            /// Valgrind harness; the embedded public key and its hash stay
            /// public.
            #[cfg(feature = "__ct-check")]
            #[allow(dead_code)]
            pub(crate) fn ct_classify_secrets(&self) {
                let sb = arith::small_bytes($p);
                let rho = 2 * sb + $ek::BYTES;
                crate::ct::classify(&self.0[..2 * sb]);
                crate::ct::classify(&self.0[rho..rho + sb]);
            }

            fn small_fields_canonical(&self) -> bool {
                let sb = arith::small_bytes($p);
                arith::small_is_canonical(&self.0[..sb])
                    && arith::small_is_canonical(&self.0[sb..2 * sb])
            }
        }

        impl $ek {
            /// Encapsulates to a fresh shared secret, returning
            /// `(ciphertext, shared_secret)`. `rng` must be a
            /// cryptographically secure generator.
            pub fn encapsulate<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
            ) -> ($ct, [u8; SHARED_SECRET_BYTES]) {
                let mut rng = BufferedRng::new(rng);
                self.encapsulate_unbuffered(&mut rng)
            }

            /// Encapsulation drawing randomness in the reference call
            /// pattern (for known-answer tests).
            pub(crate) fn encapsulate_unbuffered<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
            ) -> ($ct, [u8; SHARED_SECRET_BYTES]) {
                let mut ct = [0u8; $ct::BYTES];
                let ss = kem::sntrup_encap::<$p, $q, $w, R>(rng, &self.0, &self.1, &mut ct);
                ($ct(ct), ss)
            }
        }
    };
}

/// One NTRU LPRime parameter set.
macro_rules! ntrulpr_set {
    (
        $set_doc:literal, $marker:ident, $dk:ident, $ek:ident, $ct:ident,
        $p:expr, $q:expr, $w:expr, $tau0:expr, $tau1:expr, $tau2:expr, $tau3:expr
    ) => {
        ntruprime_types!(
            $set_doc,
            $marker,
            $dk,
            $ek,
            $ct,
            { kem::lpr_pk_bytes($p, $q) },
            { kem::lpr_sk_bytes($p, $q) },
            { kem::lpr_ct_bytes($p, $q) }
        );

        impl $dk {
            /// Offset of the embedded public key: after `a`.
            const PK_OFFSET: usize = arith::small_bytes($p);

            /// Generates a fresh key pair from `rng`, which must be a
            /// cryptographically secure generator.
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> ($dk, $ek) {
                let mut rng = BufferedRng::new(rng);
                Self::generate_unbuffered(&mut rng)
            }

            /// Key generation drawing randomness in the reference call
            /// pattern (for known-answer tests).
            pub(crate) fn generate_unbuffered<R: RngCore + ?Sized>(rng: &mut R) -> ($dk, $ek) {
                let mut pk = [0u8; $ek::BYTES];
                let mut sk = $dk([0u8; Self::DECAPS_KEY_BYTES]);
                kem::lpr_keygen::<$p, $q, $w, R>(rng, &mut pk, &mut sk.0);
                let ek = $ek::from_array(pk);
                (sk, ek)
            }

            /// Decapsulates `ct`, returning the 32-byte shared secret. An
            /// invalid ciphertext yields a pseudo-random value (implicit
            /// rejection), never an error.
            pub fn decapsulate(&self, ct: &$ct) -> [u8; SHARED_SECRET_BYTES] {
                kem::lpr_decap::<$p, $q, $w, $tau0, $tau1, $tau2, $tau3>(&ct.0, &self.0)
            }

            /// Marks the secret fields (`a`, `rho`) secret for the Valgrind
            /// harness; the embedded public key and its hash stay public.
            #[cfg(feature = "__ct-check")]
            #[allow(dead_code)]
            pub(crate) fn ct_classify_secrets(&self) {
                let sb = arith::small_bytes($p);
                let rho = sb + $ek::BYTES;
                crate::ct::classify(&self.0[..sb]);
                crate::ct::classify(&self.0[rho..Self::DECAPS_KEY_BYTES - 32]);
            }

            fn small_fields_canonical(&self) -> bool {
                arith::small_is_canonical(&self.0[..arith::small_bytes($p)])
            }
        }

        impl $ek {
            /// Encapsulates to a fresh shared secret, returning
            /// `(ciphertext, shared_secret)`. `rng` must be a
            /// cryptographically secure generator.
            pub fn encapsulate<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
            ) -> ($ct, [u8; SHARED_SECRET_BYTES]) {
                let mut rng = BufferedRng::new(rng);
                self.encapsulate_unbuffered(&mut rng)
            }

            /// Encapsulation drawing randomness in the reference call
            /// pattern (for known-answer tests).
            pub(crate) fn encapsulate_unbuffered<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
            ) -> ($ct, [u8; SHARED_SECRET_BYTES]) {
                let mut ct = [0u8; $ct::BYTES];
                let ss =
                    kem::lpr_encap::<$p, $q, $w, $tau0, $tau1, R>(rng, &self.0, &self.1, &mut ct);
                ($ct(ct), ss)
            }
        }
    };
}

sntrup_set!(
    "sntrup653",
    Sntrup653,
    Sntrup653DecapsKey,
    Sntrup653EncapsKey,
    Sntrup653Ciphertext,
    653,
    4621,
    288
);
sntrup_set!(
    "sntrup761",
    Sntrup761,
    Sntrup761DecapsKey,
    Sntrup761EncapsKey,
    Sntrup761Ciphertext,
    761,
    4591,
    286
);
sntrup_set!(
    "sntrup857",
    Sntrup857,
    Sntrup857DecapsKey,
    Sntrup857EncapsKey,
    Sntrup857Ciphertext,
    857,
    5167,
    322
);
sntrup_set!(
    "sntrup953",
    Sntrup953,
    Sntrup953DecapsKey,
    Sntrup953EncapsKey,
    Sntrup953Ciphertext,
    953,
    6343,
    396
);
sntrup_set!(
    "sntrup1013",
    Sntrup1013,
    Sntrup1013DecapsKey,
    Sntrup1013EncapsKey,
    Sntrup1013Ciphertext,
    1013,
    7177,
    448
);
sntrup_set!(
    "sntrup1277",
    Sntrup1277,
    Sntrup1277DecapsKey,
    Sntrup1277EncapsKey,
    Sntrup1277Ciphertext,
    1277,
    7879,
    492
);

ntrulpr_set!(
    "ntrulpr653",
    Ntrulpr653,
    Ntrulpr653DecapsKey,
    Ntrulpr653EncapsKey,
    Ntrulpr653Ciphertext,
    653,
    4621,
    252,
    2175,
    113,
    2031,
    290
);
ntrulpr_set!(
    "ntrulpr761",
    Ntrulpr761,
    Ntrulpr761DecapsKey,
    Ntrulpr761EncapsKey,
    Ntrulpr761Ciphertext,
    761,
    4591,
    250,
    2156,
    114,
    2007,
    287
);
ntrulpr_set!(
    "ntrulpr857",
    Ntrulpr857,
    Ntrulpr857DecapsKey,
    Ntrulpr857EncapsKey,
    Ntrulpr857Ciphertext,
    857,
    5167,
    281,
    2433,
    101,
    2265,
    324
);
ntrulpr_set!(
    "ntrulpr953",
    Ntrulpr953,
    Ntrulpr953DecapsKey,
    Ntrulpr953EncapsKey,
    Ntrulpr953Ciphertext,
    953,
    6343,
    345,
    2997,
    82,
    2798,
    400
);
ntrulpr_set!(
    "ntrulpr1013",
    Ntrulpr1013,
    Ntrulpr1013DecapsKey,
    Ntrulpr1013EncapsKey,
    Ntrulpr1013Ciphertext,
    1013,
    7177,
    392,
    3367,
    73,
    3143,
    449
);
ntrulpr_set!(
    "ntrulpr1277",
    Ntrulpr1277,
    Ntrulpr1277DecapsKey,
    Ntrulpr1277EncapsKey,
    Ntrulpr1277Ciphertext,
    1277,
    7879,
    429,
    3724,
    66,
    3469,
    496
);
