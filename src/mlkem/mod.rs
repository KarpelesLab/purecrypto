//! ML-KEM — the FIPS 203 module-lattice key-encapsulation mechanism (the
//! standardized form of Kyber), in all three parameter sets:
//!
//!  - [`MlKem512`]  / [`MlKem512DecapsKey`]  / [`MlKem512EncapsKey`]  / [`MlKem512Ciphertext`]
//!  - [`MlKem768`]  / [`MlKem768DecapsKey`]  / [`MlKem768EncapsKey`]  / [`MlKem768Ciphertext`]
//!  - [`MlKem1024`] / [`MlKem1024DecapsKey`] / [`MlKem1024EncapsKey`] / [`MlKem1024Ciphertext`]
//!
//! This is a `no_std`, allocation-free implementation: keys, ciphertexts and
//! all intermediate state live on the stack as fixed-size arrays.
//! PKCS#8 and SPKI codecs require both `der` and `alloc`.
//! Randomness is supplied through the [`RngCore`] trait;
//! deterministic constructors (`from_seeds`, `encapsulate_deterministic`)
//! expose the FIPS 203 internal functions for known-answer testing.
//!
//! Decapsulation never branches on secret data: the Fujisaki–Okamoto
//! re-encryption check and the implicit-rejection fallback both run in
//! constant time (see the `kem` submodule).
//!
//! # Test-vector coverage
//!
//! Unit tests cover the FIPS 203 reference flow at all three parameter
//! sets, backed by **NIST ACVP** keyGen / encapDecap vectors extracted from
//! the ACVP-Server corpus (`testdata/mlkem{512,768,1024}_{keygen,encap,decap}.kat`,
//! a trimmed slice of the multi-megabyte upstream set). These are
//! complemented by deterministic constructors (`from_seeds`,
//! `encapsulate_deterministic`) and OpenSSL 3.5 byte-compatibility fixtures,
//! making the algorithm testable against external implementations.

pub(crate) mod indcpa;
pub(crate) mod kem;
pub(crate) mod poly;

/// Returned by the per-variant `EncapsKey::from_bytes_validated` constructor
/// when the supplied encapsulation-key bytes contain off-modulus coefficients
/// (FIPS 203 §7.2 "Encapsulation key check" failure).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncapsKeyCheckError;

impl core::fmt::Display for EncapsKeyCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ML-KEM encapsulation key has off-modulus coefficients (FIPS 203 §7.2)")
    }
}

impl core::error::Error for EncapsKeyCheckError {}

use crate::rng::RngCore;

/// DER tag-length-value whose content is the concatenation of `parts`, for
/// secret content (the private-key encodings below).
///
/// Unlike [`crate::der::encode_tlv`] over a `concat()`, every buffer holding
/// key bytes is allocated once at its final size — so no reallocation leaves
/// an unwiped copy behind — and is wiped on drop. Byte-for-byte the same
/// encoding as the generic writer.
#[cfg(all(feature = "alloc", feature = "der"))]
fn secret_tlv(tag: u8, parts: &[&[u8]]) -> crate::zeroize::Zeroizing<alloc::vec::Vec<u8>> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    // Length octets of the long form (unused below 0x80).
    let n = (usize::BITS - len.leading_zeros()).div_ceil(8) as usize;
    let mut out = crate::zeroize::Zeroizing::new(alloc::vec::Vec::with_capacity(2 + n + len));
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        out.push(0x80 | n as u8);
        for i in (0..n).rev() {
            out.push((len >> (8 * i)) as u8);
        }
    }
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// Marker for one ML-KEM parameter set; carries no data, only used to choose
/// among the typed APIs by name.
pub struct MlKem512;
/// Marker for ML-KEM-768 (the default and most widely deployed set).
pub struct MlKem768;
/// Marker for ML-KEM-1024 (highest security level).
pub struct MlKem1024;

/// Size in bytes of an ML-KEM-768 encapsulation key (kept for back-compat).
pub const ENCAPS_KEY_BYTES: usize = kem::ek_bytes(3);
/// Size in bytes of an ML-KEM-768 decapsulation key (kept for back-compat).
pub const DECAPS_KEY_BYTES: usize = kem::dk_bytes(3);
/// Size in bytes of an ML-KEM-768 ciphertext (kept for back-compat).
pub const CIPHERTEXT_BYTES: usize = kem::ct_bytes(3, 10, 4);
/// Size in bytes of a shared secret (same across all ML-KEM sets).
pub const SHARED_SECRET_BYTES: usize = 32;

#[cfg(feature = "key")]
mod key_impl;

#[cfg(all(feature = "alloc", feature = "der"))]
mod oids {
    /// `id-alg-ml-kem-512`  — 2.16.840.1.101.3.4.4.1.
    pub(crate) const ML_KEM_512: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 4, 1];
    /// `id-alg-ml-kem-768`  — 2.16.840.1.101.3.4.4.2.
    pub(crate) const ML_KEM_768: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 4, 2];
    /// `id-alg-ml-kem-1024` — 2.16.840.1.101.3.4.4.3.
    pub(crate) const ML_KEM_1024: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 4, 3];
}

/// Emits the per-set newtype wrappers and impls for one ML-KEM parameter set.
///
/// `$ek_size`, `$dk_size`, `$ct_size` are passed alongside the FIPS 203
/// (K, η₁, η₂, dᵤ, dᵥ) tuple — Rust const generics can't (yet, stably) compute
/// array sizes from other const params, so we name them at the macro call site.
macro_rules! ml_kem_set {
    (
        $set_doc:literal,
        $dk_name:ident, $ek_name:ident, $ct_name:ident,
        $k:expr, $eta1:expr, $eta2:expr, $du:expr, $dv:expr,
        $ek_size:expr, $dk_size:expr, $ct_size:expr,
        $oid:ident
    ) => {
        #[doc = concat!("An ", $set_doc, " encapsulation (public) key.")]
        #[derive(Clone, Copy)]
        // Field 1 caches `H(ek)` (FIPS 203 Algorithm 17, line 1), a pure
        // function of field 0, so encapsulation does not rehash the whole key
        // every time. Equality and `Debug` look at the encoding only.
        pub struct $ek_name([u8; $ek_size], [u8; 32]);

        impl PartialEq for $ek_name {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl Eq for $ek_name {}

        impl core::fmt::Debug for $ek_name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($ek_name)).field(&self.0).finish()
            }
        }

        #[doc = concat!("An ", $set_doc, " decapsulation (secret) key.")]
        #[derive(Clone)]
        // Field 0 is the FIPS 203 expanded decapsulation key. Field 1 is the
        // 64-byte generation seed `d‖z`, retained when known so the PKCS#8
        // encoder can emit the LAMPS `both` (seed-priv) form OpenSSL 3.5 writes
        // by default; `None` for keys imported from expanded bytes, which can
        // only re-emit `expandedKey`.
        pub struct $dk_name([u8; $dk_size], Option<[u8; 64]>);

        #[doc = concat!("An ", $set_doc, " ciphertext.")]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $ct_name([u8; $ct_size]);

        impl $dk_name {
            /// Encapsulation-key size in bytes.
            pub const ENCAPS_KEY_BYTES: usize = $ek_size;
            /// Decapsulation-key size in bytes.
            pub const DECAPS_KEY_BYTES: usize = $dk_size;
            /// Ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = $ct_size;

            /// Generates a fresh key pair from `rng` (32 bytes each of `d` and `z`).
            ///
            /// `rng` SHOULD be a cryptographically secure CSPRNG (see
            /// [`CryptoRng`](crate::rng::CryptoRng)). The bound is left at
            /// [`RngCore`] only so the TLS / DTLS handshake layers can
            /// thread a single shared RNG type through hybrid key-share
            /// generation; production callers should pass `OsRng` or an
            /// HMAC-DRBG seeded from one.
            pub fn generate<R: RngCore>(rng: &mut R) -> ($dk_name, $ek_name) {
                let mut d = [0u8; 32];
                let mut z = [0u8; 32];
                rng.fill_bytes(&mut d);
                rng.fill_bytes(&mut z);
                let pair = Self::from_seeds(&d, &z);
                // The returned key retains its own copy of `d‖z` (zeroized on
                // drop) so it can be exported in the LAMPS seed-priv PKCS#8 form;
                // wipe these local copies regardless.
                crate::zeroize::Zeroize::zeroize(&mut d);
                crate::zeroize::Zeroize::zeroize(&mut z);
                pair
            }

            /// Deterministically derives a key pair from `(d, z)`
            /// (ML-KEM.KeyGen_internal). Intended for testing.
            pub fn from_seeds(d: &[u8; 32], z: &[u8; 32]) -> ($dk_name, $ek_name) {
                let mut ek = [0u8; $ek_size];
                // The returned key gets its own copy of `dk` and `d‖z`; these
                // are wiped on the way out.
                let mut dk = crate::zeroize::Zeroizing::new([0u8; $dk_size]);
                kem::keygen::<$k, $eta1>(d, z, &mut ek, &mut *dk);
                let mut seed = crate::zeroize::Zeroizing::new([0u8; 64]);
                seed[..32].copy_from_slice(d);
                seed[32..].copy_from_slice(z);
                // keygen just wrote H(ek) into dk, right after ek.
                let pke_dk = 384 * $k;
                let mut hek = [0u8; 32];
                hek.copy_from_slice(&dk[pke_dk + $ek_size..pke_dk + $ek_size + 32]);
                ($dk_name(*dk, Some(*seed)), $ek_name(ek, hek))
            }

            /// The matching encapsulation key.
            pub fn encapsulation_key(&self) -> $ek_name {
                let pke_dk = 384 * $k;
                let mut ek = [0u8; $ek_size];
                ek.copy_from_slice(&self.0[pke_dk..pke_dk + $ek_size]);
                // Hashed afresh rather than copied from dk: an expanded dk
                // imported with `from_bytes` is not checked for H(ek).
                $ek_name::from_array(ek)
            }

            /// Decapsulates `ct`, returning the 32-byte shared secret. On an
            /// invalid ciphertext this returns a pseudo-random value (implicit
            /// rejection), not an error — the difference is unobservable to
            /// the sender.
            pub fn decapsulate(&self, ct: &$ct_name) -> [u8; SHARED_SECRET_BYTES] {
                kem::decaps::<$k, $eta1, $eta2, $du, $dv>(&self.0, &ct.0)
            }

            /// Restores a decapsulation key from its byte encoding.
            /// **No validation.** Use
            /// [`from_bytes_validated`](Self::from_bytes_validated) when
            /// the bytes come from an untrusted source.
            pub fn from_bytes(bytes: [u8; $dk_size]) -> Self {
                $dk_name(bytes, None)
            }

            /// FIPS 203 §7.3 "Decapsulation key check": confirms that the
            /// SHA3-256 hash of the embedded encapsulation key matches
            /// the H(ek) field stored at offset `pke_dk + ek_size` of the
            /// decapsulation key, and (§7.2, applied to the embedded key)
            /// that every 12-bit coefficient of its t̂ vector is below q.
            /// This guards against a corrupted / adversarially-modified key
            /// file that would otherwise produce wrong shared secrets at
            /// decapsulation time, and keeps the key handed out by
            /// [`encapsulation_key`](Self::encapsulation_key) one that the
            /// encapsulation key type's own `from_bytes_validated` would
            /// itself accept.
            pub fn from_bytes_validated(
                bytes: [u8; $dk_size],
            ) -> Result<Self, crate::mlkem::EncapsKeyCheckError> {
                use crate::hash::Digest;
                let pke_dk = 384 * $k;
                let ek_start = pke_dk;
                let ek_end = ek_start + $ek_size;
                // H(ek) is the 32-byte SHA3-256 hash placed right after
                // the embedded encapsulation key, per FIPS 203 §7.3.
                let h_start = ek_end;
                let h_end = h_start + 32;
                // Defensive: a malformed bytes slice short of these
                // bounds is structurally impossible (the array length is
                // fixed at $dk_size), but assert anyway so a future
                // size mistake fails loudly rather than silently passing.
                assert!(h_end <= $dk_size);
                let mut hasher = crate::hash::Sha3_256::new();
                hasher.update(&bytes[ek_start..ek_end]);
                let h = hasher.finalize();
                if h.as_ref() != &bytes[h_start..h_end] {
                    return Err(crate::mlkem::EncapsKeyCheckError);
                }
                // §7.2 modulus check on the embedded ek's polynomial vector
                // (the first `384 * k` bytes of the ek; the trailing `rho`
                // seed is opaque). A consistent H(ek) only proves the two
                // fields match, not that the ek is well-formed.
                for i in 0..$k {
                    let chunk = &bytes[ek_start + 384 * i..ek_start + 384 * (i + 1)];
                    if !crate::mlkem::poly::is_canonical(chunk) {
                        return Err(crate::mlkem::EncapsKeyCheckError);
                    }
                }
                Ok($dk_name(bytes, None))
            }

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; $dk_size] {
                self.0
            }
        }

        // FIPS 203 §3.3 mandates that decapsulation-key material be
        // zeroed before deallocation. `crate::zeroize::Zeroize` overwrites
        // the bytes with volatile stores plus a compiler fence, which the
        // optimizer may not eliminate as dead stores.
        impl Drop for $dk_name {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
                // The retained seed `d‖z` reconstructs the whole key, so it is
                // just as sensitive — wipe it too.
                if let Some(seed) = &mut self.1 {
                    crate::zeroize::Zeroize::zeroize(seed);
                }
            }
        }

        impl $ek_name {
            /// Encapsulation-key size in bytes.
            pub const BYTES: usize = $ek_size;

            /// Encapsulates to a fresh shared secret, returning `(ciphertext, secret)`.
            ///
            /// `rng` SHOULD be a cryptographically secure CSPRNG (see
            /// [`CryptoRng`](crate::rng::CryptoRng)) — the shared secret
            /// derives from `m`, so a predictable `rng` directly compromises
            /// the secret. The bound is left at [`RngCore`] only so the TLS
            /// / DTLS handshake layers can thread a single shared RNG type;
            /// production callers should pass `OsRng` or an HMAC-DRBG seeded
            /// from one.
            pub fn encapsulate<R: RngCore>(
                &self,
                rng: &mut R,
            ) -> ($ct_name, [u8; SHARED_SECRET_BYTES]) {
                let mut m = [0u8; 32];
                rng.fill_bytes(&mut m);
                let out = self.encapsulate_deterministic(&m);
                // `m` (with the public `H(ek)`) fully determines the shared
                // secret; wipe it before it drops, mirroring `generate`.
                crate::zeroize::Zeroize::zeroize(&mut m);
                out
            }

            /// Encapsulates with an explicit message `m` (ML-KEM.Encaps_internal).
            /// Intended for testing.
            pub fn encapsulate_deterministic(
                &self,
                m: &[u8; 32],
            ) -> ($ct_name, [u8; SHARED_SECRET_BYTES]) {
                let mut ct = [0u8; $ct_size];
                let ss = kem::encaps::<$k, $eta1, $eta2, $du, $dv>(&self.0, &self.1, m, &mut ct);
                ($ct_name(ct), ss)
            }

            /// Restores an encapsulation key from its byte encoding.
            ///
            /// **No validation.** Use [`from_bytes_validated`](Self::from_bytes_validated)
            /// when the bytes come from an untrusted source — FIPS 203 §7.2
            /// requires verifying that every 12-bit coefficient is in `[0, q)`
            /// (re-encoding round-trip), otherwise an attacker can supply
            /// off-modulus EKs as an oracle into the encapsulator's noise.
            pub fn from_bytes(bytes: [u8; $ek_size]) -> Self {
                $ek_name::from_array(bytes)
            }

            fn from_array(ek: [u8; $ek_size]) -> Self {
                let hek = crate::hash::sha3_256(&ek);
                $ek_name(ek, hek)
            }

            /// FIPS 203 §7.2 "Encapsulation key check": confirms
            /// `ByteEncode₁₂(ByteDecode₁₂(t)) == t` — i.e. every 12-bit
            /// coefficient of the polynomial-vector portion of the EK is in
            /// `[0, q)` (the trailing 32-byte `rho` is opaque and not
            /// checked). Returns the validated key on success.
            pub fn from_bytes_validated(
                bytes: [u8; $ek_size],
            ) -> Result<Self, crate::mlkem::EncapsKeyCheckError> {
                const POLYBYTES_LOCAL: usize = 384;
                let polyvec = &bytes[..POLYBYTES_LOCAL * $k];
                for i in 0..$k {
                    let chunk = &polyvec[i * POLYBYTES_LOCAL..(i + 1) * POLYBYTES_LOCAL];
                    if !crate::mlkem::poly::is_canonical(chunk) {
                        return Err(crate::mlkem::EncapsKeyCheckError);
                    }
                }
                Ok($ek_name::from_array(bytes))
            }

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; $ek_size] {
                self.0
            }
        }

        impl $ct_name {
            /// Ciphertext size in bytes.
            pub const BYTES: usize = $ct_size;

            /// Restores a ciphertext from its byte encoding.
            pub fn from_bytes(bytes: [u8; $ct_size]) -> Self {
                $ct_name(bytes)
            }

            /// The byte encoding.
            pub fn to_bytes(&self) -> [u8; $ct_size] {
                self.0
            }
        }

        /// PKCS#8 for the decapsulation key, using the LAMPS
        /// `ML-KEM-PrivateKey` CHOICE (draft-ietf-lamps-kyber-certificates).
        #[cfg(all(feature = "alloc", feature = "der"))]
        impl $dk_name {
            /// Encodes the key as a PKCS#8 `PrivateKeyInfo` DER.
            ///
            /// The `privateKey` OCTET STRING carries the LAMPS
            /// `ML-KEM-PrivateKey` CHOICE: the `both`
            /// `SEQUENCE { seed, expandedKey }` form when the 64-byte seed `d‖z`
            /// is known (byte-for-byte identical to OpenSSL 3.5's default
            /// `seed-priv` output), or the `expandedKey` OCTET STRING form for
            /// keys imported from expanded `dk` bytes. OpenSSL 3.5 loads both.
            pub fn to_pkcs8_der(&self) -> alloc::vec::Vec<u8> {
                use crate::der::{encode_integer, encode_sequence, oid_tlv, tag};
                // Every intermediate holding key bytes is built at its final
                // size and wiped on drop; only the returned encoding outlives
                // this call.
                let expanded = crate::mlkem::secret_tlv(tag::OCTET_STRING, &[&self.0[..]]);
                let inner = match &self.1 {
                    // both ::= SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
                    Some(seed) => {
                        let seed = crate::mlkem::secret_tlv(tag::OCTET_STRING, &[&seed[..]]);
                        crate::mlkem::secret_tlv(
                            tag::SEQUENCE,
                            &[seed.as_slice(), expanded.as_slice()],
                        )
                    }
                    // expandedKey ::= OCTET STRING
                    None => expanded,
                };
                let algid = encode_sequence(&oid_tlv(oids::$oid));
                let key = crate::mlkem::secret_tlv(tag::OCTET_STRING, &[inner.as_slice()]);
                let mut out = crate::mlkem::secret_tlv(
                    tag::SEQUENCE,
                    &[&encode_integer(&[0]), &algid, key.as_slice()],
                );
                core::mem::take(&mut *out)
            }

            /// Encodes the key as a PKCS#8 PEM document.
            pub fn to_pkcs8_pem(&self) -> alloc::string::String {
                crate::der::pem_encode(
                    "PRIVATE KEY",
                    &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
                )
            }

            /// Parses a PKCS#8 `PrivateKeyInfo` DER.
            ///
            /// Accepts every LAMPS `ML-KEM-PrivateKey` CHOICE alternative in the
            /// `privateKey` OCTET STRING — `seed [0]`, `expandedKey`, and `both`
            /// (so OpenSSL 3.5's default `seed-priv` keys load) — plus the legacy
            /// untagged raw-`dk` encoding purecrypto previously emitted. Any
            /// provided expanded `dk` runs the FIPS 203 §7.3 hash check; for the
            /// `both` form the regenerated `dk` must equal the supplied one.
            pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, crate::der::Error> {
                use crate::der::{Error, Reader, parse_oid};
                let mut r = Reader::new(der);
                let mut seq = r.read_sequence()?;
                seq.read_integer_bytes()?;
                let mut algid = seq.read_sequence()?;
                if parse_oid(algid.read_oid()?)?.as_slice() != oids::$oid {
                    return Err(Error::Malformed);
                }
                // LAMPS: the AlgorithmIdentifier parameters MUST be absent.
                algid.finish()?;
                let inner = seq.read_octet_string()?;
                // Only the RFC 5958 OPTIONAL `[0]` attributes / `[1]` publicKey
                // may follow, and nothing may follow the PrivateKeyInfo.
                crate::der::finish_one_asymmetric_key_tail(seq)?;
                r.finish()?;

                // Legacy fast-path: the historical encoding was the raw `dk`
                // with no inner CHOICE tag. Its length is exactly `$dk_size`,
                // which can never equal a tagged alternative (those add ≥2 bytes
                // of tag+length), so the length alone disambiguates.
                if inner.len() == $dk_size {
                    let bytes: [u8; $dk_size] = inner.try_into().map_err(|_| Error::Malformed)?;
                    return Self::from_bytes_validated(bytes).map_err(|_| Error::Malformed);
                }

                // Regenerates a validated key from a 64-byte `d‖z` seed.
                let from_seed = |seed: &[u8]| -> Result<Self, Error> {
                    if seed.len() != 64 {
                        return Err(Error::Malformed);
                    }
                    let mut d = [0u8; 32];
                    let mut z = [0u8; 32];
                    d.copy_from_slice(&seed[..32]);
                    z.copy_from_slice(&seed[32..]);
                    let key = Self::from_seeds(&d, &z).0;
                    // The key keeps its own (wiped-on-drop) copy of `d‖z`;
                    // these stack copies reconstruct it and must not linger.
                    crate::zeroize::Zeroize::zeroize(&mut d);
                    crate::zeroize::Zeroize::zeroize(&mut z);
                    Ok(key)
                };

                let mut cr = Reader::new(inner);
                let key = match cr.peek_tag() {
                    // expandedKey ::= OCTET STRING
                    Some(0x04) => {
                        let expanded = cr.read_octet_string()?;
                        let bytes: [u8; $dk_size] =
                            expanded.try_into().map_err(|_| Error::Malformed)?;
                        Self::from_bytes_validated(bytes).map_err(|_| Error::Malformed)
                    }
                    // seed ::= [0] IMPLICIT OCTET STRING (SIZE (64))
                    Some(0x80) => from_seed(cr.read_tlv(0x80)?),
                    // both ::= SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
                    Some(0x30) => {
                        let mut both = cr.read_sequence()?;
                        let seed = both.read_octet_string()?;
                        let expanded = both.read_octet_string()?;
                        both.finish()?;
                        let key = from_seed(seed)?;
                        // LAMPS: a `both` whose seed and expandedKey disagree
                        // MUST be rejected. (Length check guards `ct_eq`'s zip
                        // from silently truncating.)
                        if key.0.len() != expanded.len()
                            || !bool::from(<[u8] as crate::ct::ConstantTimeEq>::ct_eq(
                                &key.0, expanded,
                            ))
                        {
                            return Err(Error::Malformed);
                        }
                        Ok(key)
                    }
                    _ => Err(Error::Malformed),
                }?;
                // The CHOICE must fill the whole `privateKey` OCTET STRING.
                cr.finish()?;
                Ok(key)
            }

            /// Parses a PKCS#8 PEM private key.
            pub fn from_pkcs8_pem(pem: &str) -> Result<Self, crate::der::Error> {
                Self::from_pkcs8_der(&crate::zeroize::Zeroizing::new(crate::der::pem_decode(
                    pem,
                    "PRIVATE KEY",
                )?))
            }

            /// Encrypts the PKCS#8 encoding under PBES2 (RFC 5958 §3 +
            /// RFC 8018 §6.2), returning the DER-encoded
            /// `EncryptedPrivateKeyInfo`.
            #[cfg(feature = "kdf")]
            pub fn to_pkcs8_der_encrypted(
                &self,
                password: &[u8],
                params: &crate::kdf::pbes2::Pbes2Params,
                rng: &mut impl crate::rng::RngCore,
            ) -> alloc::vec::Vec<u8> {
                crate::kdf::pbes2::encrypt(
                    &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
                    password,
                    params,
                    rng,
                )
            }

            /// PEM-wrapped variant of [`Self::to_pkcs8_der_encrypted`].
            #[cfg(feature = "kdf")]
            pub fn to_pkcs8_pem_encrypted(
                &self,
                password: &[u8],
                params: &crate::kdf::pbes2::Pbes2Params,
                rng: &mut impl crate::rng::RngCore,
            ) -> alloc::string::String {
                crate::kdf::pbes2::encrypt_pem(
                    &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
                    password,
                    params,
                    rng,
                )
            }

            /// Parses an `EncryptedPrivateKeyInfo` DER and decrypts it
            /// back to a PKCS#8 ML-KEM decapsulation key.
            #[cfg(feature = "kdf")]
            pub fn from_pkcs8_der_encrypted(
                der: &[u8],
                password: &[u8],
            ) -> Result<Self, crate::der::Error> {
                let inner = crate::zeroize::Zeroizing::new(
                    crate::kdf::pbes2::decrypt(der, password)
                        .map_err(|_| crate::der::Error::Malformed)?,
                );
                Self::from_pkcs8_der(&inner)
            }

            /// PEM-wrapped variant of [`Self::from_pkcs8_der_encrypted`].
            #[cfg(feature = "kdf")]
            pub fn from_pkcs8_pem_encrypted(
                pem: &str,
                password: &[u8],
            ) -> Result<Self, crate::der::Error> {
                let inner = crate::zeroize::Zeroizing::new(
                    crate::kdf::pbes2::decrypt_pem(pem, password)
                        .map_err(|_| crate::der::Error::Malformed)?,
                );
                Self::from_pkcs8_der(&inner)
            }
        }

        /// PKIX `SubjectPublicKeyInfo` for the encapsulation key.
        #[cfg(all(feature = "alloc", feature = "der"))]
        impl $ek_name {
            /// Encodes the key as a PKIX `SubjectPublicKeyInfo` DER structure.
            pub fn to_spki_der(&self) -> alloc::vec::Vec<u8> {
                use crate::der::{encode_bit_string, encode_sequence, oid_tlv};
                let algid = encode_sequence(&oid_tlv(oids::$oid));
                encode_sequence(&[algid, encode_bit_string(&self.0)].concat())
            }

            /// Encodes the key as a PKIX PEM document (`-----BEGIN PUBLIC KEY-----`).
            pub fn to_spki_pem(&self) -> alloc::string::String {
                crate::der::pem_encode("PUBLIC KEY", &self.to_spki_der())
            }

            /// Parses a PKIX `SubjectPublicKeyInfo` DER structure.
            pub fn from_spki_der(der: &[u8]) -> Result<Self, crate::der::Error> {
                use crate::der::{Error, Reader, parse_oid};
                let mut reader = Reader::new(der);
                let mut spki = reader.read_sequence()?;
                let mut algid = spki.read_sequence()?;
                if parse_oid(algid.read_oid()?)?.as_slice() != oids::$oid {
                    return Err(Error::Malformed);
                }
                // draft-ietf-lamps-kyber-certificates: parameters MUST be
                // absent, and nothing may follow the subjectPublicKey BIT
                // STRING or the SPKI itself (mirrors `x509::pubkey`).
                algid.finish()?;
                let key_bits = spki.read_bit_string()?;
                spki.finish()?;
                reader.finish()?;
                let bytes: [u8; $ek_size] = key_bits.try_into().map_err(|_| Error::Malformed)?;
                // SPKI input is untrusted: run the FIPS 203 §7.2 modulus
                // check rather than constructing the key unvalidated.
                Self::from_bytes_validated(bytes).map_err(|_| Error::Malformed)
            }

            /// Parses a PKIX PEM public key.
            pub fn from_spki_pem(pem: &str) -> Result<Self, crate::der::Error> {
                Self::from_spki_der(&crate::der::pem_decode(pem, "PUBLIC KEY")?)
            }
        }
    };
}

ml_kem_set!(
    "ML-KEM-512 (FIPS 203, security level 1)",
    MlKem512DecapsKey,
    MlKem512EncapsKey,
    MlKem512Ciphertext,
    2,
    3,
    2,
    10,
    4,
    /* ek */ 800,
    /* dk */ 1632,
    /* ct */ 768,
    ML_KEM_512
);

ml_kem_set!(
    "ML-KEM-768 (FIPS 203, security level 3)",
    MlKem768DecapsKey,
    MlKem768EncapsKey,
    MlKem768Ciphertext,
    3,
    2,
    2,
    10,
    4,
    /* ek */ 1184,
    /* dk */ 2400,
    /* ct */ 1088,
    ML_KEM_768
);

ml_kem_set!(
    "ML-KEM-1024 (FIPS 203, security level 5)",
    MlKem1024DecapsKey,
    MlKem1024EncapsKey,
    MlKem1024Ciphertext,
    4,
    2,
    2,
    11,
    5,
    /* ek */ 1568,
    /* dk */ 3168,
    /* ct */ 1568,
    ML_KEM_1024
);

// ML-KEM itself is allocator-free; the KAT fixtures here are variable-length
// hex strings decoded into `Vec`s, so the tests need a heap.
#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use alloc::vec::Vec;

    /// `secret_tlv` must emit exactly what the generic DER writer does, across
    /// the short/long length-form boundaries.
    #[cfg(feature = "der")]
    #[test]
    fn secret_tlv_matches_generic_der_writer() {
        for len in [0usize, 1, 127, 128, 255, 256, 4000, 65535, 65536] {
            let content: alloc::vec::Vec<u8> = (0..len).map(|i| i as u8).collect();
            let (a, b) = content.split_at(len / 3);
            for tag in [crate::der::tag::OCTET_STRING, crate::der::tag::SEQUENCE] {
                assert_eq!(
                    secret_tlv(tag, &[a, b]).as_slice(),
                    crate::der::encode_tlv(tag, &content).as_slice(),
                    "len {len}"
                );
            }
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut v = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i < b.len() {
            let hi = (b[i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
            v.push((hi << 4) | lo);
            i += 2;
        }
        v
    }

    // NIST ACVP FIPS 203 known-answer tests for ML-KEM (keyGen, deterministic
    // encapsulation, decapsulation). Vectors are a bounded subset (at most the
    // first 20 records per file) extracted from the NIST ACVP-Server corpus at
    // gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203/internalProjection.json.
    macro_rules! acvp_mlkem_tests {
        ($kg:ident, $en:ident, $de:ident,
         $dk_ty:ty, $ek_ty:ty, $ct_ty:ty,
         $kgf:expr, $enf:expr, $def:expr) => {
            // keyGen: d z ek dk
            #[test]
            fn $kg() {
                for line in include_str!($kgf).lines() {
                    let mut it = line.split_whitespace();
                    let d: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let z: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let ek_exp = unhex(it.next().unwrap());
                    let dk_exp = unhex(it.next().unwrap());
                    let (dk, ek) = <$dk_ty>::from_seeds(&d, &z);
                    assert_eq!(ek.to_bytes()[..], ek_exp[..], "ek");
                    assert_eq!(dk.to_bytes()[..], dk_exp[..], "dk");
                }
            }

            // encap (AFT): ek m c k
            #[test]
            fn $en() {
                for line in include_str!($enf).lines() {
                    let mut it = line.split_whitespace();
                    let ek_bytes = unhex(it.next().unwrap());
                    let m: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let c_exp = unhex(it.next().unwrap());
                    let k_exp = unhex(it.next().unwrap());
                    let ek = <$ek_ty>::from_bytes(ek_bytes.try_into().unwrap());
                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(ct.to_bytes()[..], c_exp[..], "ciphertext");
                    assert_eq!(k[..], k_exp[..], "shared secret");
                }
            }

            // decap (VAL): dk c k
            #[test]
            fn $de() {
                for line in include_str!($def).lines() {
                    let mut it = line.split_whitespace();
                    let dk_bytes = unhex(it.next().unwrap());
                    let ct_bytes = unhex(it.next().unwrap());
                    let k_exp = unhex(it.next().unwrap());
                    let dk = <$dk_ty>::from_bytes(dk_bytes.try_into().unwrap());
                    let k = dk.decapsulate(&<$ct_ty>::from_bytes(ct_bytes.try_into().unwrap()));
                    assert_eq!(k[..], k_exp[..], "shared secret");
                }
            }
        };
    }

    acvp_mlkem_tests!(
        acvp_mlkem512_keygen,
        acvp_mlkem512_encap,
        acvp_mlkem512_decap,
        MlKem512DecapsKey,
        MlKem512EncapsKey,
        MlKem512Ciphertext,
        "../../testdata/mlkem512_keygen.kat",
        "../../testdata/mlkem512_encap.kat",
        "../../testdata/mlkem512_decap.kat"
    );
    acvp_mlkem_tests!(
        acvp_mlkem768_keygen,
        acvp_mlkem768_encap,
        acvp_mlkem768_decap,
        MlKem768DecapsKey,
        MlKem768EncapsKey,
        MlKem768Ciphertext,
        "../../testdata/mlkem768_keygen.kat",
        "../../testdata/mlkem768_encap.kat",
        "../../testdata/mlkem768_decap.kat"
    );
    acvp_mlkem_tests!(
        acvp_mlkem1024_keygen,
        acvp_mlkem1024_encap,
        acvp_mlkem1024_decap,
        MlKem1024DecapsKey,
        MlKem1024EncapsKey,
        MlKem1024Ciphertext,
        "../../testdata/mlkem1024_keygen.kat",
        "../../testdata/mlkem1024_encap.kat",
        "../../testdata/mlkem1024_decap.kat"
    );

    // ACVP FIPS 203 `encapsulationKeyCheck` / `decapsulationKeyCheck` vectors
    // (gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json):
    // the §7.2 modulus check on `ek` ("noisy linear system values too large",
    // i.e. a 12-bit coefficient ≥ q) and the §7.3 hash check on `dk`
    // ("modified H"). Lines are `<key-hex> <1|0>` for pass / fail. Every ek
    // vector of the group is kept; the dk vectors are a 2 + 2 subset.
    macro_rules! acvp_mlkem_keycheck_tests {
        ($name:ident, $dk_ty:ty, $ek_ty:ty, $ekf:expr, $dkf:expr) => {
            #[test]
            fn $name() {
                let mut seen = (0usize, 0usize);
                for line in include_str!($ekf).lines() {
                    let mut it = line.split_whitespace();
                    let ek: [u8; <$ek_ty>::BYTES] = unhex(it.next().unwrap()).try_into().unwrap();
                    let want = it.next().unwrap() == "1";
                    assert_eq!(<$ek_ty>::from_bytes_validated(ek).is_ok(), want, "ek check");
                    seen.0 += 1;
                }
                for line in include_str!($dkf).lines() {
                    let mut it = line.split_whitespace();
                    let dk: [u8; <$dk_ty>::DECAPS_KEY_BYTES] =
                        unhex(it.next().unwrap()).try_into().unwrap();
                    let want = it.next().unwrap() == "1";
                    assert_eq!(<$dk_ty>::from_bytes_validated(dk).is_ok(), want, "dk check");
                    seen.1 += 1;
                }
                assert_eq!(seen, (10, 4), "every fixture line must run");
            }
        };
    }

    acvp_mlkem_keycheck_tests!(
        acvp_mlkem512_keycheck,
        MlKem512DecapsKey,
        MlKem512EncapsKey,
        "../../testdata/mlkem512_ekcheck.kat",
        "../../testdata/mlkem512_dkcheck.kat"
    );
    acvp_mlkem_keycheck_tests!(
        acvp_mlkem768_keycheck,
        MlKem768DecapsKey,
        MlKem768EncapsKey,
        "../../testdata/mlkem768_ekcheck.kat",
        "../../testdata/mlkem768_dkcheck.kat"
    );
    acvp_mlkem_keycheck_tests!(
        acvp_mlkem1024_keycheck,
        MlKem1024DecapsKey,
        MlKem1024EncapsKey,
        "../../testdata/mlkem1024_ekcheck.kat",
        "../../testdata/mlkem1024_dkcheck.kat"
    );

    /// The implicit-rejection secret `K̄ = J(z ‖ c)` against an independent
    /// implementation: OpenSSL 3.6 decapsulating three tampered copies of the
    /// fixture ciphertext under the `d = z = 0³²` key. The ACVP decap vectors
    /// above are a trimmed slice, so this pins the reject path (the `z`
    /// offset in `dk`, the SHAKE-256 framing of `z ‖ c`, and the constant-time
    /// select) to a value nothing in this crate produced.
    #[test]
    fn implicit_rejection_matches_openssl_768() {
        use crate::test_util::{from_hex, from_hex_vec};
        let (dk, _ek) = MlKem768DecapsKey::from_seeds(&[0u8; 32], &[0u8; 32]);
        let ct: [u8; CIPHERTEXT_BYTES] =
            from_hex_vec(include_str!("../../testdata/mlkem768_openssl_ct.hex"))
                .try_into()
                .unwrap();
        for (idx, mask, want) in [
            (
                0usize,
                0x01u8,
                "6cc6dea2d438a0bfcaeae72be6dab56b7ea30be846851e26b1ee0fb97010e931",
            ),
            (
                CIPHERTEXT_BYTES - 1,
                0x80,
                "fd02d401994e30e2b1ddabc4c411c4172ed8aec33bf9c1f379bcfec2b36659eb",
            ),
            (
                500,
                0x10,
                "69e1e5f2a24594b1bb55e13cbb6d787a062f8c5532cf0f69f5c0a6d060e947d3",
            ),
        ] {
            let mut bad = ct;
            bad[idx] ^= mask;
            assert_eq!(
                dk.decapsulate(&MlKem768Ciphertext::from_bytes(bad)),
                from_hex::<32>(want),
                "tampered byte {idx}"
            );
        }
    }

    #[test]
    fn fips203_sizes() {
        // FIPS 203 §8.
        assert_eq!(
            (
                MlKem512DecapsKey::ENCAPS_KEY_BYTES,
                MlKem512DecapsKey::DECAPS_KEY_BYTES,
                MlKem512DecapsKey::CIPHERTEXT_BYTES,
            ),
            (800, 1632, 768)
        );
        assert_eq!(
            (
                MlKem768DecapsKey::ENCAPS_KEY_BYTES,
                MlKem768DecapsKey::DECAPS_KEY_BYTES,
                MlKem768DecapsKey::CIPHERTEXT_BYTES,
            ),
            (1184, 2400, 1088)
        );
        assert_eq!(
            (
                MlKem1024DecapsKey::ENCAPS_KEY_BYTES,
                MlKem1024DecapsKey::DECAPS_KEY_BYTES,
                MlKem1024DecapsKey::CIPHERTEXT_BYTES,
            ),
            (1568, 3168, 1568)
        );
    }

    #[test]
    fn roundtrip_768() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-768", b"nonce", &[]);
        let (dk, ek) = MlKem768DecapsKey::generate(&mut rng);
        let (ct, ss_a) = ek.encapsulate(&mut rng);
        let ss_b = dk.decapsulate(&ct);
        assert_eq!(ss_a, ss_b);
    }

    #[test]
    fn roundtrip_512() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-512", b"nonce", &[]);
        let (dk, ek) = MlKem512DecapsKey::generate(&mut rng);
        let (ct, ss_a) = ek.encapsulate(&mut rng);
        let ss_b = dk.decapsulate(&ct);
        assert_eq!(ss_a, ss_b);
    }

    #[test]
    fn roundtrip_1024() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-1024", b"nonce", &[]);
        let (dk, ek) = MlKem1024DecapsKey::generate(&mut rng);
        let (ct, ss_a) = ek.encapsulate(&mut rng);
        let ss_b = dk.decapsulate(&ct);
        assert_eq!(ss_a, ss_b);
    }

    #[test]
    fn implicit_rejection_512() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reject-512", b"nonce", &[]);
        let (dk, ek) = MlKem512DecapsKey::generate(&mut rng);
        let (ct, ss) = ek.encapsulate(&mut rng);
        let mut bad = ct.to_bytes();
        bad[0] ^= 1;
        let rejected = dk.decapsulate(&MlKem512Ciphertext::from_bytes(bad));
        assert_ne!(rejected, ss);
        // Deterministic: same bad ciphertext maps to the same rejection secret.
        assert_eq!(
            rejected,
            dk.decapsulate(&MlKem512Ciphertext::from_bytes(bad))
        );
    }

    #[test]
    fn implicit_rejection_1024() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reject-1024", b"nonce", &[]);
        let (dk, ek) = MlKem1024DecapsKey::generate(&mut rng);
        let (ct, ss) = ek.encapsulate(&mut rng);
        let mut bad = ct.to_bytes();
        bad[0] ^= 1;
        let rejected = dk.decapsulate(&MlKem1024Ciphertext::from_bytes(bad));
        assert_ne!(rejected, ss);
        assert_eq!(
            rejected,
            dk.decapsulate(&MlKem1024Ciphertext::from_bytes(bad))
        );
    }

    /// ML-KEM-768 byte-compat with OpenSSL 3.5 (deterministic keygen with
    /// `d = z = 0³²`). The refactor must produce identical bytes.
    #[test]
    fn openssl_interop_768_unchanged_after_refactor() {
        use crate::test_util::{from_hex, from_hex_vec};
        let (dk, ek) = MlKem768DecapsKey::from_seeds(&[0u8; 32], &[0u8; 32]);

        let e = ek.to_bytes();
        assert_eq!(e[..16], from_hex::<16>("254a797885c63b1440aa389c65340ef3"));
        assert_eq!(
            e[e.len() - 32..],
            from_hex::<32>("6d3ae406763c50457d1481402aafc7e23f43f9d1d7c0af7060ac1daa9ecb0e67")
        );

        let ct_bytes = from_hex_vec(include_str!("../../testdata/mlkem768_openssl_ct.hex"));
        let mut ct = [0u8; MlKem768DecapsKey::CIPHERTEXT_BYTES];
        ct.copy_from_slice(&ct_bytes);
        let ss = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
        assert_eq!(
            ss,
            from_hex::<32>("2b59302b878ffc5eae9e4f5d4ddc8a73cea97ef10af90d7945b331d288683066")
        );
    }

    #[cfg(feature = "der")]
    #[test]
    fn spki_768_matches_openssl_and_roundtrips() {
        use crate::test_util::from_hex_vec;
        let (_dk, ek) = MlKem768DecapsKey::from_seeds(&[0u8; 32], &[0u8; 32]);
        let expected = from_hex_vec(include_str!("../../testdata/mlkem768_openssl_spki.hex"));
        assert_eq!(ek.to_spki_der(), expected);

        let pem = ek.to_spki_pem();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        let parsed = MlKem768EncapsKey::from_spki_pem(&pem).unwrap();
        assert_eq!(parsed, ek);
    }

    /// SPKI and PKCS#8 parsers reject NULL AlgorithmIdentifier parameters
    /// (LAMPS: MUST be absent) and trailing junk inside and after the
    /// structure, while PKCS#8 still accepts the RFC 5958 OPTIONAL
    /// `[0]` attributes / `[1]` publicKey.
    #[cfg(feature = "der")]
    #[test]
    fn spki_and_pkcs8_noncanonical_rejected() {
        use crate::der::{encode_bit_string, encode_integer, encode_octet_string, encode_sequence};
        use crate::der::{encode_tlv, oid_tlv};
        let oid = oids::ML_KEM_768;
        let junk = [0x05u8, 0x00];
        let seed = [3u8; 64];
        let (_dk, ek) = MlKem768DecapsKey::from_seeds(
            seed[..32].try_into().unwrap(),
            seed[32..].try_into().unwrap(),
        );

        // SPKI.
        let bits = encode_bit_string(&ek.to_bytes());
        assert_eq!(
            MlKem768EncapsKey::from_spki_der(&ek.to_spki_der()).unwrap(),
            ek
        );
        let null_algid = encode_sequence(&[oid_tlv(oid), junk.to_vec()].concat());
        let der = encode_sequence(&[null_algid, bits.clone()].concat());
        assert!(MlKem768EncapsKey::from_spki_der(&der).is_err());
        let der = encode_sequence(&[encode_sequence(&oid_tlv(oid)), bits, junk.to_vec()].concat());
        assert!(MlKem768EncapsKey::from_spki_der(&der).is_err());
        let mut der = ek.to_spki_der();
        der.extend_from_slice(&junk);
        assert!(MlKem768EncapsKey::from_spki_der(&der).is_err());

        // PKCS#8 (seed [0] CHOICE form).
        let mut choice = alloc::vec![0x80u8, 64];
        choice.extend_from_slice(&seed);
        let build = |params: &[u8], inner: &[u8], tail: &[u8]| {
            let algid = encode_sequence(&[oid_tlv(oid), params.to_vec()].concat());
            encode_sequence(
                &[
                    encode_integer(&[0]),
                    algid,
                    encode_octet_string(inner),
                    tail.to_vec(),
                ]
                .concat(),
            )
        };
        assert!(MlKem768DecapsKey::from_pkcs8_der(&build(&[], &choice, &[])).is_ok());
        let mut pkbits = alloc::vec![0x00];
        pkbits.extend_from_slice(&ek.to_bytes());
        let tail = [&[0xa0, 0x00][..], &encode_tlv(0x81, &pkbits)].concat();
        assert!(MlKem768DecapsKey::from_pkcs8_der(&build(&[], &choice, &tail)).is_ok());
        assert!(MlKem768DecapsKey::from_pkcs8_der(&build(&junk, &choice, &[])).is_err());
        assert!(MlKem768DecapsKey::from_pkcs8_der(&build(&[], &choice, &junk)).is_err());
        let mut junk_choice = choice.clone();
        junk_choice.extend_from_slice(&junk);
        assert!(MlKem768DecapsKey::from_pkcs8_der(&build(&[], &junk_choice, &[])).is_err());
        let mut der = build(&[], &choice, &[]);
        der.extend_from_slice(&junk);
        assert!(MlKem768DecapsKey::from_pkcs8_der(&der).is_err());
    }

    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_roundtrip_each_set() {
        let mut rng = HmacDrbg::<Sha256>::new(b"pkcs8", b"nonce", &[]);
        // 512
        let (dk, _) = MlKem512DecapsKey::generate(&mut rng);
        let pem = dk.to_pkcs8_pem();
        let parsed = MlKem512DecapsKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(parsed.to_bytes(), dk.to_bytes());
        // 768
        let (dk, _) = MlKem768DecapsKey::generate(&mut rng);
        let pem = dk.to_pkcs8_pem();
        let parsed = MlKem768DecapsKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(parsed.to_bytes(), dk.to_bytes());
        // 1024
        let (dk, _) = MlKem1024DecapsKey::generate(&mut rng);
        let pem = dk.to_pkcs8_pem();
        let parsed = MlKem1024DecapsKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(parsed.to_bytes(), dk.to_bytes());
    }

    /// ML-KEM-768 OID, for hand-building PKCS#8 CHOICE alternatives in tests.
    #[cfg(feature = "der")]
    const TEST_OID_768: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 4, 2];

    /// Wraps an already-encoded `privateKey` CHOICE body in a PKCS#8
    /// `PrivateKeyInfo` carrying the ML-KEM-768 OID.
    #[cfg(feature = "der")]
    fn wrap_pkcs8_768(inner: &[u8]) -> Vec<u8> {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence, oid_tlv};
        let algid = encode_sequence(&oid_tlv(TEST_OID_768));
        encode_sequence(&[encode_integer(&[0]), algid, encode_octet_string(inner)].concat())
    }

    /// First byte of the `privateKey` OCTET STRING content (the inner CHOICE tag).
    #[cfg(feature = "der")]
    fn inner_tag_768(der: &[u8]) -> u8 {
        use crate::der::Reader;
        let mut r = Reader::new(der);
        let mut seq = r.read_sequence().unwrap();
        seq.read_integer_bytes().unwrap();
        seq.read_sequence().unwrap();
        seq.read_octet_string().unwrap()[0]
    }

    /// A generated key retains its seed and emits the LAMPS `both` form; an
    /// expanded-only import emits `expandedKey`. Both round-trip and re-emit
    /// identically.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_emits_both_or_expandedkey_and_roundtrips() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-pkcs8", b"nonce", &[]);
        let (dk, _ek) = MlKem768DecapsKey::generate(&mut rng);

        // Generated -> both (inner SEQUENCE, tag 0x30).
        let der_both = dk.to_pkcs8_der();
        assert_eq!(inner_tag_768(&der_both), 0x30);
        let back = MlKem768DecapsKey::from_pkcs8_der(&der_both).unwrap();
        assert_eq!(
            back.to_pkcs8_der(),
            der_both,
            "both must re-emit identically"
        );
        assert_eq!(back.to_bytes(), dk.to_bytes());

        // from_bytes drops the seed -> expandedKey (tag 0x04), shorter form.
        let imported = MlKem768DecapsKey::from_bytes(dk.to_bytes());
        let der_exp = imported.to_pkcs8_der();
        assert_eq!(inner_tag_768(&der_exp), 0x04);
        assert!(der_exp.len() < der_both.len());
        let back2 = MlKem768DecapsKey::from_pkcs8_der(&der_exp).unwrap();
        assert_eq!(back2.to_bytes(), dk.to_bytes());
        assert_eq!(back2.to_pkcs8_der(), der_exp);
    }

    /// The decoder accepts the seed-only `[0]` form and the legacy untagged
    /// raw-`dk` form, and rejects a `both` whose seed and expandedKey disagree.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_accepts_seed_and_legacy_rejects_inconsistent_both() {
        use crate::der::{encode_octet_string, encode_sequence};
        let (dk, _ek) = MlKem768DecapsKey::from_seeds(&[7u8; 32], &[9u8; 32]);
        let expanded = dk.to_bytes();
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&[7u8; 32]);
        seed[32..].copy_from_slice(&[9u8; 32]);

        // seed ::= [0] IMPLICIT OCTET STRING (SIZE (64)) — tag 0x80.
        let mut seed_inner = alloc::vec![0x80u8, 64u8];
        seed_inner.extend_from_slice(&seed);
        let from_seed_form =
            MlKem768DecapsKey::from_pkcs8_der(&wrap_pkcs8_768(&seed_inner)).unwrap();
        assert_eq!(from_seed_form.to_bytes(), expanded);
        // Knows its seed -> re-emits `both`.
        assert_eq!(inner_tag_768(&from_seed_form.to_pkcs8_der()), 0x30);

        // Legacy: raw `dk` as the privateKey OCTET STRING content, no inner tag.
        let from_legacy = MlKem768DecapsKey::from_pkcs8_der(&wrap_pkcs8_768(&expanded)).unwrap();
        assert_eq!(from_legacy.to_bytes(), expanded);

        // both with a tampered expandedKey must be rejected.
        let mut bad = expanded.to_vec();
        bad[0] ^= 1;
        let both_inner =
            encode_sequence(&[encode_octet_string(&seed), encode_octet_string(&bad)].concat());
        assert!(MlKem768DecapsKey::from_pkcs8_der(&wrap_pkcs8_768(&both_inner)).is_err());
    }

    /// Byte-for-byte interop with OpenSSL 3.5's default `seed-priv` output: load
    /// a real OpenSSL ML-KEM-768 key, re-emit identical bytes, and decapsulate.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_matches_openssl_seed_priv() {
        use crate::test_util::from_hex_vec;
        let der = from_hex_vec(include_str!("../../testdata/mlkem768_openssl_pkcs8.hex"));
        let dk = MlKem768DecapsKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(
            inner_tag_768(&der),
            0x30,
            "OpenSSL default is the both form"
        );
        assert_eq!(
            dk.to_pkcs8_der(),
            der,
            "must re-emit OpenSSL's bytes verbatim"
        );
        // The loaded key encapsulates/decapsulates consistently.
        let ek = dk.encapsulation_key();
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-interop", b"nonce", &[]);
        let (ct, ss) = ek.encapsulate(&mut rng);
        assert_eq!(dk.decapsulate(&ct), ss);
    }

    /// FIPS 203 §7.3 — the decapsulation key embeds `H(ek)` so a future
    /// decap can short-circuit a key that's been corrupted on disk. The
    /// trusted-input fast path `from_bytes` accepts anything; the strict
    /// path `from_bytes_validated` rejects a byte-flipped key.
    #[test]
    fn decaps_key_from_bytes_validated_catches_corruption() {
        let mut rng = HmacDrbg::<Sha256>::new(b"validated", b"nonce", &[]);
        // ML-KEM-512.
        let (dk, _) = MlKem512DecapsKey::generate(&mut rng);
        let good = dk.to_bytes();
        assert!(MlKem512DecapsKey::from_bytes_validated(good).is_ok());
        let mut bad = good;
        // Flip a byte inside the H(ek) digest field. Offset:
        // pke_dk = 384 * k = 768; ek_size = 800 → H starts at 1568,
        // 32 bytes long.
        bad[1570] ^= 1;
        // Trusted-input fast path: no check.
        let _trusted = MlKem512DecapsKey::from_bytes(bad);
        // Strict path: must reject.
        assert!(MlKem512DecapsKey::from_bytes_validated(bad).is_err());

        // ML-KEM-1024.
        let (dk, _) = MlKem1024DecapsKey::generate(&mut rng);
        let good = dk.to_bytes();
        assert!(MlKem1024DecapsKey::from_bytes_validated(good).is_ok());
        let mut bad = good;
        // pke_dk = 384 * 4 = 1536; ek_size = 1568 → H starts at 3104.
        bad[3105] ^= 1;
        assert!(MlKem1024DecapsKey::from_bytes_validated(bad).is_err());
    }

    /// FIPS 203 §7.2 applied to the embedded encapsulation key: a
    /// decapsulation key whose ek carries an off-modulus coefficient must be
    /// rejected by `from_bytes_validated` even when its H(ek) field is
    /// consistent with the (malformed) ek.
    #[test]
    fn decaps_key_from_bytes_validated_checks_embedded_ek_modulus() {
        use crate::hash::Digest;
        let mut rng = HmacDrbg::<Sha256>::new(b"dk-modulus", b"nonce", &[]);

        macro_rules! check {
            ($dk:ty, $k:expr, $ek_size:expr) => {{
                let (dk, _) = <$dk>::generate(&mut rng);
                let mut bad = dk.to_bytes();
                let pke_dk = 384 * $k;
                // Force the first 12-bit coefficient of the embedded ek to
                // 0xFFF = 4095 ≥ q = 3329, then fix up the stored H(ek) so
                // the §7.3 hash check alone would pass.
                bad[pke_dk] = 0xff;
                bad[pke_dk + 1] |= 0x0f;
                let mut h = crate::hash::Sha3_256::new();
                h.update(&bad[pke_dk..pke_dk + $ek_size]);
                let h = h.finalize();
                bad[pke_dk + $ek_size..pke_dk + $ek_size + 32].copy_from_slice(h.as_ref());
                assert!(
                    <$dk>::from_bytes_validated(bad).is_err(),
                    "off-modulus embedded ek must be rejected"
                );
                // Sanity: the untouched key still validates.
                assert!(<$dk>::from_bytes_validated(dk.to_bytes()).is_ok());
            }};
        }
        check!(MlKem512DecapsKey, 2, 800);
        check!(MlKem768DecapsKey, 3, 1184);
        check!(MlKem1024DecapsKey, 4, 1568);
    }

    /// FIPS 203 §7.2 — `from_spki_der` must reject an encapsulation key
    /// whose t̂ encoding carries an off-modulus 12-bit coefficient, not
    /// hand back an unvalidated key.
    #[cfg(feature = "der")]
    #[test]
    fn spki_rejects_off_modulus_coefficient() {
        let mut rng = HmacDrbg::<Sha256>::new(b"spki-check", b"nonce", &[]);
        let (_dk, ek) = MlKem768DecapsKey::generate(&mut rng);
        let mut bad = ek.to_bytes();
        // Force the first 12-bit coefficient to 0xFFF = 4095 ≥ q = 3329.
        bad[0] = 0xff;
        bad[1] = 0xff;
        // The strict raw-bytes path must reject it (this also exercises the
        // [q, 4096) range the old round-trip check let through unreduced).
        assert!(MlKem768EncapsKey::from_bytes_validated(bad).is_err());
        let spki = MlKem768EncapsKey::from_bytes(bad).to_spki_der();
        assert_eq!(
            MlKem768EncapsKey::from_spki_der(&spki),
            Err(crate::der::Error::Malformed)
        );
        // Sanity: the unmodified key still parses.
        assert!(MlKem768EncapsKey::from_spki_der(&ek.to_spki_der()).is_ok());
    }

    /// FIPS 203 §7.3 — `from_pkcs8_der` must reject a decapsulation key
    /// whose embedded H(ek) field has been corrupted.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_rejects_corrupted_hash_field() {
        let mut rng = HmacDrbg::<Sha256>::new(b"pkcs8-check", b"nonce", &[]);
        let (dk, _ek) = MlKem768DecapsKey::generate(&mut rng);
        let mut bad = dk.to_bytes();
        // pke_dk = 384 * 3 = 1152; ek_size = 1184 → H(ek) starts at 2336.
        bad[2337] ^= 1;
        let der = MlKem768DecapsKey::from_bytes(bad).to_pkcs8_der();
        assert!(MlKem768DecapsKey::from_pkcs8_der(&der).is_err());
        // Sanity: the unmodified key still parses.
        assert!(MlKem768DecapsKey::from_pkcs8_der(&dk.to_pkcs8_der()).is_ok());
    }
}
