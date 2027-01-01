//! RSA-KEM: the RSA key-encapsulation mechanism of ISO/IEC 18033-2 §11.5,
//! profiled for CMS by RFC 5990 and RFC 9690.
//!
//! The sender picks a random integer `z ∈ [0, n)`, sends `c = z^e mod n`
//! (as `nLen` octets) and both sides derive the shared secret
//! `K = KDF(Z, keyLen)` from `Z = I2OSP(z, nLen)`. No padding is involved:
//! the security rests on RSA being one-way on uniformly random inputs and
//! on the KDF (ISO/IEC 18033-2 Annex A.17), and there is no padding oracle
//! to probe — every in-range ciphertext decapsulates to *some* key.
//!
//! The KDF is a parameter ([`RsaKemKdf`] plus a [`Digest`]): ISO/IEC
//! 18033-2's KDF1 and KDF2, and ANS X9.44's KDF3, which RFC 9690 makes
//! mandatory with SHA-256. The CMS layer on top (`KEMRecipientInfo`, the
//! key-encryption-key derivation and AES key wrap of RFC 9629 / RFC 9690)
//! is out of scope here.
//!
//! # Side channels
//!
//! [`BoxedRsaPrivateKey::kem_decapsulate`] runs the same blinded, fault-
//! checked private operation as every other decryption on the key (see
//! [`BoxedRsaPrivateKey::raw_private`]), then hashes the fixed-length `Z`:
//! the only data-dependent branch is the public `c < n` range check (RFC
//! 9690 Appendix A.2, step 2). `Z` and every KDF block are wiped after use.
//!
//! # Key separation
//!
//! An RSA-KEM key pair should not be reused for other RSA operations
//! (RFC 9690, following RFC 5990); see the note on
//! [`BoxedRsaPrivateKey::kem_decapsulate`].

use alloc::vec;
use alloc::vec::Vec;

use super::emsa::ct_lt_be;
use super::{BoxedRsaPrivateKey, BoxedRsaPublicKey, Error};
use crate::hash::Digest;
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::Zeroizing;

/// The key-derivation function RSA-KEM applies to the encapsulated value
/// `Z`, over a hash `D` chosen at the call site. With `T_i = Hash(…)` and a
/// 32-bit big-endian counter `i`, the output is the first `keyLen` octets
/// of `T_1 ‖ T_2 ‖ …`:
///
/// | variant | block                          | counter from | spec                         |
/// |---------|--------------------------------|--------------|------------------------------|
/// | `Kdf1`  | `Hash(Z ‖ i ‖ otherInfo)`      | 0            | ISO/IEC 18033-2 §6.2.2       |
/// | `Kdf2`  | `Hash(Z ‖ i ‖ otherInfo)`      | 1            | ISO/IEC 18033-2 §6.2.3, ANS X9.44 (= ANS X9.63 KDF) |
/// | `Kdf3`  | `Hash(i ‖ Z ‖ otherInfo)`      | 1            | ANS X9.44, RFC 9690 Appendix B.1 |
///
/// RSA-KEM itself derives with an empty `otherInfo`; the parameter is there
/// for the CMS key-encryption-key step that reuses the same KDF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RsaKemKdf {
    /// ISO/IEC 18033-2 KDF1: the counter follows `Z` and starts at 0.
    Kdf1,
    /// ISO/IEC 18033-2 / ANS X9.44 KDF2: the counter follows `Z` and starts
    /// at 1.
    Kdf2,
    /// ANS X9.44 KDF3: the counter precedes `Z` and starts at 1. The RFC
    /// 9690 default (with SHA-256), and the only KDF RFC 9690 requires.
    Kdf3,
}

impl RsaKemKdf {
    /// Fills `out` with `KDF(z ‖ otherInfo, out.len())` under hash `D` (see
    /// the [type docs](Self) for the block layout).
    ///
    /// # Errors
    /// [`Error::InvalidLength`] when `out` is empty, or so long that the
    /// 32-bit counter would wrap.
    pub fn derive<D: Digest>(
        self,
        z: &[u8],
        other_info: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let blocks = out.len().div_ceil(D::OUTPUT_LEN) as u64;
        let first: u64 = match self {
            RsaKemKdf::Kdf1 => 0,
            RsaKemKdf::Kdf2 | RsaKemKdf::Kdf3 => 1,
        };
        if out.is_empty() || first + blocks - 1 > u64::from(u32::MAX) {
            return Err(Error::InvalidLength);
        }
        for (i, chunk) in out.chunks_mut(D::OUTPUT_LEN).enumerate() {
            let counter = ((first + i as u64) as u32).to_be_bytes();
            let mut h = D::new();
            if self == RsaKemKdf::Kdf3 {
                h.update(&counter);
                h.update(z);
            } else {
                h.update(z);
                h.update(&counter);
            }
            h.update(other_info);
            let mut t = h.finalize();
            chunk.copy_from_slice(&t.as_ref()[..chunk.len()]);
            super::wipe(t.as_mut());
        }
        Ok(())
    }
}

impl BoxedRsaPublicKey {
    /// RSA-KEM encapsulation (ISO/IEC 18033-2 §11.5.3, RFC 9690 Appendix
    /// A.1): draws a uniformly random `z ∈ [2, n − 1)`, and returns the
    /// ciphertext `c = z^e mod n` (exactly `nLen` octets) together with the
    /// `key_len`-octet shared secret `KDF(I2OSP(z, nLen), key_len)` under
    /// hash `D`.
    ///
    /// The standards draw `z` from `[0, n)`; this excludes the three fixed
    /// points of RSA (`0`, `1`, `n − 1`, for which `c = z` would put the
    /// secret on the wire). That changes the distribution by under `3/n`.
    ///
    /// # Errors
    /// * [`Error::InvalidLength`] — a zero or over-long `key_len`.
    /// * [`Error::InvalidKey`] — `n ≤ 3`, which leaves no `z` to draw (only
    ///   a key from the unvalidated [`new`](Self::new) can hold one).
    pub fn kem_encapsulate<D: Digest, R: RngCore + CryptoRng>(
        &self,
        kdf: RsaKemKdf,
        key_len: usize,
        rng: &mut R,
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let k = self.modulus().bit_len().div_ceil(8);
        let z = random_z(self.modulus(), k, rng)?;
        self.kem_encapsulate_z::<D>(kdf, key_len, &z)
    }

    /// Encapsulation with a caller-chosen `Z` (`nLen` octets, `< n`): the
    /// deterministic core of [`kem_encapsulate`](Self::kem_encapsulate),
    /// split out for the known-answer tests.
    fn kem_encapsulate_z<D: Digest>(
        &self,
        kdf: RsaKemKdf,
        key_len: usize,
        z: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let mut key = Zeroizing::new(vec![0u8; key_len]);
        kdf.derive::<D>(z, &[], &mut key)?;
        let ct = self.raw_public(z)?;
        Ok((ct, key))
    }
}

impl BoxedRsaPrivateKey {
    /// RSA-KEM decapsulation (ISO/IEC 18033-2 §11.5.4, RFC 9690 Appendix
    /// A.2): recovers `Z = I2OSP(c^d mod n, nLen)` and returns the
    /// `key_len`-octet shared secret `KDF(Z, key_len)` under hash `D`.
    ///
    /// Any in-range ciphertext decapsulates to some key, so the outcome
    /// reveals nothing beyond the public length and range checks; the
    /// private operation is the key's usual blinded, fault-checked one (as
    /// in [`raw_private`](Self::raw_private)), followed by a hash of the
    /// fixed-length `Z`.
    ///
    /// # Key separation
    /// Use a key pair dedicated to RSA-KEM. RFC 9690 (following RFC 5990)
    /// advises that an RSA-KEM key pair not also be used for signatures or
    /// other RSA encryption schemes: decapsulation applies the raw private
    /// operation to any in-range ciphertext, so a shared key lets one
    /// scheme's oracle serve attacks on another, and their security proofs
    /// stop composing. This is key-management policy the library does not
    /// enforce (in X.509, issue the key under `id-rsa-kem` or restrict its
    /// `keyUsage` to `keyEncipherment`).
    ///
    /// # Errors
    /// * [`Error::InvalidLength`] — `ct` is not exactly `nLen` octets, or
    ///   `key_len` is zero or over-long.
    /// * [`Error::Decryption`] — `c ≥ n` ("decryption error", RFC 9690
    ///   Appendix A.2 step 2).
    /// * [`Error::InvalidKey`] — the private operation failed its fault
    ///   check (see [`raw_private`](Self::raw_private)).
    pub fn kem_decapsulate<D: Digest>(
        &self,
        kdf: RsaKemKdf,
        ct: &[u8],
        key_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let k = self.modulus().bit_len().div_ceil(8);
        if ct.len() != k || key_len == 0 {
            return Err(Error::InvalidLength);
        }
        let z = Zeroizing::new(self.raw_private(ct).map_err(|e| match e {
            Error::MessageTooLong => Error::Decryption,
            other => other,
        })?);
        let mut key = Zeroizing::new(vec![0u8; key_len]);
        kdf.derive::<D>(&z, &[], &mut key)?;
        Ok(key)
    }
}

/// A uniformly random `Z = I2OSP(z, k)` with `2 ≤ z < n − 1`, by rejection
/// sampling over `n`'s bit width (each draw succeeds with probability above
/// one half). The comparisons are constant time; only the accept bit of
/// each draw — independent of the accepted value — is public.
///
/// [`Error::InvalidKey`] when no such `z` exists (`n ≤ 3`), where the
/// sampling would never end.
fn random_z<R: RngCore + CryptoRng>(
    n: &crate::bignum::BoxedUint,
    k: usize,
    rng: &mut R,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    // `n` is odd, so three bits mean `n ≥ 5`.
    if n.bit_len() < 3 {
        return Err(Error::InvalidKey);
    }
    let mut n_minus_1 = n.to_be_bytes(k);
    // `n` is odd: subtracting one only clears the low bit.
    n_minus_1[k - 1] &= 0xfe;
    let mut one = vec![0u8; k];
    one[k - 1] = 1;
    let top_bits = n.bit_len() - 8 * (k - 1); // 1..=8
    let mask = if top_bits == 8 {
        0xff
    } else {
        (1u8 << top_bits) - 1
    };
    let mut z = Zeroizing::new(vec![0u8; k]);
    loop {
        rng.fill_bytes(&mut z);
        z[0] &= mask;
        // 1 < z < n − 1.
        if ct_lt_be(&one, &z) & ct_lt_be(&z, &n_minus_1) {
            return Ok(z);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::BoxedUint;
    use crate::hash::{Sha1, Sha256};
    use crate::rng::HmacDrbg;
    use crate::test_util::from_hex_vec;

    const DATA: &str = include_str!("../../testdata/rsa_kem.txt");

    /// SHA-256 truncated to 20 octets: the `Sha256(outlen=20)` hash of the
    /// ISO/IEC 18033-2 C.6.3 / C.6.4 vectors.
    #[derive(Clone)]
    struct Sha256Trunc20(Sha256);

    impl Digest for Sha256Trunc20 {
        type Output = [u8; 20];
        type Block = <Sha256 as Digest>::Block;
        const OUTPUT_LEN: usize = 20;
        const BLOCK_LEN: usize = <Sha256 as Digest>::BLOCK_LEN;
        fn new() -> Self {
            Sha256Trunc20(Sha256::new())
        }
        fn zeroed_block() -> Self::Block {
            Sha256::zeroed_block()
        }
        fn zeroed_output() -> Self::Output {
            [0; 20]
        }
        fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }
        fn finalize(self) -> Self::Output {
            let full = self.0.finalize();
            let mut out = [0u8; 20];
            out.copy_from_slice(&full[..20]);
            out
        }
    }

    fn uint(hex: &str) -> BoxedUint {
        BoxedUint::from_be_bytes(&from_hex_vec(hex))
    }

    fn decap_err(r: Result<Zeroizing<Vec<u8>>, Error>) -> Error {
        match r {
            Err(e) => e,
            Ok(_) => panic!("expected an error"),
        }
    }

    /// ISO/IEC 18033-2 Annex C.6.1–C.6.4 (FCD text, shoup.net/iso/std4.pdf):
    /// a 512-bit key given as `(n, e, d)`, a fixed `r`, the ciphertext `C0`
    /// and a 128-octet `K` under KDF1 / KDF2 with SHA-1 and with SHA-256
    /// truncated to 20 octets. Both directions: encapsulation with the
    /// vector's `r` reproduces `C0` and `K`, and decapsulation of `C0`
    /// reproduces `K`.
    #[test]
    fn iso_18033_2_annex_c6() {
        let mut seen = 0;
        for line in DATA.lines().filter(|l| l.starts_with("iso ")) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (tv, kdf_name, hash) = (f[1], f[2], f[3]);
            let (n, e, d) = (uint(f[4]), uint(f[5]), uint(f[6]));
            let (r, c0, want) = (from_hex_vec(f[7]), from_hex_vec(f[8]), from_hex_vec(f[9]));
            let kdf = match kdf_name {
                "kdf1" => RsaKemKdf::Kdf1,
                "kdf2" => RsaKemKdf::Kdf2,
                other => panic!("{other}"),
            };
            let public = BoxedRsaPublicKey::try_new_insecure(n.clone(), e.clone()).unwrap();
            let private = BoxedRsaPrivateKey::from_components(n, e, d);
            let (ct, key, dec) = match hash {
                "sha1" => {
                    let (ct, key) = public
                        .kem_encapsulate_z::<Sha1>(kdf, want.len(), &r)
                        .unwrap();
                    let dec = private
                        .kem_decapsulate::<Sha1>(kdf, &c0, want.len())
                        .unwrap();
                    (ct, key, dec)
                }
                "sha256/20" => {
                    let (ct, key) = public
                        .kem_encapsulate_z::<Sha256Trunc20>(kdf, want.len(), &r)
                        .unwrap();
                    let dec = private
                        .kem_decapsulate::<Sha256Trunc20>(kdf, &c0, want.len())
                        .unwrap();
                    (ct, key, dec)
                }
                other => panic!("{other}"),
            };
            assert_eq!(ct, c0, "{tv}");
            assert_eq!(key.as_slice(), want.as_slice(), "{tv}");
            assert_eq!(dec.as_slice(), want.as_slice(), "{tv}");
            seen += 1;
        }
        assert_eq!(seen, 4);
    }

    /// Bob's RFC 9690 Appendix D.3 key: parsed from its PKCS#1 DER (so with
    /// primes: the blinded, fault-checked CRT path) when `der` is enabled,
    /// else from `(n, e, d)`.
    fn rfc9690_key() -> BoxedRsaPrivateKey {
        #[cfg(feature = "der")]
        {
            let der = DATA
                .lines()
                .find_map(|l| l.strip_prefix("rfc9690der "))
                .unwrap();
            let key = BoxedRsaPrivateKey::from_pkcs1_der(&from_hex_vec(der)).unwrap();
            assert!(key.primes().is_some());
            key
        }
        #[cfg(not(feature = "der"))]
        {
            let line = DATA.lines().find(|l| l.starts_with("rfc9690 ")).unwrap();
            let f: Vec<&str> = line.split_whitespace().collect();
            BoxedRsaPrivateKey::from_components(uint(f[3]), uint(f[4]), uint(f[5]))
        }
    }

    /// RFC 9690 Appendix D: Bob's 3072-bit key (D.3, a PKCS#1 private key),
    /// Alice's `z`, the ciphertext and the 16-octet shared secret under
    /// KDF3-SHA-256. Decapsulation of the example's ciphertext gives the
    /// example's secret; encapsulation with the example's `z` reproduces `ct`.
    #[test]
    fn rfc9690_appendix_d() {
        let line = DATA.lines().find(|l| l.starts_with("rfc9690 ")).unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!((f[1], f[2]), ("kdf3", "sha256"));
        let (n, e) = (uint(f[3]), uint(f[4]));
        let (z, ct, ss) = (from_hex_vec(f[6]), from_hex_vec(f[7]), from_hex_vec(f[8]));
        let private = rfc9690_key();
        assert_eq!(private.modulus(), &n);

        let got = private
            .kem_decapsulate::<Sha256>(RsaKemKdf::Kdf3, &ct, ss.len())
            .unwrap();
        assert_eq!(got.as_slice(), ss.as_slice());
        // KDF2 differs only in the counter's position: it must not match.
        let kdf2 = private
            .kem_decapsulate::<Sha256>(RsaKemKdf::Kdf2, &ct, ss.len())
            .unwrap();
        assert_ne!(kdf2.as_slice(), ss.as_slice());

        let public = BoxedRsaPublicKey::try_new(n, e).unwrap();
        assert_eq!(public.modulus(), private.public_key().modulus());
        let (ct2, key) = public
            .kem_encapsulate_z::<Sha256>(RsaKemKdf::Kdf3, ss.len(), &z)
            .unwrap();
        assert_eq!(ct2, ct);
        assert_eq!(key.as_slice(), ss.as_slice());
    }

    /// Random encapsulations round-trip, produce `nLen`-octet ciphertexts
    /// and distinct keys; malformed ciphertexts are refused.
    #[test]
    fn round_trip_and_rejections() {
        let private = rfc9690_key();
        let public = private.public_key();
        let mut rng = HmacDrbg::<Sha256>::new(b"rsa-kem", b"nonce", &[]);
        let (ct1, k1) = public
            .kem_encapsulate::<Sha256, _>(RsaKemKdf::Kdf3, 32, &mut rng)
            .unwrap();
        let (ct2, k2) = public
            .kem_encapsulate::<Sha256, _>(RsaKemKdf::Kdf3, 32, &mut rng)
            .unwrap();
        assert_eq!(ct1.len(), 384);
        assert_ne!(ct1, ct2);
        assert_ne!(k1.as_slice(), k2.as_slice());
        let d1 = private
            .kem_decapsulate::<Sha256>(RsaKemKdf::Kdf3, &ct1, 32)
            .unwrap();
        assert_eq!(d1.as_slice(), k1.as_slice());

        // Length: short, long; range: n itself and all-ones.
        assert_eq!(
            decap_err(private.kem_decapsulate::<Sha256>(RsaKemKdf::Kdf3, &ct1[1..], 32)),
            Error::InvalidLength
        );
        let mut long = ct1.clone();
        long.push(0);
        assert_eq!(
            decap_err(private.kem_decapsulate::<Sha256>(RsaKemKdf::Kdf3, &long, 32)),
            Error::InvalidLength
        );
        let n = private.modulus().to_be_bytes(384);
        assert_eq!(
            decap_err(private.kem_decapsulate::<Sha256>(RsaKemKdf::Kdf3, &n, 32)),
            Error::Decryption
        );
        assert_eq!(
            decap_err(private.kem_decapsulate::<Sha256>(RsaKemKdf::Kdf3, &[0xff; 384], 32)),
            Error::Decryption
        );
        // Zero-length keys are refused both ways.
        assert_eq!(
            decap_err(private.kem_decapsulate::<Sha256>(RsaKemKdf::Kdf3, &ct1, 0)),
            Error::InvalidLength
        );
        assert!(
            public
                .kem_encapsulate::<Sha256, _>(RsaKemKdf::Kdf3, 0, &mut rng)
                .is_err()
        );
    }

    /// `n = 1` and `n = 3` have no `z` with `1 < z < n − 1`: refused, where
    /// the rejection sampling used to loop forever. `n = 5` is the smallest
    /// odd modulus with one.
    #[test]
    fn encapsulation_refuses_a_modulus_without_a_valid_z() {
        let mut rng = HmacDrbg::<Sha256>::new(b"rsa-kem-tiny", b"nonce", &[]);
        let mut encap = |n: u64| {
            BoxedRsaPublicKey::new(BoxedUint::from_u64(n), BoxedUint::from_u64(3))
                .kem_encapsulate::<Sha256, _>(RsaKemKdf::Kdf3, 32, &mut rng)
                .map(|(ct, _)| ct.len())
        };
        assert_eq!(encap(1), Err(Error::InvalidKey));
        assert_eq!(encap(3), Err(Error::InvalidKey));
        assert_eq!(encap(5), Ok(1));
    }

    /// The KDFs against independent expansions: KDF2 is KDF1 shifted by one
    /// block (ISO/IEC 18033-2 §6.2.3 Note 2), and KDF3 with SHA-256 is the
    /// SP 800-56A concatenation KDF (`crate::kdf::concat_kdf`).
    #[test]
    fn kdf_relations() {
        let z = [0x5au8; 77];
        let mut k1 = [0u8; 60];
        let mut k2 = [0u8; 40];
        RsaKemKdf::Kdf1.derive::<Sha1>(&z, &[], &mut k1).unwrap();
        RsaKemKdf::Kdf2.derive::<Sha1>(&z, &[], &mut k2).unwrap();
        assert_eq!(&k1[20..], &k2[..]);
        assert_eq!(
            RsaKemKdf::Kdf1.derive::<Sha1>(&z, &[], &mut []),
            Err(Error::InvalidLength)
        );
        #[cfg(feature = "kdf")]
        {
            let mut a = [0u8; 70];
            let mut b = [0u8; 70];
            RsaKemKdf::Kdf3
                .derive::<Sha256>(&z, b"info", &mut a)
                .unwrap();
            crate::kdf::concat_kdf::<Sha256>(&z, &[b"info"], &mut b).unwrap();
            assert_eq!(a, b);
        }
    }
}
