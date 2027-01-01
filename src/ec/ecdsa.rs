//! ECDSA over NIST P-256, with RFC 6979 deterministic nonces.

use super::p256::{Fe, P256, random_scalar};
use super::{Error, reduce_256};
use crate::ct::ConstantTimeLess;
use crate::hash::{Digest, Hmac};
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::{Zeroize, ZeroizeOnDrop};

/// A P-256 ECDSA private key (a scalar in `[1, n-1]`).
#[derive(Clone)]
pub struct EcdsaPrivateKey {
    d: Fe,
}

impl Drop for EcdsaPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the secret scalar through `Zeroize` (a
        // volatile store plus a compiler fence, so it is not elided).
        self.d.zeroize();
    }
}

impl ZeroizeOnDrop for EcdsaPrivateKey {}

/// A P-256 ECDSA public key (an affine curve point).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdsaPublicKey {
    x: Fe,
    y: Fe,
}

/// A P-256 ECDSA signature `(r, s)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    r: Fe,
    s: Fe,
}

/// Interprets the leftmost 256 bits of `hash` as an integer (RFC 6979
/// `bits2int` for a 256-bit group).
///
/// Shared with the secp256k1 path (`super::secp256k1::ecdsa`): both curves
/// have a 256-bit order held in a [`Uint<4>`](crate::bignum::Uint), so this
/// and the nonce derivation below are curve-generic in `n`.
pub(super) fn bits2int(hash: &[u8]) -> Fe {
    if hash.len() >= 32 {
        Fe::from_be_bytes(&hash[..32])
    } else {
        Fe::from_be_bytes(hash)
    }
}

/// Returns true iff `1 <= v < n`. The two [`Choice`]s are combined with a
/// non-short-circuiting `&` so a secret `v` (private-key import) does not
/// shape the timing of a rejection.
pub(super) fn in_range(v: &Fe, n: &Fe) -> bool {
    // Public in every caller: a key-import verdict the caller sees as
    // `Ok`/`Err`, or an RFC 6979 / FIPS 186-5 A.4.2 rejection-sampling
    // decision whose only observable is the (public) retry count.
    (!v.is_zero() & v.ct_lt(n)).declassify()
}

impl EcdsaPrivateKey {
    /// Creates a private key from a 32-byte big-endian scalar, checking it is
    /// in `[1, n-1]`.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        let d = Fe::from_be_bytes(bytes);
        if in_range(&d, &P256::order()) {
            Ok(EcdsaPrivateKey { d })
        } else {
            Err(Error::InvalidInput)
        }
    }

    /// The 32-byte big-endian scalar.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.d.write_be_bytes(&mut out);
        out
    }

    /// Generates a new private key from `rng`. The RNG must be a cryptographically
    /// secure CSPRNG (see [`CryptoRng`]).
    ///
    /// Infallible, so it keeps drawing until a scalar in `[1, n-1]` is
    /// accepted: an RNG that never yields one (e.g. stuck at all zeros) makes
    /// it loop forever.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> EcdsaPrivateKey {
        EcdsaPrivateKey {
            d: random_scalar(rng),
        }
    }

    /// Derives the public key `d * G`.
    pub fn public_key(&self) -> EcdsaPublicKey {
        let curve = P256::new();
        // The projective d*G says something about `d`; only the affine point
        // is public.
        let mut dg = curve.mul_generator(&self.d);
        let affine = curve.to_affine(&dg);
        dg.zeroize();
        let (x, y) = affine.expect("d in [1,n-1] so d*G is not the identity");
        EcdsaPublicKey { x, y }
    }

    /// Signs `msg`, hashing with `D` (use SHA-256 for the standard P-256
    /// profile). The nonce is derived deterministically per RFC 6979.
    pub fn sign<D: Digest>(&self, msg: &[u8]) -> Result<Signature, Error> {
        self.sign_prehash::<D>(D::digest(msg).as_ref())
    }

    /// Signs an already-computed message digest `prehash`, deriving the nonce
    /// per RFC 6979. `D` is the hash used for the nonce derivation — pass the
    /// same hash that produced `prehash` so the result matches
    /// [`sign::<D>`](Self::sign) and the RFC 6979 vectors. `prehash` is
    /// truncated to the curve order's bit length (FIPS 186-5).
    ///
    /// # Security
    /// The caller must ensure `prehash` is a strong, protocol-bound digest;
    /// prefer [`sign`](Self::sign) when the message is available.
    pub fn sign_prehash<D: Digest>(&self, prehash: &[u8]) -> Result<Signature, Error> {
        let curve = P256::new();
        let n = P256::order();
        let fq = P256::order_modulus();

        let z = reduce_256(&bits2int(prehash), &n);
        let mut k = generate_k::<D>(&self.d, prehash, &n);

        // `k*G` is published through `r`, but its projective representative
        // says something about the low digits of `k` (Naccache–Smart–Stern,
        // "Projective coordinates leak"): wipe it once it is normalized.
        let mut kg = curve.mul_generator(&k);
        let affine = curve.to_affine(&kg);
        kg.zeroize();

        // Single exit so the nonce and its derivatives are wiped on every
        // path, including the two `r == 0` / `s == 0` rejections.
        let out = match affine {
            None => Err(Error::InvalidInput),
            Some((x, _)) => {
                // r = (k*G).x mod n
                let r = reduce_256(&x, &n);
                // `r` is published in the signature; the degenerate `r = 0`
                // is a public error return (probability ~2^-256).
                if r.is_zero().declassify() {
                    Err(Error::InvalidInput)
                } else {
                    // s = k^-1 (z + r*d) mod n.
                    //
                    // The nonce `k` is secret, so the inversion MUST be
                    // constant time. We use the fixed-schedule safegcd
                    // ([`P256::invert_scalar`]), NOT the variable-time
                    // extended-Euclidean `inv_mod` — leaking `k` through
                    // timing would let an attacker recover the long-term key
                    // `d = (s·k − z)·r^{-1} mod n` (Brumley–Tuveri, "Remote
                    // Timing Attacks Are Still Practical").
                    let mut k_inv = P256::invert_scalar(&k);
                    let mut z_rd = fq.add_mod(&z, &fq.mul_mod(&r, &self.d));
                    let s = fq.mul_mod(&k_inv, &z_rd);
                    k_inv.zeroize();
                    z_rd.zeroize();
                    // Likewise `s`: published, or the public `s = 0` error.
                    if s.is_zero().declassify() {
                        Err(Error::InvalidInput)
                    } else {
                        Ok(Signature { r, s })
                    }
                }
            }
        };

        // Wipe the nonce. `k` alone yields the long-term key
        // (`d = (s·k − z)·r⁻¹ mod n`); `k_inv` and `z_rd` are wiped above,
        // where they go out of scope. `Zeroize` issues a volatile store, so
        // LLVM cannot elide it, matching this module's `Drop` impls.
        k.zeroize();
        out
    }
}

impl EcdsaPublicKey {
    /// Parses an uncompressed SEC1 point (`0x04 || X || Y`, 65 bytes),
    /// rejecting points not on the curve.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(Error::Malformed);
        }
        let x = Fe::from_be_bytes(&bytes[1..33]);
        let y = Fe::from_be_bytes(&bytes[33..65]);
        // Coordinates MUST be reduced — Montgomery multiplication's invariant
        // requires `< p` operands, and the curve-membership check downstream
        // relies on it. Without this guard, an attacker can submit `x` or `y`
        // in the [p, 2^256) range and bypass on-curve checks.
        let p = P256::field_modulus();
        if !bool::from(x.ct_lt(&p)) || !bool::from(y.ct_lt(&p)) {
            return Err(Error::InvalidInput);
        }
        let curve = P256::new();
        if !curve.is_on_curve(&x, &y) {
            return Err(Error::InvalidInput);
        }
        Ok(EcdsaPublicKey { x, y })
    }

    /// The affine coordinates `(x, y)`.
    pub(crate) fn coordinates(&self) -> (Fe, Fe) {
        (self.x, self.y)
    }

    /// Builds a public key directly from affine coordinates (used internally
    /// after a scalar multiplication that is known to be on-curve).
    pub(crate) fn from_coordinates(x: Fe, y: Fe) -> Self {
        EcdsaPublicKey { x, y }
    }

    /// Encodes the key as an uncompressed SEC1 point (`0x04 || X || Y`).
    pub fn to_sec1(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        self.x.write_be_bytes(&mut out[1..33]);
        self.y.write_be_bytes(&mut out[33..65]);
        out
    }

    /// Verifies `sig` over `msg`, hashing with `D`.
    pub fn verify<D: Digest>(&self, msg: &[u8], sig: &Signature) -> Result<(), Error> {
        self.verify_prehash(D::digest(msg).as_ref(), sig)
    }

    /// Verifies `sig` over an already-computed message digest `prehash` (no
    /// hash type parameter — verification only truncates `prehash`). See
    /// [`EcdsaPrivateKey::sign_prehash`].
    pub fn verify_prehash(&self, prehash: &[u8], sig: &Signature) -> Result<(), Error> {
        let curve = P256::new();
        let n = P256::order();
        let fq = P256::order_modulus();

        if !in_range(&sig.r, &n) || !in_range(&sig.s, &n) {
            return Err(Error::Verification);
        }

        let z = reduce_256(&bits2int(prehash), &n);
        // Public-side inversion: `sig.s` is in [1, n-1] (checked above). The
        // constant-time safegcd is used here too (no leakage matters, since
        // `sig.s` is public).
        let w = P256::invert_scalar(&sig.s);
        let u1 = fq.mul_mod(&z, &w);
        let u2 = fq.mul_mod(&sig.r, &w);

        // Variable-time double-scalar multiplication is sound here — and
        // ONLY here: every input (signature, message digest, public key) is
        // public in the verification setting, so timing reveals nothing an
        // attacker does not already know. Signing and ECDH keep the
        // constant-time `mul_generator` / `scalar_mul` paths.
        // The x-coordinate check `x(u1·G + u2·Q) ≡ r (mod n)` runs on the
        // Jacobian result without the final inversion.
        let point = curve.lift_affine(&self.x, &self.y);
        if curve.verify_x_vartime(&u1, &u2, &point, &sig.r) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

impl Signature {
    /// Builds a signature from raw `(r, s)` 32-byte big-endian halves.
    pub fn from_bytes(bytes: &[u8; 64]) -> Signature {
        Signature {
            r: Fe::from_be_bytes(&bytes[..32]),
            s: Fe::from_be_bytes(&bytes[32..]),
        }
    }

    /// Builds a signature from explicit `(r, s)` 32-byte big-endian
    /// components. The byte order matches the SEC1 fixed encoding.
    pub fn from_components(r: &[u8; 32], s: &[u8; 32]) -> Signature {
        Signature {
            r: Fe::from_be_bytes(r),
            s: Fe::from_be_bytes(s),
        }
    }

    /// The 32-byte big-endian encoding of the `r` component.
    pub fn r_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.r.write_be_bytes(&mut out);
        out
    }

    /// The 32-byte big-endian encoding of the `s` component.
    pub fn s_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.s.write_be_bytes(&mut out);
        out
    }

    /// Returns the fixed 64-byte `r || s` encoding.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.r.write_be_bytes(&mut out[..32]);
        self.s.write_be_bytes(&mut out[32..]);
        out
    }

    /// Whether `s` is in the lower half of the group order — i.e. the
    /// "low-S" form required by signature-non-malleability conventions
    /// (Bitcoin BIP-62, EVM, anti-replay caches that key on signature
    /// bytes). For any valid ECDSA signature `(r, s)`, the pair
    /// `(r, n − s)` also verifies, so callers needing unique signature
    /// bytes must require `is_low_s()`.
    pub fn is_low_s(&self) -> bool {
        // half_n = (n + 1) / 2 — the smallest "high-S" boundary.
        let n = P256::order();
        let half_n = n.shr1().wrapping_add(&Fe::ONE);
        bool::from(self.s.ct_lt(&half_n))
    }

    /// Returns the canonical low-S representative for this signature: if
    /// `s` is already in the lower half, returns `self`; otherwise returns
    /// `(r, n − s)`, which is equally valid and bytewise unique.
    pub fn to_low_s(&self) -> Signature {
        if self.is_low_s() {
            self.clone()
        } else {
            let n = P256::order();
            Signature {
                r: self.r,
                s: n.wrapping_sub(&self.s),
            }
        }
    }
}

/// DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` codec — the
/// on-the-wire form used by TLS and X.509 (the fixed `r‖s` form is used by
/// JOSE/raw APIs).
#[cfg(all(feature = "der", feature = "alloc"))]
impl Signature {
    /// Encodes the signature as a DER `Ecdsa-Sig-Value`.
    pub fn to_der(&self) -> alloc::vec::Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        let raw = self.to_bytes();
        encode_sequence(&[encode_integer(&raw[..32]), encode_integer(&raw[32..])].concat())
    }

    /// Decodes a DER `Ecdsa-Sig-Value` into a signature, with strict-DER
    /// enforcement on the inner `r` / `s` INTEGERs (no unnecessary leading
    /// `0x00`, no leading-`0xff`, no empty body, no trailing bytes inside
    /// the SEQUENCE or after it). Strict DER is what closes the ECDSA
    /// signature-malleability gap at the bytes level — many distinct
    /// encodings of the same `(r, s)` are otherwise accepted.
    pub fn from_der(der: &[u8]) -> Result<Signature, Error> {
        use crate::der::Reader;
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence().map_err(|_| Error::Malformed)?;
        let r = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        let s = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        seq.finish().map_err(|_| Error::Malformed)?;
        reader.finish().map_err(|_| Error::Malformed)?;

        let mut raw = [0u8; 64];
        left_pad_32(r, &mut raw[..32])?;
        left_pad_32(s, &mut raw[32..])?;
        Ok(Signature::from_bytes(&raw))
    }
}

/// Right-aligns a strict-DER unsigned INTEGER's magnitude (stripping the
/// single permitted leading `0x00`, if any) into a 32-byte slot.
#[cfg(all(feature = "der", feature = "alloc"))]
pub(super) fn left_pad_32(int: &[u8], out: &mut [u8]) -> Result<(), Error> {
    // After `read_unsigned_integer_bytes` strict-DER validation, `int` is
    // either `[0x00]` (value zero), `[0x00, b, ...]` with `b & 0x80 != 0`,
    // or `[b, ...]` with `b & 0x80 == 0`. Strip the at-most-one leading
    // 0x00 to recover the magnitude bytes.
    let mag = if int.len() > 1 && int[0] == 0x00 {
        &int[1..]
    } else {
        int
    };
    if mag.len() > 32 {
        return Err(Error::Malformed);
    }
    out[32 - mag.len()..].copy_from_slice(mag);
    Ok(())
}

/// RFC 6979 deterministic nonce generation for a 256-bit group of order `n`,
/// using HMAC-`D`. Curve-generic: P-256 and secp256k1 both call it.
pub(super) fn generate_k<D: Digest>(d: &Fe, hash: &[u8], n: &Fe) -> Fe {
    let mut d_oct = [0u8; 32];
    d.write_be_bytes(&mut d_oct);
    // bits2octets(hash) = (bits2int(hash) mod n), 32 bytes.
    let mut h_oct = [0u8; 32];
    reduce_256(&bits2int(hash), n).write_be_bytes(&mut h_oct);

    let mut v = D::zeroed_output();
    for b in v.as_mut() {
        *b = 0x01;
    }
    let mut k = D::zeroed_output(); // all zero

    // K = HMAC_K(V || 0x00 || int2octets(d) || bits2octets(h)); V = HMAC_K(V)
    for &sep in &[0x00u8, 0x01u8] {
        let mut mac = Hmac::<D>::new(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[sep]);
        mac.update(&d_oct);
        mac.update(&h_oct);
        k = mac.finalize();
        v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
    }

    let candidate = loop {
        // T = leftmost 256 bits of successive HMAC blocks.
        let mut t = [0u8; 32];
        let mut filled = 0;
        while filled < 32 {
            v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
            let block = v.as_ref();
            let take = (32 - filled).min(block.len());
            t[filled..filled + take].copy_from_slice(&block[..take]);
            filled += take;
        }
        let candidate = bits2int(&t);
        t.zeroize();
        if in_range(&candidate, n) {
            break candidate;
        }
        let mut mac = Hmac::<D>::new(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[0x00]);
        k = mac.finalize();
        v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
    };

    // `d_oct` is a verbatim copy of the long-term private scalar and the
    // HMAC-DRBG state (`k`, `v`) reproduces the nonce; wipe all of it before
    // the frame is released.
    d_oct.zeroize();
    h_oct.zeroize();
    k.as_mut().zeroize();
    v.as_mut().zeroize();
    candidate
}

#[cfg(test)]
mod tests {
    use super::super::p256::fe_from_hex;
    use super::*;
    use crate::ct::ConstantTimeEq;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    // RFC 6979 Appendix A.2.5 — P-256, SHA-256.
    const RFC6979_X: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
    const RFC6979_UX: &str = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
    const RFC6979_UY: &str = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";

    fn priv_key() -> EcdsaPrivateKey {
        let mut b = [0u8; 32];
        fe_from_hex(RFC6979_X).write_be_bytes(&mut b);
        EcdsaPrivateKey::from_bytes(&b).unwrap()
    }

    #[test]
    fn rfc6979_public_key() {
        let pk = priv_key().public_key();
        assert_eq!(pk.x, fe_from_hex(RFC6979_UX));
        assert_eq!(pk.y, fe_from_hex(RFC6979_UY));
    }

    #[test]
    fn rfc6979_sample_signature() {
        // "sample" / SHA-256 known answer.
        let sig = priv_key().sign::<Sha256>(b"sample").unwrap();
        assert_eq!(
            sig.r,
            fe_from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
        assert_eq!(
            sig.s,
            fe_from_hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
        );
    }

    #[test]
    fn sign_prehash_matches_message() {
        use crate::hash::Digest;
        // sign_prehash::<Sha256>(SHA256("sample")) reproduces the RFC 6979
        // vector and equals sign::<Sha256>("sample"); verify_prehash agrees.
        let sk = priv_key();
        let by_msg = sk.sign::<Sha256>(b"sample").unwrap();
        let by_hash = sk
            .sign_prehash::<Sha256>(Sha256::digest(b"sample").as_ref())
            .unwrap();
        assert_eq!(by_msg.r, by_hash.r);
        assert_eq!(by_msg.s, by_hash.s);
        assert_eq!(
            by_hash.r,
            fe_from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
        let pk = sk.public_key();
        pk.verify_prehash(Sha256::digest(b"sample").as_ref(), &by_msg)
            .unwrap();
        assert!(
            pk.verify_prehash(Sha256::digest(b"other").as_ref(), &by_msg)
                .is_err()
        );
    }

    #[test]
    fn rfc6979_test_signature() {
        // "test" / SHA-256 known answer.
        let sig = priv_key().sign::<Sha256>(b"test").unwrap();
        assert_eq!(
            sig.r,
            fe_from_hex("f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367")
        );
        assert_eq!(
            sig.s,
            fe_from_hex("019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083")
        );
    }

    /// RFC 6979 A.2.5 with SHA-512: the digest (512 bits) is wider than the
    /// order (256 bits), so both `bits2int` truncation and the HMAC-SHA-512
    /// DRBG (64-byte `V`, truncated to 32 bytes per candidate) are on the
    /// path — neither is covered by the SHA-256 vectors.
    #[test]
    fn rfc6979_sha512_vectors() {
        use crate::hash::Sha512;
        let sk = priv_key();
        let pk = sk.public_key();
        for (msg, r, s) in [
            (
                &b"sample"[..],
                "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00",
                "2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe",
            ),
            (
                &b"test"[..],
                "461d93f31b6540894788fd206c07cfa0cc35f46fa3c91816fff1040ad1581a04",
                "39af9f15de0db8d97e72719c74820d304ce5226e32dedae67519e840d1194e55",
            ),
        ] {
            let sig = sk.sign::<Sha512>(msg).unwrap();
            assert_eq!(sig.r, fe_from_hex(r), "r mismatch for {msg:?}");
            assert_eq!(sig.s, fe_from_hex(s), "s mismatch for {msg:?}");
            pk.verify::<Sha512>(msg, &sig).unwrap();
            // The runtime-curve path must produce the identical signature.
            #[cfg(feature = "alloc")]
            {
                use crate::ec::boxed::BoxedEcdsaPrivateKey;
                use crate::ec::curves::CurveId;
                let boxed =
                    BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &sk.to_bytes()).unwrap();
                assert_eq!(
                    boxed.sign::<Sha512>(msg).unwrap().to_bytes(CurveId::P256),
                    sig.to_bytes().to_vec()
                );
            }
        }
    }

    #[test]
    fn verify_known_signature_and_negatives() {
        let pk = priv_key().public_key();
        let sig = priv_key().sign::<Sha256>(b"sample").unwrap();
        pk.verify::<Sha256>(b"sample", &sig).unwrap();
        // Wrong message.
        assert!(pk.verify::<Sha256>(b"Sample", &sig).is_err());
        // Tampered signature.
        let mut raw = sig.to_bytes();
        raw[0] ^= 1;
        assert!(
            pk.verify::<Sha256>(b"sample", &Signature::from_bytes(&raw))
                .is_err()
        );
    }

    #[test]
    #[cfg(all(feature = "der", feature = "alloc"))]
    fn der_signature_roundtrip() {
        let sig = priv_key().sign::<Sha256>(b"sample").unwrap();
        let der = sig.to_der();
        assert_eq!(der[0], 0x30); // SEQUENCE
        assert_eq!(Signature::from_der(&der).unwrap(), sig);
        // A DER-decoded signature still verifies.
        let pk = priv_key().public_key();
        pk.verify::<Sha256>(b"sample", &Signature::from_der(&der).unwrap())
            .unwrap();
        // Garbage DER is rejected.
        assert!(Signature::from_der(&[0x30, 0x00]).is_err());
    }

    #[test]
    fn generated_key_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ecdsa-keygen", b"nonce", &[]);
        let sk = EcdsaPrivateKey::generate(&mut rng);
        let pk = sk.public_key();

        // SEC1 public-key round-trip (validates on-curve check too).
        let sec1 = pk.to_sec1();
        assert_eq!(EcdsaPublicKey::from_sec1(&sec1).unwrap(), pk);

        let sig = sk.sign::<Sha256>(b"hello ecdsa").unwrap();
        pk.verify::<Sha256>(b"hello ecdsa", &sig).unwrap();
    }

    #[test]
    fn rejects_off_curve_point() {
        let mut sec1 = priv_key().public_key().to_sec1();
        sec1[64] ^= 1; // perturb Y
        assert_eq!(EcdsaPublicKey::from_sec1(&sec1), Err(Error::InvalidInput));
    }

    /// Reference verification over the constant-time scalar-multiplication
    /// paths (`mul_generator` + `scalar_mul`) — the exact computation
    /// `verify_prehash` performed before the variable-time double-scalar
    /// path was introduced.
    fn verify_ct_reference(pk: &EcdsaPublicKey, prehash: &[u8], sig: &Signature) -> bool {
        let curve = P256::new();
        let n = P256::order();
        let fq = P256::order_modulus();
        if !in_range(&sig.r, &n) || !in_range(&sig.s, &n) {
            return false;
        }
        let z = reduce_256(&bits2int(prehash), &n);
        let w = fq.inv_prime(&sig.s);
        let u1 = fq.mul_mod(&z, &w);
        let u2 = fq.mul_mod(&sig.r, &w);
        let point = curve.lift_affine(&pk.x, &pk.y);
        let sum = curve.point_add(&curve.mul_generator(&u1), &curve.scalar_mul(&u2, &point));
        match curve.to_affine(&sum) {
            Some((vx, _)) => bool::from(reduce_256(&vx, &n).ct_eq(&sig.r)),
            None => false,
        }
    }

    /// The variable-time verify path must accept exactly what the
    /// constant-time path accepts: differential over many random
    /// sign/verify pairs, plus corrupted signatures (bit-flipped r, s and
    /// digest, swapped halves, and the n−s malleability twin, which both
    /// paths accept by ECDSA's definition).
    #[test]
    fn vartime_verify_matches_constant_time_path() {
        use crate::hash::Digest;
        let mut rng = HmacDrbg::<Sha256>::new(b"ecdsa-vartime-diff", b"nonce", &[]);
        for i in 0..48u32 {
            let sk = EcdsaPrivateKey::generate(&mut rng);
            let pk = sk.public_key();
            let msg = [i as u8, (i >> 8) as u8, 0xA5, 0x5A];
            let digest = Sha256::digest(&msg);
            let sig = sk.sign_prehash::<Sha256>(digest.as_ref()).unwrap();

            let agree = |sig: &Signature, digest: &[u8]| {
                let vt = pk.verify_prehash(digest, sig).is_ok();
                let ct = verify_ct_reference(&pk, digest, sig);
                assert_eq!(vt, ct, "vartime/ct verdict mismatch (iteration {i})");
                vt
            };

            // Valid signature: both accept.
            assert!(agree(&sig, digest.as_ref()));
            // Malleability twin (r, n − s): both accept.
            let twin = Signature {
                r: sig.r,
                s: P256::order().wrapping_sub(&sig.s),
            };
            assert!(agree(&twin, digest.as_ref()));
            // Corrupted r / s / digest and swapped halves: both reject.
            let mut bad_r = sig.clone();
            bad_r.r = bad_r.r.wrapping_add(&Fe::ONE);
            assert!(!agree(&bad_r, digest.as_ref()));
            let mut bad_s = sig.clone();
            bad_s.s = bad_s.s.wrapping_add(&Fe::ONE);
            assert!(!agree(&bad_s, digest.as_ref()));
            let mut bad_digest = [0u8; 32];
            bad_digest.copy_from_slice(digest.as_ref());
            bad_digest[i as usize % 32] ^= 1 << (i % 8);
            assert!(!agree(&sig, &bad_digest));
            let swapped = Signature { r: sig.s, s: sig.r };
            assert!(!agree(&swapped, digest.as_ref()));
        }
    }

    #[test]
    fn signature_r_s_accessors_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ecdsa-rs", b"nonce", &[]);
        let sk = EcdsaPrivateKey::generate(&mut rng);
        let sig = sk.sign::<Sha256>(b"hello").unwrap();

        let r = sig.r_bytes();
        let s = sig.s_bytes();
        let rebuilt = Signature::from_components(&r, &s);
        assert_eq!(rebuilt, sig);

        // r_bytes ‖ s_bytes equals to_bytes().
        let mut concat = [0u8; 64];
        concat[..32].copy_from_slice(&r);
        concat[32..].copy_from_slice(&s);
        assert_eq!(concat, sig.to_bytes());
    }
}
