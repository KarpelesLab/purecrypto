//! X25519 Diffie-Hellman over Curve25519 (RFC 7748).
//!
//! The field is GF(2²⁵⁵−19); arithmetic reuses the constant-time unsaturated
//! 5×51-bit limb backend (`ec::curve25519::field::Fe`). The scalar
//! multiplication is the Montgomery ladder with constant-time conditional
//! swaps.

use crate::ct::ConstantTimeEq;
#[cfg(feature = "ed25519-table")]
use crate::ec::curve25519::field::Field;
use crate::ec::curve25519::field::{Fe, mask_from_bit};
use crate::rng::RngCore;
use crate::zeroize::{Zeroize, ZeroizeOnDrop};

/// An X25519 Diffie-Hellman failure mode. Currently only one: the peer
/// supplied a low-order public key whose product with our scalar is the
/// identity (encoded as the all-zero 32-byte u-coordinate). RFC 7748 §6.1
/// says implementations MAY check for this and abort; RFC 8446 §7.4.2 makes
/// it a MUST, aborting the handshake with `illegal_parameter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X25519Error {
    /// The shared secret is the canonical zero point (peer sent a small-order
    /// or otherwise degenerate public key).
    SmallOrderPeer,
}

impl core::fmt::Display for X25519Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            X25519Error::SmallOrderPeer => {
                f.write_str("X25519 peer public key is a small-order / contributory-failure point")
            }
        }
    }
}

impl core::error::Error for X25519Error {}

/// `(A - 2) / 4 = 121665` for Curve25519, applied with the small-constant
/// multiplication [`Fe::mul_small`].
const A24: u64 = 121665;

/// Computes the raw X25519 function: `scalar * point` on Curve25519, returning
/// the resulting u-coordinate (little-endian, 32 bytes).
///
/// **This is the unchecked primitive.** When `point` is a small-order or
/// otherwise degenerate u-coordinate the return value is the all-zero buffer
/// — RFC 7748 §6.1 permits (MAY) and RFC 8446 §7.4.2 requires (MUST)
/// rejecting this case in DH contexts, so callers exposed to network peer
/// input should use [`X25519PrivateKey::diffie_hellman`] (which returns
/// `Result`) instead.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    // Clamp the scalar (RFC 7748 §5).
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    // Decode the u-coordinate: mask the top bit. The value may be a
    // non-canonical residue (`p ≤ u < 2^255`) — the lazy 51-bit
    // representation handles it, and RFC 7748 mandates this masking-only
    // treatment.
    let mut ub = *point;
    ub[31] &= 127;
    let x1 = Fe::from_bytes(&ub);

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[allow(unsafe_code)] // calls the `unsafe` IFMA backend directly
    let (mut x2, mut z2) = if crate::ec::curve25519::ifma::supported() {
        // SAFETY: `supported()` just reported AVX-512 F, VL and IFMA.
        unsafe { crate::ec::curve25519::ifma::ladder(&k, &x1) }
    } else {
        ladder(&k, &x1)
    };
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let (mut x2, mut z2) = ladder(&k, &x1);

    // result = x2 / z2 (or 0 if z2 == 0).
    //
    // The inverse is the constant-time safegcd divstep machine (a fixed
    // 590-step schedule with barriered masks), NOT a variable-time
    // extended-Euclidean inverse — z2 depends on the secret scalar and any
    // timing variation here would leak. It maps 0 to 0, so the small-order /
    // contributory-failure case yields the all-zero output without a
    // data-dependent branch.
    let mut z_inv = z2.invert();
    let out = x2.mul(&z_inv).to_bytes();

    // Wipe the clamped scalar copy and the ladder state: the projective
    // coordinates are a function of the secret scalar, and (x2, z2, x3, z3)
    // at the end of the ladder disclose it directly; 1/z2 is as good as z2.
    // `Zeroize` issues volatile stores, so LLVM cannot elide them as dead.
    k.zeroize();
    for v in [&mut x2, &mut z2, &mut z_inv] {
        v.zeroize();
    }
    out
}

/// The portable Montgomery ladder over bits 254..0 of the clamped scalar
/// `k` from the u-coordinate `x1`, returning the projective `(x₂, z₂)`.
fn ladder(k: &[u8; 32], x1: &Fe) -> (Fe, Fe) {
    let x1 = *x1;
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;

    // Montgomery ladder over bits 254..0 of the clamped scalar (bit 255 is
    // cleared and bit 254 set by clamping). Each step derives one barriered
    // swap mask from the secret bit and applies it to both coordinate pairs.
    let mut swap = 0u8;
    let mut t = 255;
    while t > 0 {
        t -= 1;
        let kt = (k[t / 8] >> (t % 8)) & 1;
        swap ^= kt;
        let sw = mask_from_bit(swap as u64);
        Fe::cswap(&mut x2, &mut x3, sw);
        Fe::cswap(&mut z2, &mut z3, sw);
        swap = kt;

        // Every sum/difference here feeds a multiplication directly, so it
        // skips the carry pass (`add_lazy`/`sub_lazy`, limbs < 2^53): all
        // their operands are mul/sq/mul_small outputs (limbs < 2^51 + 2^13)
        // or the loaded `x1` (< 2^51), and every multiplier input stays
        // inside the 2^54 bound.
        let a = x2.add_lazy(&z2);
        let aa = a.sq();
        let b = x2.sub_lazy(&z2);
        let bb = b.sq();
        let e = aa.sub_lazy(&bb);
        let c = x3.add_lazy(&z3);
        let d = x3.sub_lazy(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add_lazy(&cb).sq();
        z3 = x1.mul(&da.sub_lazy(&cb).sq());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add_lazy(&e.mul_small(A24)));
    }
    let sw = mask_from_bit(swap as u64);
    Fe::cswap(&mut x2, &mut x3, sw);
    Fe::cswap(&mut z2, &mut z3, sw);

    for v in [&mut x3, &mut z3] {
        v.zeroize();
    }
    (x2, z2)
}

/// `X25519(scalar, 9)` through the edwards25519 fixed-base comb instead of
/// the Montgomery ladder: `u([k]P₉) = (1 + y)/(1 − y)` for `[k]B` on
/// edwards25519, since the birational map between the curves sends the
/// Ed25519 base point `B` to the `u = 9` point and is a group isomorphism.
///
/// The comb consumes all 256 bits of the clamped scalar `k` as-is (no
/// reduction), so the point is exactly `[k]B`; `[k]B = [k mod L]B` is never
/// the identity because `k` is a multiple of 8 in `[2²⁵⁴, 2²⁵⁵)` and `L` is
/// an odd prime above `2²⁵²`, so `1 − y ≠ 0`. Same constant-time discipline
/// as the ladder: the comb gathers by masked scans, and the projective
/// `(Z + Y)/(Z − Y)` costs one constant-time inversion.
#[cfg(feature = "ed25519-table")]
fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let f = Field::new();
    let mut p = f.mul_base(&k);
    let mut num = p.z.add(&p.y);
    let mut den = p.z.sub(&p.y);
    let mut den_inv = den.invert();
    let out = num.mul(&den_inv).to_bytes();

    // The clamped scalar and the point [k]B (all four coordinates, the
    // sum/difference fed to the inversion, and the inverse) are secret; wipe
    // them.
    k.zeroize();
    for v in [
        &mut p.x,
        &mut p.y,
        &mut p.z,
        &mut p.t,
        &mut num,
        &mut den,
        &mut den_inv,
    ] {
        v.zeroize();
    }
    out
}

/// The X25519 base point (`u = 9`).
pub const BASE_POINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// An X25519 private key (a 32-byte scalar).
#[derive(Clone)]
pub struct X25519PrivateKey {
    scalar: [u8; 32],
}

// Best-effort zeroize on drop: the 32-byte scalar is full secret material
// and would otherwise be returned to the allocator/stack frame intact.
// `Zeroize` overwrites it with volatile stores plus a compiler fence, so LLVM
// cannot eliminate the writes as dead stores.
impl Drop for X25519PrivateKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

impl ZeroizeOnDrop for X25519PrivateKey {}

impl X25519PrivateKey {
    /// Generates a new private key from `rng`.
    ///
    /// `rng` SHOULD be a cryptographically secure CSPRNG (see
    /// [`CryptoRng`](crate::rng::CryptoRng)). The bound is left at [`RngCore`]
    /// only so the TLS / DTLS handshake layers can thread a single shared RNG
    /// type through ephemeral key-share generation; production callers should
    /// pass `OsRng` or an HMAC-DRBG seeded from one.
    pub fn generate<R: RngCore>(rng: &mut R) -> Self {
        let mut scalar = [0u8; 32];
        rng.fill_bytes(&mut scalar);
        X25519PrivateKey { scalar }
    }

    /// Creates a private key from raw scalar bytes (clamped on use).
    pub fn from_bytes(scalar: [u8; 32]) -> Self {
        X25519PrivateKey { scalar }
    }

    /// The raw 32-byte scalar, as supplied to [`from_bytes`](Self::from_bytes)
    /// or generated (clamping is applied on use, not stored). This is secret
    /// key material: the caller owns the returned array and is responsible for
    /// wiping it after use.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.scalar
    }

    /// The public key `X25519(scalar, 9)` to send to the peer.
    pub fn public_key(&self) -> [u8; 32] {
        #[cfg(feature = "ed25519-table")]
        {
            x25519_base(&self.scalar)
        }
        #[cfg(not(feature = "ed25519-table"))]
        {
            x25519(&self.scalar, &BASE_POINT)
        }
    }

    /// The shared secret with `peer`'s public key. Returns
    /// `Err(X25519Error::SmallOrderPeer)` when the peer's input lies in the
    /// small subgroup and the resulting u-coordinate is the canonical zero —
    /// the check RFC 7748 §6.1 permits and RFC 8446 §7.4.2 requires.
    ///
    /// The zero-check is constant time: the candidate output is materialised
    /// regardless and compared with [`ConstantTimeEq`].
    pub fn diffie_hellman(&self, peer: &[u8; 32]) -> Result<[u8; 32], X25519Error> {
        let out = x25519(&self.scalar, peer);
        // Public: with a clamped scalar the output is zero iff the (public)
        // peer point has small order, and the verdict is returned anyway.
        if out.ct_eq(&[0u8; 32]).declassify() {
            Err(X25519Error::SmallOrderPeer)
        } else {
            Ok(out)
        }
    }
}

/// An X25519 public key — the 32-byte u-coordinate sent to a peer.
///
/// A thin newtype over the raw bytes so X25519 keys can participate in the
/// unified [`key`][crate::key] traits, which pass peer public keys as
/// `&dyn PublicKey`. The low-level [`X25519PrivateKey::public_key`] and
/// [`X25519PrivateKey::diffie_hellman`] still take and return raw `[u8; 32]`.
#[cfg_attr(not(feature = "key"), doc = "", doc = "[crate::key]: crate")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X25519PublicKey([u8; 32]);

impl X25519PublicKey {
    /// Wraps a 32-byte u-coordinate.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        X25519PublicKey(bytes)
    }

    /// The 32-byte u-coordinate.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Borrows the 32-byte u-coordinate.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// RFC 8410 `id-X25519` algorithm OID (1.3.101.110).
#[cfg(all(feature = "der", feature = "alloc"))]
pub(crate) const X25519_OID: &[u64] = &[1, 3, 101, 110];

/// PKCS#8 v1 (RFC 8410) private-key serialization. Structurally identical to
/// Ed25519's, with the `id-X25519` OID and the raw 32-byte scalar.
#[cfg(all(feature = "der", feature = "alloc"))]
impl X25519PrivateKey {
    /// Encodes the key as a PKCS#8 `OneAsymmetricKey` DER structure.
    pub fn to_pkcs8_der(&self) -> alloc::vec::Vec<u8> {
        super::ed25519::encode_pkcs8_private_key(X25519_OID, &self.scalar)
    }

    /// Encodes the key as a PKCS#8 PEM document (`-----BEGIN PRIVATE KEY-----`).
    pub fn to_pkcs8_pem(&self) -> alloc::string::String {
        // The plaintext DER is wiped once it has been armoured.
        let der = crate::zeroize::Zeroizing::new(self.to_pkcs8_der());
        crate::der::pem_encode("PRIVATE KEY", &der)
    }

    /// Parses a PKCS#8 `OneAsymmetricKey` DER structure.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, crate::der::Error> {
        use crate::der::{Error, Reader, tag};
        let mut r = Reader::new(der);
        let mut seq = r.read_sequence()?;
        let v2 = super::ed25519::read_pkcs8_header(&mut seq, X25519_OID)?;
        // privateKey OCTET STRING wraps `CurvePrivateKey ::= OCTET STRING`
        // (RFC 8410 §7) and nothing else.
        let inner = seq.read_octet_string()?;
        let mut ir = Reader::new(inner);
        let scalar_bytes = ir.read_octet_string()?;
        ir.finish()?;
        if scalar_bytes.len() != 32 {
            return Err(Error::Malformed);
        }
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(scalar_bytes);
        let key = X25519PrivateKey { scalar };
        // The key holds a copy, which it wipes on drop; wipe ours.
        scalar.zeroize();
        // RFC 5958 (PKCS#8 v2): skip the OPTIONAL `[0]` attributes; the
        // OPTIONAL `[1]` publicKey must match the scalar's (see
        // `ed25519::check_pkcs8_public_key`).
        if seq.peek_tag() == Some(tag::context(0)) {
            seq.read_any()?;
        }
        super::ed25519::check_pkcs8_public_key(&mut seq, &key.public_key(), v2)?;
        seq.finish()?;
        r.finish()?;
        Ok(key)
    }

    /// Parses a PKCS#8 PEM private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, crate::der::Error> {
        // The decoded plaintext DER is wiped once the key has been read.
        let der = crate::zeroize::Zeroizing::new(crate::der::pem_decode(pem, "PRIVATE KEY")?);
        Self::from_pkcs8_der(&der)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    /// The AVX-512 IFMA ladder returns exactly the portable ladder's
    /// projective `(x₂, z₂)` (same formulas, so the same residues) on edge
    /// and random scalars and u-coordinates: 0, 1, p − 1, the
    /// non-canonical p, p + 1, 2^255 − 1 (after masking), the small-order
    /// u values, and random ones.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    #[allow(unsafe_code)] // calls the `unsafe` IFMA backend directly
    fn ifma_ladder_matches_portable() {
        use crate::ec::curve25519::ifma;
        use crate::rng::RngCore;
        if !ifma::supported() {
            #[cfg(feature = "std")]
            std::eprintln!("x25519: SKIPPED avx512-ifma ladder (not supported here)");
            return;
        }
        #[cfg(feature = "std")]
        std::eprintln!("x25519: RUNNING avx512-ifma ladder vs portable");
        let mut us = [[0u8; 32]; 48];
        us[1][0] = 1;
        us[2] = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        us[3] = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        us[4] = hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        us[5] = [0xff; 32];
        // Small-order points (RFC 7748 / libsodium blacklist).
        us[6] = hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
        us[7] = hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157");
        us[8] = BASE_POINT;
        let mut rng = HmacDrbg::<Sha256>::new(b"x25519-ifma-differential", b"nonce", &[]);
        for u in us[9..].iter_mut() {
            rng.fill_bytes(u);
        }
        let mut ks = [[0u8; 32]; 24];
        ks[1] = [0xff; 32];
        for k in ks[2..].iter_mut() {
            rng.fill_bytes(k);
        }
        for u in &us {
            let mut ub = *u;
            ub[31] &= 127;
            let x1 = Fe::from_bytes(&ub);
            for k in &ks {
                let mut kc = *k;
                kc[0] &= 248;
                kc[31] &= 127;
                kc[31] |= 64;
                let (x2, z2) = ladder(&kc, &x1);
                // SAFETY: the test returned above unless `supported()`.
                let (vx2, vz2) = unsafe { ifma::ladder(&kc, &x1) };
                assert_eq!(x2.to_bytes(), vx2.to_bytes(), "x2 for u={u:02x?}");
                assert_eq!(z2.to_bytes(), vz2.to_bytes(), "z2 for u={u:02x?}");
            }
        }
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let h = s.as_bytes();
        for i in 0..32 {
            let hi = (h[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (h[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn openssl_pkcs8_interop() {
        // Generated by `openssl genpkey -algorithm X25519`. We must parse it and
        // re-encode byte-identically (RFC 8410 interop in both directions).
        let pem = "-----BEGIN PRIVATE KEY-----\n\
                   MC4CAQAwBQYDK2VuBCIEIBDbvDuVda/X1UZ3g65tEsm+q+F6ZGOwACWUqgSKcElA\n\
                   -----END PRIVATE KEY-----\n";
        let sk = X25519PrivateKey::from_pkcs8_pem(pem).expect("parse openssl x25519");
        assert_eq!(
            sk.to_bytes(),
            hex32("10dbbc3b9575afd7d5467783ae6d12c9beabe17a6463b0002594aa048a704940")
        );
        assert_eq!(
            sk.to_pkcs8_der(),
            crate::test_util::from_hex_vec(
                "302e020100300506032b656e0422042010dbbc3b9575afd7d5467783ae6d12c9beabe17a6463b0002594aa048a704940"
            )
        );
    }

    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn pkcs8_round_trip() {
        let scalar = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let sk = X25519PrivateKey::from_bytes(scalar);
        let pem = sk.to_pkcs8_pem();
        assert!(pem.contains("BEGIN PRIVATE KEY"));
        let sk2 = X25519PrivateKey::from_pkcs8_pem(&pem).expect("parse pkcs8");
        assert_eq!(sk2.to_bytes(), scalar);
        assert_eq!(sk2.public_key(), sk.public_key());
    }

    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn pkcs8_rejects_trailing_garbage() {
        let scalar = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let mut der = X25519PrivateKey::from_bytes(scalar).to_pkcs8_der();
        der.push(0xff);
        der.push(0x00);
        assert!(X25519PrivateKey::from_pkcs8_der(&der).is_err());
    }

    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn pkcs8_v2_with_public_key_parses() {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence, oid_tlv};
        let scalar = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let sk = X25519PrivateKey::from_bytes(scalar);
        let pub_enc = sk.public_key();

        // PKCS#8 v2 (RFC 5958) with the OPTIONAL `[1]` publicKey present as a
        // primitive IMPLICIT BIT STRING (tag 0x81), the OpenSSL spelling.
        let version = encode_integer(&[1]);
        let algid = encode_sequence(&oid_tlv(X25519_OID));
        let privkey = encode_octet_string(&encode_octet_string(&scalar));
        let mut pub_bitstring = alloc::vec![0u8]; // 0 unused bits
        pub_bitstring.extend_from_slice(&pub_enc);
        let mut pubkey_field = alloc::vec![0x81u8];
        pubkey_field.push(pub_bitstring.len() as u8);
        pubkey_field.extend_from_slice(&pub_bitstring);
        let der = encode_sequence(&[version, algid, privkey, pubkey_field].concat());

        let parsed = X25519PrivateKey::from_pkcs8_der(&der).expect("v2 parse");
        assert_eq!(parsed.to_bytes(), scalar);
        assert_eq!(parsed.public_key(), pub_enc);

        // F7: an embedded public key that is not the scalar's is rejected.
        let mut wrong = der.clone();
        let last = wrong.len() - 1;
        wrong[last] ^= 0x01;
        assert!(X25519PrivateKey::from_pkcs8_der(&wrong).is_err());

        // F7: bytes after the CurvePrivateKey inside the privateKey wrapper.
        let privkey = encode_octet_string(
            &[encode_octet_string(&scalar), crate::der::encode_null()].concat(),
        );
        let der = encode_sequence(
            &[
                encode_integer(&[0]),
                encode_sequence(&oid_tlv(X25519_OID)),
                privkey,
            ]
            .concat(),
        );
        assert!(X25519PrivateKey::from_pkcs8_der(&der).is_err());
    }

    #[test]
    fn private_key_bytes_round_trip() {
        let scalar = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let sk = X25519PrivateKey::from_bytes(scalar);
        assert_eq!(sk.to_bytes(), scalar, "to_bytes mirrors from_bytes");
        // The reconstructed key derives the same public key.
        let sk2 = X25519PrivateKey::from_bytes(sk.to_bytes());
        assert_eq!(sk2.public_key(), sk.public_key());
    }

    #[test]
    fn rfc7748_test_vector() {
        // RFC 7748 §5.2, first vector.
        let scalar = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out = x25519(&scalar, &u);
        assert_eq!(
            out,
            hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );
    }

    #[test]
    fn rfc7748_test_vector_second() {
        // RFC 7748 §5.2, second X25519 vector.
        let scalar = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            x25519(&scalar, &u),
            hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        );
    }

    #[test]
    fn rfc7748_iterated_one_and_thousand() {
        // RFC 7748 §5.2: the (k, u) = (9, 9) recurrence after 1 and 1000
        // iterations. Every step feeds the previous output back in as the
        // scalar, so it exercises the ladder on arbitrary (unclamped-looking)
        // scalar bytes and non-base-point u-coordinates.
        let mut k = BASE_POINT;
        let mut u = BASE_POINT;
        let out = x25519(&k, &u);
        assert_eq!(
            out,
            hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
        u = k;
        k = out;
        for _ in 1..1000 {
            let out = x25519(&k, &u);
            u = k;
            k = out;
        }
        assert_eq!(
            k,
            hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    #[test]
    #[ignore = "1,000,000-iteration RFC 7748 vector is slow; run explicitly"]
    fn rfc7748_iterated_million() {
        let mut k = BASE_POINT;
        let mut u = BASE_POINT;
        for _ in 0..1_000_000 {
            let out = x25519(&k, &u);
            u = k;
            k = out;
        }
        assert_eq!(
            k,
            hex32("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424")
        );
    }

    #[test]
    fn rfc7748_diffie_hellman() {
        // RFC 7748 §6.1.
        let a = X25519PrivateKey::from_bytes(hex32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let b = X25519PrivateKey::from_bytes(hex32(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));

        assert_eq!(
            a.public_key(),
            hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            b.public_key(),
            hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );

        let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(a.diffie_hellman(&b.public_key()).unwrap(), shared);
        assert_eq!(b.diffie_hellman(&a.public_key()).unwrap(), shared);
    }

    /// The comb-based public key equals the Montgomery ladder on the base
    /// point, over edge scalars (all-zero / all-one bytes, which clamp to
    /// the extremes of the range, and a scalar whose clamp-cleared bits are
    /// set) and a deterministic random sweep.
    #[cfg(feature = "ed25519-table")]
    #[test]
    fn base_comb_matches_ladder() {
        let mut st = 0x25519_u64;
        let mut next = || {
            st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = st;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut cases = [[0u8; 32]; 68];
        cases[1] = [0xff; 32];
        cases[2][0] = 7;
        cases[2][31] = 0x80;
        cases[3][31] = 0x40;
        for c in cases[4..].iter_mut() {
            for w in c.chunks_mut(8) {
                w.copy_from_slice(&next().to_le_bytes());
            }
        }
        for k in cases {
            assert_eq!(x25519_base(&k), x25519(&k, &BASE_POINT), "k = {k:02x?}");
        }
    }

    #[test]
    fn generated_keys_agree() {
        let mut rng = HmacDrbg::<Sha256>::new(b"x25519", b"nonce", &[]);
        let a = X25519PrivateKey::generate(&mut rng);
        let b = X25519PrivateKey::generate(&mut rng);
        assert_eq!(
            a.diffie_hellman(&b.public_key()).unwrap(),
            b.diffie_hellman(&a.public_key()).unwrap()
        );
    }

    #[test]
    fn rejects_small_order_peer() {
        // The seven low-order u-coordinates on Curve25519 (RFC 7748 §6.1 +
        // Bernstein et al.). Any X25519 with these inputs yields the
        // all-zero output, which `diffie_hellman` must surface as an error
        // rather than returning silently.
        let small_order: [[u8; 32]; 7] = [
            [0; 32],
            {
                // u = 1
                let mut b = [0u8; 32];
                b[0] = 1;
                b
            },
            hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            // u = p − 1 (yields 0 after multiplication by any clamped scalar)
            hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            // u = p
            hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            // u = p + 1
            hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ];

        let sk = X25519PrivateKey::from_bytes(hex32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        for (i, bad) in small_order.iter().enumerate() {
            // Every entry is low-order, `u = 1` included: it is the order-4
            // point (`2·(1, v) = (0, 0)`), and a clamped scalar is a multiple
            // of 8, so the product is the identity and the output is zero.
            let r = sk.diffie_hellman(bad);
            assert_eq!(r, Err(X25519Error::SmallOrderPeer), "vector {i}");
            assert_eq!(x25519(&sk.to_bytes(), bad), [0u8; 32], "vector {i}");
        }
    }
}
