//! Ed448 signatures (EdDSA over edwards448, RFC 8032).
//!
//! The field is GF(2⁴⁴⁸−2²²⁴−1); the arithmetic is the constant-time
//! unsaturated 8×56-bit limb field of the crate-private `curve448::field`. Curve
//! points use the untwisted Edwards curve `x² + y² = 1 + d·x²·y²` (`a = +1`,
//! `d = −39081`) in extended homogeneous coordinates `(X:Y:Z:T)`, with complete
//! addition formulas (Hisil–Wong–Carter–Dawson 2008 for `a = +1`), so there are
//! no exceptional cases. Secret scalar multiplications are a constant-time
//! fixed-window ladder; signature *verification* — whose inputs are all
//! public — uses a clearly-marked variable-time double-base multiplication.
//! Reduction of scalars modulo the group order `L` is a constant-time Barrett
//! reduction over the saturated [`Uint`](crate::bignum::Uint) integers.
//!
//! Hashing is SHAKE256 (FIPS 202): the seed expansion, the nonce `r`, and the
//! challenge `k` are all 114-byte SHAKE256 outputs, prefixed by the `dom4`
//! domain string per RFC 8032 §5.2.
//!
//! Only "pure" Ed448 (`Ed448`, phflag = 0) is implemented; the prehashed
//! `Ed448ph` variant is out of scope. A context string (≤ 255 bytes) may be
//! supplied via [`Ed448PrivateKey::sign_ctx`] / [`Ed448PublicKey::verify_ctx`];
//! the no-context [`sign`](Ed448PrivateKey::sign) /
//! [`verify`](Ed448PublicKey::verify) entry points use the empty context.
//!
//! **Verification is cofactored** (`[4S]B == [4R] + [4k]A`): it may accept
//! some torsion-tainted signatures that a cofactorless verifier rejects (never
//! the reverse for canonical inputs), so implementations disagree on those
//! edge cases — do not use this for consensus-critical validation.

use crate::ct::ConstantTimeLess;
use crate::ec::Error;
use crate::ec::curve448::field::{Field, ScalarInt};
use crate::ec::curve448::scalar::{prune, scalar_muladd, scalar_reduce_wide};
use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::rng::{CryptoRng, RngCore};

/// The `id-Ed448` OID (1.3.101.113), used for both the key and the signature
/// algorithm (RFC 8410).
#[cfg(all(feature = "der", feature = "alloc"))]
pub(crate) const ED448_OID: &[u64] = &[1, 3, 101, 113];

/// SHAKE256 output length for every Ed448 hash (RFC 8032 §5.2): 114 bytes.
const HASH_LEN: usize = 114;

/// Computes the 114-byte SHAKE256 digest of the concatenated `parts`, prefixed
/// by the `dom4(phflag=0, ctx)` domain string `"SigEd448" ‖ 0x00 ‖ len(ctx) ‖
/// ctx`. Returns the raw 114-byte buffer.
fn shake_dom4(ctx: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut h = Shake256::new();
    h.update(b"SigEd448");
    h.update(&[0u8]); // phflag = 0 (pure Ed448)
    h.update(&[ctx.len() as u8]);
    h.update(ctx);
    for p in parts {
        h.update(p);
    }
    let mut reader = h.finalize_xof();
    let mut out = [0u8; HASH_LEN];
    reader.read(&mut out);
    out
}

/// An Ed448 private key — a 57-byte seed.
#[derive(Clone)]
pub struct Ed448PrivateKey {
    seed: [u8; 57],
    /// The encoded public key `A`, derived once at construction: signing
    /// hashes it into every challenge, and recomputing it was a full
    /// fixed-base scalar multiplication per signature. Public, so it is not
    /// wiped on drop.
    public: [u8; 57],
}

impl Drop for Ed448PrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the seed before it leaves the stack, through
        // `Zeroize` (volatile stores plus a compiler fence, so LLVM cannot
        // elide the writes as a dead store).
        wipe(&mut self.seed);
    }
}

impl crate::zeroize::ZeroizeOnDrop for Ed448PrivateKey {}

/// An Ed448 public key — a 57-byte compressed point.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ed448PublicKey([u8; 57]);

/// An Ed448 signature — 114 bytes (`R ‖ S`).
#[derive(Clone, Copy)]
pub struct Ed448Signature([u8; 114]);

impl Ed448PrivateKey {
    /// Generates a new private key from `rng`. The RNG must be a
    /// cryptographically secure CSPRNG (see [`CryptoRng`]).
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 57];
        rng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    /// Creates a private key from its 57-byte seed.
    pub fn from_bytes(seed: [u8; 57]) -> Self {
        Self::from_seed(seed)
    }

    /// The 57-byte seed.
    pub fn to_bytes(&self) -> [u8; 57] {
        self.seed
    }

    /// Derives the secret scalar `s` (pruned, 57 bytes little-endian) and the
    /// 57-byte signing prefix from the seed hash (RFC 8032 §5.2.5).
    ///
    /// Both halves are secret; the caller wipes them ([`wipe`]) once done.
    /// The 114-byte seed hash they are cut from is wiped here.
    fn expand(&self) -> ([u8; 57], [u8; 57]) {
        // h = SHAKE256(seed, 114). No dom4 prefix on the key-expansion hash.
        let mut h = Shake256::new();
        h.update(&self.seed);
        let mut reader = h.finalize_xof();
        let mut hbuf = [0u8; HASH_LEN];
        reader.read(&mut hbuf);

        let mut s = [0u8; 57];
        s.copy_from_slice(&hbuf[..57]);
        prune(&mut s);
        let mut prefix = [0u8; 57];
        prefix.copy_from_slice(&hbuf[57..]);
        wipe(&mut hbuf);
        (s, prefix)
    }

    /// Builds the key from its seed, deriving the public key `A = [s]B` once.
    fn from_seed(seed: [u8; 57]) -> Self {
        let mut key = Ed448PrivateKey {
            seed,
            public: [0u8; 57],
        };
        let f = Field::new();
        let (mut s, mut prefix) = key.expand();
        // The projective [s]B says something about `s`; only its encoding is
        // public.
        let mut sb = f.mul_base(&s);
        key.public = f.encode(&sb);
        crate::zeroize::Zeroize::zeroize(&mut sb);
        wipe(&mut s);
        wipe(&mut prefix);
        key
    }

    /// The corresponding public key `A = [s]B` (computed at construction).
    pub fn public_key(&self) -> Ed448PublicKey {
        Ed448PublicKey(self.public)
    }

    /// Signs `message` with the empty context, returning the 114-byte signature
    /// (RFC 8032 §5.2.6, pure Ed448).
    pub fn sign(&self, message: &[u8]) -> Ed448Signature {
        self.sign_ctx(message, &[])
    }

    /// Signs `message` with the given `context` string (≤ 255 bytes).
    ///
    /// Prefer [`try_sign_ctx`](Self::try_sign_ctx) when `context` comes from a
    /// peer or another untrusted source.
    ///
    /// # Panics
    /// Panics if `context` is longer than 255 bytes (the `dom4` length field is
    /// a single octet).
    pub fn sign_ctx(&self, message: &[u8], context: &[u8]) -> Ed448Signature {
        self.try_sign_ctx(message, context)
            .expect("Ed448 context must be ≤ 255 bytes")
    }

    /// Fallible form of [`sign_ctx`](Self::sign_ctx): returns
    /// [`Error::InvalidInput`] instead of panicking when `context` is longer
    /// than 255 bytes (the `dom4` length field is a single octet).
    pub fn try_sign_ctx(&self, message: &[u8], context: &[u8]) -> Result<Ed448Signature, Error> {
        if context.len() > 255 {
            return Err(Error::InvalidInput);
        }
        let f = Field::new();
        let (mut s, mut prefix) = self.expand();
        let a_enc = self.public;

        // r = SHAKE256(dom4(0,ctx) ‖ prefix ‖ M, 114) mod L; R = [r]B.
        let mut r_hash = shake_dom4(context, &[&prefix, message]);
        let mut r = scalar_reduce_wide(&r_hash);
        let mut r_scalar = fe_to_scalar_bytes(&r);
        // `R` is published, but its projective representative says something
        // about the low digits of `r` (Naccache–Smart–Stern, "Projective
        // coordinates leak"): wipe it once it is encoded.
        let mut rb = f.mul_base(&r_scalar);
        let r_enc = f.encode(&rb);
        crate::zeroize::Zeroize::zeroize(&mut rb);

        // k = SHAKE256(dom4(0,ctx) ‖ R ‖ A ‖ M, 114) mod L; S = (r + k·s) mod L.
        let k_hash = shake_dom4(context, &[&r_enc, &a_enc, message]);
        let k = scalar_reduce_wide(&k_hash);
        let mut s_scalar = ScalarInt::from_le_bytes(&s[..56]); // s[56] == 0 after pruning
        let sig_s = scalar_muladd(&r, &k, &s_scalar);

        let mut sig = [0u8; 114];
        sig[..57].copy_from_slice(&r_enc);
        // S is < L < 2⁴⁴⁶, so it fits in 56 bytes; byte 56 (the 57th) is 0.
        let mut sb = [0u8; 56];
        sig_s.write_le_bytes(&mut sb);
        sig[57..113].copy_from_slice(&sb);

        // Wipe every transient secret: the pruned scalar `s` (bytes and
        // limbs), the signing prefix, and the nonce `r` (hash, limbs, bytes).
        // Leaking `r` alone recovers `s` from `S = r + k·s`. `k` and `S` are
        // public.
        wipe(&mut s);
        wipe(&mut prefix);
        wipe(&mut r_hash);
        wipe(&mut r_scalar);
        crate::zeroize::Zeroize::zeroize(&mut r);
        crate::zeroize::Zeroize::zeroize(&mut s_scalar);
        Ok(Ed448Signature(sig))
    }
}

/// Best-effort wipe of a transient secret buffer via
/// [`crate::zeroize::Zeroize`]: volatile stores plus a compiler fence, so
/// LLVM cannot elide them as dead stores.
#[inline]
fn wipe(buf: &mut [u8]) {
    crate::zeroize::Zeroize::zeroize(buf);
}

/// Renders a scalar `< L` as the 57-byte little-endian buffer the point
/// `scalar_mult` consumes (the top byte is always 0 since `L < 2⁴⁴⁶`).
///
/// `x` is the signing nonce: it is written straight into the result, which
/// the caller wipes, so that no other copy is left behind.
fn fe_to_scalar_bytes(x: &ScalarInt) -> [u8; 57] {
    let mut out = [0u8; 57];
    x.write_le_bytes(&mut out[..56]);
    out
}

/// PKCS#8 v1 (RFC 8410) private-key serialization.
#[cfg(all(feature = "der", feature = "alloc"))]
impl Ed448PrivateKey {
    /// Encodes the key as a PKCS#8 `OneAsymmetricKey` DER structure.
    pub fn to_pkcs8_der(&self) -> alloc::vec::Vec<u8> {
        super::ed25519::encode_pkcs8_private_key(ED448_OID, &self.seed)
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
        let v2 = super::ed25519::read_pkcs8_header(&mut seq, ED448_OID)?;
        // privateKey OCTET STRING wraps `CurvePrivateKey ::= OCTET STRING`
        // (RFC 8410 §7) and nothing else.
        let inner = seq.read_octet_string()?;
        let mut ir = Reader::new(inner);
        let seed_bytes = ir.read_octet_string()?;
        ir.finish()?;
        if seed_bytes.len() != 57 {
            return Err(Error::Malformed);
        }
        let mut seed = [0u8; 57];
        seed.copy_from_slice(seed_bytes);
        let key = Self::from_seed(seed);
        // `from_seed` took a copy, which the key wipes on drop; wipe ours.
        crate::zeroize::Zeroize::zeroize(&mut seed);
        // RFC 5958 (PKCS#8 v2 / OneAsymmetricKey): skip the OPTIONAL `[0]`
        // attributes; the OPTIONAL `[1]` publicKey must match the seed's
        // (see `ed25519::check_pkcs8_public_key`).
        if seq.peek_tag() == Some(tag::context(0)) {
            seq.read_any()?;
        }
        super::ed25519::check_pkcs8_public_key(&mut seq, &key.public_key().to_bytes(), v2)?;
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

    /// Encrypts the PKCS#8 encoding under PBES2 (RFC 5958 §3 + RFC 8018 §6.2)
    /// with caller-supplied parameters, returning the DER-encoded
    /// `EncryptedPrivateKeyInfo`.
    #[cfg(all(feature = "kdf", feature = "der", feature = "alloc"))]
    pub fn to_pkcs8_der_encrypted(
        &self,
        password: &[u8],
        params: &crate::kdf::pbes2::Pbes2Params,
        rng: &mut impl crate::rng::RngCore,
    ) -> alloc::vec::Vec<u8> {
        let der = crate::zeroize::Zeroizing::new(self.to_pkcs8_der());
        crate::kdf::pbes2::encrypt(&der, password, params, rng)
    }

    /// PEM-wrapped variant of [`Self::to_pkcs8_der_encrypted`]
    /// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`, RFC 7468 §11).
    #[cfg(all(feature = "kdf", feature = "der", feature = "alloc"))]
    pub fn to_pkcs8_pem_encrypted(
        &self,
        password: &[u8],
        params: &crate::kdf::pbes2::Pbes2Params,
        rng: &mut impl crate::rng::RngCore,
    ) -> alloc::string::String {
        let der = crate::zeroize::Zeroizing::new(self.to_pkcs8_der());
        crate::kdf::pbes2::encrypt_pem(&der, password, params, rng)
    }

    /// Parses an `EncryptedPrivateKeyInfo` DER and decrypts it back to a PKCS#8
    /// Ed448 private key.
    #[cfg(all(feature = "kdf", feature = "der", feature = "alloc"))]
    pub fn from_pkcs8_der_encrypted(
        der: &[u8],
        password: &[u8],
    ) -> Result<Self, crate::der::Error> {
        // The decrypted PrivateKeyInfo is wiped once the key has been read.
        let inner = crate::zeroize::Zeroizing::new(
            crate::kdf::pbes2::decrypt(der, password).map_err(|_| crate::der::Error::Malformed)?,
        );
        Self::from_pkcs8_der(&inner)
    }

    /// PEM-wrapped variant of [`Self::from_pkcs8_der_encrypted`].
    #[cfg(all(feature = "kdf", feature = "der", feature = "alloc"))]
    pub fn from_pkcs8_pem_encrypted(pem: &str, password: &[u8]) -> Result<Self, crate::der::Error> {
        let inner = crate::zeroize::Zeroizing::new(
            crate::kdf::pbes2::decrypt_pem(pem, password)
                .map_err(|_| crate::der::Error::Malformed)?,
        );
        Self::from_pkcs8_der(&inner)
    }
}

impl Ed448PublicKey {
    /// Creates a public key from its 57-byte encoding (not validated until use).
    pub fn from_bytes(bytes: [u8; 57]) -> Self {
        Ed448PublicKey(bytes)
    }

    /// The 57-byte encoding.
    pub fn to_bytes(&self) -> [u8; 57] {
        self.0
    }

    /// Verifies `signature` over `message` with the empty context.
    pub fn verify(&self, message: &[u8], signature: &Ed448Signature) -> Result<(), Error> {
        self.verify_ctx(message, signature, &[])
    }

    /// Verifies `signature` over `message` with the given `context` string.
    ///
    /// The rule set implemented is:
    ///
    /// * the *cofactored* group equation `[4S]B == [4R] + [4k]A`
    ///   (RFC 8032 §5.2.7 permits the cofactored check);
    /// * `S` must be canonical — reduced, `S < L`, with the padding byte 0;
    /// * `R` and `A` must be canonically encoded (`y < p`);
    /// * `A` must **not** be of small order; in particular the identity
    ///   encoding is rejected.
    ///
    /// The explicit small-order check on `A` is what prevents the identity-key
    /// universal forgery: multiplying by the cofactor does *not* reject
    /// small-subgroup keys, it makes `[4k]A` vanish, so without the check any
    /// `(R, S)` with `[4S]B == [4R]` (e.g. `R = enc(B)`, `S = 1`) would verify
    /// under `A = identity` over *every* message.
    ///
    /// Returns [`Error::Verification`] on any failure (malformed inputs
    /// included), including a `context` longer than 255 bytes (the `dom4`
    /// length field is a single octet).
    pub fn verify_ctx(
        &self,
        message: &[u8],
        signature: &Ed448Signature,
        context: &[u8],
    ) -> Result<(), Error> {
        if context.len() > 255 {
            return Err(Error::Verification);
        }
        let f = Field::new();

        // Split R ‖ S. The 57th byte of S (signature byte 113) must be 0, and S
        // must be a canonical scalar in [0, L).
        let mut r_bytes = [0u8; 57];
        r_bytes.copy_from_slice(&signature.0[..57]);
        if signature.0[113] != 0 {
            return Err(Error::Verification);
        }
        let mut s_bytes = [0u8; 56];
        s_bytes.copy_from_slice(&signature.0[57..113]);
        let s = ScalarInt::from_le_bytes(&s_bytes);
        if !bool::from(s.ct_lt(&f.l)) {
            return Err(Error::Verification);
        }

        let r_point = f.decode(&r_bytes).ok_or(Error::Verification)?;
        let a_point = f.decode(&self.0).ok_or(Error::Verification)?;

        // Reject small-order `A` (`[4]A == identity`), the identity encoding
        // included: the cofactored equation below would otherwise annihilate
        // `[4k]A` and turn any `(R, S)` with `[4S]B == [4R]` into a valid
        // signature over every message under such a key.
        let a4 = f.point_double(&f.point_double(&a_point));
        if bool::from(f.point_ct_eq(&a4, &f.identity())) {
            return Err(Error::Verification);
        }

        // k = SHAKE256(dom4(0,ctx) ‖ R ‖ A ‖ M, 114) mod L.
        let k_hash = shake_dom4(context, &[&r_bytes, &self.0, message]);
        let k = scalar_reduce_wide(&k_hash);
        let k_scalar = fe_to_scalar_bytes(&k);
        let s_scalar = fe_to_scalar_bytes(&s);

        // Cofactored verify: accept iff [4]([S]B − [k]A) == [4]R, i.e.
        // [4S]B == [4R] + [4k]A. Every input here (S, k, A, R) is public, so
        // the combination uses the variable-time interleaved ladder.
        let q = f.double_scalar_mult_base_vartime(&k_scalar, &f.point_negate(&a_point), &s_scalar);
        let lhs4 = f.point_double(&f.point_double(&q));
        let rhs4 = f.point_double(&f.point_double(&r_point));
        if bool::from(f.point_ct_eq(&lhs4, &rhs4)) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

impl Ed448Signature {
    /// Creates a signature from its 114-byte encoding.
    pub fn from_bytes(bytes: [u8; 114]) -> Self {
        Ed448Signature(bytes)
    }

    /// Creates a signature from its `R` (57-byte compressed point) and `S`
    /// (57-byte scalar) halves.
    pub fn from_components(r: &[u8; 57], s: &[u8; 57]) -> Self {
        let mut out = [0u8; 114];
        out[..57].copy_from_slice(r);
        out[57..].copy_from_slice(s);
        Ed448Signature(out)
    }

    /// The 57-byte compressed-point `R` half.
    pub fn r_bytes(&self) -> [u8; 57] {
        let mut r = [0u8; 57];
        r.copy_from_slice(&self.0[..57]);
        r
    }

    /// The 57-byte scalar `S` half.
    pub fn s_bytes(&self) -> [u8; 57] {
        let mut s = [0u8; 57];
        s.copy_from_slice(&self.0[57..]);
        s
    }

    /// The 114-byte encoding (`R ‖ S`).
    pub fn to_bytes(&self) -> [u8; 114] {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::ConstantTimeEq;
    use crate::rng::HmacDrbg;
    use crate::test_util::from_hex;

    /// RFC 8032 §7.4 test vectors: (seed, public key, context, message,
    /// signature). All use the empty context unless noted.
    struct Vector {
        seed: [u8; 57],
        public: [u8; 57],
        context: &'static [u8],
        message: &'static [u8],
        signature: [u8; 114],
    }

    fn vectors() -> [Vector; 4] {
        [
            // "11 octets" — a multi-byte message, empty context.
            Vector {
                seed: from_hex::<57>(
                    "cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffdf60500553abc0e05cd02184bdb89c4ccd67e187951267eb328",
                ),
                public: from_hex::<57>(
                    "dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e365fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400",
                ),
                context: &[],
                message: &[
                    0x0c, 0x3e, 0x54, 0x40, 0x74, 0xec, 0x63, 0xb0, 0x26, 0x5e, 0x0c,
                ],
                signature: from_hex::<114>(
                    "1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d389dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbdeea6d3b051068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5028961c9bf8ffd973fe5d5c206492b140e00",
                ),
            },
            // "Blank" — empty message, empty context.
            Vector {
                seed: from_hex::<57>(
                    "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
                ),
                public: from_hex::<57>(
                    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
                ),
                context: &[],
                message: &[],
                signature: from_hex::<114>(
                    "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
                ),
            },
            // "1 octet" — message 0x03, empty context.
            Vector {
                seed: from_hex::<57>(
                    "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
                ),
                public: from_hex::<57>(
                    "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
                ),
                context: &[],
                message: &[0x03],
                signature: from_hex::<114>(
                    "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
                ),
            },
            // "1 octet (with context)" — message 0x03, context "foo".
            Vector {
                seed: from_hex::<57>(
                    "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
                ),
                public: from_hex::<57>(
                    "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
                ),
                context: b"foo",
                message: &[0x03],
                signature: from_hex::<114>(
                    "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d5428407e85dcbc98a49155c13764e66c3c00",
                ),
            },
        ]
    }

    #[test]
    fn field_invariants() {
        use crate::ec::curve448::field::{BASE_ENC, Fe};
        let f = Field::new();
        // inversion: a * a^(p-2) == 1
        let three = Fe::from_u64(3);
        let inv3 = f.inv(three);
        assert!(bool::from(f.mul(three, inv3).ct_eq(&f.one)), "inv broken");
        // base point decodes
        assert!(f.decode(&BASE_ENC).is_some(), "base decode failed");
        // doubling agrees with self-addition
        let b = f.base();
        let d1 = f.point_double(&b);
        let d2 = f.point_add(&b, &b);
        assert!(bool::from(f.point_ct_eq(&d1, &d2)), "double != add(P,P)");
    }

    #[test]
    fn rfc8032_public_keys() {
        for v in vectors() {
            let sk = Ed448PrivateKey::from_bytes(v.seed);
            assert_eq!(sk.public_key().to_bytes(), v.public);
        }
    }

    #[test]
    fn rfc8032_sign() {
        for v in vectors() {
            let sk = Ed448PrivateKey::from_bytes(v.seed);
            assert_eq!(
                sk.sign_ctx(v.message, v.context).to_bytes(),
                v.signature,
                "signature mismatch"
            );
        }
    }

    #[test]
    fn rfc8032_verify() {
        for v in vectors() {
            let pk = Ed448PublicKey::from_bytes(v.public);
            let sig = Ed448Signature::from_bytes(v.signature);
            pk.verify_ctx(v.message, &sig, v.context).unwrap();

            // A flipped message byte must not verify.
            let n = v.message.len();
            let mut bad = [0u8; 16];
            bad[..n].copy_from_slice(v.message);
            bad[n] = 0x01;
            assert!(pk.verify_ctx(&bad[..n + 1], &sig, v.context).is_err());

            // A tampered signature must not verify.
            let mut bad_sig = v.signature;
            bad_sig[0] ^= 0x01;
            assert!(
                pk.verify_ctx(v.message, &Ed448Signature::from_bytes(bad_sig), v.context)
                    .is_err()
            );
        }
    }

    #[test]
    fn generated_key_roundtrip() {
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448", b"nonce", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let pk = sk.public_key();
        let sig = sk.sign(b"purecrypto ed448");
        pk.verify(b"purecrypto ed448", &sig).unwrap();
        assert!(pk.verify(b"different message", &sig).is_err());

        // A non-canonical S (≥ L) is rejected: set the top of the 56-byte S.
        let mut sig_bytes = sig.to_bytes();
        sig_bytes[112] = 0xff;
        assert!(
            pk.verify(b"purecrypto ed448", &Ed448Signature::from_bytes(sig_bytes))
                .is_err()
        );
    }

    #[test]
    fn context_binds_signature() {
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-ctx", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let pk = sk.public_key();
        let sig = sk.sign_ctx(b"msg", b"ctx-a");
        pk.verify_ctx(b"msg", &sig, b"ctx-a").unwrap();
        // A different context must not verify.
        assert!(pk.verify_ctx(b"msg", &sig, b"ctx-b").is_err());
    }

    #[test]
    fn signature_r_s_accessors_roundtrip() {
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-rs", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let sig = sk.sign(b"rs-accessor test");
        let r = sig.r_bytes();
        let s = sig.s_bytes();
        let rebuilt = Ed448Signature::from_components(&r, &s);
        assert_eq!(rebuilt.to_bytes(), sig.to_bytes());
    }

    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn pkcs8_der_pem_roundtrip() {
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-pkcs8", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);

        // DER roundtrip preserves the seed (and hence the public key).
        let der = sk.to_pkcs8_der();
        let sk2 = Ed448PrivateKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(sk2.to_bytes(), sk.to_bytes());
        assert_eq!(sk2.public_key().to_bytes(), sk.public_key().to_bytes());

        // PEM roundtrip likewise.
        let pem = sk.to_pkcs8_pem();
        assert!(pem.contains("BEGIN PRIVATE KEY"));
        let sk3 = Ed448PrivateKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(sk3.to_bytes(), sk.to_bytes());

        // The DER must carry the id-Ed448 OID (1.3.101.113) — the encoded
        // OID body is 2b6571 (40·1+3 = 0x2b, 101 = 0x65, 113 = 0x71).
        assert!(
            der.windows(3).any(|w| w == [0x2b, 0x65, 0x71]),
            "id-Ed448 OID not present in DER"
        );
    }

    /// The PKCS#8 encoder's output is pinned byte for byte (RFC 8410 §7
    /// layout; captured before its temporaries were made wipe-on-drop), and
    /// the PEM body is the same bytes.
    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn pkcs8_encoding_is_pinned() {
        let seed: [u8; 57] = core::array::from_fn(|i| i as u8 + 1);
        let sk = Ed448PrivateKey::from_bytes(seed);
        let mut expected = from_hex::<16>("3047020100300506032b6571043b0439").to_vec();
        expected.extend_from_slice(&seed);
        assert_eq!(sk.to_pkcs8_der(), expected);
        assert_eq!(
            crate::der::pem_decode(&sk.to_pkcs8_pem(), "PRIVATE KEY").unwrap(),
            expected
        );
    }

    #[cfg(all(feature = "alloc", feature = "der", feature = "kdf"))]
    #[test]
    fn pkcs8_encrypted_roundtrip() {
        use crate::kdf::pbes2::Pbes2Params;
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-enc", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let params = Pbes2Params::default();
        let der = sk.to_pkcs8_der_encrypted(b"hunter2", &params, &mut rng);
        let sk2 = Ed448PrivateKey::from_pkcs8_der_encrypted(&der, b"hunter2").unwrap();
        assert_eq!(sk2.to_bytes(), sk.to_bytes());
        // A wrong password must fail.
        assert!(Ed448PrivateKey::from_pkcs8_der_encrypted(&der, b"wrong").is_err());
    }

    /// Regression test: an identity-encoded public key must not verify.
    ///
    /// With `A = enc(identity)` (`y = 1`), `R = enc(B)` and `S = 1`, the
    /// cofactored equation degenerates to `[4]B == [4]B + [4k]·O`, true for
    /// *every* message. The small-order check on `A` in `verify_ctx` rules
    /// it out.
    #[test]
    fn identity_public_key_universal_forgery_rejected() {
        let f = Field::new();
        let r_enc = f.encode(&f.base());

        let mut a = [0u8; 57];
        a[0] = 1; // y = 1, sign bit 0 — the identity point.
        let pk = Ed448PublicKey::from_bytes(a);

        let mut sig_bytes = [0u8; 114];
        sig_bytes[..57].copy_from_slice(&r_enc);
        sig_bytes[57] = 1; // S = 1
        let sig = Ed448Signature::from_bytes(sig_bytes);

        for msg in [
            &b""[..],
            b"hello world",
            b"attacker-chosen message",
            b"\x00\x01\x02\x03",
        ] {
            assert!(
                pk.verify(msg, &sig).is_err(),
                "identity public key forged a signature over {msg:?}"
            );
            assert!(pk.verify_ctx(msg, &sig, b"ctx").is_err());
        }
    }

    /// The other small-order points of edwards448 (cofactor 4) must be
    /// rejected as public keys too.
    #[test]
    fn small_order_public_keys_rejected() {
        let f = Field::new();
        let r_enc = f.encode(&f.base());
        let mut sig_bytes = [0u8; 114];
        sig_bytes[..57].copy_from_slice(&r_enc);
        sig_bytes[57] = 1;
        let sig = Ed448Signature::from_bytes(sig_bytes);

        // The full 4-torsion subgroup of edwards448, little-endian `y`
        // with the sign bit in the top byte:
        //   (0, 1)  identity
        //   (0, −1) order 2, y = p − 1
        //   (±1, 0) order 4, y = 0 with either sign of x
        // p = 2^448 − 2^224 − 1, so p − 1 is 0xfe, 0xff×26, 0xfe, 0xff×27.
        let mut identity = [0u8; 57];
        identity[0] = 1;

        let mut order2 = [0xffu8; 57];
        order2[0] = 0xfe;
        order2[28] = 0xfe;
        order2[56] = 0x00;

        let order4_even = [0u8; 57];
        let mut order4_odd = [0u8; 57];
        order4_odd[56] = 0x80;

        for a in [identity, order2, order4_even, order4_odd] {
            let pk = Ed448PublicKey::from_bytes(a);
            assert!(pk.verify(b"small order", &sig).is_err());
            assert!(pk.verify(b"", &sig).is_err());
        }
    }

    /// An over-long context must be reported, not panic.
    #[test]
    fn oversize_context_is_an_error_not_a_panic() {
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-ctx", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let pk = sk.public_key();
        let long = [0x41u8; 256];

        assert!(sk.try_sign_ctx(b"m", &long).is_err());
        let sig = sk.sign_ctx(b"m", &long[..255]);
        assert!(pk.verify_ctx(b"m", &sig, &long[..255]).is_ok());
        assert!(pk.verify_ctx(b"m", &sig, &long).is_err());
    }

    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn pkcs8_rejects_trailing_garbage() {
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-pkcs8-junk", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let mut der = sk.to_pkcs8_der();
        // Junk after the well-formed SEQUENCE must be rejected: the outer
        // reader is asserted fully consumed.
        der.push(0xff);
        der.push(0x00);
        assert!(Ed448PrivateKey::from_pkcs8_der(&der).is_err());

        // Junk *inside* the SEQUENCE (after the privateKey OCTET STRING, with
        // a tag that is neither `[0]` nor `[1]`) must be rejected too.
        let der = sk.to_pkcs8_der();
        let mut body = der[2..].to_vec();
        body.extend_from_slice(&[0x05, 0x00]); // NULL
        let bad = crate::der::encode_sequence(&body);
        assert!(Ed448PrivateKey::from_pkcs8_der(&bad).is_err());
    }

    #[cfg(all(feature = "der", feature = "alloc"))]
    #[test]
    fn pkcs8_v2_with_public_key_parses() {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence, oid_tlv};
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-pkcs8-v2", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let seed = sk.to_bytes();
        let pub_enc = sk.public_key().to_bytes();

        // Hand-build a PKCS#8 v2 (RFC 5958) key with the OPTIONAL `[1]`
        // publicKey present, encoded as a primitive IMPLICIT BIT STRING
        // (tag 0x81) the way OpenSSL emits it: 0x00 unused-bits prefix
        // followed by the 57-byte public key.
        let version = encode_integer(&[1]);
        let algid = encode_sequence(&oid_tlv(ED448_OID));
        let privkey = encode_octet_string(&encode_octet_string(&seed));
        let mut pub_bitstring = alloc::vec![0u8]; // 0 unused bits
        pub_bitstring.extend_from_slice(&pub_enc);
        let mut pubkey_field = alloc::vec![0x81u8];
        // length is 58 (< 0x80), short form.
        pubkey_field.push(pub_bitstring.len() as u8);
        pubkey_field.extend_from_slice(&pub_bitstring);
        let der = encode_sequence(&[version, algid, privkey, pubkey_field].concat());

        let parsed = Ed448PrivateKey::from_pkcs8_der(&der).expect("v2 parse");
        assert_eq!(parsed.to_bytes(), seed);
        assert_eq!(parsed.public_key().to_bytes(), pub_enc);

        // F7: an embedded public key that is not the seed's is rejected.
        let mut wrong = der.clone();
        let last = wrong.len() - 1;
        wrong[last] ^= 0x01;
        assert!(Ed448PrivateKey::from_pkcs8_der(&wrong).is_err());

        // F7: bytes after the CurvePrivateKey inside the privateKey wrapper.
        let privkey =
            encode_octet_string(&[encode_octet_string(&seed), crate::der::encode_null()].concat());
        let der = encode_sequence(
            &[
                encode_integer(&[0]),
                encode_sequence(&oid_tlv(ED448_OID)),
                privkey,
            ]
            .concat(),
        );
        assert!(Ed448PrivateKey::from_pkcs8_der(&der).is_err());
    }

    /// Non-canonical encodings of `R` and `A` must be rejected by the
    /// decoder, and hence by `verify`: `y ≥ p` (`y = p`, `y = 2⁴⁴⁸ − 1`),
    /// non-zero low bits in the padding byte, and the "negative zero"
    /// encodings (`x = 0`, i.e. `y = ±1`, with the sign bit set).
    #[test]
    fn non_canonical_r_and_a_encodings_rejected() {
        let f = Field::new();
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-noncanon", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let pk = sk.public_key();
        let msg = b"non-canonical encodings";
        let sig = sk.sign(msg);
        pk.verify(msg, &sig).unwrap();

        // y = p (bytes 0..28 = ff, byte 28 = fe, bytes 29..56 = ff, pad 0).
        let mut y_eq_p = [0xffu8; 57];
        y_eq_p[28] = 0xfe;
        y_eq_p[56] = 0x00;
        // y = 2⁴⁴⁸ − 1, the largest non-canonical residue.
        let mut y_max = [0xffu8; 57];
        y_max[56] = 0x00;
        // y = 1 (x = 0) with the sign bit set: "negative zero".
        let mut neg_zero_one = [0u8; 57];
        neg_zero_one[0] = 1;
        neg_zero_one[56] = 0x80;
        // y = p − 1 (x = 0) with the sign bit set.
        let mut neg_zero_m1 = [0xffu8; 57];
        neg_zero_m1[0] = 0xfe;
        neg_zero_m1[28] = 0xfe;
        neg_zero_m1[56] = 0x80;
        // The padding byte's low seven bits must be zero.
        let mut pad_bits = pk.to_bytes();
        pad_bits[56] |= 0x01;

        for bad in [y_eq_p, y_max, neg_zero_one, neg_zero_m1, pad_bits] {
            assert!(f.decode(&bad).is_none(), "decoder accepted {bad:02x?}");

            // As R.
            let bad_r = Ed448Signature::from_components(&bad, &sig.s_bytes());
            assert!(pk.verify(msg, &bad_r).is_err());

            // As A.
            let bad_pk = Ed448PublicKey::from_bytes(bad);
            assert!(bad_pk.verify(msg, &sig).is_err());
        }
    }
}
