//! Elliptic-curve entries in the signature registry.
//!
//! Two "shapes" of ECDSA entry:
//!
//! 1. **OID-keyed** entries (`EcdsaSha{256,384,512}AnyCurve`) — used for
//!    X.509 chain dispatch. The X.509 OID `ecdsa-with-SHA-N` does NOT pin
//!    the curve; the curve is inferred from the issuer SPKI. These entries
//!    accept any supported curve at verify time. They have no TLS scheme.
//! 2. **Strict curve/hash pair** entries (`EcdsaP{256,384,521}Sha{256,384,
//!    512}`, `EcdsaSecp256k1Sha{256,384,512}`) — used for TLS 1.3
//!    `CertificateVerify` dispatch (one TLS scheme code point per pair) and
//!    for fine-grained policy whitelisting. The modern default's
//!    matched-curve / matched-hash restriction applies to THIS path only:
//!    for TLS 1.3 `CertificateVerify` it permits exactly the matched pairs
//!    over P-256/P-384/P-521, while the cross-hash and secp256k1 pair
//!    entries (which carry no TLS scheme) require explicit opt-in. X.509
//!    chain signatures instead go through the OID-keyed entries above —
//!    which the modern default also permits — so a chain signature verifies
//!    over any supported curve (including secp256k1) with the OID's hash,
//!    provided the curve meets the policy's `min_ec_bits` floor (256-bit
//!    group order by default). Every EC entry reports its SPKI's curve size
//!    through `SignatureAlgorithm::ec_curve_bits` for that check.
//!
//! Ed25519 has a single entry (the OID and the TLS scheme both fully pin
//! the algorithm).
//!
//! ECDSA signatures are DER-encoded `Ecdsa-Sig-Value` per RFC 5480, in both
//! X.509 chain signatures and TLS 1.3 `CertificateVerify`.

use crate::der::{Reader, parse_oid};
use crate::ec::{
    BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId, Ed448PublicKey, Ed448Signature,
    Ed25519PublicKey, Ed25519Signature, Sm2PublicKey, Sm2Signature,
};
use crate::hash::{Sha256, Sha384, Sha512};
use crate::signature_registry::SignatureAlgorithm;
use crate::x509::{AnyPublicKey, Error, oid};

/// Walks an `id-ecPublicKey` SPKI and returns the curve it names and the
/// raw `subjectPublicKey` (a SEC 1 point, not yet checked to lie on the
/// curve). Errors on a non-EC SPKI or an unsupported curve.
fn ecdsa_spki_curve(spki: &[u8]) -> Result<(CurveId, &[u8]), Error> {
    let mut reader = Reader::new(spki);
    let mut outer = reader.read_sequence()?;
    let mut algid = outer.read_sequence()?;
    let alg = parse_oid(algid.read_oid()?)?;
    if alg.as_slice() != oid::EC_PUBLIC_KEY {
        return Err(Error::UnsupportedAlgorithm);
    }
    let curve_arcs = parse_oid(algid.read_oid()?)?;
    // Every named curve the boxed ECDSA verifier supports, except SM2: an
    // `sm2p256v1` key signs SM2 (its own scheme, `Sm2WithSm3`), not ECDSA.
    let curve = CurveId::from_named_curve_oid(&curve_arcs)
        .filter(|c| *c != CurveId::Sm2p256v1)
        .ok_or(Error::UnsupportedAlgorithm)?;
    // RFC 5480 §2.1.1: nothing may follow the namedCurve OID; and nothing
    // may follow the subjectPublicKey BIT STRING (mirrors
    // `x509::pubkey::from_spki_der`).
    algid.finish()?;
    let key_bits = outer.read_bit_string()?;
    outer.finish()?;
    // Nothing may follow the SubjectPublicKeyInfo SEQUENCE itself.
    reader.finish()?;
    Ok((curve, key_bits))
}

/// Parses an `id-ecPublicKey` SPKI and returns `(curve, key)`. Errors on a
/// non-EC SPKI, an unsupported curve or a point off the curve.
fn parse_ecdsa_spki(spki: &[u8]) -> Result<(CurveId, BoxedEcdsaPublicKey), Error> {
    let (curve, key_bits) = ecdsa_spki_curve(spki)?;
    let key = BoxedEcdsaPublicKey::from_sec1(curve, key_bits).map_err(|_| Error::Malformed)?;
    Ok((curve, key))
}

/// The ECDSA key inside an already-parsed `key` — on `curve` when one is
/// named, on any curve but SM2 otherwise (an `sm2p256v1` key signs SM2,
/// its own scheme) — under the same acceptance rules as the SPKI path.
fn ecdsa_key(key: &AnyPublicKey, curve: Option<CurveId>) -> Result<&BoxedEcdsaPublicKey, Error> {
    match key {
        AnyPublicKey::Ecdsa(k)
            if curve.map_or(k.curve() != CurveId::Sm2p256v1, |c| k.curve() == c) =>
        {
            Ok(k)
        }
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

/// The bit length of `curve`'s group order — the quantity
/// [`SignaturePolicy::min_ec_bits`](crate::signature_registry::SignaturePolicy::min_ec_bits)
/// floors (OpenSSL's `EC_GROUP_order_bits`, the input to its security-bits
/// estimate). Static rather than computed so a policy check never builds a
/// [`Curve`](super::weierstrass::Curve); the `curve_order_bits_match_params`
/// test cross-checks every value against the real parameters. Exhaustive on
/// purpose: a new curve must declare its size here before it can pass the
/// policy.
pub(crate) fn curve_order_bits(curve: CurveId) -> u32 {
    match curve {
        CurveId::P256 | CurveId::Secp256k1 | CurveId::Sm2p256v1 | CurveId::BrainpoolP256r1 => 256,
        CurveId::P384 | CurveId::BrainpoolP384r1 => 384,
        CurveId::P521 => 521,
        CurveId::BrainpoolP512r1 => 512,
        CurveId::BrainpoolP320r1 => 320,
        CurveId::P224 | CurveId::BrainpoolP224r1 => 224,
        // The SEC 2 Koblitz/random 160-bit curves have a 161-bit order and
        // secp224k1 a 225-bit one (see `CurveId::order_len`).
        #[cfg(feature = "legacy-ec")]
        CurveId::Secp160k1 | CurveId::Secp160r1 | CurveId::Secp160r2 => 161,
        #[cfg(feature = "legacy-ec")]
        CurveId::Secp192k1 | CurveId::P192 => 192,
        #[cfg(feature = "legacy-ec")]
        CurveId::Secp224k1 => 225,
    }
}

/// [`SignatureAlgorithm::ec_curve_bits`] for every ECDSA entry: the order
/// bits of the curve `spki` names, or `None` when the SPKI is not a usable
/// ECDSA key (which the entry's `verify` refuses anyway).
///
/// Reads the curve OID alone: the point is not decoded (the on-curve check
/// is `verify`'s, and costs more than the rest of the policy decision).
fn ecdsa_spki_curve_bits(spki: &[u8]) -> Option<u32> {
    match ecdsa_spki_curve(spki) {
        Ok((curve, _)) => Some(curve_order_bits(curve)),
        #[cfg(feature = "legacy-ec")]
        Err(_) => binary_spki_curve(spki).map(|c| c.order_bits() as u32),
        #[cfg(not(feature = "legacy-ec"))]
        Err(_) => None,
    }
}

/// [`SignatureAlgorithm::ec_binary_curve`] for the OID-keyed ECDSA entries
/// (the only ones that verify under a binary-curve key): whether `spki`
/// names a binary-field curve. Its order size, which
/// [`ecdsa_spki_curve_bits`] reports, does not say so — ten binary curves
/// have a 256-bit-or-wider order — hence a predicate of its own for
/// [`SignaturePolicy::allow_binary_curves`](crate::signature_registry::SignaturePolicy::allow_binary_curves).
fn ecdsa_spki_is_binary(spki: &[u8]) -> bool {
    #[cfg(feature = "legacy-ec")]
    {
        binary_spki_curve(spki).is_some()
    }
    #[cfg(not(feature = "legacy-ec"))]
    {
        let _ = spki;
        false
    }
}

/// The binary curve an `id-ecPublicKey` SPKI names, if it names one (the
/// point is not decoded).
#[cfg(feature = "legacy-ec")]
fn binary_spki_curve(spki: &[u8]) -> Option<crate::ec::binary::BinaryCurveId> {
    let mut reader = Reader::new(spki);
    let mut outer = reader.read_sequence().ok()?;
    let mut algid = outer.read_sequence().ok()?;
    let alg = parse_oid(algid.read_oid().ok()?).ok()?;
    if alg.as_slice() != oid::EC_PUBLIC_KEY {
        return None;
    }
    let arcs = parse_oid(algid.read_oid().ok()?).ok()?;
    crate::ec::binary::BinaryCurveId::from_named_curve_oid(&arcs)
}

/// Verifies a DER `Ecdsa-Sig-Value` over `message` under a binary-curve
/// key, hashing with `D`.
#[cfg(feature = "legacy-ec")]
fn verify_ecdsa_binary_key<D: crate::hash::Digest>(
    key: &crate::ec::binary::BinaryPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let sig = crate::ec::binary::BinarySignature::from_der(key.curve(), signature)
        .map_err(|_| Error::Malformed)?;
    key.verify::<D>(message, &sig)
        .map_err(|_| Error::Verification)
}

/// The any-curve entries' `verify_key`: an ECDSA key on any supported
/// prime curve but SM2, or (with `legacy-ec`) on a binary curve.
fn verify_ecdsa_any_key<D: crate::hash::Digest>(
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    #[cfg(feature = "legacy-ec")]
    if let AnyPublicKey::EcBinary(k) = key {
        return verify_ecdsa_binary_key::<D>(k, message, signature);
    }
    verify_ecdsa_key::<D>(ecdsa_key(key, None)?, message, signature)
}

/// Verifies a raw 64-byte `R‖S` Ed25519 signature over `message`.
fn verify_ed25519(key: &Ed25519PublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let bytes: [u8; 64] = signature.try_into().map_err(|_| Error::Malformed)?;
    key.verify(message, &Ed25519Signature::from_bytes(bytes))
        .map_err(|_| Error::Verification)
}

/// Verifies a raw 114-byte `R‖S` Ed448 signature over `message`; X.509 /
/// TLS use the empty context (pure Ed448, RFC 8032 §5.2).
fn verify_ed448(key: &Ed448PublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let bytes: [u8; 114] = signature.try_into().map_err(|_| Error::Malformed)?;
    key.verify(message, &Ed448Signature::from_bytes(bytes))
        .map_err(|_| Error::Verification)
}

/// Parses an Ed25519 SPKI and returns the 32-byte key.
fn parse_ed25519_spki(spki: &[u8]) -> Result<Ed25519PublicKey, Error> {
    let mut reader = Reader::new(spki);
    let mut outer = reader.read_sequence()?;
    let mut algid = outer.read_sequence()?;
    let alg = parse_oid(algid.read_oid()?)?;
    if alg.as_slice() != oid::ID_ED25519 {
        return Err(Error::UnsupportedAlgorithm);
    }
    // RFC 8410 §3: the AlgorithmIdentifier is the bare OID, no parameters.
    algid.finish()?;
    let key_bits = outer.read_bit_string()?;
    outer.finish()?;
    // Nothing may follow the SubjectPublicKeyInfo SEQUENCE itself.
    reader.finish()?;
    let bytes: [u8; 32] = key_bits.try_into().map_err(|_| Error::Malformed)?;
    Ok(Ed25519PublicKey::from_bytes(bytes))
}

/// Parses an Ed448 SPKI and returns the 57-byte key.
fn parse_ed448_spki(spki: &[u8]) -> Result<Ed448PublicKey, Error> {
    let mut reader = Reader::new(spki);
    let mut outer = reader.read_sequence()?;
    let mut algid = outer.read_sequence()?;
    let alg = parse_oid(algid.read_oid()?)?;
    if alg.as_slice() != oid::ID_ED448 {
        return Err(Error::UnsupportedAlgorithm);
    }
    // RFC 8410 §3: the AlgorithmIdentifier is the bare OID, no parameters.
    algid.finish()?;
    let key_bits = outer.read_bit_string()?;
    outer.finish()?;
    // Nothing may follow the SubjectPublicKeyInfo SEQUENCE itself.
    reader.finish()?;
    let bytes: [u8; 57] = key_bits.try_into().map_err(|_| Error::Malformed)?;
    Ok(Ed448PublicKey::from_bytes(bytes))
}

/// Shared ECDSA strict verify: the curve in the SPKI must equal
/// `expected_curve`. Used by the TLS-keyed entries.
fn verify_ecdsa_strict<D: crate::hash::Digest>(
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
    expected_curve: CurveId,
) -> Result<(), Error> {
    let (curve, key) = parse_ecdsa_spki(spki)?;
    if curve != expected_curve {
        return Err(Error::UnsupportedAlgorithm);
    }
    verify_ecdsa_key::<D>(&key, message, signature)
}

/// Verifies a DER `Ecdsa-Sig-Value` over `message` under `key`, hashing
/// with `D`.
fn verify_ecdsa_key<D: crate::hash::Digest>(
    key: &BoxedEcdsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let sig = BoxedEcdsaSignature::from_der(signature).map_err(|_| Error::Malformed)?;
    key.verify::<D>(message, &sig)
        .map_err(|_| Error::Verification)
}

/// Shared ECDSA OID-keyed verify: any supported curve is accepted. The hash
/// is fixed by the OID. Used by the X.509-keyed entries.
fn verify_ecdsa_any_curve<D: crate::hash::Digest>(
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    #[cfg(feature = "legacy-ec")]
    if binary_spki_curve(spki).is_some() {
        let key = crate::ec::binary::BinaryPublicKey::from_spki_der(spki)
            .map_err(|_| Error::Malformed)?;
        return verify_ecdsa_binary_key::<D>(&key, message, signature);
    }
    let (_curve, key) = parse_ecdsa_spki(spki)?;
    verify_ecdsa_key::<D>(&key, message, signature)
}

// --- X.509-keyed ECDSA entries (one per OID, any curve) ---

/// X.509 `ecdsa-with-SHA256` — used as the OID-keyed dispatch entry for the
/// chain verifier. Accepts any supported curve; the hash is fixed at SHA-256.
pub(crate) struct EcdsaSha256AnyCurve;

impl SignatureAlgorithm for EcdsaSha256AnyCurve {
    fn id(&self) -> &'static str {
        "ecdsa-with-sha256"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ECDSA_WITH_SHA256]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ecdsa_any_curve::<Sha256>(spki, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_ecdsa_any_key::<Sha256>(key, message, signature)
    }
    fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
        ecdsa_spki_curve_bits(spki)
    }
    fn ec_binary_curve(&self, spki: &[u8]) -> bool {
        ecdsa_spki_is_binary(spki)
    }
}

/// X.509 `ecdsa-with-SHA384` — OID-keyed dispatch entry.
pub(crate) struct EcdsaSha384AnyCurve;

impl SignatureAlgorithm for EcdsaSha384AnyCurve {
    fn id(&self) -> &'static str {
        "ecdsa-with-sha384"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ECDSA_WITH_SHA384]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ecdsa_any_curve::<Sha384>(spki, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_ecdsa_any_key::<Sha384>(key, message, signature)
    }
    fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
        ecdsa_spki_curve_bits(spki)
    }
    fn ec_binary_curve(&self, spki: &[u8]) -> bool {
        ecdsa_spki_is_binary(spki)
    }
}

/// X.509 `ecdsa-with-SHA512` — OID-keyed dispatch entry.
pub(crate) struct EcdsaSha512AnyCurve;

impl SignatureAlgorithm for EcdsaSha512AnyCurve {
    fn id(&self) -> &'static str {
        "ecdsa-with-sha512"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ECDSA_WITH_SHA512]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ecdsa_any_curve::<Sha512>(spki, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_ecdsa_any_key::<Sha512>(key, message, signature)
    }
    fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
        ecdsa_spki_curve_bits(spki)
    }
    fn ec_binary_curve(&self, spki: &[u8]) -> bool {
        ecdsa_spki_is_binary(spki)
    }
}

// --- TLS / strict-pair ECDSA entries ---
//
// Each entry pins both the curve and the hash. The TLS-allocated scheme
// codes (RFC 8446 §4.2.3) match the matched-curve / matched-hash pairs;
// cross-hash pairs have no TLS scheme but exist as registry entries so
// the policy can decide pair-by-pair (the modern default permits only the
// matched-pair set).
macro_rules! strict_ecdsa_entry {
    (
        $(#[$m:meta])*
        $name:ident, $id:expr, $curve:expr, $digest:ty, $tls_schemes:expr
    ) => {
        $(#[$m])*
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> &'static str { $id }
            fn x509_oids(&self) -> &'static [&'static [u64]] { &[] }
            fn tls_schemes(&self) -> &'static [u16] { $tls_schemes }
            fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_ecdsa_strict::<$digest>(spki, message, signature, $curve)
            }
            fn verify_key(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_ecdsa_key::<$digest>(ecdsa_key(key, Some($curve))?, message, signature)
            }
            // The entry pins its curve, so the size is a constant; but a
            // SPKI naming some other curve is reported as `None` (it fails
            // in `verify`), keeping the semantics identical to the
            // any-curve entries.
            fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
                match ecdsa_spki_curve(spki) {
                    Ok((curve, _)) if curve == $curve => Some(curve_order_bits(curve)),
                    _ => None,
                }
            }
        }
    };
}

strict_ecdsa_entry!(
    /// `ecdsa_secp256r1_sha256` — P-256 + SHA-256. TLS scheme `0x0403`.
    EcdsaP256Sha256,
    "ecdsa-secp256r1-sha256",
    CurveId::P256,
    Sha256,
    &[0x0403]
);
strict_ecdsa_entry!(
    /// `ecdsa_secp384r1_sha384` — P-384 + SHA-384. TLS scheme `0x0503`.
    EcdsaP384Sha384,
    "ecdsa-secp384r1-sha384",
    CurveId::P384,
    Sha384,
    &[0x0503]
);
strict_ecdsa_entry!(
    /// `ecdsa_secp521r1_sha512` — P-521 + SHA-512. TLS scheme `0x0603`.
    EcdsaP521Sha512,
    "ecdsa-secp521r1-sha512",
    CurveId::P521,
    Sha512,
    &[0x0603]
);

// Cross-hash pairs — no TLS scheme; opt-in via policy.
strict_ecdsa_entry!(
    /// P-256 with SHA-384. No IANA TLS scheme; registered for policy
    /// whitelisting only.
    EcdsaP256Sha384,
    "ecdsa-secp256r1-sha384",
    CurveId::P256,
    Sha384,
    &[]
);
strict_ecdsa_entry!(
    /// P-256 with SHA-512. Policy-only.
    EcdsaP256Sha512,
    "ecdsa-secp256r1-sha512",
    CurveId::P256,
    Sha512,
    &[]
);
strict_ecdsa_entry!(
    /// P-384 with SHA-256. Policy-only.
    EcdsaP384Sha256,
    "ecdsa-secp384r1-sha256",
    CurveId::P384,
    Sha256,
    &[]
);
strict_ecdsa_entry!(
    /// P-384 with SHA-512. Policy-only.
    EcdsaP384Sha512,
    "ecdsa-secp384r1-sha512",
    CurveId::P384,
    Sha512,
    &[]
);
strict_ecdsa_entry!(
    /// P-521 with SHA-256. Policy-only.
    EcdsaP521Sha256,
    "ecdsa-secp521r1-sha256",
    CurveId::P521,
    Sha256,
    &[]
);
strict_ecdsa_entry!(
    /// P-521 with SHA-384. Policy-only.
    EcdsaP521Sha384,
    "ecdsa-secp521r1-sha384",
    CurveId::P521,
    Sha384,
    &[]
);

// secp256k1 — no TLS scheme; opt-in for X.509 chains carrying secp256k1.
strict_ecdsa_entry!(
    /// secp256k1 with SHA-256. Policy-only.
    EcdsaSecp256k1Sha256,
    "ecdsa-secp256k1-sha256",
    CurveId::Secp256k1,
    Sha256,
    &[]
);
strict_ecdsa_entry!(
    /// secp256k1 with SHA-384. Policy-only.
    EcdsaSecp256k1Sha384,
    "ecdsa-secp256k1-sha384",
    CurveId::Secp256k1,
    Sha384,
    &[]
);
strict_ecdsa_entry!(
    /// secp256k1 with SHA-512. Policy-only.
    EcdsaSecp256k1Sha512,
    "ecdsa-secp256k1-sha512",
    CurveId::Secp256k1,
    Sha512,
    &[]
);

// Brainpool (RFC 5639) — matched curve/hash pairs. RFC 8734 allocates TLS
// 1.3 `SignatureScheme` code points for exactly these pairs
// (`ecdsa_brainpoolP{256,384,512}r1tls13_sha{256,384,512}`), so like the
// NIST pairs they serve TLS 1.3 `CertificateVerify` dispatch; X.509 chain
// signatures still reach them through the any-curve `ecdsa-with-SHA*`
// entries above. The code points are TLS 1.3 only (RFC 8734 §2).
strict_ecdsa_entry!(
    /// `ecdsa_brainpoolP256r1tls13_sha256` — brainpoolP256r1 + SHA-256.
    /// TLS 1.3 scheme `0x081A` (RFC 8734).
    EcdsaBrainpoolP256r1Sha256,
    "ecdsa-brainpoolP256r1-sha256",
    CurveId::BrainpoolP256r1,
    Sha256,
    &[0x081A]
);
strict_ecdsa_entry!(
    /// `ecdsa_brainpoolP384r1tls13_sha384` — brainpoolP384r1 + SHA-384.
    /// TLS 1.3 scheme `0x081B` (RFC 8734).
    EcdsaBrainpoolP384r1Sha384,
    "ecdsa-brainpoolP384r1-sha384",
    CurveId::BrainpoolP384r1,
    Sha384,
    &[0x081B]
);
strict_ecdsa_entry!(
    /// `ecdsa_brainpoolP512r1tls13_sha512` — brainpoolP512r1 + SHA-512.
    /// TLS 1.3 scheme `0x081C` (RFC 8734).
    EcdsaBrainpoolP512r1Sha512,
    "ecdsa-brainpoolP512r1-sha512",
    CurveId::BrainpoolP512r1,
    Sha512,
    &[0x081C]
);

/// Parses an SM2 SPKI (`id-ecPublicKey` + the `sm2p256v1` named curve) and
/// returns the public key. The SM2 SPKI shares the EC SPKI shape; it differs
/// only in the named-curve OID.
fn parse_sm2_spki(spki: &[u8]) -> Result<Sm2PublicKey, Error> {
    let mut reader = Reader::new(spki);
    let mut outer = reader.read_sequence()?;
    let mut algid = outer.read_sequence()?;
    let alg = parse_oid(algid.read_oid()?)?;
    if alg.as_slice() != oid::EC_PUBLIC_KEY {
        return Err(Error::UnsupportedAlgorithm);
    }
    let curve_arcs = parse_oid(algid.read_oid()?)?;
    if curve_arcs.as_slice() != oid::SM2_P256V1 {
        return Err(Error::UnsupportedAlgorithm);
    }
    algid.finish()?;
    let key_bits = outer.read_bit_string()?;
    outer.finish()?;
    // Nothing may follow the SubjectPublicKeyInfo SEQUENCE itself.
    reader.finish()?;
    Sm2PublicKey::from_sec1(key_bits).map_err(|_| Error::Malformed)
}

/// `SM2-with-SM3` — the SM2 signature algorithm over SM3 (GB/T 32918.2,
/// RFC 8998). X.509 OID `1.2.156.10197.1.501`. No TLS scheme.
///
/// SM2 verification is *not* ECDSA: it computes `ZA` (binding the signer's
/// identity and public key into the hash) and applies the SM2 verification
/// equation. X.509 certificates carry no signer identity, so the default
/// `"1234567812345678"` id is used (RFC 8998 §2). The signature value is a DER
/// `Ecdsa-Sig-Value`.
pub(crate) struct Sm2WithSm3;

impl SignatureAlgorithm for Sm2WithSm3 {
    fn id(&self) -> &'static str {
        "sm2-with-sm3"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::SM2_WITH_SM3]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let key = parse_sm2_spki(spki)?;
        let sig = Sm2Signature::from_der(signature).map_err(|_| Error::Malformed)?;
        key.verify(message, &sig, crate::ec::sm2::DEFAULT_ID)
            .map_err(|_| Error::Verification)
    }
    fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
        parse_sm2_spki(spki)
            .ok()
            .map(|_| curve_order_bits(CurveId::Sm2p256v1))
    }
}

/// `ed25519` — pure Ed25519 (RFC 8032 / RFC 8410).
/// X.509 OID `1.3.101.112`; TLS scheme `0x0807`.
pub(crate) struct Ed25519;

impl SignatureAlgorithm for Ed25519 {
    fn id(&self) -> &'static str {
        "ed25519"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ID_ED25519]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[0x0807]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ed25519(&parse_ed25519_spki(spki)?, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        match key {
            AnyPublicKey::Ed25519(k) => verify_ed25519(k, message, signature),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

/// `ed448` — pure Ed448 (RFC 8032 / RFC 8410).
/// X.509 OID `1.3.101.113`; TLS scheme `0x0808`.
pub(crate) struct Ed448;

impl SignatureAlgorithm for Ed448 {
    fn id(&self) -> &'static str {
        "ed448"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ID_ED448]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[0x0808]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ed448(&parse_ed448_spki(spki)?, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        match key {
            AnyPublicKey::Ed448(k) => verify_ed448(k, message, signature),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::BoxedEcdsaPrivateKey;
    use crate::rng::HmacDrbg;
    use crate::signature_registry::{find_by_id, find_by_oid, find_by_tls_scheme};
    use crate::x509::AnyPublicKey;

    #[test]
    fn ecdsa_p256_sha256_verify_via_registry() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-p256", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let spki = pk.to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);

        let algo = find_by_id("ecdsa-secp256r1-sha256").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());

        // X.509 OID resolves to the any-curve entry; TLS scheme to the strict pair.
        let by_oid = find_by_oid(oid::ECDSA_WITH_SHA256).unwrap();
        assert_eq!(by_oid.id(), "ecdsa-with-sha256");
        let by_scheme = find_by_tls_scheme(0x0403).unwrap();
        assert_eq!(by_scheme.id(), "ecdsa-secp256r1-sha256");
    }

    /// The static `curve_order_bits` table must agree with the real group
    /// order of every curve compiled into this build.
    #[test]
    fn curve_order_bits_match_params() {
        for &curve in CurveId::ALL {
            assert_eq!(
                curve_order_bits(curve) as usize,
                curve.curve().order().bit_len(),
                "{curve:?}"
            );
        }
    }

    /// `ec_curve_bits` reports the curve of an EC SPKI on every ECDSA entry
    /// (and the SM2 entry), `None` on a non-EC SPKI, on an unparseable one,
    /// and — for a strict-pair entry — on a SPKI naming another curve.
    #[test]
    fn ec_curve_bits_reports_spki_curve() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-bits", b"n", &[]);
        let p256 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng).public_key(),
        )
        .to_spki_der();
        let p224 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::P224, &mut rng).public_key(),
        )
        .to_spki_der();
        let bp320 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::BrainpoolP320r1, &mut rng).public_key(),
        )
        .to_spki_der();
        let ed =
            AnyPublicKey::Ed25519(crate::ec::Ed25519PrivateKey::generate(&mut rng).public_key())
                .to_spki_der();

        for id in [
            "ecdsa-with-sha256",
            "ecdsa-with-sha384",
            "ecdsa-with-sha512",
        ] {
            let algo = find_by_id(id).unwrap();
            assert_eq!(algo.ec_curve_bits(&p256), Some(256), "{id}");
            assert_eq!(algo.ec_curve_bits(&p224), Some(224), "{id}");
            assert_eq!(algo.ec_curve_bits(&bp320), Some(320), "{id}");
            assert_eq!(algo.ec_curve_bits(&ed), None, "{id}");
            assert_eq!(algo.ec_curve_bits(&[]), None, "{id}");
        }
        let strict = find_by_id("ecdsa-secp256r1-sha256").unwrap();
        assert_eq!(strict.ec_curve_bits(&p256), Some(256));
        assert_eq!(strict.ec_curve_bits(&p224), None);
        assert_eq!(find_by_id("ed25519").unwrap().ec_curve_bits(&ed), None);
        let sm2 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::Sm2p256v1, &mut rng).public_key(),
        )
        .to_spki_der();
        assert_eq!(
            find_by_id("sm2-with-sm3").unwrap().ec_curve_bits(&sm2),
            Some(256)
        );
        assert_eq!(
            find_by_id("sm2-with-sm3").unwrap().ec_curve_bits(&p256),
            None
        );
    }

    /// Regression: `SignaturePolicy::modern()` floored RSA at 2048 bits but
    /// had no EC floor, so a P-224 (or, under `legacy-ec`, a 160-bit) chain
    /// signature verified through the any-curve `ecdsa-with-sha*` entries.
    /// The default `min_ec_bits = 256` must refuse every sub-256-bit curve
    /// and keep every 256-bit-or-wider one; lowering the floor re-admits.
    #[test]
    fn modern_policy_floors_ec_curve_size() {
        use crate::signature_registry::SignaturePolicy;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-floor", b"n", &[]);
        let modern = SignaturePolicy::modern();
        let algo = find_by_id("ecdsa-with-sha256").unwrap();
        for &curve in CurveId::ALL {
            if curve == CurveId::Sm2p256v1 {
                continue;
            }
            let spki =
                AnyPublicKey::Ecdsa(BoxedEcdsaPrivateKey::generate(curve, &mut rng).public_key())
                    .to_spki_der();
            let expected = curve_order_bits(curve) >= 256;
            assert_eq!(modern.permits(algo, &spki), expected, "{curve:?}");
            // The floor is the only thing standing in the way.
            assert!(
                modern.clone().with_min_ec_bits(160).permits(algo, &spki),
                "{curve:?}"
            );
            // Raising it above the curve refuses.
            assert!(
                !modern.clone().with_min_ec_bits(600).permits(algo, &spki),
                "{curve:?}"
            );
        }
        // Spot checks on the documented boundary.
        let p224 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::P224, &mut rng).public_key(),
        )
        .to_spki_der();
        assert!(!modern.permits(algo, &p224));
        assert!(modern.clone().with_min_ec_bits(224).permits(algo, &p224));
        let bp224 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::BrainpoolP224r1, &mut rng).public_key(),
        )
        .to_spki_der();
        assert!(!modern.permits(algo, &bp224));
        // The floor never touches non-EC entries.
        let ed =
            AnyPublicKey::Ed25519(crate::ec::Ed25519PrivateKey::generate(&mut rng).public_key())
                .to_spki_der();
        assert!(
            modern
                .clone()
                .with_min_ec_bits(4096)
                .permits(find_by_id("ed25519").unwrap(), &ed)
        );
    }

    /// `min_ec_bits` floors the group-order size only, and eleven `legacy-ec`
    /// binary curves have an order of 256 bits or more: their keys passed
    /// `SignaturePolicy::modern()` through the OID-keyed `ecdsa-with-sha*`
    /// entries although every `legacy-ec` curve is documented as refused by
    /// default. A binary curve now needs `with_binary_curves(true)`, on
    /// top of (not instead of) the floor.
    #[cfg(feature = "legacy-ec")]
    #[test]
    fn modern_policy_refuses_binary_curves_without_opt_in() {
        use crate::ec::binary::{BinaryCurveId, BinaryPrivateKey};
        use crate::signature_registry::SignaturePolicy;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-binary-policy", b"n", &[]);
        let modern = SignaturePolicy::modern();
        assert!(!modern.allow_binary_curves);
        assert!(!SignaturePolicy::empty().allow_binary_curves);

        // Every binary curve, by SPKI alone, under each OID-keyed entry.
        let mut wide = alloc::vec::Vec::new();
        for curve in BinaryCurveId::ALL {
            let spki = BinaryPrivateKey::generate(curve, &mut rng)
                .public_key()
                .to_spki_der();
            let bits = curve.order_bits() as u32;
            if bits >= 256 {
                wide.push(curve);
            }
            for id in [
                "ecdsa-with-sha256",
                "ecdsa-with-sha384",
                "ecdsa-with-sha512",
            ] {
                let algo = find_by_id(id).unwrap();
                assert!(algo.ec_binary_curve(&spki), "{curve:?} {id}");
                assert_eq!(algo.ec_curve_bits(&spki), Some(bits), "{curve:?} {id}");
                assert!(!modern.permits(algo, &spki), "{curve:?} {id}: default");
                // Lowering the floor is not an opt-in to binary curves.
                assert!(
                    !modern.clone().with_min_ec_bits(1).permits(algo, &spki),
                    "{curve:?} {id}: floor alone"
                );
                // The opt-in admits exactly the curves that meet the floor.
                let opted = modern.clone().with_binary_curves(true);
                assert_eq!(opted.permits(algo, &spki), bits >= 256, "{curve:?} {id}");
                assert!(
                    opted.clone().with_min_ec_bits(112).permits(algo, &spki),
                    "{curve:?} {id}: opt-in + floor"
                );
                assert!(
                    !opted.clone().with_min_ec_bits(600).permits(algo, &spki),
                    "{curve:?} {id}: raised floor"
                );
                // And it can be withdrawn again.
                assert!(
                    !opted.with_binary_curves(false).permits(algo, &spki),
                    "{curve:?} {id}"
                );
            }
        }
        // The curves the order-size floor used to let through.
        let mut expected = alloc::vec![
            BinaryCurveId::Sect283k1,
            BinaryCurveId::Sect283r1,
            BinaryCurveId::Sect409k1,
            BinaryCurveId::Sect409r1,
            BinaryCurveId::Sect571k1,
            BinaryCurveId::Sect571r1,
            BinaryCurveId::C2pnb272w1,
            BinaryCurveId::C2pnb304w1,
            BinaryCurveId::C2tnb359v1,
            BinaryCurveId::C2pnb368w1,
            BinaryCurveId::C2tnb431r1,
        ];
        let name = |c: &BinaryCurveId| c.name();
        wide.sort_by_key(name);
        expected.sort_by_key(name);
        assert_eq!(wide, expected);

        // End to end: a self-signed certificate on such a curve.
        let validity = Validity::new(
            Time::utc(2025, 1, 1, 0, 0, 0),
            Time::utc(2035, 1, 1, 0, 0, 0),
        );
        for curve in [BinaryCurveId::Sect571r1, BinaryCurveId::C2pnb272w1] {
            let key = BinaryPrivateKey::generate(curve, &mut rng);
            let cert = Certificate::self_signed_general(
                &CertSigner::EcBinary(&key),
                &DistinguishedName::common_name("binary policy"),
                &validity,
                1,
                true,
                &[],
            )
            .unwrap();
            let pk = cert.subject_public_key().unwrap();
            // The signature itself is fine; only the policy refuses it.
            cert.verify_signature_with(&pk).unwrap();
            assert!(
                cert.verify_signature_with_policy(&pk, &modern).is_err(),
                "{curve:?} must be refused by default"
            );
            assert!(
                cert.verify_signature_with_policy(&pk, &modern.clone().with_min_ec_bits(160))
                    .is_err(),
                "{curve:?} must not be admitted by the floor"
            );
            cert.verify_signature_with_policy(&pk, &modern.clone().with_binary_curves(true))
                .unwrap();
        }
    }

    /// The binary-curve gate leaves prime curves alone: with or without the
    /// opt-in, the order-size floor is the only thing deciding them.
    #[test]
    fn binary_curve_gate_does_not_touch_prime_curves() {
        use crate::signature_registry::SignaturePolicy;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-prime-policy", b"n", &[]);
        let modern = SignaturePolicy::modern();
        let algo = find_by_id("ecdsa-with-sha256").unwrap();
        for &curve in CurveId::ALL {
            if curve == CurveId::Sm2p256v1 {
                continue;
            }
            let spki =
                AnyPublicKey::Ecdsa(BoxedEcdsaPrivateKey::generate(curve, &mut rng).public_key())
                    .to_spki_der();
            assert!(!algo.ec_binary_curve(&spki), "{curve:?}");
            let expected = curve_order_bits(curve) >= 256;
            assert_eq!(modern.permits(algo, &spki), expected, "{curve:?}");
            assert_eq!(
                modern.clone().with_binary_curves(true).permits(algo, &spki),
                expected,
                "{curve:?}"
            );
        }
        for curve in [
            CurveId::P256,
            CurveId::P384,
            CurveId::P521,
            CurveId::Secp256k1,
            CurveId::BrainpoolP256r1,
            CurveId::BrainpoolP320r1,
            CurveId::BrainpoolP384r1,
            CurveId::BrainpoolP512r1,
        ] {
            let spki =
                AnyPublicKey::Ecdsa(BoxedEcdsaPrivateKey::generate(curve, &mut rng).public_key())
                    .to_spki_der();
            assert!(modern.permits(algo, &spki), "{curve:?}");
        }
        // Non-EC keys and unreadable SPKIs are never "binary".
        assert!(!algo.ec_binary_curve(&[]));
        assert!(!find_by_id("ed25519").unwrap().ec_binary_curve(&[]));
    }

    #[test]
    fn ecdsa_p384_curve_mismatch_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-p256-2", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let spki = pk.to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);
        // The strict-pair P-384 entry must reject a P-256 SPKI.
        let algo = find_by_id("ecdsa-secp384r1-sha384").unwrap();
        assert!(algo.verify(&spki, b"hi", &sig).is_err());
    }

    /// Re-encodes `spki` with `extra` appended inside the AlgorithmIdentifier
    /// SEQUENCE (`inner`) or after the subjectPublicKey BIT STRING (`!inner`).
    fn spki_with_junk(spki: &[u8], extra: &[u8], inner: bool) -> alloc::vec::Vec<u8> {
        use crate::der::encode_sequence;
        let mut outer = Reader::new(spki).read_sequence().unwrap();
        let (_, algid_body) = outer.read_any().unwrap();
        let (_, key_bits) = outer.read_any().unwrap();
        // `read_any` returns the body; rebuild each TLV.
        let mut algid_body = Reader::new(algid_body);
        let mut algid_items = alloc::vec::Vec::new();
        while !algid_body.is_empty() {
            let (tag, body) = algid_body.read_any().unwrap();
            algid_items.push(tag);
            algid_items.push(body.len() as u8);
            algid_items.extend_from_slice(body);
        }
        if inner {
            algid_items.extend_from_slice(extra);
        }
        let mut body = encode_sequence(&algid_items);
        body.push(0x03);
        body.push(key_bits.len() as u8);
        body.extend_from_slice(key_bits);
        if !inner {
            body.extend_from_slice(extra);
        }
        encode_sequence(&body)
    }

    /// The registry SPKI parsers must be as strict as `x509::pubkey`: a
    /// trailing NULL inside the AlgorithmIdentifier, or junk after the key
    /// BIT STRING, is rejected for ECDSA, SM2, Ed25519 and Ed448 alike.
    #[test]
    fn spki_trailing_junk_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-spki-junk", b"n", &[]);
        let null = [0x05u8, 0x00];

        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);
        for id in ["ecdsa-secp256r1-sha256", "ecdsa-with-sha256"] {
            let algo = find_by_id(id).unwrap();
            algo.verify(&spki, b"hi", &sig).unwrap();
            assert!(
                algo.verify(&spki_with_junk(&spki, &null, true), b"hi", &sig)
                    .is_err()
            );
            assert!(
                algo.verify(&spki_with_junk(&spki, &null, false), b"hi", &sig)
                    .is_err()
            );
        }

        let sk = crate::ec::Sm2PrivateKey::generate(&mut rng);
        let spki = sk.public_key().to_spki_der();
        let sig = sk
            .sign(b"hi", crate::ec::sm2::DEFAULT_ID, &mut rng)
            .unwrap()
            .to_der();
        let algo = find_by_id("sm2-with-sm3").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, true), b"hi", &sig)
                .is_err()
        );
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, false), b"hi", &sig)
                .is_err()
        );

        let sk = crate::ec::Ed25519PrivateKey::generate(&mut rng);
        let spki = AnyPublicKey::Ed25519(sk.public_key()).to_spki_der();
        let sig = sk.sign(b"hi").to_bytes();
        let algo = find_by_id("ed25519").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, true), b"hi", &sig)
                .is_err()
        );
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, false), b"hi", &sig)
                .is_err()
        );

        let sk = crate::ec::Ed448PrivateKey::generate(&mut rng);
        let spki = AnyPublicKey::Ed448(sk.public_key()).to_spki_der();
        let sig = sk.sign(b"hi").to_bytes();
        let algo = find_by_id("ed448").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, true), b"hi", &sig)
                .is_err()
        );
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, false), b"hi", &sig)
                .is_err()
        );
    }

    /// Bytes after the SubjectPublicKeyInfo SEQUENCE itself are rejected by
    /// every registry SPKI parser (ECDSA, SM2, Ed25519, Ed448).
    #[test]
    fn spki_trailing_bytes_after_sequence_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-spki-trail", b"n", &[]);
        let check = |id: &str, spki: &[u8], sig: &[u8]| {
            let algo = find_by_id(id).unwrap();
            algo.verify(spki, b"hi", sig).unwrap();
            let mut trailing = spki.to_vec();
            trailing.extend_from_slice(&[0x05, 0x00]);
            assert!(algo.verify(&trailing, b"hi", sig).is_err(), "{id}");
        };

        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);
        check("ecdsa-secp256r1-sha256", &spki, &sig);
        check("ecdsa-with-sha256", &spki, &sig);

        let sk = crate::ec::Sm2PrivateKey::generate(&mut rng);
        let spki = sk.public_key().to_spki_der();
        let sig = sk
            .sign(b"hi", crate::ec::sm2::DEFAULT_ID, &mut rng)
            .unwrap()
            .to_der();
        check("sm2-with-sm3", &spki, &sig);

        let sk = crate::ec::Ed25519PrivateKey::generate(&mut rng);
        let spki = AnyPublicKey::Ed25519(sk.public_key()).to_spki_der();
        check("ed25519", &spki, &sk.sign(b"hi").to_bytes());

        let sk = crate::ec::Ed448PrivateKey::generate(&mut rng);
        let spki = AnyPublicKey::Ed448(sk.public_key()).to_spki_der();
        check("ed448", &spki, &sk.sign(b"hi").to_bytes());
    }

    /// secp256k1 entries are registered but not on the modern() whitelist;
    /// the verify path itself works once an explicit policy permits it.
    #[test]
    fn secp256k1_verify_via_registry() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-k1", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::Secp256k1, &mut rng);
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let spki = pk.to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::Secp256k1);

        let algo = find_by_id("ecdsa-secp256k1-sha256").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        // The OID-keyed any-curve SHA-256 entry also accepts it (different OID
        // path: chains signed with secp256k1 carry `ecdsa-with-SHA256`).
        let any = find_by_id("ecdsa-with-sha256").unwrap();
        any.verify(&spki, b"hi", &sig).unwrap();
    }

    /// Brainpool (RFC 5639) strict-pair entries verify end-to-end through the
    /// registry, and the OID-keyed any-curve entry accepts the same curve via
    /// the `ecdsa-with-SHA*` chain-dispatch path.
    #[test]
    fn brainpool_verify_via_registry() {
        for (curve, id, oid_id) in [
            (
                CurveId::BrainpoolP256r1,
                "ecdsa-brainpoolP256r1-sha256",
                "ecdsa-with-sha256",
            ),
            (
                CurveId::BrainpoolP384r1,
                "ecdsa-brainpoolP384r1-sha384",
                "ecdsa-with-sha384",
            ),
            (
                CurveId::BrainpoolP512r1,
                "ecdsa-brainpoolP512r1-sha512",
                "ecdsa-with-sha512",
            ),
        ] {
            let mut rng =
                HmacDrbg::<Sha256>::new(b"reg-brainpool", &[curve.field_len() as u8], &[]);
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
            let pk = AnyPublicKey::Ecdsa(sk.public_key());
            let spki = pk.to_spki_der();
            // Sign with the curve's matched hash so the verify entries line up.
            let sig = match curve {
                CurveId::BrainpoolP256r1 => sk.sign::<Sha256>(b"hi").unwrap().to_der(curve),
                CurveId::BrainpoolP384r1 => sk.sign::<Sha384>(b"hi").unwrap().to_der(curve),
                _ => sk.sign::<Sha512>(b"hi").unwrap().to_der(curve),
            };

            let algo = find_by_id(id).unwrap();
            algo.verify(&spki, b"hi", &sig).unwrap();
            assert!(algo.verify(&spki, b"other", &sig).is_err());

            // The OID-keyed any-curve entry (X.509 chain dispatch) also accepts it.
            let any = find_by_id(oid_id).unwrap();
            any.verify(&spki, b"hi", &sig).unwrap();
        }
    }

    #[test]
    fn sm2_verify_via_registry() {
        use crate::ec::Sm2PrivateKey;
        use crate::ec::sm2::DEFAULT_ID;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-sm2", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);
        let spki = sk.public_key().to_spki_der();
        let sig = sk.sign(b"hi", DEFAULT_ID, &mut rng).unwrap().to_der();

        let algo = find_by_id("sm2-with-sm3").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());

        // X.509 OID (1.2.156.10197.1.501) resolves to this entry; no TLS scheme.
        assert_eq!(find_by_oid(oid::SM2_WITH_SM3).unwrap().id(), "sm2-with-sm3");
    }

    #[test]
    fn ed25519_verify_via_registry() {
        use crate::ec::Ed25519PrivateKey;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ed25519", b"n", &[]);
        let sk = Ed25519PrivateKey::generate(&mut rng);
        let pk = AnyPublicKey::Ed25519(sk.public_key());
        let spki = pk.to_spki_der();
        let sig = sk.sign(b"hi").to_bytes().to_vec();

        let algo = find_by_id("ed25519").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());
    }

    #[test]
    fn ed448_verify_via_registry() {
        use crate::ec::Ed448PrivateKey;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ed448", b"n", &[]);
        let sk = Ed448PrivateKey::generate(&mut rng);
        let pk = AnyPublicKey::Ed448(sk.public_key());
        let spki = pk.to_spki_der();
        // X.509 / TLS Ed448 signatures use the empty context.
        let sig = sk.sign(b"hi").to_bytes().to_vec();

        let algo = find_by_id("ed448").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());

        // The X.509 OID (1.3.101.113) and the TLS scheme (0x0808) both resolve
        // to this entry.
        assert_eq!(find_by_oid(oid::ID_ED448).unwrap().id(), "ed448");
        assert_eq!(find_by_tls_scheme(0x0808).unwrap().id(), "ed448");
    }
}
