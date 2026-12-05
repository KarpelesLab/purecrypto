//! Algorithm and operation discriminants for the unified key traits.

/// Identifies the algorithm (and, where it matters, the curve / parameter set)
/// behind a [`PrivateKey`](crate::key::PrivateKey) or
/// [`PublicKey`](crate::key::PublicKey).
///
/// Used for introspection and to check compatibility before a key-agreement —
/// `agree` rejects a peer whose `Algorithm` does not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// RSA (any modulus size).
    Rsa,
    /// ECDSA / ECDH over NIST P-256 (secp256r1).
    P256,
    /// ECDSA / ECDH over NIST P-384 (secp384r1).
    P384,
    /// ECDSA / ECDH over NIST P-521 (secp521r1).
    P521,
    /// ECDSA / ECDH over secp256k1.
    Secp256k1,
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// Ed448 (RFC 8032).
    Ed448,
    /// X25519 key agreement (RFC 7748).
    X25519,
    /// X448 key agreement (RFC 7748).
    X448,
    /// SM2 (GB/T 32918) signatures and public-key encryption.
    Sm2,
    /// Finite-field Diffie-Hellman over an RFC 3526 MODP group.
    DhModp,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
    /// SLH-DSA (FIPS 205), any parameter set.
    SlhDsa,
    /// Falcon-512 (FN-DSA, FIPS 206 draft).
    Falcon512,
    /// Falcon-1024 (FN-DSA, FIPS 206 draft).
    Falcon1024,
    /// XMSS single-tree (RFC 8391).
    Xmss,
    /// XMSS^MT multi-tree (RFC 8391).
    XmssMt,
    /// LMS (RFC 8554).
    Lms,
    /// HSS hierarchical LMS (RFC 8554).
    Hss,
    /// ML-KEM-512 (FIPS 203).
    MlKem512,
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024,
    // New variants MUST be appended here, never inserted above. This enum has
    // no `#[repr]`, so inserting shifts every following variant's implicit
    // discriminant, which `cargo-semver-checks` reports as a breaking change
    // (`enum_no_repr_variant_discriminant_changed`) and which would break any
    // downstream `as isize` cast.
    /// ECDSA / ECDH over brainpoolP256r1 (RFC 5639).
    BrainpoolP256r1,
    /// ECDSA / ECDH over brainpoolP384r1 (RFC 5639).
    BrainpoolP384r1,
    /// ECDSA / ECDH over brainpoolP512r1 (RFC 5639).
    BrainpoolP512r1,
    /// ECDSA / ECDH over secp160k1 (SEC 2). Requires the `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    Secp160k1,
    /// ECDSA / ECDH over secp160r1 (SEC 2). Requires the `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    Secp160r1,
    /// ECDSA / ECDH over secp160r2 (SEC 2). Requires the `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    Secp160r2,
    /// ECDSA / ECDH over secp192k1 (SEC 2). Requires the `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    Secp192k1,
    /// ECDSA / ECDH over NIST P-192 (secp192r1 / prime192v1). Requires the
    /// `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    P192,
    /// ECDSA / ECDH over secp224k1 (SEC 2). Requires the `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    Secp224k1,
    /// ECDSA / ECDH over NIST P-224 (secp224r1).
    P224,
    /// ECDSA / ECDH over brainpoolP224r1 (RFC 5639).
    BrainpoolP224r1,
    /// ECDSA / ECDH over brainpoolP320r1 (RFC 5639).
    BrainpoolP320r1,
    /// ECDSA / ECDH over a custom curve built from explicit parameters
    /// ([`BoxedCurve::from_params`](crate::ec::BoxedCurve::from_params)).
    /// Every such key reports this one value; key agreement additionally
    /// checks that both keys are on the same curve. Requires the
    /// `ec-custom` feature.
    #[cfg(feature = "ec-custom")]
    EcCustom,
    /// ECDSA / ECDH over one of the binary-field (GF(2^m)) curves of
    /// [`ec::binary`](crate::ec::binary) — SEC 2 `sect*`, X9.62 `c2pnb*` /
    /// `c2tnb*` and the WTLS binary curves. Every such key reports this one
    /// value; key agreement additionally checks that both keys are on the
    /// same curve. Requires the `legacy-ec` feature.
    #[cfg(feature = "legacy-ec")]
    EcBinary,
    /// GOST R 34.10-2012 signatures (Streebog-256) and the RFC 9367 ECDHE
    /// shared secret on a 256-bit curve, any parameter set. Key agreement
    /// additionally checks that both keys use the same parameter set.
    Gost256,
    /// GOST R 34.10-2012 signatures (Streebog-512) and the RFC 9367 ECDHE
    /// shared secret on a 512-bit curve, any parameter set. Key agreement
    /// additionally checks that both keys use the same parameter set.
    Gost512,
    /// MAYO_1 (MAYO round 3, NIST level 1).
    Mayo1,
    /// MAYO_2 (MAYO round 3, NIST level 1).
    Mayo2,
    /// MAYO_3 (MAYO round 3, NIST level 3).
    Mayo3,
    /// MAYO_5 (MAYO round 3, NIST level 5).
    Mayo5,
    /// CROSS (specification v2.2), any of its 18 parameter sets.
    Cross,
    /// FAEST, any of its 12 parameter sets.
    Faest,
    /// SQIsign (round 3), NIST level I.
    SqisignL1,
    /// SQIsign (round 3), NIST level III.
    SqisignL3,
    /// SQIsign (round 3), NIST level V.
    SqisignL5,
    /// UOV (round 3), any of its 12 instances (4 parameter sets × classic /
    /// pkc / pkc+skc keys).
    Uov,
    /// CSIDH-512 key agreement (Castryck et al. 2018).
    Csidh512,
    /// CSIDH-1024 key agreement.
    Csidh1024,
    /// QR-UOV (round 3, specification v3.0), any of its 30 parameter sets.
    QrUov,
    /// SNOVA (round 3, specification v3.1), any of its 18 parameter sets.
    Snova,
    /// SDitH (specification v3.0), any of its 12 parameter sets.
    Sdith,
    /// MQOM (round 3, version 3.0), any of its 18 parameter sets.
    Mqom,
    /// Composite ML-DSA (RFC 10073), any of its supported combinations
    /// (`mldsa::composite::CompositeAlgorithm`). Only keys from the
    /// `mldsa-composite` feature report it.
    CompositeMlDsa,
}

/// The asymmetric operation a key was asked to perform.
///
/// Carried by [`Error::Unsupported`](crate::key::Error::Unsupported) to say
/// which operation a key does not support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operation {
    /// Produce a signature.
    Sign,
    /// Verify a signature.
    Verify,
    /// Decrypt a ciphertext.
    Decrypt,
    /// Encrypt a plaintext.
    Encrypt,
    /// Derive a shared secret with a peer public key.
    Agree,
}

impl core::fmt::Display for Operation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Operation::Sign => "sign",
            Operation::Verify => "verify",
            Operation::Decrypt => "decrypt",
            Operation::Encrypt => "encrypt",
            Operation::Agree => "key-agreement",
        };
        f.write_str(s)
    }
}
