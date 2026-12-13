//! End-to-end tests that drive the per-algorithm keys through the unified
//! [`key`](crate::key) facade over `dyn` objects — proving operations work,
//! that unsupported operations and unsupported parameters fail loudly, and that
//! peer-mismatch is rejected.
//!
//! Gated to the feature set these tests exercise (the default build has them
//! all); see the `#[cfg(...)] mod tests` line in `key/mod.rs`.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::hash::Sha256;
use crate::key::{
    Algorithm, Decapsulator, DecryptParams, Encapsulator, EncryptParams, Error, Hash, Operation,
    PrivateKey, PublicKey, SignParams, StatefulSigner,
};
use crate::rng::HmacDrbg;

fn rng() -> HmacDrbg<Sha256> {
    HmacDrbg::new(
        b"purecrypto-key-trait-tests-seed!",
        b"nonce-001",
        b"key-traits",
    )
}

// ----------------------------------------------------------------------------
// Ed25519: sign/verify through the facade, and unsupported-op behaviour
// ----------------------------------------------------------------------------

#[test]
fn ed25519_sign_verify_via_facade() {
    let mut r = rng();
    let sk = crate::ec::Ed25519PrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    assert_eq!(priv_dyn.algorithm(), Algorithm::Ed25519);

    let params = SignParams::new();
    let sig = priv_dyn.sign(b"hello", &params, &mut r).expect("sign");

    let pub_dyn = priv_dyn.public_key().expect("public key");
    assert_eq!(pub_dyn.algorithm(), Algorithm::Ed25519);
    pub_dyn.verify(b"hello", &sig, &params).expect("verify ok");
    assert!(pub_dyn.verify(b"tampered", &sig, &params).is_err());
}

#[test]
fn ed25519_unsupported_operations() {
    let mut r = rng();
    let sk = crate::ec::Ed25519PrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);

    match priv_dyn.decrypt(b"ct", &DecryptParams::new()) {
        Err(Error::Unsupported {
            operation: Operation::Decrypt,
            algorithm: Algorithm::Ed25519,
        }) => {}
        other => panic!("expected Unsupported(Decrypt, Ed25519), got {other:?}"),
    }
}

// ----------------------------------------------------------------------------
// ECDSA P-256: sign/verify with hash params, plus the prehash path
// ----------------------------------------------------------------------------

#[test]
fn ecdsa_p256_sign_verify_via_facade() {
    let mut r = rng();
    let sk = crate::ec::ecdsa::EcdsaPrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    assert_eq!(priv_dyn.algorithm(), Algorithm::P256);

    let params = SignParams::new().hash(Hash::Sha256);
    let sig = priv_dyn.sign(b"msg", &params, &mut r).expect("sign");
    let pk = priv_dyn.public_key().expect("public key");
    pk.verify(b"msg", &sig, &params).expect("verify");
    assert!(pk.verify(b"msg2", &sig, &params).is_err());
}

#[test]
fn boxed_ecdsa_p384_sign_verify_via_facade() {
    // Exercises the runtime-curve path, incl. the fixed-width r||s signature
    // reconstruction in the boxed `Verifier` impl.
    let mut r = rng();
    let sk = crate::ec::BoxedEcdsaPrivateKey::generate(crate::ec::CurveId::P384, &mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    assert_eq!(priv_dyn.algorithm(), Algorithm::P384);

    let params = SignParams::new().hash(Hash::Sha384);
    let sig = priv_dyn.sign(b"boxed", &params, &mut r).expect("sign");
    let pk = priv_dyn.public_key().expect("public key");
    assert_eq!(pk.algorithm(), Algorithm::P384);
    pk.verify(b"boxed", &sig, &params).expect("verify");
    assert!(pk.verify(b"boxed!", &sig, &params).is_err());
}

// ----------------------------------------------------------------------------
// RSA: PSS sign/verify and OAEP encrypt/decrypt through the facade
// ----------------------------------------------------------------------------

#[test]
fn rsa_sign_verify_and_encrypt_decrypt_via_facade() {
    let mut r = rng();
    let sk = crate::test_util::rsa_test_key_a();
    let pk = sk.public_key();
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let pub_dyn: Box<dyn PublicKey> = Box::new(pk);
    assert_eq!(priv_dyn.algorithm(), Algorithm::Rsa);

    // PSS (default) sign/verify.
    let sp = SignParams::new();
    let sig = priv_dyn.sign(b"data", &sp, &mut r).expect("rsa sign");
    pub_dyn.verify(b"data", &sig, &sp).expect("rsa verify");
    assert!(pub_dyn.verify(b"other", &sig, &sp).is_err());

    // PKCS#1 v1.5 sign/verify.
    let sp15 = SignParams::new().pkcs1v15();
    let sig15 = priv_dyn
        .sign(b"data", &sp15, &mut r)
        .expect("rsa pkcs1 sign");
    pub_dyn
        .verify(b"data", &sig15, &sp15)
        .expect("rsa pkcs1 verify");

    // OAEP encrypt/decrypt.
    let ep = EncryptParams::new();
    let ct = pub_dyn
        .encrypt(b"secret", &ep, &mut r)
        .expect("rsa encrypt");
    let pt = priv_dyn
        .decrypt(&ct, &DecryptParams::new())
        .expect("rsa decrypt");
    assert_eq!(pt.as_bytes(), b"secret");
}

/// The facade's PKCS#1 v1.5 decryption must be **implicitly rejecting**: a
/// garbage ciphertext yields a pseudo-random plaintext of pseudo-random
/// length, never `Error::Decryption`. Returning the error would give any
/// protocol built on `Box<dyn PrivateKey>` a Bleichenbacher / ROBOT oracle.
#[test]
fn rsa_pkcs1v15_decrypt_via_facade_is_implicitly_rejecting() {
    use crate::key::RsaEncPadding;
    let mut r = rng();
    let sk = crate::test_util::rsa_test_key_a();
    let pk = sk.public_key();
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let pub_dyn: Box<dyn PublicKey> = Box::new(pk);

    let ep = EncryptParams::new().padding(RsaEncPadding::Pkcs1v15);
    let dp = DecryptParams::new().padding(RsaEncPadding::Pkcs1v15);

    // A real ciphertext still round-trips exactly.
    let ct = pub_dyn.encrypt(b"secret", &ep, &mut r).expect("encrypt");
    let pt = priv_dyn.decrypt(&ct, &dp).expect("decrypt");
    assert_eq!(pt.as_bytes(), b"secret");

    // Tampered / garbage ciphertexts do NOT error: they decrypt to a
    // key-bound pseudo-random message, deterministic per ciphertext.
    let mut bad = ct.clone();
    bad[7] ^= 0x01;
    let a = priv_dyn.decrypt(&bad, &dp).expect("no padding oracle");
    let b = priv_dyn.decrypt(&bad, &dp).expect("no padding oracle");
    assert_eq!(a.as_bytes(), b.as_bytes(), "must be deterministic");
    assert_ne!(a.as_bytes(), b"secret");

    // The synthetic length varies with the ciphertext (it is not pinned to
    // some fixed value an attacker could recognize).
    let mut lens = alloc::vec::Vec::new();
    for i in 0..8u8 {
        let mut c = ct.clone();
        c[3] ^= i | 0x40;
        let pt = priv_dyn.decrypt(&c, &dp).expect("no padding oracle");
        assert!(pt.as_bytes().len() <= 245);
        lens.push(pt.as_bytes().len());
    }
    assert!(
        lens.iter().any(|l| *l != lens[0]),
        "synthetic lengths must not be constant: {lens:?}"
    );

    // An out-of-range ciphertext (c >= n) is also absorbed silently.
    priv_dyn
        .decrypt(&[0xffu8; 256], &dp)
        .expect("out-of-range ciphertext must not surface an error");
}

/// OAEP with an MGF1 digest different from the label digest is not
/// implemented, and must be refused rather than silently using `hash` for
/// both.
#[test]
fn rsa_oaep_mismatched_mgf1_is_rejected() {
    use crate::key::RsaEncPadding;
    let mut r = rng();
    let sk = crate::test_util::rsa_test_key_a();
    let pk = sk.public_key();
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let pub_dyn: Box<dyn PublicKey> = Box::new(pk);

    let padding = RsaEncPadding::Oaep {
        hash: Hash::Sha256,
        mgf1: Hash::Sha1,
    };
    match pub_dyn.encrypt(b"x", &EncryptParams::new().padding(padding), &mut r) {
        Err(Error::UnsupportedParam { param: "mgf1" }) => {}
        other => panic!("expected UnsupportedParam(mgf1), got {other:?}"),
    }
    match priv_dyn.decrypt(&[0u8; 256], &DecryptParams::new().padding(padding)) {
        Err(Error::UnsupportedParam { param: "mgf1" }) => {}
        other => panic!("expected UnsupportedParam(mgf1), got {other:?}"),
    }
}

// ----------------------------------------------------------------------------
// Key agreement: X25519 + ECDH P-256 equality, and peer-mismatch rejection
// ----------------------------------------------------------------------------

#[test]
fn x25519_agreement_and_mismatch() {
    let mut r = rng();
    let a = crate::ec::X25519PrivateKey::generate(&mut r);
    let b = crate::ec::X25519PrivateKey::generate(&mut r);
    let a_dyn: Box<dyn PrivateKey> = Box::new(a);
    let b_dyn: Box<dyn PrivateKey> = Box::new(b);

    let a_pub = a_dyn.public_key().expect("a pub");
    let b_pub = b_dyn.public_key().expect("b pub");

    let s_ab = a_dyn.agree(b_pub.as_ref()).expect("a·B");
    let s_ba = b_dyn.agree(a_pub.as_ref()).expect("b·A");
    assert_eq!(s_ab.as_bytes(), s_ba.as_bytes());

    // A peer of a different algorithm is rejected before any computation.
    let ed = crate::ec::Ed25519PrivateKey::generate(&mut r);
    let ed_dyn: Box<dyn PrivateKey> = Box::new(ed);
    let ed_pub = ed_dyn.public_key().expect("ed pub");
    match a_dyn.agree(ed_pub.as_ref()) {
        Err(Error::AlgorithmMismatch {
            expected: Algorithm::X25519,
            found: Algorithm::Ed25519,
        }) => {}
        other => panic!("expected AlgorithmMismatch, got {other:?}"),
    }
}

#[test]
fn ecdh_p256_agreement() {
    let mut r = rng();
    let a = crate::ec::ecdh::EcdhPrivateKey::generate(&mut r);
    let b = crate::ec::ecdh::EcdhPrivateKey::generate(&mut r);
    let a_dyn: Box<dyn PrivateKey> = Box::new(a);
    let b_dyn: Box<dyn PrivateKey> = Box::new(b);
    let a_pub = a_dyn.public_key().expect("a pub");
    let b_pub = b_dyn.public_key().expect("b pub");
    let s_ab = a_dyn.agree(b_pub.as_ref()).expect("a·B");
    let s_ba = b_dyn.agree(a_pub.as_ref()).expect("b·A");
    assert_eq!(s_ab.as_bytes(), s_ba.as_bytes());
}

#[test]
fn ecdh_p256_fixed_and_boxed_peers() {
    use crate::ec::{BoxedEcdhPrivateKey, CurveId, ecdh::EcdhPrivateKey};

    let mut r = rng();
    let a = EcdhPrivateKey::generate(&mut r);
    let b = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut r);
    let a_pub = a.public_key();
    let b_pub = b.public_key();
    let b_fixed = crate::ec::ecdsa::EcdsaPublicKey::from_sec1(&b_pub.to_sec1()).unwrap();
    let expected = a.diffie_hellman(&b_fixed).unwrap();
    assert_eq!(a.agree(&b_pub).unwrap().as_bytes(), expected);
    assert_eq!(b.agree(&a_pub).unwrap().as_bytes(), expected);

    #[cfg(feature = "x509")]
    {
        let spki = crate::key::AnyPublicKey::Ecdsa(b_pub).to_spki_der();
        let decoded = crate::key::public_key_from_spki_der(&spki).unwrap();
        assert_eq!(a.agree(decoded.as_ref()).unwrap().as_bytes(), expected);
    }

    // An equally wide point on a different curve is still a mismatch.
    let other = BoxedEcdhPrivateKey::generate(CurveId::Secp256k1, &mut r);
    assert!(matches!(
        a.agree(&other.public_key()),
        Err(Error::AlgorithmMismatch {
            expected: Algorithm::P256,
            found: Algorithm::Secp256k1,
        })
    ));
    assert!(matches!(
        other.agree(&a_pub),
        Err(Error::AlgorithmMismatch {
            expected: Algorithm::Secp256k1,
            found: Algorithm::P256,
        })
    ));
}

// ----------------------------------------------------------------------------
// ML-KEM: encapsulate -> decapsulate equality via the capability traits
// ----------------------------------------------------------------------------

#[test]
fn mlkem768_encapsulate_decapsulate() {
    let mut r = rng();
    let (dk, ek) = crate::mlkem::MlKem768DecapsKey::generate(&mut r);
    // Call the capability-trait methods explicitly (the inherent
    // encapsulate/decapsulate shadow them and have different shapes).
    let (ct, ss_enc) = Encapsulator::encapsulate(&ek, &mut r).expect("encapsulate");
    let ss_dec = Decapsulator::decapsulate(&dk, &ct).expect("decapsulate");
    assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
    assert_eq!(ss_enc.len(), 32);
}

// ----------------------------------------------------------------------------
// ML-DSA: sign/verify through the facade
// ----------------------------------------------------------------------------

#[test]
fn mldsa65_sign_verify_via_facade() {
    let mut r = rng();
    let (sk, pk) = crate::mldsa::MlDsa65PrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let pub_dyn: Box<dyn PublicKey> = Box::new(pk);
    assert_eq!(priv_dyn.algorithm(), Algorithm::MlDsa65);

    let params = SignParams::new();
    let sig = priv_dyn.sign(b"pq", &params, &mut r).expect("mldsa sign");
    pub_dyn.verify(b"pq", &sig, &params).expect("mldsa verify");
    assert!(pub_dyn.verify(b"pq!", &sig, &params).is_err());
}

// ----------------------------------------------------------------------------
// XMSS: stateful signer advances. (Stateful private keys are deliberately NOT
// `PrivateKey`s — they are reached only through `StatefulSigner`.)
// ----------------------------------------------------------------------------

#[test]
fn xmss_stateful_signer() {
    let mut r = rng();
    let mut sk =
        crate::xmss::XmssPrivateKey::generate(crate::xmss::XmssParamSet::Sha2_10_256, &mut r);

    let before = StatefulSigner::remaining(&sk);
    let sig = StatefulSigner::sign(&mut sk, b"once", &mut r).expect("xmss sign");
    let after = StatefulSigner::remaining(&sk);
    assert_eq!(after, before - 1, "stateful sign must consume one OTS key");

    // The public key (a normal `&self` verifier) still works through the facade.
    let pub_dyn: Box<dyn PublicKey> = Box::new(sk.public_key());
    assert_eq!(pub_dyn.algorithm(), Algorithm::Xmss);
    pub_dyn
        .verify(b"once", &sig, &SignParams::new())
        .expect("xmss verify");
}

// ----------------------------------------------------------------------------
// Consume-tracked params: an unsupported field set by the caller fails loudly.
// ----------------------------------------------------------------------------

#[test]
fn unsupported_param_is_rejected() {
    let mut r = rng();
    let sk = crate::ec::Ed25519PrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);

    // Ed25519 honours no parameters; setting a hash must fail loudly.
    let params = SignParams::new().hash(Hash::Sha256);
    match priv_dyn.sign(b"m", &params, &mut r) {
        Err(Error::UnsupportedParam { param: "hash" }) => {}
        other => panic!("expected UnsupportedParam(hash), got {other:?}"),
    }
    // Default params (nothing set) are accepted.
    priv_dyn
        .sign(b"m", &SignParams::new(), &mut r)
        .expect("default params ok");
}

/// An Ed448 context longer than 255 bytes (the `dom4` length octet) must be
/// reported as a parameter error through the facade, not panic.
#[test]
fn ed448_oversize_context_is_invalid_params_not_panic() {
    let mut r = rng();
    let sk = crate::ec::Ed448PrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let long = [0x41u8; 256];

    let params = SignParams::new().context(&long);
    match priv_dyn.sign(b"m", &params, &mut r) {
        Err(Error::InvalidParams) => {}
        other => panic!("expected InvalidParams, got {other:?}"),
    }
    // The 255-byte maximum is accepted and round-trips.
    let params = SignParams::new().context(&long[..255]);
    let sig = priv_dyn
        .sign(b"m", &params, &mut r)
        .expect("255-byte context");
    let pub_dyn = priv_dyn.public_key().unwrap();
    pub_dyn.verify(b"m", &sig, &params).expect("verify");
}

// ----------------------------------------------------------------------------
// Generic decoders: PKCS#8 / SPKI -> Box<dyn ...>, then operate
// ----------------------------------------------------------------------------

#[cfg(feature = "x509")]
#[test]
fn decode_pkcs8_private_then_sign() {
    let mut r = rng();
    let sk = crate::ec::Ed25519PrivateKey::generate(&mut r);
    let sk_pem = sk.to_pkcs8_pem();

    let priv_dyn = crate::key::private_key_from_pkcs8_pem(&sk_pem).expect("decode pkcs8");
    assert_eq!(priv_dyn.algorithm(), Algorithm::Ed25519);

    let params = SignParams::new();
    let sig = priv_dyn.sign(b"decoded", &params, &mut r).expect("sign");
    // Public key derived from the decoded private key verifies its signature.
    let pub_dyn = priv_dyn.public_key().expect("derive public");
    pub_dyn.verify(b"decoded", &sig, &params).expect("verify");
}

#[cfg(feature = "x509")]
#[test]
fn decode_x25519_pkcs8_and_agree() {
    // X25519 now parses out of PKCS#8 via AnyPrivateKey, and the parsed enum is
    // a facade key (it agrees).
    let mut r = rng();
    let a = crate::ec::X25519PrivateKey::generate(&mut r);
    let b = crate::ec::X25519PrivateKey::generate(&mut r);

    let a_any = crate::x509::AnyPrivateKey::from_pkcs8_pem(
        &a.to_pkcs8_pem(),
        crate::x509::Pkcs8ReadOptions::new(),
    )
    .expect("parse x25519 pkcs8");
    assert!(matches!(a_any, crate::key::AnyPrivateKey::X25519(_)));
    assert_eq!(PrivateKey::algorithm(&a_any), Algorithm::X25519);

    // Agree directly on the parsed enum with b's public key (SPKI round-trip).
    let b_pub_der =
        crate::x509::AnyPublicKey::X25519(crate::ec::X25519PublicKey::from_bytes(b.public_key()))
            .to_spki_der();
    let b_pub = crate::key::public_key_from_spki_der(&b_pub_der).expect("parse x25519 spki");

    let s_ab = a_any.agree(b_pub.as_ref()).expect("agree");
    // Cross-check against the raw X25519 shared secret.
    let raw = a.diffie_hellman(&b.public_key()).expect("raw dh");
    assert_eq!(s_ab.as_bytes(), &raw);
}

#[cfg(feature = "x509")]
#[test]
fn decode_spki_public() {
    let pk_der = crate::test_util::rsa_test_key_a()
        .public_key()
        .to_spki_der();
    let pub_dyn = crate::key::public_key_from_spki_der(&pk_der).expect("decode spki");
    assert_eq!(pub_dyn.algorithm(), Algorithm::Rsa);
}

#[cfg(feature = "x509")]
#[test]
fn any_key_into_dyn_bridge() {
    // The enum world (`key::AnyPrivateKey`, re-exported from x509) crosses into
    // the trait world via `into_dyn()`.
    let mut r = rng();
    let sk = crate::ec::Ed25519PrivateKey::generate(&mut r);
    let pkcs8 = sk.to_pkcs8_der();
    let any: crate::key::AnyPrivateKey =
        crate::x509::AnyPrivateKey::from_pkcs8_der(&pkcs8, crate::x509::Pkcs8ReadOptions::new())
            .expect("parse pkcs8");
    let priv_dyn = any.into_dyn();
    assert_eq!(priv_dyn.algorithm(), Algorithm::Ed25519);

    let params = SignParams::new();
    let sig = priv_dyn.sign(b"bridge", &params, &mut r).expect("sign");
    priv_dyn
        .public_key()
        .expect("pub")
        .verify(b"bridge", &sig, &params)
        .expect("verify");
}

#[cfg(feature = "x509")]
#[test]
fn any_key_is_a_facade_key_directly() {
    // `AnyPrivateKey` implements `PrivateKey` itself, so the parsed enum is
    // usable as a facade key WITHOUT erasing it via `into_dyn` / `Box`.
    let mut r = rng();
    let sk = crate::ec::Ed25519PrivateKey::generate(&mut r);
    let any = crate::x509::AnyPrivateKey::from_pkcs8_der(
        &sk.to_pkcs8_der(),
        crate::x509::Pkcs8ReadOptions::new(),
    )
    .expect("parse pkcs8");

    // Call the facade methods straight on the enum value.
    assert_eq!(PrivateKey::algorithm(&any), Algorithm::Ed25519);
    let params = SignParams::new();
    let sig = any.sign(b"direct", &params, &mut r).expect("sign");
    let pk = any.public_key().expect("pub");
    pk.verify(b"direct", &sig, &params).expect("verify");

    // ...and it can still be matched for the concrete, algorithm-specific API.
    match any {
        crate::key::AnyPrivateKey::Ed25519(ref k) => {
            let _ = k.public_key(); // concrete Ed25519PublicKey, not the facade
        }
        _ => panic!("expected Ed25519 variant"),
    }
}

// ----------------------------------------------------------------------------
// ECDSA signature wire encoding: Raw r||s vs DER round-trips, and differ
// ----------------------------------------------------------------------------

#[test]
fn ecdsa_der_vs_raw_encoding() {
    use crate::key::SigEncoding;
    let mut r = rng();
    let sk = crate::ec::ecdsa::EcdsaPrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let pk = priv_dyn.public_key().expect("pub");

    let raw_p = SignParams::new().hash(Hash::Sha256); // SigEncoding::Raw default
    let der_p = SignParams::new()
        .hash(Hash::Sha256)
        .sig_encoding(SigEncoding::Der);

    let raw = priv_dyn.sign(b"m", &raw_p, &mut r).expect("raw sign");
    let der = priv_dyn.sign(b"m", &der_p, &mut r).expect("der sign");
    assert_eq!(raw.len(), 64, "raw r||s is fixed 64 bytes for P-256");
    assert_eq!(
        der.first(),
        Some(&0x30),
        "DER signature starts with SEQUENCE"
    );
    assert_ne!(raw, der);

    // Each verifies only under its matching encoding.
    pk.verify(b"m", &raw, &raw_p).expect("raw verify");
    pk.verify(b"m", &der, &der_p).expect("der verify");
    assert!(pk.verify(b"m", &der, &raw_p).is_err());
    assert!(pk.verify(b"m", &raw, &der_p).is_err());
}

// ----------------------------------------------------------------------------
// `Hash` is the crate-wide `hash::HashAlgorithm`: the digests RSA/ECDSA have a
// standardised encoding for work, the rest are rejected loudly
// ----------------------------------------------------------------------------

#[test]
fn sha224_is_accepted_by_rsa_and_ecdsa() {
    let mut r = rng();
    let params = SignParams::new().hash(Hash::Sha224);

    let sk = crate::test_util::rsa_test_key_a();
    let pk: Box<dyn PublicKey> = Box::new(sk.public_key());
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let sig = priv_dyn.sign(b"msg", &params, &mut r).expect("rsa sign");
    pk.verify(b"msg", &sig, &params).expect("rsa verify");

    let sk = crate::ec::ecdsa::EcdsaPrivateKey::generate(&mut r);
    let priv_dyn: Box<dyn PrivateKey> = Box::new(sk);
    let pk = priv_dyn.public_key().expect("pub");
    let sig = priv_dyn.sign(b"msg", &params, &mut r).expect("ecdsa sign");
    pk.verify(b"msg", &sig, &params).expect("ecdsa verify");
}

#[test]
fn digests_outside_the_signature_set_are_rejected() {
    let mut r = rng();
    // Real digests the crate implements, but with no PKCS#1 / X.509 encoding
    // behind this facade — they must fail rather than fall back to SHA-256.
    let unsupported = [Hash::Blake3, Hash::Sha3_256, Hash::Md5, Hash::Streebog512];

    let rsa = crate::test_util::rsa_test_key_a();
    let rsa_pub: Box<dyn PublicKey> = Box::new(rsa.public_key());
    let rsa_priv: Box<dyn PrivateKey> = Box::new(rsa);
    let ec_priv: Box<dyn PrivateKey> =
        Box::new(crate::ec::ecdsa::EcdsaPrivateKey::generate(&mut r));
    let ec_pub = ec_priv.public_key().expect("pub");

    for hash in unsupported {
        let params = SignParams::new().hash(hash);
        for signer in [&rsa_priv, &ec_priv] {
            match signer.sign(b"msg", &params, &mut r) {
                Err(Error::UnsupportedParam { param: "hash" }) => {}
                other => panic!("{hash}: expected UnsupportedParam(hash), got {other:?}"),
            }
        }
        // Verification rejects it too — a signature must never be checked
        // under a digest the signer would have refused.
        for verifier in [&rsa_pub, &ec_pub] {
            match verifier.verify(b"msg", &[0u8; 64], &params) {
                Err(Error::UnsupportedParam { param: "hash" }) => {}
                other => panic!("{hash}: expected UnsupportedParam(hash), got {other:?}"),
            }
        }

        // Same for the RSA-OAEP hash/MGF1 selection.
        let crypt =
            EncryptParams::new().padding(crate::key::RsaEncPadding::Oaep { hash, mgf1: hash });
        match rsa_pub.encrypt(b"pt", &crypt, &mut r) {
            Err(Error::UnsupportedParam { param: "hash" }) => {}
            other => panic!("{hash}: expected UnsupportedParam(hash), got {other:?}"),
        }
        match rsa_priv.decrypt(b"ct", &crypt) {
            Err(Error::UnsupportedParam { param: "hash" }) => {}
            other => panic!("{hash}: expected UnsupportedParam(hash), got {other:?}"),
        }
    }
}

// ----------------------------------------------------------------------------
// Object safety: a heterogeneous collection of boxed private keys
// ----------------------------------------------------------------------------

#[test]
fn heterogeneous_private_keys_are_object_safe() {
    let mut r = rng();
    let keys: Vec<Box<dyn PrivateKey>> = alloc::vec![
        Box::new(crate::ec::Ed25519PrivateKey::generate(&mut r)),
        Box::new(crate::ec::ecdsa::EcdsaPrivateKey::generate(&mut r)),
        Box::new(crate::ec::X25519PrivateKey::generate(&mut r)),
        Box::new(crate::ec::Secp256k1EcdsaPrivateKey::generate(&mut r)),
    ];
    let algs: Vec<Algorithm> = keys.iter().map(|k| k.algorithm()).collect();
    assert_eq!(
        algs,
        alloc::vec![
            Algorithm::Ed25519,
            Algorithm::P256,
            Algorithm::X25519,
            Algorithm::Secp256k1
        ]
    );
}

// ----------------------------------------------------------------------------
// Curve reporting: a non-NIST curve must never masquerade as a NIST curve
// ----------------------------------------------------------------------------

/// A boxed EC key on a Brainpool or SM2 curve used to report `Algorithm::P256`
/// because `curve_alg` fell back to it, so a "NIST curves only" policy gate
/// keyed on `algorithm()` let it through. Each curve must now report itself.
#[test]
fn boxed_ec_curves_report_their_own_algorithm() {
    use crate::ec::boxed::BoxedEcdsaPrivateKey;
    use crate::ec::curves::CurveId;

    let mut r = rng();
    for (curve, want) in [
        (CurveId::P256, Algorithm::P256),
        (CurveId::P384, Algorithm::P384),
        (CurveId::P521, Algorithm::P521),
        (CurveId::Secp256k1, Algorithm::Secp256k1),
        (CurveId::Sm2p256v1, Algorithm::Sm2),
        (CurveId::BrainpoolP256r1, Algorithm::BrainpoolP256r1),
        (CurveId::BrainpoolP384r1, Algorithm::BrainpoolP384r1),
        (CurveId::BrainpoolP512r1, Algorithm::BrainpoolP512r1),
        #[cfg(feature = "legacy-ec")]
        (CurveId::Secp160k1, Algorithm::Secp160k1),
        #[cfg(feature = "legacy-ec")]
        (CurveId::Secp160r1, Algorithm::Secp160r1),
        #[cfg(feature = "legacy-ec")]
        (CurveId::Secp160r2, Algorithm::Secp160r2),
        #[cfg(feature = "legacy-ec")]
        (CurveId::Secp192k1, Algorithm::Secp192k1),
        #[cfg(feature = "legacy-ec")]
        (CurveId::P192, Algorithm::P192),
        #[cfg(feature = "legacy-ec")]
        (CurveId::Secp224k1, Algorithm::Secp224k1),
        (CurveId::P224, Algorithm::P224),
        (CurveId::BrainpoolP224r1, Algorithm::BrainpoolP224r1),
        (CurveId::BrainpoolP320r1, Algorithm::BrainpoolP320r1),
    ] {
        let sk = BoxedEcdsaPrivateKey::generate(curve, &mut r);
        let pk = sk.public_key();
        let sk_dyn: Box<dyn PrivateKey> = Box::new(sk);
        let pk_dyn: Box<dyn PublicKey> = Box::new(pk);
        assert_eq!(sk_dyn.algorithm(), want, "{curve:?} private");
        assert_eq!(pk_dyn.algorithm(), want, "{curve:?} public");
    }
}

/// Through the facade, a raw (`r ‖ s`) ECDSA signature on a curve whose
/// order is a bit wider than the field is `2·order_len` bytes — 42 on the
/// secp160 curves, 58 on secp224k1 — and verifies; the same bytes are what
/// `sign` emits. Before the split used `field_len`, so the facade's own
/// output was rejected as the wrong length.
#[test]
fn raw_ecdsa_signature_width_is_order_len_on_wide_order_curves() {
    use crate::ec::boxed::BoxedEcdsaPrivateKey;
    use crate::ec::curves::CurveId;
    use crate::key::SigEncoding;

    let mut r = rng();
    for curve in [
        #[cfg(feature = "legacy-ec")]
        CurveId::Secp160k1,
        #[cfg(feature = "legacy-ec")]
        CurveId::Secp160r1,
        #[cfg(feature = "legacy-ec")]
        CurveId::Secp160r2,
        #[cfg(feature = "legacy-ec")]
        CurveId::Secp224k1,
        CurveId::P224,
        CurveId::BrainpoolP320r1,
    ] {
        let sk: Box<dyn PrivateKey> = Box::new(BoxedEcdsaPrivateKey::generate(curve, &mut r));
        let pk = sk.public_key().unwrap();
        let params = SignParams::new()
            .hash(Hash::Sha256)
            .sig_encoding(SigEncoding::Raw);
        let sig = sk.sign(b"wide", &params, &mut r).expect("sign");
        assert_eq!(sig.len(), 2 * curve.order_len(), "{curve:?}");
        pk.verify(b"wide", &sig, &params).expect("verify");
        assert!(pk.verify(b"other", &sig, &params).is_err());
        // A coordinate-width signature is the wrong length on the wide curves.
        if curve.order_len() != curve.field_len() {
            assert!(pk.verify(b"wide", &sig[1..sig.len() - 1], &params).is_err());
        }
    }
}

/// The reachable-from-untrusted-bytes path: a Brainpool SPKI decoded through
/// the generic decoder must not claim to be a NIST curve.
#[cfg(feature = "x509")]
#[test]
fn brainpool_spki_does_not_report_p256() {
    use crate::ec::boxed::BoxedEcdsaPrivateKey;
    use crate::ec::curves::CurveId;
    use crate::x509::AnyPublicKey;

    let mut r = rng();
    for (curve, want) in [
        (CurveId::BrainpoolP256r1, Algorithm::BrainpoolP256r1),
        (CurveId::BrainpoolP384r1, Algorithm::BrainpoolP384r1),
        (CurveId::BrainpoolP512r1, Algorithm::BrainpoolP512r1),
    ] {
        let sk = BoxedEcdsaPrivateKey::generate(curve, &mut r);
        let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
        let pk = crate::key::public_key_from_spki_der(&spki).expect("decode SPKI");
        assert_eq!(pk.algorithm(), want);
        // The policy gate an application would write must reject it.
        assert!(!matches!(
            pk.algorithm(),
            Algorithm::P256 | Algorithm::P384 | Algorithm::P521
        ));
    }
}

/// Brainpool ECDSA keys sign and verify through the facade, on both wire
/// encodings, and the DER form is the same `Ecdsa-Sig-Value` the X.509
/// signature registry verifies. Before this the facade rejected every
/// Brainpool key with `InvalidParams` while `x509::CertSigner` happily
/// issued certificates with the same key, so a key loaded through
/// `private_key_from_pkcs8_der` could sign a certificate but not a message.
#[test]
fn brainpool_ecdsa_sign_verify_via_facade() {
    use crate::ec::boxed::BoxedEcdsaPrivateKey;
    use crate::ec::curves::CurveId;
    use crate::key::SigEncoding;

    let mut r = rng();
    for (curve, hash, want) in [
        (
            CurveId::BrainpoolP256r1,
            Hash::Sha256,
            Algorithm::BrainpoolP256r1,
        ),
        (
            CurveId::BrainpoolP384r1,
            Hash::Sha384,
            Algorithm::BrainpoolP384r1,
        ),
        (
            CurveId::BrainpoolP512r1,
            Hash::Sha512,
            Algorithm::BrainpoolP512r1,
        ),
    ] {
        let sk = BoxedEcdsaPrivateKey::generate(curve, &mut r);
        let priv_dyn: Box<dyn PrivateKey> = Box::new(sk.clone());
        let pub_dyn = priv_dyn.public_key().unwrap();
        assert_eq!(priv_dyn.algorithm(), want);
        assert_eq!(pub_dyn.algorithm(), want);

        for enc in [SigEncoding::Raw, SigEncoding::Der] {
            let params = SignParams::new().hash(hash).sig_encoding(enc);
            let sig = priv_dyn.sign(b"brainpool", &params, &mut r).expect("sign");
            pub_dyn.verify(b"brainpool", &sig, &params).expect("verify");
            assert!(pub_dyn.verify(b"other", &sig, &params).is_err());
        }

        // Cross-layer: the DER signature the facade emits is what the X.509
        // registry entry for this curve/hash pair verifies.
        #[cfg(feature = "x509")]
        {
            use crate::x509::AnyPublicKey;
            let params = SignParams::new().hash(hash).sig_encoding(SigEncoding::Der);
            let sig = priv_dyn.sign(b"brainpool", &params, &mut r).unwrap();
            let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
            let id = match curve {
                CurveId::BrainpoolP256r1 => "ecdsa-brainpoolP256r1-sha256",
                CurveId::BrainpoolP384r1 => "ecdsa-brainpoolP384r1-sha384",
                _ => "ecdsa-brainpoolP512r1-sha512",
            };
            crate::signature_registry::find_by_id(id)
                .unwrap()
                .verify(&spki, b"brainpool", &sig)
                .expect("registry verifies the facade's DER signature");
        }
    }

    // ECDH over a Brainpool curve agrees on both sides.
    use crate::ec::boxed::BoxedEcdhPrivateKey;
    let a = BoxedEcdhPrivateKey::generate(CurveId::BrainpoolP256r1, &mut r);
    let b = BoxedEcdhPrivateKey::generate(CurveId::BrainpoolP256r1, &mut r);
    let a_pub = a.public_key();
    let b_pub = b.public_key();
    let a_dyn: Box<dyn PrivateKey> = Box::new(a);
    let b_dyn: Box<dyn PrivateKey> = Box::new(b);
    let s1 = a_dyn.agree(&b_pub).expect("agree");
    let s2 = b_dyn.agree(&a_pub).expect("agree");
    assert_eq!(s1.as_bytes(), s2.as_bytes());

    // The SM2 curve carried as plain ECDSA is still refused up front.
    let sm2 = BoxedEcdsaPrivateKey::generate(CurveId::Sm2p256v1, &mut r);
    let sm2_dyn: Box<dyn PrivateKey> = Box::new(sm2);
    assert!(matches!(
        sm2_dyn.sign(b"m", &SignParams::new(), &mut r),
        Err(Error::InvalidParams)
    ));
}
