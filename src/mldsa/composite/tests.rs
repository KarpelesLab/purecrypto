use super::*;
use crate::der::base64_decode;
use crate::rng::HmacDrbg;
use alloc::string::ToString;

const KAT: &str = include_str!("../../../testdata/composite_mldsa.kat");

struct Record {
    alg: CompositeAlgorithm,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sk_pkcs8: Vec<u8>,
    x5c: Vec<u8>,
    s: Vec<u8>,
    s_ctx: Vec<u8>,
}

/// Parses `testdata/composite_mldsa.kat`: the global `m` / `ctx`, then one
/// record per `tcId`.
fn kat() -> (Vec<u8>, Vec<u8>, Vec<Record>) {
    let (mut m, mut ctx) = (Vec::new(), Vec::new());
    let mut out: Vec<Record> = Vec::new();
    for line in KAT.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once(" = ").expect("key = value");
        if k == "tcId" {
            out.push(Record {
                alg: CompositeAlgorithm::from_name(v).expect(v),
                pk: Vec::new(),
                sk: Vec::new(),
                sk_pkcs8: Vec::new(),
                x5c: Vec::new(),
                s: Vec::new(),
                s_ctx: Vec::new(),
            });
            continue;
        }
        let v = base64_decode(v).expect("base64");
        match k {
            "m" => m = v,
            "ctx" => ctx = v,
            _ => {
                let r = out.last_mut().expect("record");
                match k {
                    "pk" => r.pk = v,
                    "sk" => r.sk = v,
                    "sk_pkcs8" => r.sk_pkcs8 = v,
                    "x5c" => r.x5c = v,
                    "s" => r.s = v,
                    "sWithContext" => r.s_ctx = v,
                    other => panic!("unknown field {other}"),
                }
            }
        }
    }
    (m, ctx, out)
}

#[test]
fn kat_covers_every_algorithm() {
    let (_, _, recs) = kat();
    let algs: Vec<_> = recs.iter().map(|r| r.alg).collect();
    assert_eq!(algs, CompositeAlgorithm::ALL.to_vec());
}

#[test]
fn kat_key_encodings_round_trip() {
    let (_, _, recs) = kat();
    for r in &recs {
        let sk = CompositePrivateKey::from_bytes(r.alg, &r.sk)
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        assert_eq!(&sk.to_bytes()[..], &r.sk[..], "{}", r.alg);
        assert_eq!(sk.public_key().to_bytes(), r.pk, "{}: derived pk", r.alg);

        let p8 = CompositePrivateKey::from_pkcs8_der(&r.sk_pkcs8)
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        assert_eq!(p8.algorithm(), r.alg);
        assert_eq!(&p8.to_pkcs8_der()[..], &r.sk_pkcs8[..], "{}: pkcs8", r.alg);

        let pk = CompositePublicKey::from_bytes(r.alg, &r.pk)
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        assert_eq!(pk.to_bytes(), r.pk);
        let spki = pk.to_spki_der();
        assert_eq!(CompositePublicKey::from_spki_der(&spki).unwrap(), pk);
    }
}

#[test]
fn kat_signatures_verify() {
    let (m, ctx, recs) = kat();
    for r in &recs {
        let pk = CompositePublicKey::from_bytes(r.alg, &r.pk).unwrap();
        pk.verify(&m, b"", &r.s)
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        pk.verify(&m, &ctx, &r.s_ctx)
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        // Each signature is bound to its context.
        assert_eq!(pk.verify(&m, &ctx, &r.s), Err(Error::Verification));
        assert_eq!(pk.verify(&m, b"", &r.s_ctx), Err(Error::Verification));
        assert_eq!(pk.verify(b"other", b"", &r.s), Err(Error::Verification));
    }
}

/// Both halves are load-bearing: corrupting either one, or splicing in a
/// signature from another key, fails.
#[test]
fn either_component_failing_rejects() {
    let (m, _, recs) = kat();
    for r in &recs {
        let pk = CompositePublicKey::from_bytes(r.alg, &r.pk).unwrap();
        let split = r.alg.level().sig_len();
        for at in [0, split - 1, split + 8, r.s.len() - 1] {
            let mut bad = r.s.clone();
            bad[at] ^= 1;
            assert!(pk.verify(&m, b"", &bad).is_err(), "{} flip at {at}", r.alg);
        }
        let mut long = r.s.clone();
        long.push(0);
        assert!(pk.verify(&m, b"", &long).is_err(), "{} trailing", r.alg);
        assert!(
            pk.verify(&m, b"", &r.s[..split]).is_err(),
            "{} ML-DSA only",
            r.alg
        );
        assert!(pk.verify(&m, b"", &r.s[..r.s.len() - 1]).is_err());
    }
}

#[test]
fn sign_verify_round_trip() {
    let mut rng = HmacDrbg::<Sha256>::new(b"composite-mldsa", b"round-trip", &[]);
    for alg in CompositeAlgorithm::ALL {
        let sk = CompositePrivateKey::generate(alg, &mut rng);
        let pk = sk.public_key();
        let sig = sk.sign(&mut rng, b"msg", b"ctx").unwrap();
        pk.verify(b"msg", b"ctx", &sig)
            .unwrap_or_else(|e| panic!("{}: {e:?}", alg.name()));
        assert!(pk.verify(b"msg", b"", &sig).is_err());

        let d1 = sk.sign_deterministic(b"msg", b"").unwrap();
        let d2 = sk.sign_deterministic(b"msg", b"").unwrap();
        assert_eq!(d1, d2, "{alg}: deterministic");
        pk.verify(b"msg", b"", &d1).unwrap();

        // Through every encoding and back.
        let sk2 = CompositePrivateKey::from_pkcs8_pem(&sk.to_pkcs8_pem()).unwrap();
        assert_eq!(&sk2.to_bytes()[..], &sk.to_bytes()[..]);
        let pk2 = CompositePublicKey::from_spki_pem(&pk.to_spki_pem()).unwrap();
        pk2.verify(b"msg", b"", &d1).unwrap();

        let long_ctx = [0u8; 256];
        assert_eq!(
            sk.sign(&mut rng, b"m", &long_ctx).unwrap_err(),
            Error::ContextTooLong
        );
        assert_eq!(
            pk.verify(b"m", &long_ctx, &sig).unwrap_err(),
            Error::ContextTooLong
        );
    }
}

#[test]
fn names_and_oids() {
    for alg in CompositeAlgorithm::ALL {
        assert_eq!(CompositeAlgorithm::from_oid(alg.oid()), Some(alg));
        assert_eq!(CompositeAlgorithm::from_name(alg.name()), Some(alg));
        let id = alloc::format!("id-{}", alg.name()).to_ascii_lowercase();
        assert_eq!(CompositeAlgorithm::from_name(&id), Some(alg));
        assert!(alg.label().starts_with(b"COMPSIG-MLDSA"));
        assert_eq!(alg.to_string(), alg.name());
    }
    assert_eq!(CompositeAlgorithm::from_name("MLDSA65-ECDSA-P384"), None);
    assert_eq!(CompositeAlgorithm::from_name("id-"), None);
    assert_eq!(
        CompositeAlgorithm::MlDsa65EcdsaP384Sha512.oid(),
        &[1, 3, 6, 1, 5, 5, 7, 6, 46]
    );
}

/// RFC 10073 §4 defines a single encoding for each key; the encodings the
/// component parsers would otherwise take are refused.
#[test]
fn strict_key_encodings() {
    let (_, _, recs) = kat();
    let r = recs
        .iter()
        .find(|r| r.alg == CompositeAlgorithm::MlDsa65EcdsaP384Sha512)
        .unwrap();
    let split = r.alg.level().pk_len();

    // Compressed ECDSA point.
    let ec = BoxedEcdsaPublicKey::from_sec1(CurveId::P384, &r.pk[split..]).unwrap();
    let x = &ec.to_sec1()[1..49];
    let y_odd = ec.to_sec1()[96] & 1;
    let compressed = [&r.pk[..split], &[0x02 | y_odd], x].concat();
    assert!(CompositePublicKey::from_bytes(r.alg, &compressed).is_err());
    // Truncated / extended.
    assert!(CompositePublicKey::from_bytes(r.alg, &r.pk[..r.pk.len() - 1]).is_err());
    assert!(CompositePublicKey::from_bytes(r.alg, &[&r.pk[..], &[0]].concat()).is_err());
    assert!(CompositePublicKey::from_bytes(r.alg, &r.pk[..split]).is_err());

    // ECPrivateKey with the publicKey field (what SEC1 encoders write).
    let sk = CompositePrivateKey::from_bytes(r.alg, &r.sk).unwrap();
    let TradSk::Ecdsa(ec_sk) = &sk.trad else {
        unreachable!()
    };
    let with_pub = [&r.sk[..32], &ec_sk.to_sec1_der()[..]].concat();
    assert_eq!(
        CompositePrivateKey::from_bytes(r.alg, &with_pub).unwrap_err(),
        Error::Malformed
    );
    // The right ECPrivateKey under another curve's composite.
    assert!(
        CompositePrivateKey::from_bytes(CompositeAlgorithm::MlDsa87EcdsaP521Sha512, &r.sk).is_err()
    );
    // Trailing byte after the ECPrivateKey; missing seed.
    assert!(CompositePrivateKey::from_bytes(r.alg, &[&r.sk[..], &[0]].concat()).is_err());
    assert!(CompositePrivateKey::from_bytes(r.alg, &r.sk[..32]).is_err());

    // SPKI / PKCS#8 with NULL parameters in the AlgorithmIdentifier.
    use crate::der::{encode_bit_string, encode_null};
    let algid = encode_sequence(&[oid_tlv(r.alg.oid()), encode_null()].concat());
    let spki = encode_sequence(&[algid.clone(), encode_bit_string(&r.pk)].concat());
    assert!(CompositePublicKey::from_spki_der(&spki).is_err());
    let p8 = encode_sequence(&[encode_integer(&[0]), algid, encode_octet_string(&r.sk)].concat());
    assert!(CompositePrivateKey::from_pkcs8_der(&p8).is_err());
    // Plain ML-DSA OID is not a composite.
    let spki = encode_sequence(
        &[
            encode_sequence(&oid_tlv(&[2, 16, 840, 1, 101, 3, 4, 3, 18])),
            encode_bit_string(&r.pk),
        ]
        .concat(),
    );
    assert_eq!(
        CompositePublicKey::from_spki_der(&spki).unwrap_err(),
        Error::UnsupportedAlgorithm
    );
}

/// The vectors' self-signed certificates verify through the X.509 layer
/// and the default signature policy, and carry the vector's key.
#[cfg(feature = "x509")]
#[test]
fn kat_certificates_verify() {
    use crate::signature_registry::SignaturePolicy;
    use crate::x509::{AnyPublicKey, Certificate};
    let (_, _, recs) = kat();
    for r in &recs {
        let cert = Certificate::from_der(r.x5c.clone())
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        let key = cert
            .subject_public_key()
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        let AnyPublicKey::CompositeMlDsa(ref k) = key else {
            panic!("{}: not a composite key", r.alg);
        };
        assert_eq!(k.to_bytes(), r.pk);
        cert.verify_signature_with_policy(&key, &SignaturePolicy::modern())
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.alg.name()));
        // A different composite key does not verify it.
        let other = CompositePrivateKey::from_bytes(r.alg, &r.sk).unwrap();
        let mut rng = HmacDrbg::<Sha256>::new(b"x5c", r.alg.name().as_bytes(), &[]);
        let fresh = CompositePrivateKey::generate(r.alg, &mut rng).public_key();
        assert!(
            cert.verify_signature_with_policy(
                &AnyPublicKey::CompositeMlDsa(fresh),
                &SignaturePolicy::modern()
            )
            .is_err()
        );
        // Issuing with the vector's key verifies under the same key.
        let signer = crate::x509::CertSigner::CompositeMlDsa(&other);
        let name = crate::x509::DistinguishedName::common_name("kat");
        let validity = crate::x509::Validity::new(
            crate::x509::Time::from_unix(1_700_000_000),
            crate::x509::Time::from_unix(1_900_000_000),
        );
        let ours =
            Certificate::self_signed_general(&signer, &name, &validity, 7, true, &[]).unwrap();
        ours.verify_signature_with_policy(&key, &SignaturePolicy::modern())
            .unwrap();
    }
}

#[test]
fn eddsa_component_lengths() {
    let (_, _, recs) = kat();
    for r in recs.iter().filter(|r| r.alg.ecdsa_curve().is_none()) {
        let trad_len = r.sk.len() - 32;
        assert_eq!(trad_len, if r.alg.mldsa_level() == 87 { 57 } else { 32 });
        assert!(CompositePrivateKey::from_bytes(r.alg, &r.sk[..r.sk.len() - 1]).is_err());
        assert!(CompositePublicKey::from_bytes(r.alg, &r.pk[..r.pk.len() - 1]).is_err());
    }
}
