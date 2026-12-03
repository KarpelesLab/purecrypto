//! UOV tests: the official PQCgenKAT known-answer tests of the round-3
//! submission, reproduced byte for byte from their DRBG seeds, plus
//! round-trip and rejection checks.
//!
//! `testdata/uov/<set>.digest` covers all 100 counts of each of the twelve
//! official `.rsp` files as SHA3-256 digests of `pk`, `sk` and `sm` (the
//! seeds and messages are regenerated from the KAT harness's own DRBG,
//! entropy `0..47`); `Ip-pkc-skc_count0.rsp` is the first entry of one file
//! verbatim. Debug builds check the first count of every set; the full sweep
//! is an ignored test meant for release mode:
//!
//! ```text
//! cargo test --release --features uov --lib uov::tests -- --ignored
//! ```

use super::*;
use crate::hash::{Digest, Sha3_256};
use crate::rng::nist_kat::NistKatDrbg;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim().as_bytes();
    assert_eq!(s.len() % 2, 0);
    s.chunks(2)
        .map(|p| {
            let d = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
            (d(p[0]) << 4) | d(p[1])
        })
        .collect()
}

fn field<'a>(entry: &'a str, key: &str) -> &'a str {
    entry
        .lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(" = ")))
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// `crypto_sign_keypair` + `crypto_sign` driven by the KAT DRBG seeded with
/// `seed`; returns `(pk, sk, sig)`.
fn run(set: ParamSet, seed: &[u8; 48], msg: &[u8]) -> (PublicKey, PrivateKey, Vec<u8>) {
    let mut drbg = NistKatDrbg::new(seed);
    let (sk, pk) = PrivateKey::generate(set, &mut drbg);
    let sig = sk.sign(&mut drbg, msg).expect("signing");
    (pk, sk, sig)
}

fn digest_file(set: ParamSet) -> &'static str {
    match set {
        ParamSet::IsClassic => include_str!("../../testdata/uov/Is.digest"),
        ParamSet::IsPkc => include_str!("../../testdata/uov/Is-pkc.digest"),
        ParamSet::IsPkcSkc => include_str!("../../testdata/uov/Is-pkc-skc.digest"),
        ParamSet::IpClassic => include_str!("../../testdata/uov/Ip.digest"),
        ParamSet::IpPkc => include_str!("../../testdata/uov/Ip-pkc.digest"),
        ParamSet::IpPkcSkc => include_str!("../../testdata/uov/Ip-pkc-skc.digest"),
        ParamSet::IIIClassic => include_str!("../../testdata/uov/III.digest"),
        ParamSet::IIIPkc => include_str!("../../testdata/uov/III-pkc.digest"),
        ParamSet::IIIPkcSkc => include_str!("../../testdata/uov/III-pkc-skc.digest"),
        ParamSet::VClassic => include_str!("../../testdata/uov/V.digest"),
        ParamSet::VPkc => include_str!("../../testdata/uov/V-pkc.digest"),
        ParamSet::VPkcSkc => include_str!("../../testdata/uov/V-pkc-skc.digest"),
    }
}

/// Counts `0..counts` of the set's digest file.
fn check_digests(set: ParamSet, counts: usize) {
    let mut outer = NistKatDrbg::new(&core::array::from_fn(|i| i as u8));
    let mut lines = digest_file(set).lines().filter(|l| !l.starts_with('#'));
    let mut msg = [0u8; 3300];
    for count in 0..counts {
        let line = lines.next().expect("digest line");
        let f: [&str; 6] = {
            let mut it = line.split_whitespace();
            core::array::from_fn(|_| it.next().expect("field"))
        };
        assert_eq!(f[0].parse::<usize>().unwrap(), count);
        let mut seed = [0u8; 48];
        outer.fill_bytes(&mut seed);
        assert_eq!(seed[..], unhex(f[1])[..], "seed {count}");
        let msg = &mut msg[..33 * (count + 1)];
        outer.fill_bytes(msg);

        let (pk, sk, sig) = run(set, &seed, msg);
        let name = set.name();
        assert_eq!(
            sha3(&[pk.to_bytes()])[..],
            unhex(f[2])[..],
            "{name} pk {count}"
        );
        assert_eq!(
            sha3(&[sk.to_bytes()])[..],
            unhex(f[3])[..],
            "{name} sk {count}"
        );
        assert_eq!(sha3(&[msg, &sig])[..], unhex(f[4])[..], "{name} sm {count}");
        assert_eq!(f[5].parse::<usize>().unwrap(), sig.len() + msg.len());
        assert!(pk.verify(&sig, msg), "{name} verify {count}");
    }
}

/// The first official entry of uov-Ip-pkc+skc, compared in full.
#[test]
fn kat_ip_pkc_skc_count0() {
    let text = include_str!("../../testdata/uov/Ip-pkc-skc_count0.rsp");
    let entry = text.split("count = ").nth(1).expect("entry");
    let seed: [u8; 48] = unhex(field(entry, "seed")).try_into().unwrap();
    let msg = unhex(field(entry, "msg"));
    let (pk, sk, sig) = run(ParamSet::IpPkcSkc, &seed, &msg);
    assert_eq!(pk.to_bytes(), &unhex(field(entry, "pk"))[..], "pk");
    assert_eq!(sk.to_bytes(), &unhex(field(entry, "sk"))[..], "sk");
    let sm = unhex(field(entry, "sm"));
    assert_eq!(&sm[..msg.len()], &msg[..], "sm message part");
    assert_eq!(&sm[msg.len()..], &sig[..], "sig");
    assert!(pk.verify(&sig, &msg));
    assert_eq!(sk.public_key(), pk);
}

#[test]
fn kat_digests_first() {
    for set in ParamSet::ALL {
        check_digests(set, 1);
    }
}

#[test]
#[ignore = "all 100 official KAT counts of all 12 sets; run in release mode"]
fn kat_digests_all() {
    for set in ParamSet::ALL {
        check_digests(set, 100);
    }
}

#[test]
fn roundtrip_and_rejection() {
    for set in [ParamSet::IsPkcSkc, ParamSet::IpClassic, ParamSet::IpPkc] {
        let (sk, pk) = PrivateKey::from_seed(set, &[0x42; 32]);
        assert_eq!(pk.to_bytes().len(), set.public_key_size());
        assert_eq!(sk.to_bytes().len(), set.private_key_size());
        let msg = b"UOV round-trip";
        let sig = sk.sign_with_salt(msg, &[9; 16]).unwrap();
        assert_eq!(sig.len(), set.signature_size());
        assert_eq!(sig, sk.sign_with_salt(msg, &[9; 16]).unwrap());
        assert!(pk.verify(&sig, msg));
        assert!(!pk.verify(&sig, b"UOV round-trip!"));
        assert!(!pk.verify(&sig[..sig.len() - 1], msg));
        for at in [0, sig.len() / 2, sig.len() - 16, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(!pk.verify(&bad, msg), "{} flip at {at}", set.name());
        }

        // Encodings round-trip; the variants of one parameter set share
        // seeds, signatures and (pkc / pkc+skc) public keys.
        let sk2 = PrivateKey::from_bytes(set, sk.to_bytes()).unwrap();
        assert_eq!(sk2.sign_with_salt(msg, &[9; 16]).unwrap(), sig);
        let pk2 = PublicKey::from_bytes(set, pk.to_bytes()).unwrap();
        assert!(pk2.verify(&sig, msg));
        assert_eq!(
            PrivateKey::from_bytes(set, &sk.to_bytes()[1..]).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            PublicKey::from_bytes(set, &pk.to_bytes()[1..]).unwrap_err(),
            Error::InvalidLength
        );
    }
    let (ska, pka) = PrivateKey::from_seed(ParamSet::IpPkc, &[5; 32]);
    let (skb, pkb) = PrivateKey::from_seed(ParamSet::IpPkcSkc, &[5; 32]);
    let (skc, pkc) = PrivateKey::from_seed(ParamSet::IpClassic, &[5; 32]);
    assert_eq!(pka.to_bytes(), pkb.to_bytes());
    assert_eq!(ska.to_bytes(), skc.to_bytes());
    assert_eq!(skb.to_bytes(), &[5; 32]);
    let sig = skb.sign_with_salt(b"m", &[1; 16]).unwrap();
    assert_eq!(sig, ska.sign_with_salt(b"m", &[1; 16]).unwrap());
    assert!(pkc.verify(&sig, b"m"));
    assert_eq!(
        &pkc.to_bytes()[pkc.to_bytes().len() - (pka.to_bytes().len() - 16)..],
        &pka.to_bytes()[16..]
    );
}

/// An expanded private key whose `O`, `P⁽¹⁾` or `S` part does not match
/// its `seed_sk` is rejected.
#[test]
fn rejects_inconsistent_expanded_keys() {
    for set in [ParamSet::IsClassic, ParamSet::IsPkc] {
        let (sk, _) = PrivateKey::from_seed(set, &[0x42; 32]);
        let esk = sk.to_bytes();
        for at in [0, 31, 32, esk.len() / 2, esk.len() - 1] {
            let mut bad = esk.to_vec();
            bad[at] ^= 1;
            assert_eq!(
                PrivateKey::from_bytes(set, &bad).unwrap_err(),
                Error::InvalidKey,
                "{} flip at {at}",
                set.name()
            );
        }
    }
    // A compressed key is any seed.
    assert!(PrivateKey::from_bytes(ParamSet::IsPkcSkc, &[0xff; 32]).is_ok());
}

#[test]
fn names_and_sizes() {
    assert_eq!(ParamSet::IsPkcSkc.name(), "uov-Is-pkc+skc");
    assert_eq!(ParamSet::VClassic.public_key_size(), 3_232_320);
    assert_eq!(ParamSet::VPkc.private_key_size(), 2_801_024);
    assert_eq!(ParamSet::IIIPkcSkc.public_key_size(), 189_232);
    assert_eq!(ParamSet::IsClassic.signature_size(), 96);
    assert_eq!(ParamSet::IIIPkc.security_level(), 3);
    assert_eq!(ParamSet::IpPkcSkc.variant(), Variant::PkcSkc);
    assert_eq!(ParamSet::ALL.len(), 12);
}
