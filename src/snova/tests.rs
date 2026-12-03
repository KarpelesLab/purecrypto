//! SNOVA tests: the official Round 3 PQCgenKAT known-answer tests
//! (`PQCLAB-SNOVA/SNOVA_KAT`), reproduced byte for byte from their DRBG
//! seeds, plus round-trip and rejection checks.
//!
//! `testdata/snova/snova_count0.rsp` holds count 0 of every set verbatim;
//! `testdata/snova/<set>.digest` covers all 100 counts as SHA3-256 digests
//! of `pk`, `sk` and `sm` (the seeds and messages are regenerated from the
//! KAT harness's own DRBG, entropy `0..47`). Debug builds check the first
//! counts; the full sweep is an ignored test meant for release mode:
//!
//! ```text
//! cargo test --release --features snova --lib snova::tests -- --ignored
//! ```

use super::*;
use crate::hash::{Digest, Sha3_256};
use crate::rng::nist_kat::NistKatDrbg;

/// Decodes hex into the front of `buf`.
fn unhex<'a>(s: &str, buf: &'a mut [u8]) -> &'a [u8] {
    let s = s.trim().as_bytes();
    assert_eq!(s.len() % 2, 0);
    for (i, pair) in s.chunks(2).enumerate() {
        let d = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
        buf[i] = (d(pair[0]) << 4) | d(pair[1]);
    }
    &buf[..s.len() / 2]
}

/// Value of `key = value` in an `.rsp` entry.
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
/// `seed`.
fn run(set: ParamSet, seed: &[u8; 48], msg: &[u8]) -> (PublicKey, PrivateKey, Signature) {
    let mut drbg = NistKatDrbg::new(seed);
    let (sk, pk) = PrivateKey::generate(set, &mut drbg);
    let sig = sk.sign(&mut drbg, msg).expect("signing");
    (pk, sk, sig)
}

fn digest_file(set: ParamSet) -> &'static str {
    use ParamSet::*;
    macro_rules! f {
        ($n:literal) => {
            include_str!(concat!("../../testdata/snova/", $n, ".digest"))
        };
    }
    match set {
        IK => f!("snova_i_k"),
        IKAes => f!("snova_i_k_aes"),
        IB => f!("snova_i_b"),
        IBAes => f!("snova_i_b_aes"),
        IS => f!("snova_i_s"),
        ISAes => f!("snova_i_s_aes"),
        IIIK => f!("snova_iii_k"),
        IIIKAes => f!("snova_iii_k_aes"),
        IIIB => f!("snova_iii_b"),
        IIIBAes => f!("snova_iii_b_aes"),
        IIIS => f!("snova_iii_s"),
        IIISAes => f!("snova_iii_s_aes"),
        VK => f!("snova_v_k"),
        VKAes => f!("snova_v_k_aes"),
        VB => f!("snova_v_b"),
        VBAes => f!("snova_v_b_aes"),
        VS => f!("snova_v_s"),
        VSAes => f!("snova_v_s_aes"),
    }
}

/// Count 0 of every set, compared in full.
#[test]
fn kat_count0_all_sets() {
    let text = include_str!("../../testdata/snova/snova_count0.rsp");
    let mut n = 0;
    for block in text.split("# SNOVA_").skip(1) {
        let short = block.lines().next().unwrap().trim();
        let set = *ParamSet::ALL
            .iter()
            .find(|s| &s.name()[6..] == short)
            .expect("known set");
        let name = set.name();
        let entry = block.split("count = ").nth(1).unwrap();
        let mut b = [0u8; 8192];
        let seed: [u8; 48] = unhex(field(entry, "seed"), &mut b).try_into().unwrap();
        let mut mb = [0u8; 64];
        let msg = unhex(field(entry, "msg"), &mut mb);
        let (pk, sk, sig) = run(set, &seed, msg);
        assert_eq!(
            pk.to_bytes(),
            unhex(field(entry, "pk"), &mut b),
            "{name} pk"
        );
        assert_eq!(
            sk.to_bytes(),
            unhex(field(entry, "sk"), &mut b),
            "{name} sk"
        );
        let sm = unhex(field(entry, "sm"), &mut b);
        assert_eq!(&sm[..sig.as_bytes().len()], sig.as_bytes(), "{name} sig");
        assert_eq!(&sm[sig.as_bytes().len()..], msg, "{name} sm message part");
        assert!(pk.verify(sig.as_bytes(), msg), "{name} verify");
        assert_eq!(sk.public_key(), pk);
        n += 1;
    }
    assert_eq!(n, 18);
}

/// Counts `from..to` of a set's digest file.
fn check_digests(set: ParamSet, from: usize, to: usize) {
    let text = digest_file(set);
    let mut outer = NistKatDrbg::new(&core::array::from_fn(|i| i as u8));
    let mut lines = text.lines().filter(|l| !l.starts_with('#'));
    let mut msg = [0u8; 3300];
    for count in 0..to {
        let line = lines.next().expect("digest line");
        let mut seed = [0u8; 48];
        outer.fill_bytes(&mut seed);
        let msg = &mut msg[..33 * (count + 1)];
        outer.fill_bytes(msg);
        if count < from {
            continue;
        }
        let f: [&str; 5] = {
            let mut it = line.split_whitespace();
            core::array::from_fn(|_| it.next().expect("field"))
        };
        assert_eq!(f[0].parse::<usize>().unwrap(), count);
        let (pk, sk, sig) = run(set, &seed, msg);
        let name = set.name();
        let hex32 = |s: &str| crate::test_util::from_hex::<32>(s);
        assert_eq!(
            sha3(&[pk.to_bytes()]),
            hex32(f[1]),
            "{name} pk, count {count}"
        );
        assert_eq!(
            sha3(&[sk.to_bytes()]),
            hex32(f[2]),
            "{name} sk, count {count}"
        );
        assert_eq!(
            sha3(&[sig.as_bytes(), msg]),
            hex32(f[3]),
            "{name} sm, count {count}"
        );
        assert_eq!(
            f[4].parse::<usize>().unwrap(),
            sig.as_bytes().len() + msg.len(),
            "{name} smlen, count {count}"
        );
        assert!(
            pk.verify(sig.as_bytes(), msg),
            "{name} verify, count {count}"
        );
    }
}

/// Counts 1 and 2 of every set (count 0 is [`kat_count0_all_sets`]).
#[test]
fn kat_digests_first() {
    for set in ParamSet::ALL {
        check_digests(set, 1, 3);
    }
}

#[test]
#[ignore = "all 100 official KAT counts of all 18 sets; run in release mode"]
fn kat_digests_all() {
    for set in ParamSet::ALL {
        check_digests(set, 0, 100);
    }
}

#[test]
fn sizes() {
    let want: [(usize, usize); 9] = [
        (376, 528),
        (656, 388),
        (1016, 272),
        (912, 688),
        (1416, 532),
        (2032, 456),
        (1216, 896),
        (1891, 691),
        (2716, 591),
    ];
    for (i, set) in ParamSet::ALL.iter().enumerate() {
        assert_eq!(
            (set.public_key_size(), set.signature_size()),
            want[i / 2],
            "{}",
            set.name()
        );
        assert_eq!(set.private_key_size(), 96);
        assert_eq!(set.name().ends_with("_AES"), i % 2 == 1);
    }
}

#[test]
fn roundtrip_and_rejection() {
    for set in [ParamSet::IS, ParamSet::IIIBAes, ParamSet::VK] {
        let (sk, pk) = PrivateKey::from_seed(set, &[0x42; 48]);
        let msg = b"SNOVA round-trip";
        let mut drbg = NistKatDrbg::new(&[7; 48]);
        let sig = sk.sign(&mut drbg, msg).unwrap();
        let sig = sig.as_bytes();
        assert!(pk.verify(sig, msg));
        assert!(!pk.verify(sig, b"SNOVA round-trip!"));
        assert!(!pk.verify(&sig[..sig.len() - 1], msg));

        // Any flipped bit (signature body, salt) is rejected.
        for at in [0, sig.len() / 2, sig.len() - 16, sig.len() - 1] {
            let mut bad = [0u8; 1024];
            bad[..sig.len()].copy_from_slice(sig);
            bad[at] ^= 1;
            assert!(!pk.verify(&bad[..sig.len()], msg), "flip at {at}");
        }

        // A second signature uses a fresh salt.
        let sig2 = sk.sign(&mut drbg, msg).unwrap();
        assert_ne!(sig2.as_bytes(), sig);
        assert!(pk.verify(sig2.as_bytes(), msg));

        // Another key does not verify it.
        let (_, pk2) = PrivateKey::from_seed(set, &[0x43; 48]);
        assert!(!pk2.verify(sig, msg));

        // Encodings round-trip; wrong lengths and a corrupted public-key
        // hash are refused.
        assert_eq!(PublicKey::from_bytes(set, pk.to_bytes()).unwrap(), pk);
        let sk2 = PrivateKey::from_bytes(set, sk.to_bytes()).unwrap();
        assert_eq!(sk2.to_bytes(), sk.to_bytes());
        assert_eq!(sk2.public_key(), pk);
        let mut bad_sk = [0u8; 96];
        bad_sk.copy_from_slice(sk.to_bytes());
        bad_sk[95] ^= 1;
        assert_eq!(
            PrivateKey::from_bytes(set, &bad_sk).err(),
            Some(Error::InvalidKey)
        );
        assert_eq!(
            PublicKey::from_bytes(set, &[0; 3]),
            Err(Error::InvalidLength)
        );
        assert!(PrivateKey::from_bytes(set, &[0; 3]).is_err());
        let mut short = [0u8; 10];
        assert_eq!(
            sk.sign_into(&mut drbg, msg, &mut short),
            Err(Error::InvalidLength)
        );
    }
}

/// Differential test against the official C code (whose opt and ref builds
/// first agree with each other): `SNOVA_DIFF_FILE` names the output of the
/// driver, one line per case, `set seed msg|- salt SHAKE256(pk)
/// SHAKE256(sig) sign_ret verify_ret tampered_verify_ret`.
#[cfg(feature = "std")]
#[test]
#[ignore = "needs SNOVA_DIFF_FILE from the C reference driver"]
fn differential_vs_reference() {
    use crate::hash::{ExtendableOutput, Shake256, XofReader};
    struct Fixed([u8; 16]);
    impl crate::rng::RngCore for Fixed {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.copy_from_slice(&self.0[..dest.len()]);
        }
    }
    fn h32(b: &[u8]) -> [u8; 32] {
        let mut s = Shake256::new();
        s.update(b);
        let mut o = [0u8; 32];
        s.finalize_xof().read(&mut o);
        o
    }
    fn bytes(h: &str) -> std::vec::Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
    let path = std::env::var("SNOVA_DIFF_FILE").expect("SNOVA_DIFF_FILE");
    let text = std::fs::read_to_string(path).unwrap();
    let mut n = 0;
    for (idx, line) in text.lines().enumerate() {
        let f: std::vec::Vec<&str> = line.split_whitespace().collect();
        let set = *ParamSet::ALL.iter().find(|s| s.name() == f[0]).unwrap();
        let seed: [u8; 48] = bytes(f[1]).try_into().unwrap();
        let msg = if f[2] == "-" {
            std::vec::Vec::new()
        } else {
            bytes(f[2])
        };
        let salt: [u8; 16] = bytes(f[3]).try_into().unwrap();
        let (sk, pk) = PrivateKey::from_seed(set, &seed);
        assert_eq!(h32(pk.to_bytes()).to_vec(), bytes(f[4]), "pk, line {idx}");
        let sig = sk.sign(&mut Fixed(salt), &msg).unwrap();
        assert_eq!(h32(sig.as_bytes()).to_vec(), bytes(f[5]), "sig, line {idx}");
        assert_eq!(pk.verify(sig.as_bytes(), &msg), f[7] == "0");
        // The driver flips bit `c mod 8` of byte `c mod (body length)` for
        // its case number `c` (50 cases per set).
        let c = idx % 50;
        let mut bad = sig.as_bytes().to_vec();
        let body = bad.len() - 16;
        bad[c % body] ^= 1 << (c % 8);
        assert_eq!(pk.verify(&bad, &msg), f[8] == "0");
        n += 1;
    }
    std::println!("{n} differential cases");
}
