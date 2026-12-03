//! MAYO tests: the official PQCgenKAT known-answer tests of the Round 3
//! submission, reproduced byte for byte from their DRBG seeds, plus
//! round-trip and rejection checks.
//!
//! `testdata/mayo/mayoN_head.rsp` holds the first two `.rsp` entries of each
//! set verbatim; `testdata/mayo/mayoN.digest` covers all 100 counts as
//! SHA3-256 digests of `pk`, `sk` and `sm` (the seeds and messages are
//! regenerated from the KAT harness's own DRBG, entropy `0..47`). Debug
//! builds check the first counts; the full sweep is an ignored test meant
//! for release mode:
//!
//! ```text
//! cargo test --release --features mayo --lib mayo::tests -- --ignored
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

fn hex32(s: &str) -> [u8; 32] {
    crate::test_util::from_hex(s)
}

macro_rules! mayo_kat_tests {
    ($m:ident, $sk:ident, $pk:ident, $head:literal, $digest:literal, $debug_counts:expr) => {
        mod $m {
            use super::*;

            /// `crypto_sign_keypair` + `crypto_sign` driven by the KAT DRBG
            /// seeded with `seed`; returns `(pk, sk, sig)`.
            fn run(seed: &[u8; 48], msg: &[u8]) -> ($pk, $sk, [u8; $sk::SIGNATURE_SIZE]) {
                let mut drbg = NistKatDrbg::new(seed);
                let (sk, pk) = $sk::generate(&mut drbg);
                let sig = sk.sign(&mut drbg, msg).expect("signing");
                (pk, sk, sig)
            }

            /// The first two official entries, compared in full.
            #[test]
            fn kat_head() {
                let text = include_str!(concat!("../../testdata/mayo/", $head));
                let mut n = 0;
                for entry in text.split("count = ").skip(1) {
                    let mut b = [0u8; 8192];
                    let seed: [u8; 48] = unhex(field(entry, "seed"), &mut b).try_into().unwrap();
                    let mut mb = [0u8; 8192];
                    let msg = unhex(field(entry, "msg"), &mut mb);
                    let (pk, sk, sig) = run(&seed, msg);
                    assert_eq!(pk.to_bytes(), unhex(field(entry, "pk"), &mut b), "pk");
                    assert_eq!(sk.to_bytes(), unhex(field(entry, "sk"), &mut b), "sk");
                    let sm = unhex(field(entry, "sm"), &mut b);
                    assert_eq!(&sm[..$sk::SIGNATURE_SIZE], &sig[..], "sig");
                    assert_eq!(&sm[$sk::SIGNATURE_SIZE..], msg, "sm message part");
                    assert!(pk.verify(&sig, msg));
                    // Derived public key matches.
                    assert_eq!(sk.public_key(), pk);
                    n += 1;
                }
                assert_eq!(n, 2);
            }

            /// Counts `0..counts` of the digest file.
            fn check_digests(counts: usize) {
                let text = include_str!(concat!("../../testdata/mayo/", $digest));
                let mut outer = NistKatDrbg::new(&core::array::from_fn(|i| i as u8));
                let mut lines = text.lines().filter(|l| !l.starts_with('#'));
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
                    assert_eq!(seed, crate::test_util::from_hex::<48>(f[1]), "seed {count}");
                    let msg = &mut msg[..33 * (count + 1)];
                    outer.fill_bytes(msg);

                    let (pk, sk, sig) = run(&seed, msg);
                    assert_eq!(sha3(&[pk.to_bytes()]), hex32(f[2]), "pk, count {count}");
                    assert_eq!(sha3(&[sk.to_bytes()]), hex32(f[3]), "sk, count {count}");
                    assert_eq!(sha3(&[&sig, msg]), hex32(f[4]), "sm, count {count}");
                    assert_eq!(
                        f[5].parse::<usize>().unwrap(),
                        sig.len() + msg.len(),
                        "smlen, count {count}"
                    );
                    assert!(pk.verify(&sig, msg), "verify, count {count}");
                }
            }

            #[test]
            fn kat_digests_first() {
                check_digests($debug_counts);
            }

            #[test]
            #[ignore = "all 100 official KAT counts; run in release mode"]
            fn kat_digests_all() {
                check_digests(100);
            }

            #[test]
            fn roundtrip_and_rejection() {
                let (sk, pk) = $sk::from_seed(&[0x42; $sk::SIZE]);
                let msg = b"MAYO round-trip";
                let sig = sk.sign_deterministic(msg).unwrap();
                assert_eq!(sig, sk.sign_deterministic(msg).unwrap());
                assert!(pk.verify(&sig, msg));
                assert!(!pk.verify(&sig, b"MAYO round-trip!"));
                assert!(!pk.verify(&sig[..sig.len() - 1], msg));

                // Any flipped bit (signature body, salt) is rejected.
                for at in [0, sig.len() / 2, sig.len() - $sk::SIZE, sig.len() - 1] {
                    let mut bad = sig;
                    bad[at] ^= 1;
                    assert!(!pk.verify(&bad, msg), "flip at {at}");
                }

                // Hedged signatures differ but verify.
                let mut drbg = NistKatDrbg::new(&[7; 48]);
                let s1 = sk.sign(&mut drbg, msg).unwrap();
                let s2 = sk.sign(&mut drbg, msg).unwrap();
                assert_ne!(s1, s2);
                assert!(pk.verify(&s1, msg) && pk.verify(&s2, msg));

                // Another key does not verify it.
                let (_, pk2) = $sk::from_seed(&[0x43; $sk::SIZE]);
                assert!(!pk2.verify(&sig, msg));

                // Encodings round-trip; wrong lengths are refused.
                assert_eq!($pk::from_bytes(pk.to_bytes()).unwrap(), pk);
                assert_eq!(
                    $sk::from_bytes(sk.to_bytes()).unwrap().to_bytes(),
                    sk.to_bytes()
                );
                assert_eq!($pk::from_bytes(&[0; 3]), Err(Error::InvalidLength));
                assert!($sk::from_bytes(&[0; 3]).is_err());
            }
        }
    };
}

mayo_kat_tests!(
    mayo1,
    Mayo1PrivateKey,
    Mayo1PublicKey,
    "mayo1_head.rsp",
    "mayo1.digest",
    3
);
mayo_kat_tests!(
    mayo2,
    Mayo2PrivateKey,
    Mayo2PublicKey,
    "mayo2_head.rsp",
    "mayo2.digest",
    3
);
mayo_kat_tests!(
    mayo3,
    Mayo3PrivateKey,
    Mayo3PublicKey,
    "mayo3_head.rsp",
    "mayo3.digest",
    3
);
mayo_kat_tests!(
    mayo5,
    Mayo5PrivateKey,
    Mayo5PublicKey,
    "mayo5_head.rsp",
    "mayo5.digest",
    3
);
