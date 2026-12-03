//! QR-UOV tests: the official round-3 PQCgenKAT known-answer tests of all
//! thirty variants, reproduced byte for byte from their DRBG seeds, plus
//! round-trip and rejection checks.
//!
//! `testdata/qruov/<set>-<prg>.digest` covers all 100 counts of each official
//! `.rsp` file (`KAT/kat_{aes,shake}.zip` of the round-3 package) as SHA3-256
//! digests of `pk`, `sk` and `sm` (the seeds and messages are regenerated
//! from the KAT harness's own DRBG, entropy `0..47`);
//! `testdata/qruov/1q127L10-aes_head.rsp` and `1q31L10-shake_head.rsp` hold
//! the first entry of two files verbatim. Debug builds check count 0 of every
//! variant; the full sweep is an ignored test meant for release mode:
//!
//! ```text
//! cargo test --release --features qruov --lib qruov::tests -- --ignored
//! ```

use alloc::format;
use alloc::vec;

use super::*;
use crate::hash::{Digest, Sha3_256};
use crate::rng::nist_kat::NistKatDrbg;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim().as_bytes();
    assert_eq!(s.len() % 2, 0);
    s.chunks(2)
        .map(|pair| {
            let d = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
            (d(pair[0]) << 4) | d(pair[1])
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
/// `seed`.
fn run(set: ParamSet, seed: &[u8; 48], msg: &[u8]) -> (PublicKey, PrivateKey, Vec<u8>) {
    let mut drbg = NistKatDrbg::new(seed);
    let (sk, pk) = PrivateKey::generate(set, &mut drbg);
    // `crypto_sign` uses `seed_y`, `seed_r`, `seed_sol` verbatim (the
    // public API hedges them).
    let mut seeds = scheme::SignSeeds {
        y: [0; SEED_SK_LEN],
        r: [0; SEED_SK_LEN],
        sol: [0; SEED_SK_LEN],
    };
    drbg.fill_bytes(&mut seeds.y);
    drbg.fill_bytes(&mut seeds.r);
    drbg.fill_bytes(&mut seeds.sol);
    let mut sig = vec![0u8; set.signature_size()];
    assert!(sk.sign_with_seeds(&seeds, msg, &mut sig), "signing");
    (pk, sk, sig)
}

fn check_head(set: ParamSet, text: &str) {
    assert_eq!(text.lines().next().unwrap(), format!("# {}", set.name()));
    let entry = text.split("count = ").nth(1).unwrap();
    let seed: [u8; 48] = unhex(field(entry, "seed")).try_into().unwrap();
    let msg = unhex(field(entry, "msg"));
    let (pk, sk, sig) = run(set, &seed, &msg);
    assert_eq!(pk.to_bytes(), &unhex(field(entry, "pk"))[..], "pk");
    assert_eq!(sk.to_bytes(), &unhex(field(entry, "sk"))[..], "sk");
    let sm = unhex(field(entry, "sm"));
    assert_eq!(&sm[..sig.len()], &sig[..], "sig");
    assert_eq!(&sm[sig.len()..], &msg[..], "sm message part");
    assert!(pk.verify(&sig, &msg));
    assert_eq!(PublicKey::from_bytes(set, pk.to_bytes()).unwrap(), pk);
}

#[test]
fn kat_head_1q127l10_aes() {
    check_head(
        ParamSet::Cat1Q127L10Aes,
        include_str!("../../testdata/qruov/1q127L10-aes_head.rsp"),
    );
}

#[test]
fn kat_head_1q31l10_shake() {
    check_head(
        ParamSet::Cat1Q31L10Shake,
        include_str!("../../testdata/qruov/1q31L10-shake_head.rsp"),
    );
}

/// Counts `0..counts` of a digest file.
fn check_digests(set: ParamSet, text: &str, counts: usize) {
    let mut lines = text.lines();
    assert_eq!(lines.next().unwrap(), format!("# {}", set.name()));
    let mut lines = lines.filter(|l| !l.starts_with('#'));
    let mut outer = NistKatDrbg::new(&core::array::from_fn(|i| i as u8));
    let mut msg = [0u8; 3300];
    for count in 0..counts {
        let line = lines.next().expect("digest line");
        let f: [&str; 5] = {
            let mut it = line.split_whitespace();
            core::array::from_fn(|_| it.next().expect("field"))
        };
        assert_eq!(f[0].parse::<usize>().unwrap(), count);
        let mut seed = [0u8; 48];
        outer.fill_bytes(&mut seed);
        let msg = &mut msg[..33 * (count + 1)];
        outer.fill_bytes(msg);

        let (pk, sk, sig) = run(set, &seed, msg);
        let hex = |s: &str| crate::test_util::from_hex::<32>(s);
        assert_eq!(
            sha3(&[pk.to_bytes()]),
            hex(f[1]),
            "{} pk, count {count}",
            set.name()
        );
        assert_eq!(
            sha3(&[sk.to_bytes()]),
            hex(f[2]),
            "{} sk, count {count}",
            set.name()
        );
        assert_eq!(
            sha3(&[&sig, msg]),
            hex(f[3]),
            "{} sm, count {count}",
            set.name()
        );
        assert_eq!(f[4].parse::<usize>().unwrap(), sig.len() + msg.len());
        assert!(pk.verify(&sig, msg), "{} verify, count {count}", set.name());
    }
}

macro_rules! kat_digests {
    ($($test:ident, $all:ident, $set:ident, $file:literal;)*) => {
        $(
            #[test]
            fn $test() {
                check_digests(
                    ParamSet::$set,
                    include_str!(concat!("../../testdata/qruov/", $file, ".digest")),
                    1,
                );
            }

            #[test]
            #[ignore = "all 100 official KAT counts; run in release mode"]
            fn $all() {
                check_digests(
                    ParamSet::$set,
                    include_str!(concat!("../../testdata/qruov/", $file, ".digest")),
                    100,
                );
            }
        )*
    };
}

kat_digests! {
    kat_1q127l3_aes, kat_all_1q127l3_aes, Cat1Q127L3Aes, "1q127L3-aes";
    kat_1q127l3_shake, kat_all_1q127l3_shake, Cat1Q127L3Shake, "1q127L3-shake";
    kat_1q127l10_aes, kat_all_1q127l10_aes, Cat1Q127L10Aes, "1q127L10-aes";
    kat_1q127l10_shake, kat_all_1q127l10_shake, Cat1Q127L10Shake, "1q127L10-shake";
    kat_1q31l3_aes, kat_all_1q31l3_aes, Cat1Q31L3Aes, "1q31L3-aes";
    kat_1q31l3_shake, kat_all_1q31l3_shake, Cat1Q31L3Shake, "1q31L3-shake";
    kat_1q31l10_aes, kat_all_1q31l10_aes, Cat1Q31L10Aes, "1q31L10-aes";
    kat_1q31l10_shake, kat_all_1q31l10_shake, Cat1Q31L10Shake, "1q31L10-shake";
    kat_1q7l10_aes, kat_all_1q7l10_aes, Cat1Q7L10Aes, "1q7L10-aes";
    kat_1q7l10_shake, kat_all_1q7l10_shake, Cat1Q7L10Shake, "1q7L10-shake";
    kat_3q127l3_aes, kat_all_3q127l3_aes, Cat3Q127L3Aes, "3q127L3-aes";
    kat_3q127l3_shake, kat_all_3q127l3_shake, Cat3Q127L3Shake, "3q127L3-shake";
    kat_3q127l10_aes, kat_all_3q127l10_aes, Cat3Q127L10Aes, "3q127L10-aes";
    kat_3q127l10_shake, kat_all_3q127l10_shake, Cat3Q127L10Shake, "3q127L10-shake";
    kat_3q31l3_aes, kat_all_3q31l3_aes, Cat3Q31L3Aes, "3q31L3-aes";
    kat_3q31l3_shake, kat_all_3q31l3_shake, Cat3Q31L3Shake, "3q31L3-shake";
    kat_3q31l10_aes, kat_all_3q31l10_aes, Cat3Q31L10Aes, "3q31L10-aes";
    kat_3q31l10_shake, kat_all_3q31l10_shake, Cat3Q31L10Shake, "3q31L10-shake";
    kat_3q7l10_aes, kat_all_3q7l10_aes, Cat3Q7L10Aes, "3q7L10-aes";
    kat_3q7l10_shake, kat_all_3q7l10_shake, Cat3Q7L10Shake, "3q7L10-shake";
    kat_5q127l3_aes, kat_all_5q127l3_aes, Cat5Q127L3Aes, "5q127L3-aes";
    kat_5q127l3_shake, kat_all_5q127l3_shake, Cat5Q127L3Shake, "5q127L3-shake";
    kat_5q127l10_aes, kat_all_5q127l10_aes, Cat5Q127L10Aes, "5q127L10-aes";
    kat_5q127l10_shake, kat_all_5q127l10_shake, Cat5Q127L10Shake, "5q127L10-shake";
    kat_5q31l3_aes, kat_all_5q31l3_aes, Cat5Q31L3Aes, "5q31L3-aes";
    kat_5q31l3_shake, kat_all_5q31l3_shake, Cat5Q31L3Shake, "5q31L3-shake";
    kat_5q31l10_aes, kat_all_5q31l10_aes, Cat5Q31L10Aes, "5q31L10-aes";
    kat_5q31l10_shake, kat_all_5q31l10_shake, Cat5Q31L10Shake, "5q31L10-shake";
    kat_5q7l10_aes, kat_all_5q7l10_aes, Cat5Q7L10Aes, "5q7L10-aes";
    kat_5q7l10_shake, kat_all_5q7l10_shake, Cat5Q7L10Shake, "5q7L10-shake";
}

#[test]
fn sizes_match_the_specification() {
    // Tables 4 and 17 of the specification.
    let want = [
        (24_256, 200),
        (11_041, 541),
        (23_641, 157),
        (12_266, 435),
        (20_641, 331),
        (71_884, 292),
        (35_454, 821),
        (70_976, 233),
        (34_391, 643),
        (55_141, 489),
        (173_660, 392),
        (63_541, 1_039),
        (158_405, 306),
        (58_516, 807),
        (135_391, 662),
    ];
    for set in ParamSet::ALL {
        let (pk, sig) = want[set as usize / 2];
        assert_eq!(set.public_key_size(), pk, "{}", set.name());
        assert_eq!(set.signature_size(), sig, "{}", set.name());
        assert_eq!(set.private_key_size(), 32);
    }
}

#[test]
fn roundtrip_and_rejection() {
    for set in [ParamSet::Cat1Q127L3Shake, ParamSet::Cat1Q31L10Aes] {
        let (sk, pk) = PrivateKey::from_seed(set, &[0x42; 32]);
        let mut drbg = NistKatDrbg::new(&[7; 48]);
        let msg = b"QR-UOV round-trip";
        let sig = sk.sign(&mut drbg, msg).unwrap();
        assert!(pk.verify(&sig, msg));
        assert!(!pk.verify(&sig, b"QR-UOV round-trip!"));
        assert!(!pk.verify(&sig[..sig.len() - 1], msg));

        // Flipped bits in the salt and in the packed s are rejected.
        for at in [0, 5, sig.len() / 2, sig.len() - 2] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(!pk.verify(&bad, msg), "flip at {at}");
        }
        // Negating s (the other square root) is refused as non-canonical.
        let p = set.params();
        let salt = p.salt_len();
        let mut s = vec![0u8; p.n()];
        assert!(sample::load_checked(p, &sig[salt..], &mut s));
        for c in s.iter_mut() {
            *c = ((p.q - *c as u32) % p.q) as u8;
        }
        let mut neg = sig.clone();
        sample::store(p, &s, &mut neg[salt..]);
        assert!(!pk.verify(&neg, msg));

        // Fresh randomness gives a different, valid signature.
        let sig2 = sk.sign(&mut drbg, msg).unwrap();
        assert_ne!(sig, sig2);
        assert!(pk.verify(&sig2, msg));

        // Another key does not verify it.
        let (_, pk2) = PrivateKey::from_seed(set, &[0x43; 32]);
        assert!(!pk2.verify(&sig, msg));

        // Encodings round-trip; bad lengths and non-canonical keys refused.
        assert_eq!(PublicKey::from_bytes(set, pk.to_bytes()).unwrap(), pk);
        let sk2 = PrivateKey::from_bytes(set, sk.to_bytes()).unwrap();
        assert_eq!(sk2.public_key(), pk);
        assert_eq!(
            PublicKey::from_bytes(set, &pk.to_bytes()[1..]),
            Err(Error::InvalidLength)
        );
        assert!(PrivateKey::from_bytes(set, &[0; 31]).is_err());
        let mut bad_pk = pk.to_bytes().to_vec();
        bad_pk[16] |= p.q as u8; // first coefficient = q
        assert_eq!(PublicKey::from_bytes(set, &bad_pk), Err(Error::InvalidKey));
        let mut out = vec![0u8; sig.len() + 1];
        assert_eq!(
            sk.sign_into(&mut drbg, msg, &mut out),
            Err(Error::InvalidLength)
        );
    }
}

/// Differential test against the submission's reference code: set
/// `QRUOV_ORACLE` to a file of lines `name seed-hex msg-hex pk-hex sm-hex`
/// (`-` for an empty message) produced by the C implementation's KAT
/// harness with arbitrary seeds.
#[cfg(feature = "std")]
#[test]
#[ignore = "needs QRUOV_ORACLE (outputs of the reference C code)"]
fn oracle_differential() {
    let Ok(path) = std::env::var("QRUOV_ORACLE") else {
        return;
    };
    let text = std::fs::read_to_string(path).unwrap();
    let mut n = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let set = ParamSet::ALL
            .into_iter()
            .find(|s| s.name() == f[0])
            .expect("set name");
        let seed: [u8; 48] = unhex(f[1]).try_into().unwrap();
        let msg = if f[2] == "-" { Vec::new() } else { unhex(f[2]) };
        let (pk, _, sig) = run(set, &seed, &msg);
        assert_eq!(pk.to_bytes(), &unhex(f[3])[..], "{} pk", f[0]);
        let sm = unhex(f[4]);
        assert_eq!(&sm[..sig.len()], &sig[..], "{} sig", f[0]);
        n += 1;
    }
    std::println!("{n} oracle vectors matched");
}

/// An RNG that always returns the same bytes (a forked / snapshot-restored
/// generator).
struct StuckRng;

impl RngCore for StuckRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0x5a);
    }
}

impl CryptoRng for StuckRng {}

#[test]
fn signing_is_hedged_against_rng_repeats() {
    let set = ParamSet::ALL[0];
    let (sk, pk) = PrivateKey::from_seed(set, &[3u8; SEED_SK_LEN]);
    let s1 = sk.sign(&mut StuckRng, b"message one").unwrap();
    let s2 = sk.sign(&mut StuckRng, b"message two").unwrap();
    assert!(pk.verify(&s1, b"message one"));
    assert!(pk.verify(&s2, b"message two"));
    // The salt and the vinegar-dependent solution differ although the RNG
    // output was identical.
    assert_ne!(s1, s2);
    // Same message, same RNG output: deterministic.
    assert_eq!(s1, sk.sign(&mut StuckRng, b"message one").unwrap());
    // The unhedged core with the raw RNG bytes gives a different signature.
    let seeds = scheme::SignSeeds {
        y: [0x5a; SEED_SK_LEN],
        r: [0x5a; SEED_SK_LEN],
        sol: [0x5a; SEED_SK_LEN],
    };
    let mut raw = vec![0u8; set.signature_size()];
    assert!(sk.sign_with_seeds(&seeds, b"message one", &mut raw));
    assert_ne!(raw, s1);
}
