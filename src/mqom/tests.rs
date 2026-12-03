//! MQOM tests: the official NIST round-3 KATs, and round-trip / tamper /
//! parsing tests.

use alloc::string::String;
use alloc::vec::Vec;

use super::{ParamSet, PrivateKey, PublicKey};
use crate::hash::{Digest, Sha3_256};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::new();
    for x in b {
        write!(s, "{x:02x}").expect("write");
    }
    s
}

/// The KAT directory stem of a set, e.g. `cat1_gf16_fast_ct`.
fn kat_name(set: ParamSet) -> String {
    set.name()
        .trim_start_matches("MQOM3-")
        .replace('L', "cat")
        .replace('-', "_")
}

const DIGESTS: &str = include_str!("../../testdata/mqom/mqom_kat_digests.txt");

/// The `(seed, msg)` of every count of a `PQCgenKAT_sign` run: the master
/// DRBG on entropy `0..47` emits `seed` (48 bytes) then `msg`
/// (`33 · (count + 1)` bytes) per count.
fn kat_inputs(count: usize) -> Vec<([u8; 48], Vec<u8>)> {
    use crate::rng::RngCore;
    use crate::rng::nist_kat::NistKatDrbg;
    let entropy: [u8; 48] = core::array::from_fn(|i| i as u8);
    let mut master = NistKatDrbg::new(&entropy);
    (0..count)
        .map(|i| {
            let mut seed = [0u8; 48];
            master.fill_bytes(&mut seed);
            let mut msg = alloc::vec![0u8; 33 * (i + 1)];
            master.fill_bytes(&mut msg);
            (seed, msg)
        })
        .collect()
}

/// `crypto_sign_keypair` + `crypto_sign` of the reference harness for one
/// count, plus verification: returns `(pk, sk, sm)`.
fn run_kat(set: ParamSet, seed: &[u8; 48], msg: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use crate::rng::nist_kat::NistKatDrbg;
    let mut drbg = NistKatDrbg::new(seed);
    let (sk, pk) = PrivateKey::generate(set, &mut drbg);
    // `crypto_sign` uses its master seed and salt verbatim (the public API
    // hedges them).
    let lda = set.params().lda;
    let mut mseed = alloc::vec![0u8; lda];
    let mut salt = alloc::vec![0u8; lda];
    crate::rng::RngCore::fill_bytes(&mut drbg, &mut mseed);
    crate::rng::RngCore::fill_bytes(&mut drbg, &mut salt);
    let sig = sk.sign_with(msg, &mseed, &salt).expect("sign");
    assert!(
        pk.verify(msg, &sig),
        "{}: own signature rejected",
        set.name()
    );
    let mut sm = msg.to_vec();
    sm.extend_from_slice(&sig);
    (pk.to_bytes().to_vec(), sk.to_bytes().to_vec(), sm)
}

/// Checks counts `counts` of `set` against the digest file.
fn check_digests(set: ParamSet, counts: core::ops::Range<usize>) {
    let name = kat_name(set);
    let inputs = kat_inputs(counts.end);
    let mut checked = 0;
    for line in DIGESTS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        if f[0] != name {
            continue;
        }
        let count: usize = f[1].parse().expect("count");
        if !counts.contains(&count) {
            continue;
        }
        let (seed, msg) = &inputs[count];
        let (pk, sk, sm) = run_kat(set, seed, msg);
        let h = |b: &[u8]| to_hex(&Sha3_256::digest(b));
        assert_eq!(h(&pk), f[2], "{name} count {count}: pk");
        assert_eq!(h(&sk), f[3], "{name} count {count}: sk");
        assert_eq!(h(&sm), f[4], "{name} count {count}: sm");
        checked += 1;
    }
    assert_eq!(checked, counts.len(), "{name}: digest lines missing");
}

/// The first entry of the official `.rsp` file, compared in full.
fn check_full_entry(set: ParamSet, rsp: &str) {
    let mut fields = alloc::collections::BTreeMap::new();
    for line in rsp.lines().filter(|l| !l.starts_with('#')) {
        if let Some((k, v)) = line.split_once(" = ") {
            fields.insert(k, v);
        }
    }
    let seed: [u8; 48] = hex(fields["seed"]).try_into().expect("48-byte seed");
    let msg = hex(fields["msg"]);
    let (inputs_seed, inputs_msg) = kat_inputs(1).remove(0);
    assert_eq!(seed, inputs_seed);
    assert_eq!(msg, inputs_msg);
    let (pk, sk, sm) = run_kat(set, &seed, &msg);
    assert_eq!(to_hex(&pk), fields["pk"].to_ascii_lowercase());
    assert_eq!(to_hex(&sk), fields["sk"].to_ascii_lowercase());
    assert_eq!(sm.len(), fields["smlen"].parse::<usize>().expect("smlen"));
    assert_eq!(to_hex(&sm), fields["sm"].to_ascii_lowercase());

    // The KAT signature verifies through the parsed public key, and the
    // parsed private key re-derives the same public key.
    let pk2 = PublicKey::from_bytes(set, &pk).expect("pk");
    assert!(pk2.verify(&msg, &sm[msg.len()..]));
    let sk2 = PrivateKey::from_bytes(set, &sk).expect("sk");
    assert_eq!(sk2.public_key(), pk2);
}

#[test]
fn kat_l1_gf16_fast_ct_count0_full() {
    check_full_entry(
        ParamSet::L1Gf16FastCt,
        include_str!("../../testdata/mqom/mqom3_cat1_gf16_fast_ct_count0.rsp"),
    );
}

#[test]
fn kat_l1_gf2_shorter_ot_count0_full() {
    check_full_entry(
        ParamSet::L1Gf2ShorterOt,
        include_str!("../../testdata/mqom/mqom3_cat1_gf2_shorter_ot_count0.rsp"),
    );
}

/// One count of every set.
#[test]
fn kat_digests_first_count() {
    for set in ParamSet::ALL {
        check_digests(set, 1..2);
    }
}

/// All 100 counts of all eighteen sets (run with `--release --ignored`).
#[test]
#[ignore = "slow: 1800 MQOM key generations + signatures; run in release"]
fn kat_digests_all() {
    for set in ParamSet::ALL {
        check_digests(set, 0..100);
    }
}

/// Sizes match the specification (and the KAT files).
#[test]
fn sizes() {
    let expect: [(usize, usize, usize); 18] = [
        (52, 72, 2492),
        (52, 72, 2492),
        (64, 96, 2932),
        (64, 96, 2932),
        (64, 96, 3316),
        (64, 96, 3316),
        (78, 108, 5932),
        (78, 108, 5890),
        (96, 144, 6556),
        (96, 144, 6556),
        (96, 144, 7564),
        (96, 144, 7660),
        (104, 144, 10836),
        (104, 144, 10804),
        (128, 192, 12100),
        (128, 192, 11716),
        (128, 192, 13540),
        (128, 192, 13380),
    ];
    for (set, (pk, sk, sig)) in ParamSet::ALL.iter().zip(expect) {
        assert_eq!(
            (
                set.public_key_size(),
                set.private_key_size(),
                set.signature_size()
            ),
            (pk, sk, sig),
            "{}",
            set.name()
        );
    }
}

/// Every byte position class of a signature is bound: flipping a bit in
/// `sig_id`, the salt, the nonce, or the opening is rejected, as are a
/// wrong message, a wrong key and wrong lengths.
#[test]
fn tamper() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    for set in [ParamSet::L1Gf16FastCt, ParamSet::L1Gf16FastOt] {
        let mut rng = HmacDrbg::<Sha256>::new(b"mqom tamper", set.name().as_bytes(), &[]);
        let (sk, pk) = PrivateKey::generate(set, &mut rng);
        let (_, pk2) = PrivateKey::generate(set, &mut rng);
        let msg = b"tamper test";
        let sig = sk.sign(&mut rng, msg);
        assert!(pk.verify(msg, &sig));
        assert!(!pk2.verify(msg, &sig));
        assert!(!pk.verify(b"tamper tesT", &sig));
        assert!(!pk.verify(msg, &sig[..sig.len() - 1]));
        let mut long = sig.clone();
        long.push(0);
        assert!(!pk.verify(msg, &long));
        let lda = set.security_bits() / 8;
        for pos in [
            0,
            2 * lda,
            3 * lda,
            3 * lda + 3,
            3 * lda + 4,
            sig.len() / 2,
            sig.len() - 1,
        ] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x10;
            assert!(!pk.verify(msg, &bad), "{} pos {pos}", set.name());
        }
        // Signing is randomized.
        assert_ne!(sk.sign(&mut rng, msg), sig);
        // Empty message.
        let s0 = sk.sign(&mut rng, b"");
        assert!(pk.verify(b"", &s0));
    }
}

/// Key parsing: lengths, and a private key whose public half does not
/// match its witness.
#[test]
fn key_parsing() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    let set = ParamSet::L1Gf2ShorterCt;
    let mut rng = HmacDrbg::<Sha256>::new(b"mqom keys", &[], &[]);
    let (sk, pk) = PrivateKey::generate(set, &mut rng);
    let skb = sk.to_bytes().to_vec();
    assert_eq!(skb.len(), set.private_key_size());
    assert_eq!(&skb[..set.public_key_size()], pk.to_bytes());
    assert!(PrivateKey::from_bytes(set, &skb[1..]).is_err());
    assert!(PublicKey::from_bytes(set, &pk.to_bytes()[1..]).is_err());
    let mut bad = skb.clone();
    let l = bad.len();
    bad[l - 1] ^= 1; // the witness
    assert_eq!(
        PrivateKey::from_bytes(set, &bad).unwrap_err(),
        super::Error::InvalidKey
    );
    let mut bad = skb.clone();
    bad[set.public_key_size() - 1] ^= 1; // ŷ
    assert!(PrivateKey::from_bytes(set, &bad).is_err());
    let sk2 = PrivateKey::from_bytes(set, &skb).expect("round trip");
    assert_eq!(sk2.public_key(), pk);
    assert_eq!(sk2.parameter_set(), set);
}

/// Differential check against signatures produced by the reference C
/// implementation, read from the file named by `MQOM_DIFF_VECTORS`: lines
/// `set-index x mseed_eq mseed salt msg pk sig` in hex (`-` = empty).
#[cfg(feature = "std")]
#[test]
#[ignore = "needs MQOM_DIFF_VECTORS from a local reference build"]
fn differential_vs_reference() {
    let path = std::env::var("MQOM_DIFF_VECTORS").expect("MQOM_DIFF_VECTORS");
    let data = std::fs::read_to_string(path).expect("read vectors");
    let unhex = |s: &str| if s == "-" { Vec::new() } else { hex(s) };
    let mut n = 0;
    for line in data.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let set = ParamSet::ALL[f[0].parse::<usize>().expect("set")];
        let sk = PrivateKey::from_seeds(set, &unhex(f[1]), &unhex(f[2]));
        assert_eq!(
            sk.public_key().to_bytes(),
            &unhex(f[6])[..],
            "{} pk line {n}",
            set.name()
        );
        let (mseed, salt, msg, sig) = (unhex(f[3]), unhex(f[4]), unhex(f[5]), unhex(f[7]));
        let ours = sk.sign_with(&msg, &mseed, &salt).expect("sign");
        assert_eq!(ours, sig, "{} sig line {n}", set.name());
        assert!(sk.public_key().verify(&msg, &sig));
        n += 1;
    }
    assert!(n > 0);
}

/// An RNG that always returns the same bytes (a forked / snapshot-restored
/// generator).
struct StuckRng;

impl crate::rng::RngCore for StuckRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0x5a);
    }
}

impl crate::rng::CryptoRng for StuckRng {}

#[test]
fn signing_is_hedged_against_rng_repeats() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    let set = ParamSet::L1Gf16FastCt;
    let mut rng = HmacDrbg::<Sha256>::new(b"mqom hedge", b"", &[]);
    let (sk, pk) = PrivateKey::generate(set, &mut rng);
    let lda = set.params().lda;
    let s1 = sk.sign(&mut StuckRng, b"message one");
    let s2 = sk.sign(&mut StuckRng, b"message two");
    assert!(pk.verify(b"message one", &s1));
    assert!(pk.verify(b"message two", &s2));
    // The salt (after `sig_id`) and the master-seed-dependent opening
    // differ although the RNG output was identical.
    assert_ne!(s1[2 * lda..3 * lda], s2[2 * lda..3 * lda]);
    assert_ne!(s1[3 * lda + 4..], s2[3 * lda + 4..]);
    // Same message, same RNG output: deterministic.
    assert_eq!(s1, sk.sign(&mut StuckRng, b"message one"));
    // The unhedged core with the raw RNG bytes gives a different signature.
    let raw = sk
        .sign_with(
            b"message one",
            &alloc::vec![0x5a; lda],
            &alloc::vec![0x5a; lda],
        )
        .expect("sign");
    assert_ne!(raw, s1);
}
