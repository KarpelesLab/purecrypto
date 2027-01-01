//! SDitH tests: the official round-3 KATs (full count-0 entries plus a
//! SHA3-256 digest of every count's pk / sk / sm), sizes, and round-trip /
//! tamper tests.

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

/// The digest-file name of a set.
fn kat_name(set: ParamSet) -> &'static str {
    match set {
        ParamSet::L1Short => "l1_short",
        ParamSet::L1Fast => "l1_fast",
        ParamSet::L3Short => "l3_short",
        ParamSet::L3Fast => "l3_fast",
        ParamSet::L5Short => "l5_short",
        ParamSet::L5Fast => "l5_fast",
        ParamSet::L1ShortCipherPow => "l1_short_cipherpow",
        ParamSet::L1FastCipherPow => "l1_fast_cipherpow",
        ParamSet::L3ShortCipherPow => "l3_short_cipherpow",
        ParamSet::L3FastCipherPow => "l3_fast_cipherpow",
        ParamSet::L5ShortCipherPow => "l5_short_cipherpow",
        ParamSet::L5FastCipherPow => "l5_fast_cipherpow",
    }
}

#[test]
fn sizes_match_specification() {
    // Spec §4.3 Tables 4 and 5 (pk, sk, signature bytes).
    let expect = [
        (70, 147, 3721),
        (70, 147, 4914),
        (98, 208, 8484),
        (98, 208, 10852),
        (132, 275, 15147),
        (132, 275, 19144),
        (70, 147, 3721),
        (70, 147, 4643),
        (98, 208, 8484),
        (98, 208, 10452),
        (132, 275, 15147),
        (132, 275, 19144),
    ];
    for (set, (pk, sk, sig)) in ParamSet::ALL.iter().zip(expect) {
        assert_eq!(set.public_key_size(), pk, "{}", set.name());
        assert_eq!(set.private_key_size(), sk, "{}", set.name());
        assert_eq!(set.signature_size(), sig, "{}", set.name());
    }
}

#[cfg(feature = "cipher")]
mod kat {
    use super::*;

    const DIGESTS: &str = include_str!("../../testdata/sdith/sdith_kat_digests.txt");

    /// The `(seed, msg)` of every count of a `PQCgenKAT_sign` run.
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

    /// `crypto_sign_keypair` + `crypto_sign` + `crypto_sign_open` of the
    /// reference harness for one count: `(pk, sk, sm)`. The reference draws
    /// the key-generation entropy and the signing entropy with one
    /// `randombytes` call each, as `generate` / `sign` do.
    fn run_kat(set: ParamSet, seed: &[u8; 48], msg: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use crate::rng::nist_kat::NistKatDrbg;
        let mut drbg = NistKatDrbg::new(seed);
        let (sk, pk) = PrivateKey::generate(set, &mut drbg);
        // `crypto_sign` uses its `randombytes` output verbatim (the public
        // API hedges it).
        let mut entropy = alloc::vec![0u8; 2 * set.params().lb()];
        crate::rng::RngCore::fill_bytes(&mut drbg, &mut entropy);
        let mut sig = alloc::vec![0u8; set.signature_size()];
        sk.sign_with_entropy(msg, &entropy, &mut sig);
        assert!(
            pk.verify(&sig, msg),
            "{}: own signature rejected",
            set.name()
        );
        let mut sm = msg.to_vec();
        sm.extend_from_slice(&sig);
        (pk.to_bytes().to_vec(), sk.to_bytes().to_vec(), sm)
    }

    /// Checks counts `counts` of `set` against the digest file.
    pub(super) fn check_digests(set: ParamSet, counts: core::ops::Range<usize>) {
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

        let pk2 = PublicKey::from_bytes(set, &pk).expect("pk");
        assert!(pk2.verify(&sm[msg.len()..], &msg));
        let sk2 = PrivateKey::from_bytes(set, &sk).expect("sk");
        assert_eq!(sk2.public_key(), pk2);
    }

    #[test]
    fn kat_l1_short_count0_full() {
        check_full_entry(
            ParamSet::L1Short,
            include_str!("../../testdata/sdith/sdith_l1_short_count0.rsp"),
        );
    }

    #[test]
    fn kat_l3_fast_cipherpow_count0_full() {
        check_full_entry(
            ParamSet::L3FastCipherPow,
            include_str!("../../testdata/sdith/sdith_l3_fast_cipherpow_count0.rsp"),
        );
    }

    /// Two counts of every set (debug-friendly).
    #[test]
    fn kat_all_sets_first_counts() {
        for set in ParamSet::ALL {
            check_digests(set, 0..2);
        }
    }

    /// All 100 counts of all twelve sets (release: `cargo test --release
    /// --features sdith sdith::tests::kat::kat_all_counts -- --ignored`).
    #[test]
    #[ignore = "slow: 1200 key generations and signatures"]
    fn kat_all_counts() {
        for set in ParamSet::ALL {
            check_digests(set, 0..100);
        }
    }
}

#[test]
fn round_trip_and_tamper() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    for set in [
        ParamSet::L1Fast,
        ParamSet::L1FastCipherPow,
        ParamSet::L5Fast,
    ] {
        let mut rng = HmacDrbg::<Sha256>::new(b"sdith tests", set.name().as_bytes(), &[]);
        let (sk, pk) = PrivateKey::generate(set, &mut rng);
        let msg = b"SDitH round trip";
        let sig = sk.sign(&mut rng, msg);
        assert!(pk.verify(&sig, msg));
        assert!(!pk.verify(&sig, b"other message"));
        assert!(!pk.verify(&sig[..sig.len() - 1], msg));
        let mut long = sig.clone();
        long.push(0);
        assert!(!pk.verify(&long, msg));
        // Flip one bit in each field-ish region.
        for pos in [
            0,
            40,
            sig.len() / 3,
            sig.len() / 2,
            sig.len() - 70,
            sig.len() - 5,
            sig.len() - 1,
        ] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x10;
            assert!(!pk.verify(&bad, msg), "{} pos {pos}", set.name());
        }
        // Another key's signature.
        let (_, pk2) = PrivateKey::generate(set, &mut rng);
        assert!(!pk2.verify(&sig, msg));
        // Round trips of the encodings.
        let sk2 = PrivateKey::from_bytes(set, sk.to_bytes()).unwrap();
        assert_eq!(sk2.public_key(), pk);
        assert!(PrivateKey::from_bytes(set, &sk.to_bytes()[1..]).is_err());
        assert!(PublicKey::from_bytes(set, &pk.to_bytes()[1..]).is_err());
        let mut out = alloc::vec![0u8; sig.len() + 1];
        assert!(sk.sign_into(&mut rng, msg, &mut out).is_err());
    }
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
fn dropped_vole_rows_are_wiped() {
    // Any surviving row, with the signature, gives the whole witness.
    let mut u = alloc::vec![0xa5u8; 5 * 16];
    assert_eq!(u.capacity(), 5 * 16);
    super::scheme::keep_first_row(&mut u, 16);
    assert_eq!(u, [0xa5; 16]);
    crate::zeroize::expose_capacity(&mut u);
    assert_eq!(u.len(), 5 * 16);
    assert!(u[16..].iter().all(|&b| b == 0));
}

#[test]
fn signing_is_hedged_against_rng_repeats() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    let set = ParamSet::L1Fast;
    let mut rng = HmacDrbg::<Sha256>::new(b"sdith hedge", b"", &[]);
    let (sk, pk) = PrivateKey::generate(set, &mut rng);
    let lb = set.params().lb();
    let s1 = sk.sign(&mut StuckRng, b"message one");
    let s2 = sk.sign(&mut StuckRng, b"message two");
    assert!(pk.verify(&s1, b"message one"));
    assert!(pk.verify(&s2, b"message two"));
    // The salt and the root-seed-dependent parts differ although the RNG
    // output was identical (the salt is the signature's first field).
    assert_ne!(s1[..lb], s2[..lb]);
    assert_ne!(s1[lb..], s2[lb..]);
    // Same message, same RNG output: deterministic.
    assert_eq!(s1, sk.sign(&mut StuckRng, b"message one"));
    // The unhedged core with the raw RNG bytes gives a different signature.
    let mut raw = alloc::vec![0u8; set.signature_size()];
    sk.sign_with_entropy(b"message one", &alloc::vec![0x5a; 2 * lb], &mut raw);
    assert_ne!(raw, s1);
}

/// A private key whose syndrome is not `H·x`, or whose witness is not a
/// canonical regular-weight encoding, is rejected.
#[test]
fn rejects_inconsistent_private_keys() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    for set in ParamSet::ALL {
        let p = set.params();
        let mut rng = HmacDrbg::<Sha256>::new(b"sdith sk check", set.name().as_bytes(), &[]);
        let (sk, _) = PrivateKey::generate(set, &mut rng);
        let sk_bytes = sk.to_bytes();
        assert!(PrivateKey::from_bytes(set, sk_bytes).is_ok());
        let (lb, cb) = (p.lb(), p.codim_bytes());
        // seed_pk and syndrome bytes.
        for at in [0, lb - 1, lb, lb + cb - 1] {
            for flip in [1u8, 2, 0x80] {
                let mut bad = sk_bytes.to_vec();
                bad[at] ^= flip;
                assert!(
                    PrivateKey::from_bytes(set, &bad).is_err(),
                    "{} byte {at} flip {flip:#x}",
                    set.name()
                );
            }
        }
        // Every witness bit flip (a second bit in a level, a cleared bit,
        // or an out-of-range position) is caught.
        for pos in 0..p.n_inputs {
            let mut bad = sk_bytes.to_vec();
            bad[lb + cb + pos / 8] ^= 1 << (pos % 8);
            assert!(
                PrivateKey::from_bytes(set, &bad).is_err(),
                "{} witness bit {pos}",
                set.name()
            );
        }
    }
}
