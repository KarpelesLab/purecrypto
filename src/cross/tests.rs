use super::*;

/// Deterministic test RNG (SHAKE128 stream of a label).
struct TestRng(crate::hash::KeccakReader);

impl TestRng {
    fn new(label: &[u8]) -> Self {
        use crate::hash::ExtendableOutput;
        let mut x = crate::hash::Shake128::new();
        x.update(label);
        TestRng(x.finalize_xof())
    }
}

impl RngCore for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        crate::hash::XofReader::read(&mut self.0, dest);
    }
}

impl CryptoRng for TestRng {}

/// Sets cheap enough for every-set round trips in debug builds.
const DEBUG_SETS: [ParamSet; 4] = [
    ParamSet::Rsdp128Fast,
    ParamSet::Rsdp128Balanced,
    ParamSet::RsdpG128Small,
    ParamSet::RsdpG192Balanced,
];

#[test]
fn round_trip_and_rejections() {
    for set in DEBUG_SETS {
        let mut rng = TestRng::new(set.name().as_bytes());
        let (sk, pk) = PrivateKey::generate(set, &mut rng);
        assert_eq!(pk.to_bytes().len(), set.public_key_size());
        assert_eq!(sk.to_bytes().len(), set.private_key_size());
        assert_eq!(sk.public_key(), pk);

        let msg = b"CROSS round trip";
        let sig = sk.sign(&mut rng, msg);
        assert_eq!(sig.len(), set.signature_size());
        assert!(pk.verify(&sig, msg), "{}", set.name());
        assert!(!pk.verify(&sig, b"CROSS round trap"));
        assert!(!pk.verify(&sig[..sig.len() - 1], msg));

        // Every region of the signature is bound: flip a bit in each field.
        let p = set.params();
        for off in [
            0,
            p.hash_len(),
            2 * p.hash_len(),
            p.off_path(),
            p.off_proof(),
            p.off_resp1(),
            p.off_resp0(),
            sig.len() - 1,
        ] {
            let mut bad = sig.clone();
            bad[off] ^= 1;
            assert!(!pk.verify(&bad, msg), "{} flip at {off}", set.name());
        }
        // Nonzero padding in the unused tail of path / proof.
        if p.tree.is_some() {
            let mut bad = sig.clone();
            bad[p.off_proof() - 1] ^= 0x80;
            assert!(!pk.verify(&bad, msg), "{} path padding", set.name());
            let mut bad = sig.clone();
            bad[p.off_resp1() - 1] ^= 0x80;
            assert!(!pk.verify(&bad, msg), "{} proof padding", set.name());
        }

        // Key encodings round-trip.
        let sk2 = PrivateKey::from_bytes(set, sk.to_bytes()).unwrap();
        assert_eq!(sk2.public_key(), pk);
        let pk2 = PublicKey::from_bytes(set, pk.to_bytes()).unwrap();
        assert_eq!(pk2, pk);
        assert!(pk2.verify(&sig, msg));

        // A different key rejects.
        let (_, other) = PrivateKey::generate(set, &mut rng);
        assert!(!other.verify(&sig, msg));
    }
}

#[test]
fn rejects_malformed_keys() {
    let set = ParamSet::Rsdp128Balanced;
    assert_eq!(
        PrivateKey::from_bytes(set, &[0u8; 31]).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        PrivateKey::from_seed(set, &[0u8; 33]).unwrap_err(),
        Error::InvalidLength
    );
    let (_, pk) = PrivateKey::from_seed(set, &[7u8; 32]).unwrap();
    let mut b = pk.to_bytes().to_vec();
    assert!(PublicKey::from_bytes(set, &b[..b.len() - 1]).is_err());
    // 51 seven-bit elements leave one padding bit in the last byte.
    *b.last_mut().unwrap() |= 0x80;
    assert_eq!(
        PublicKey::from_bytes(set, &b).unwrap_err(),
        Error::InvalidKey
    );
    // A non-canonical syndrome element (127 ≡ 0 mod 127).
    let mut b = pk.to_bytes().to_vec();
    b[32] |= 0x7f;
    assert_eq!(
        PublicKey::from_bytes(set, &b).unwrap_err(),
        Error::InvalidKey
    );

    let mut rng = TestRng::new(b"len");
    let (sk, _) = PrivateKey::from_seed(set, &[7u8; 32]).unwrap();
    let mut short = [0u8; 10];
    assert_eq!(
        sk.sign_into(&mut rng, b"m", &mut short),
        Err(Error::InvalidLength)
    );
}

#[test]
fn rejects_noncanonical_responses() {
    // An R-SDP signature whose first unopened `y` has its first element
    // replaced by a non-canonical value must be rejected even though it is
    // congruent: the strict unpacker refuses it outright.
    let set = ParamSet::Rsdp128Fast;
    let p = set.params();
    let mut rng = TestRng::new(b"noncanonical");
    let (sk, pk) = PrivateKey::generate(set, &mut rng);
    let sig = sk.sign(&mut rng, b"m");
    let mut bad = sig.clone();
    let y0 = p.off_resp0();
    bad[y0] |= 0x7f;
    assert!(!pk.verify(&bad, b"m"));
    // Nonzero padding bits in a packed 3-bit `v` (127 · 3 bits = 381 bits
    // leave three padding bits in the last byte).
    let mut bad = sig;
    let v_last = p.off_resp0() + p.y_len() + p.v_len() - 1;
    bad[v_last] |= 0x80;
    assert!(!pk.verify(&bad, b"m"));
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
    let set = ParamSet::RsdpG128Fast;
    let (sk, pk) = PrivateKey::generate(set, &mut TestRng::new(b"hedge"));
    let hl = set.params().hash_len();
    let s1 = sk.sign(&mut StuckRng, b"message one");
    let s2 = sk.sign(&mut StuckRng, b"message two");
    assert!(pk.verify(&s1, b"message one"));
    assert!(pk.verify(&s2, b"message two"));
    // The salt (first field) and everything derived from the secret root
    // seed differ although the RNG output was identical.
    assert_ne!(s1[..hl], s2[..hl]);
    assert_ne!(s1[hl..], s2[hl..]);
    // Same message, same RNG output: deterministic.
    assert_eq!(s1, sk.sign(&mut StuckRng, b"message one"));
    // The unhedged core with the raw RNG bytes gives a different signature.
    let p = set.params();
    let mut raw = alloc::vec![0u8; set.signature_size()];
    sk.sign_with_randomness(
        &alloc::vec![0x5a; p.seed_len()],
        &alloc::vec![0x5a; hl],
        b"message one",
        &mut raw,
    )
    .unwrap();
    assert_ne!(raw, s1);
}

#[cfg(feature = "cipher")]
mod kat {
    use alloc::vec::Vec;

    use super::*;
    use crate::rng::nist_kat::NistKatDrbg;
    use crate::test_util::from_hex_vec;

    /// One request line of `PQCgenKAT_sign`: `(seed, msg)` for `count`.
    fn requests() -> Vec<([u8; 48], Vec<u8>)> {
        let mut entropy = [0u8; 48];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut drbg = NistKatDrbg::new(&entropy);
        (0..100)
            .map(|i| {
                let mut seed = [0u8; 48];
                drbg.fill_bytes(&mut seed);
                let mut msg = alloc::vec![0u8; 33 * (i + 1)];
                drbg.fill_bytes(&mut msg);
                (seed, msg)
            })
            .collect()
    }

    /// `pk ‖ sk ‖ sm` for one KAT entry, as `crypto_sign_keypair` +
    /// `crypto_sign` produce them under the KAT DRBG.
    fn entry(set: ParamSet, seed: &[u8; 48], msg: &[u8]) -> (Vec<u8>, PublicKey) {
        let mut drbg = NistKatDrbg::new(seed);
        let (sk, pk) = PrivateKey::generate(set, &mut drbg);
        // `crypto_sign` draws the root seed then the salt and uses them
        // verbatim (the public API hedges them).
        let p = set.params();
        let mut rs = alloc::vec![0u8; p.seed_len()];
        let mut salt = alloc::vec![0u8; p.hash_len()];
        drbg.fill_bytes(&mut rs);
        drbg.fill_bytes(&mut salt);
        let mut sig = alloc::vec![0u8; set.signature_size()];
        sk.sign_with_randomness(&rs, &salt, msg, &mut sig).unwrap();
        assert!(pk.verify(&sig, msg), "{} self-verify", set.name());
        let mut out = Vec::new();
        out.extend_from_slice(pk.to_bytes());
        out.extend_from_slice(sk.to_bytes());
        out.extend_from_slice(msg);
        out.extend_from_slice(&sig);
        (out, pk)
    }

    fn digests() -> Vec<(&'static str, usize, Vec<u8>)> {
        include_str!("../../testdata/cross_kat_v2.2_digests.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| {
                let mut it = l.split(' ');
                let name = it.next().unwrap();
                let count = it.next().unwrap().parse().unwrap();
                (name, count, from_hex_vec(it.next().unwrap()))
            })
            .collect()
    }

    fn check(sets: &[ParamSet], counts: core::ops::Range<usize>) -> usize {
        let reqs = requests();
        let digests = digests();
        let mut checked = 0;
        for &set in sets {
            for count in counts.clone() {
                let (seed, msg) = &reqs[count];
                let (bytes, _) = entry(set, seed, msg);
                let want = digests
                    .iter()
                    .find(|(n, c, _)| *n == set.name() && *c == count)
                    .expect("digest present");
                assert_eq!(
                    crate::hash::sha3_256(&bytes).as_slice(),
                    want.2.as_slice(),
                    "{} count {count}",
                    set.name()
                );
                checked += 1;
            }
        }
        checked
    }

    /// The two verbatim count-0 entries: full byte comparison, plus
    /// verification of the official signed message.
    #[test]
    fn kat_count0_verbatim() {
        let text = include_str!("../../testdata/cross_kat_v2.2_count0.rsp");
        let reqs = requests();
        let mut fields: Vec<(&str, &str)> = Vec::new();
        let mut entries = 0;
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let (k, v) = line.split_once(" = ").unwrap();
            fields.push((k, v));
            if k != "sm" {
                continue;
            }
            let get = |key: &str| fields.iter().rev().find(|(k, _)| *k == key).unwrap().1;
            let set = *ParamSet::ALL
                .iter()
                .find(|s| s.name() == get("name"))
                .unwrap();
            let seed = from_hex_vec(get("seed"));
            let msg = from_hex_vec(get("msg"));
            assert_eq!(seed, reqs[0].0);
            assert_eq!(msg, reqs[0].1);
            let pk = from_hex_vec(get("pk"));
            let sk = from_hex_vec(get("sk"));
            let sm = from_hex_vec(get("sm"));
            let (bytes, our_pk) = entry(set, &reqs[0].0, &msg);
            assert_eq!(&bytes[..pk.len()], pk.as_slice(), "{} pk", set.name());
            assert_eq!(&bytes[pk.len()..pk.len() + sk.len()], sk.as_slice());
            assert_eq!(
                &bytes[pk.len() + sk.len()..],
                sm.as_slice(),
                "{} sm",
                set.name()
            );
            let parsed = PublicKey::from_bytes(set, &pk).unwrap();
            assert_eq!(parsed, our_pk);
            assert!(parsed.verify(&sm[msg.len()..], &msg));
            entries += 1;
            fields.clear();
        }
        assert_eq!(entries, 2);
    }

    /// Count 0 of every set: one keygen + sign each (all 18 sets, debug OK).
    #[test]
    fn kat_count0_all_sets() {
        assert_eq!(check(&ParamSet::ALL, 0..1), 18);
    }

    /// All 100 counts of all 18 official KAT files (1800 entries).
    #[test]
    #[ignore = "slow in debug builds: run with --release -- --ignored"]
    fn kat_all_counts_all_sets() {
        assert_eq!(check(&ParamSet::ALL, 0..100), 1800);
    }
}
