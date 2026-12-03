//! HQC end-to-end tests: official v5.1.0 KATs, round trips and implicit
//! rejection.

use super::*;
use crate::hash::{Digest, Sha3_256};

/// Decodes `hex` into `out` (exact length), panicking on malformed input.
fn unhex_into(hex: &str, out: &mut [u8]) {
    let hex = hex.trim().as_bytes();
    assert_eq!(hex.len(), 2 * out.len(), "hex length");
    let nib = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("bad hex digit"),
    };
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]);
    }
}

/// The value of `key = ...` in a single `.rsp` entry.
fn field<'a>(entry: &'a str, key: &str) -> &'a str {
    entry
        .lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(" = ")))
        .unwrap_or_else(|| panic!("missing {key}"))
}

#[cfg(feature = "cipher")]
fn sha3(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize()
}

/// Generates the per-set test functions.
macro_rules! set_tests {
    ($modname:ident, $dk:ident, $ek:ident, $ct:ident, $k:expr, $count0:literal, $digests:literal, $reject:literal) => {
        mod $modname {
            use super::*;

            #[test]
            fn roundtrip_and_sizes() {
                let mut seed = [7u8; SEED_BYTES];
                for round in 0..2u8 {
                    seed[0] = round;
                    let (dk, ek) = $dk::from_seed(&seed);
                    assert_eq!(dk.to_bytes(), seed);
                    assert_eq!(dk.encapsulation_key(), ek);
                    let m = [round ^ 0x5a; $k];
                    let salt = [round; SALT_BYTES];
                    let (ct, ss) = ek.encapsulate_deterministic(&m, &salt);
                    assert_eq!(dk.decapsulate(&ct), ss);
                    // Round trips through the encodings.
                    let ek2 = $ek::from_slice(&ek.to_bytes()).unwrap();
                    assert_eq!(ek2, ek);
                    let ct2 = $ct::from_slice(ct.as_bytes()).unwrap();
                    assert_eq!(ct2, ct);
                    let dk2 = $dk::from_slice(&dk.to_bytes()).unwrap();
                    assert_eq!(dk2.decapsulate(&ct2), ss);
                }
                assert_eq!($ct::from_slice(&[0u8; 3]), Err(Error::InvalidLength));
                assert!($ek::from_slice(&[0u8; 3]).is_err());
                assert!($dk::from_slice(&[0u8; 31]).is_err());
            }

            #[test]
            fn non_canonical_encaps_key_rejected() {
                let (_, ek) = $dk::from_seed(&[1u8; SEED_BYTES]);
                let mut bytes = ek.to_bytes();
                *bytes.last_mut().unwrap() |= 0x80;
                assert_eq!(
                    $ek::from_bytes_validated(bytes).unwrap_err(),
                    Error::NonCanonicalEncapsKey
                );
                // The unvalidated constructor accepts it, like the reference.
                let _ = $ek::from_bytes(bytes);
            }

            /// A tampered ciphertext decapsulates to
            /// `J(H(ek) ‖ σ ‖ c_kem)`, computed here independently.
            #[test]
            fn implicit_rejection() {
                use crate::hash::{ExtendableOutput, Shake256, XofReader};
                let seed = [3u8; SEED_BYTES];
                let (dk, ek) = $dk::from_seed(&seed);
                let (ct, ss) = ek.encapsulate_deterministic(&[9u8; $k], &[4u8; SALT_BYTES]);
                for pos in [0usize, $ct::BYTES / 2, $ct::BYTES - 1] {
                    let mut bad = ct.to_bytes();
                    bad[pos] ^= 1;
                    let bad = $ct::from_bytes(bad);
                    let got = dk.decapsulate(&bad);
                    assert_ne!(got, ss);

                    let mut x = Shake256::new();
                    x.update(&seed);
                    x.update(&[$k as u8]);
                    let mut r = x.finalize_xof();
                    let mut skip = [0u8; 32];
                    r.read(&mut skip);
                    let mut sigma = [0u8; $k];
                    r.read(&mut sigma);
                    let mut hek_in = Sha3_256::new();
                    hek_in.update(ek.as_bytes());
                    hek_in.update(&[1]);
                    let hek = hek_in.finalize();
                    let mut j = Sha3_256::new();
                    j.update(&hek);
                    j.update(&sigma);
                    j.update(bad.as_bytes());
                    j.update(&[3]);
                    assert_eq!(got, j.finalize(), "pos = {pos}");
                }
            }

            /// Count 0 of the official `.rsp` file, byte for byte.
            #[test]
            fn kat_count0_full() {
                let entry = include_str!(concat!("../../testdata/hqc/", $count0));
                let mut seed = [0u8; 48];
                unhex_into(field(entry, "seed"), &mut seed);
                let mut pk = [0u8; $ek::BYTES];
                unhex_into(field(entry, "pk"), &mut pk);
                let mut sk = [0u8; SEED_BYTES];
                unhex_into(field(entry, "sk"), &mut sk);
                let mut ct = [0u8; $ct::BYTES];
                unhex_into(field(entry, "ct"), &mut ct);
                let mut ss = [0u8; SHARED_SECRET_BYTES];
                unhex_into(field(entry, "ss"), &mut ss);

                #[cfg(feature = "cipher")]
                {
                    let mut drbg = crate::rng::nist_kat::NistKatDrbg::new(&seed);
                    let (dk, ek) = $dk::generate(&mut drbg);
                    assert_eq!(ek.as_bytes(), &pk);
                    assert_eq!(dk.to_bytes(), sk);
                    let (c, k) = ek.encapsulate(&mut drbg);
                    assert_eq!(c.as_bytes(), &ct);
                    assert_eq!(k, ss);
                }
                #[cfg(not(feature = "cipher"))]
                let _ = seed;
                // Keygen and decapsulation need no DRBG.
                let (dk, ek) = $dk::from_seed(&sk);
                assert_eq!(ek.as_bytes(), &pk);
                assert_eq!(dk.decapsulate(&$ct::from_bytes(ct)), ss);
            }

            /// Counts `0..limit` of the official `.rsp` file, through the
            /// per-count SHA3-256 digests of pk, sk, ct and ss.
            #[cfg(feature = "cipher")]
            pub(super) fn kat_digests(limit: usize) {
                use crate::rng::RngCore;
                use crate::rng::nist_kat::NistKatDrbg;
                let digests = include_str!(concat!("../../testdata/hqc/", $digests));
                // `PQCgenKAT_kem`: the per-count seeds come from the DRBG
                // seeded with 0..47.
                let mut entropy = [0u8; 48];
                for (i, b) in entropy.iter_mut().enumerate() {
                    *b = i as u8;
                }
                let mut master = NistKatDrbg::new(&entropy);
                let mut n = 0;
                for line in digests.lines().filter(|l| !l.starts_with('#')).take(limit) {
                    let mut it = line.split_whitespace();
                    let count: usize = it.next().unwrap().parse().unwrap();
                    assert_eq!(count, n);
                    let mut want = [[0u8; 32]; 4];
                    for w in want.iter_mut() {
                        unhex_into(it.next().unwrap(), w);
                    }
                    let mut seed = [0u8; 48];
                    master.fill_bytes(&mut seed);
                    let mut drbg = NistKatDrbg::new(&seed);
                    let (dk, ek) = $dk::generate(&mut drbg);
                    let (ct, ss) = ek.encapsulate(&mut drbg);
                    assert_eq!(sha3(ek.as_bytes()), want[0], "pk, count {count}");
                    assert_eq!(sha3(&dk.to_bytes()), want[1], "sk, count {count}");
                    assert_eq!(sha3(ct.as_bytes()), want[2], "ct, count {count}");
                    assert_eq!(sha3(&ss), want[3], "ss, count {count}");
                    assert_eq!(dk.decapsulate(&ct), ss, "decaps, count {count}");
                    n += 1;
                }
                assert_eq!(n, limit);
            }

            /// Decapsulation of tampered ciphertexts (including stray bits
            /// above `n` in `u` and all-zero / all-ones inputs) matches the
            /// reference C implementation.
            #[test]
            fn rejection_vectors_match_reference() {
                let vectors = include_str!(concat!("../../testdata/hqc/", $reject));
                let mut cases = 0;
                for line in vectors.lines().filter(|l| !l.starts_with('#')) {
                    let f: [&str; 5] = core::array::from_fn({
                        let mut it = line.split_whitespace();
                        move |_| it.next().unwrap()
                    });
                    let mut seed = [0u8; SEED_BYTES];
                    unhex_into(f[0], &mut seed);
                    let mut m = [0u8; $k];
                    unhex_into(f[1], &mut m);
                    let mut salt = [0u8; SALT_BYTES];
                    unhex_into(f[2], &mut salt);
                    let mut want = [0u8; SHARED_SECRET_BYTES];
                    unhex_into(f[4], &mut want);

                    let (dk, ek) = $dk::from_seed(&seed);
                    let (ct, ss) = ek.encapsulate_deterministic(&m, &salt);
                    let mut bad = ct.to_bytes();
                    match f[3] {
                        "none" => assert_eq!(ss, want),
                        "zero" => bad.fill(0),
                        "ones" => bad.fill(0xff),
                        t => {
                            let (pos, x) = t.split_once(':').unwrap();
                            bad[pos.parse::<usize>().unwrap()] ^= x.parse::<u8>().unwrap();
                        }
                    }
                    assert_eq!(dk.decapsulate(&$ct::from_bytes(bad)), want, "{}", f[3]);
                    cases += 1;
                }
                assert_eq!(cases, 30);
            }

            /// A few counts on every run (debug builds are slow).
            #[cfg(feature = "cipher")]
            #[test]
            fn kat_digests_first_counts() {
                kat_digests(if cfg!(debug_assertions) { 5 } else { 20 });
            }

            /// All 100 counts.
            #[cfg(feature = "cipher")]
            #[test]
            #[ignore = "all 100 KAT counts; run in release with --ignored"]
            fn kat_digests_all() {
                kat_digests(100);
            }
        }
    };
}

set_tests!(
    hqc1,
    Hqc1DecapsKey,
    Hqc1EncapsKey,
    Hqc1Ciphertext,
    16,
    "hqc1_count0.rsp",
    "hqc1_kat_digests.txt",
    "hqc1_reject_ref.txt"
);
set_tests!(
    hqc3,
    Hqc3DecapsKey,
    Hqc3EncapsKey,
    Hqc3Ciphertext,
    24,
    "hqc3_count0.rsp",
    "hqc3_kat_digests.txt",
    "hqc3_reject_ref.txt"
);
set_tests!(
    hqc5,
    Hqc5DecapsKey,
    Hqc5EncapsKey,
    Hqc5Ciphertext,
    32,
    "hqc5_count0.rsp",
    "hqc5_kat_digests.txt",
    "hqc5_reject_ref.txt"
);
