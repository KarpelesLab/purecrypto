//! BIKE tests: the official v5.2 and v5.1 KATs (through the NIST `PQCgenKAT` DRBG),
//! round trips, implicit rejection and encoding checks.

use super::*;
#[cfg(feature = "cipher")]
use crate::hash::Sha3_256;
use crate::hash::{Digest, Sha3_384};

/// A small deterministic generator for the non-KAT tests.
struct TestRng(u64);

impl RngCore for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 >> 24) as u8;
        }
    }
}

/// Decodes hex into the front of `out`, returning the length.
#[cfg(feature = "cipher")]
fn unhex_into(s: &str, out: &mut [u8]) -> usize {
    let b = s.as_bytes();
    assert!(b.len().is_multiple_of(2) && b.len() / 2 <= out.len());
    for (i, pair) in b.chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    b.len() / 2
}

#[cfg(feature = "cipher")]
fn unhex_array<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    assert_eq!(unhex_into(s, &mut out), N);
    out
}

/// `K(m, c)` computed directly, for the implicit-rejection check.
fn k_of(m: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut h = Sha3_384::new();
    h.update(m);
    h.update(ct);
    let d = h.finalize();
    d[..32].try_into().unwrap()
}

macro_rules! set_tests {
    ($modname:ident, $types:path, $dk:ident, $ek:ident, $ct:ident, $params:ident,
     $full:literal, $digests:literal, $debug_counts:expr) => {
        mod $modname {
            use super::*;
            use $types::{$ct, $dk, $ek};

            const PK: usize = $dk::ENCAPS_KEY_BYTES;
            const SK: usize = $dk::DECAPS_KEY_BYTES;
            const CT: usize = $dk::CIPHERTEXT_BYTES;

            /// One KAT entry from its 48-byte DRBG seed, with the reference
            /// call pattern: `randombytes(64)` in keygen (seed ‖ σ) and in
            /// encaps (m ‖ unused), none in decaps.
            #[cfg(feature = "cipher")]
            fn run(seed: &[u8; 48]) -> ($dk, $ek, $ct, [u8; 32]) {
                use crate::rng::nist_kat::NistKatDrbg;
                let mut drbg = NistKatDrbg::new(seed);
                let (dk, ek) = $dk::generate(&mut drbg);
                let mut seeds = [0u8; 64];
                drbg.fill_bytes(&mut seeds);
                let m: [u8; 32] = seeds[..32].try_into().unwrap();
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                let ss2 = dk.decapsulate(&ct);
                assert_eq!(ss, ss2, "decapsulation disagrees");
                (dk, ek, ct, ss)
            }

            #[cfg(feature = "cipher")]
            #[test]
            fn kat_full_entries() {
                let mut seed = None;
                let mut got = None;
                for line in include_str!($full).lines() {
                    let Some((k, v)) = line.split_once(" = ") else {
                        continue;
                    };
                    match k {
                        "seed" => {
                            seed = Some(unhex_array::<48>(v));
                            got = Some(run(seed.as_ref().unwrap()));
                        }
                        "pk" => {
                            let want = unhex_array::<PK>(v);
                            assert_eq!(got.as_ref().unwrap().1.to_bytes(), want, "pk");
                            assert_eq!(
                                got.as_ref().unwrap().0.encapsulation_key().to_bytes(),
                                want
                            );
                        }
                        "sk" => {
                            let want = unhex_array::<SK>(v);
                            let dk = &got.as_ref().unwrap().0;
                            assert_eq!(dk.to_bytes(), want, "sk");
                            // Reloading the encoding recovers the same supports.
                            let re = $dk::from_bytes(want).unwrap();
                            for i in 0..2 {
                                let (mut a, mut b) = (re.1[i], dk.1[i]);
                                a.sort_unstable();
                                b.sort_unstable();
                                assert_eq!(a, b, "support {i}");
                            }
                        }
                        "ct" => {
                            let want = unhex_array::<CT>(v);
                            assert_eq!(got.as_ref().unwrap().2.to_bytes(), want, "ct");
                        }
                        "ss" => {
                            let want = unhex_array::<32>(v);
                            assert_eq!(got.as_ref().unwrap().3, want, "ss");
                        }
                        _ => {}
                    }
                }
                assert!(seed.is_some());
            }

            /// Checks the digest lines whose count satisfies `pick`.
            #[cfg(feature = "cipher")]
            fn check_digests(pick: impl Fn(usize) -> bool) -> usize {
                let mut checked = 0;
                for line in include_str!($digests).lines() {
                    if line.starts_with('#') {
                        continue;
                    }
                    let f: [&str; 6] = line
                        .split_whitespace()
                        .collect::<heapless_fields::Fields>()
                        .0;
                    let count: usize = f[0].parse().unwrap();
                    if !pick(count) {
                        continue;
                    }
                    let (dk, ek, ct, ss) = run(&unhex_array::<48>(f[1]));
                    let dig = |b: &[u8]| -> [u8; 32] {
                        let mut h = Sha3_256::new();
                        h.update(b);
                        h.finalize()
                    };
                    assert_eq!(dig(&ek.to_bytes()), unhex_array::<32>(f[2]), "pk #{count}");
                    assert_eq!(dig(&dk.to_bytes()), unhex_array::<32>(f[3]), "sk #{count}");
                    assert_eq!(dig(&ct.to_bytes()), unhex_array::<32>(f[4]), "ct #{count}");
                    assert_eq!(dig(&ss), unhex_array::<32>(f[5]), "ss #{count}");
                    checked += 1;
                }
                checked
            }

            #[cfg(feature = "cipher")]
            #[test]
            fn kat_digests_sample() {
                let counts: &[usize] = $debug_counts;
                assert_eq!(check_digests(|c| counts.contains(&c)), counts.len());
            }

            #[cfg(feature = "cipher")]
            #[test]
            #[ignore = "all 100 official KAT entries; run with --release -- --ignored"]
            fn kat_digests_all() {
                assert_eq!(check_digests(|_| true), 100);
            }

            #[test]
            fn round_trip_and_implicit_rejection() {
                let mut rng = TestRng(0x0123_4567_89ab_cdef ^ $params.r as u64);
                let (dk, ek) = $dk::generate(&mut rng);
                let (ct, ss) = ek.encapsulate(&mut rng);
                assert_eq!(dk.decapsulate(&ct), ss);

                // Flip one bit of c1: the error still decodes, but m' changes,
                // so H(m', μ) ≠ e' and the result must be K(σ, c).
                let sigma = &dk.to_bytes()[SK - 32..];
                let mut bad = ct.to_bytes();
                bad[CT - 1] ^= 0x40;
                let bad = $ct::from_bytes(bad).unwrap();
                let rej = dk.decapsulate(&bad);
                assert_ne!(rej, ss);
                assert_eq!(rej, k_of(sigma, &bad.to_bytes()));

                // Corrupt c0 heavily: decoding fails, again K(σ, c).
                let mut bad = ct.to_bytes();
                for b in bad[..64].iter_mut() {
                    *b = !*b;
                }
                let bad = $ct::from_bytes(bad).unwrap();
                assert_eq!(dk.decapsulate(&bad), k_of(sigma, &bad.to_bytes()));
            }

            #[test]
            fn encodings_are_checked() {
                let p = &$params;
                let lead = p.r % 8;
                let mut pk = [0u8; PK];
                pk[p.rb - 1] = 1 << lead;
                assert_eq!($ek::from_bytes(pk), Err(Error::NonCanonicalEncoding));
                let mut ct = [0u8; CT];
                ct[p.rb - 1] = 1 << lead;
                assert_eq!($ct::from_bytes(ct).err(), Some(Error::NonCanonicalEncoding));
                let mut sk = [0u8; SK];
                assert_eq!($dk::from_bytes(sk).err(), Some(Error::InvalidSecretKey));
                sk[2 * p.rb - 1] = 1 << lead;
                assert_eq!($dk::from_bytes(sk).err(), Some(Error::NonCanonicalEncoding));
            }
        }
    };
}

/// Collects exactly six whitespace-separated fields without allocating.
#[cfg(feature = "cipher")]
mod heapless_fields {
    pub(super) struct Fields<'a>(pub(super) [&'a str; 6]);

    impl<'a> FromIterator<&'a str> for Fields<'a> {
        fn from_iter<I: IntoIterator<Item = &'a str>>(iter: I) -> Self {
            let mut out = [""; 6];
            let mut n = 0;
            for s in iter {
                out[n] = s;
                n += 1;
            }
            assert_eq!(n, 6);
            Fields(out)
        }
    }
}

set_tests!(
    l1,
    crate::bike,
    BikeL1DecapsKey,
    BikeL1EncapsKey,
    BikeL1Ciphertext,
    L1,
    "../../testdata/bike/bike_l1_kat_full.rsp",
    "../../testdata/bike/bike_l1_kat_digests.txt",
    &[2, 57, 99]
);
set_tests!(
    l3,
    crate::bike,
    BikeL3DecapsKey,
    BikeL3EncapsKey,
    BikeL3Ciphertext,
    L3,
    "../../testdata/bike/bike_l3_kat_full.rsp",
    "../../testdata/bike/bike_l3_kat_digests.txt",
    &[42]
);
set_tests!(
    l5,
    crate::bike,
    BikeL5DecapsKey,
    BikeL5EncapsKey,
    BikeL5Ciphertext,
    L5,
    "../../testdata/bike/bike_l5_kat_full.rsp",
    "../../testdata/bike/bike_l5_kat_digests.txt",
    &[77]
);
set_tests!(
    v51_l1,
    crate::bike::v51,
    BikeL1DecapsKey,
    BikeL1EncapsKey,
    BikeL1Ciphertext,
    L1_V51,
    "../../testdata/bike/bike_v51_l1_kat_full.rsp",
    "../../testdata/bike/bike_v51_l1_kat_digests.txt",
    &[3, 64]
);
set_tests!(
    v51_l3,
    crate::bike::v51,
    BikeL3DecapsKey,
    BikeL3EncapsKey,
    BikeL3Ciphertext,
    L3_V51,
    "../../testdata/bike/bike_v51_l3_kat_full.rsp",
    "../../testdata/bike/bike_v51_l3_kat_digests.txt",
    &[51]
);
set_tests!(
    v51_l5,
    crate::bike::v51,
    BikeL5DecapsKey,
    BikeL5EncapsKey,
    BikeL5Ciphertext,
    L5_V51,
    "../../testdata/bike/bike_v51_l5_kat_full.rsp",
    "../../testdata/bike/bike_v51_l5_kat_digests.txt",
    &[88]
);

/// A v5.1 ciphertext does not decapsulate under the v5.2 key with the same
/// seeds (different `H`), and the two key encodings differ only by `μ`.
#[test]
fn v51_and_v52_are_distinct() {
    let (seed, sigma) = ([7u8; 32], [9u8; 32]);
    let (dk52, ek52) = BikeL1DecapsKey::from_seeds(&seed, &sigma);
    let (dk51, ek51) = v51::BikeL1DecapsKey::from_seeds(&seed, &sigma);
    // Different key samplers: different keys from the same seed.
    assert_ne!(ek51.to_bytes(), ek52.to_bytes());
    let sk51 = dk51.to_bytes();
    assert_eq!(&sk51[2 * L1.rb..], &sigma);

    // Same key material, both layouts: v5.1 encapsulation under h fails the
    // v5.2 re-encryption check (H(m) ≠ H(m, μ)), and vice versa.
    let mut sk52 = [0u8; BikeL1DecapsKey::DECAPS_KEY_BYTES];
    sk52[..2 * L1.rb].copy_from_slice(&sk51[..2 * L1.rb]);
    sk52[2 * L1.rb..2 * L1.rb + 32].copy_from_slice(&ek51.to_bytes()[..32]);
    sk52[2 * L1.rb + 32..].copy_from_slice(&sigma);
    let as52 = BikeL1DecapsKey::from_bytes(sk52).unwrap();
    let ek_as52 = BikeL1EncapsKey::from_bytes(ek51.to_bytes()).unwrap();
    let m = [0x5au8; 32];
    let (ct51, ss51) = ek51.encapsulate_deterministic(&m);
    let (ct52, ss52) = ek_as52.encapsulate_deterministic(&m);
    assert_ne!(ct51.to_bytes(), ct52.to_bytes());
    assert_eq!(dk51.decapsulate(&ct51), ss51);
    assert_eq!(as52.decapsulate(&ct52), ss52);
    let cross = BikeL1Ciphertext::from_bytes(ct51.to_bytes()).unwrap();
    assert_eq!(as52.decapsulate(&cross), k_of(&sigma, &ct51.to_bytes()));
    let cross = v51::BikeL1Ciphertext::from_bytes(ct52.to_bytes()).unwrap();
    assert_eq!(dk51.decapsulate(&cross), k_of(&sigma, &ct52.to_bytes()));
    drop(dk52);
}
