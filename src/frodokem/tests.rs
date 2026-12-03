//! FrodoKEM tests: official KATs (via the NIST `PQCgenKAT` DRBG), round
//! trips, implicit rejection and the byte-level constructors.
//!
//! Allocation-free so they also run under `--no-default-features`.

use super::*;
use crate::hash::{ExtendableOutput, Shake128, Shake256, XofReader, sha3_256};
use crate::rng::RngCore;
use crate::rng::nist_kat::NistKatDrbg;

const DIGESTS: &str = include_str!("../../testdata/frodokem_kat_digests.txt");

/// Decodes `s` (hex) into `out`, which must be exactly half its length.
fn hex_into(s: &str, out: &mut [u8]) {
    assert_eq!(s.len(), 2 * out.len(), "hex length");
    for (o, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
        *o = (hi << 4) | lo;
    }
}

/// The per-count seeds of every `PQCgenKAT_kem` `.rsp` file: the DRBG
/// seeded with bytes 0..48 emits them, 48 bytes per `randombytes` call.
fn kat_seeds() -> [[u8; 48]; 100] {
    let mut entropy = [0u8; 48];
    for (i, b) in entropy.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut master = NistKatDrbg::new(&entropy);
    let mut seeds = [[0u8; 48]; 100];
    for s in seeds.iter_mut() {
        master.fill_bytes(s);
    }
    seeds
}

/// Outputs of one KAT count: digests of pk, sk, ct, and ss itself.
struct KatOut {
    pk: [u8; 32],
    sk: [u8; 32],
    ct: [u8; 32],
    ss: [u8; 32],
    ss_len: usize,
}

/// Emits `run_<set>(seed) -> KatOut`, the `PQCtestKAT_kem` flow: keypair
/// (one `randombytes`), encaps (one `randombytes`), and decaps, which must
/// agree with encaps.
macro_rules! kat_runner {
    ($f:ident, $dk:ident) => {
        fn $f(seed: &[u8; 48]) -> KatOut {
            let mut drbg = NistKatDrbg::new(seed);
            let (dk, ek) = $dk::generate(&mut drbg);
            let (ct, ss) = ek.encapsulate(&mut drbg);
            assert_eq!(dk.decapsulate(&ct), ss, "decaps disagrees with encaps");
            assert!(ek == dk.encapsulation_key());
            let mut out = KatOut {
                pk: sha3_256(ek.as_bytes()),
                sk: sha3_256(dk.as_bytes()),
                ct: sha3_256(ct.as_bytes()),
                ss: [0; 32],
                ss_len: ss.len(),
            };
            out.ss[..ss.len()].copy_from_slice(&ss);
            out
        }
    };
}

kat_runner!(run_frodo640_aes, FrodoKem640AesDecapsKey);
kat_runner!(run_frodo640_shake, FrodoKem640ShakeDecapsKey);
kat_runner!(run_frodo976_aes, FrodoKem976AesDecapsKey);
kat_runner!(run_frodo976_shake, FrodoKem976ShakeDecapsKey);
kat_runner!(run_frodo1344_aes, FrodoKem1344AesDecapsKey);
kat_runner!(run_frodo1344_shake, FrodoKem1344ShakeDecapsKey);
kat_runner!(run_efrodo640_aes, EFrodoKem640AesDecapsKey);
kat_runner!(run_efrodo640_shake, EFrodoKem640ShakeDecapsKey);
kat_runner!(run_efrodo976_aes, EFrodoKem976AesDecapsKey);
kat_runner!(run_efrodo976_shake, EFrodoKem976ShakeDecapsKey);
kat_runner!(run_efrodo1344_aes, EFrodoKem1344AesDecapsKey);
kat_runner!(run_efrodo1344_shake, EFrodoKem1344ShakeDecapsKey);

fn runner(name: &str) -> fn(&[u8; 48]) -> KatOut {
    match name {
        "FrodoKEM-640-AES" => run_frodo640_aes,
        "FrodoKEM-640-SHAKE" => run_frodo640_shake,
        "FrodoKEM-976-AES" => run_frodo976_aes,
        "FrodoKEM-976-SHAKE" => run_frodo976_shake,
        "FrodoKEM-1344-AES" => run_frodo1344_aes,
        "FrodoKEM-1344-SHAKE" => run_frodo1344_shake,
        "eFrodoKEM-640-AES" => run_efrodo640_aes,
        "eFrodoKEM-640-SHAKE" => run_efrodo640_shake,
        "eFrodoKEM-976-AES" => run_efrodo976_aes,
        "eFrodoKEM-976-SHAKE" => run_efrodo976_shake,
        "eFrodoKEM-1344-AES" => run_efrodo1344_aes,
        "eFrodoKEM-1344-SHAKE" => run_efrodo1344_shake,
        _ => panic!("unknown set {name}"),
    }
}

/// Checks every digest line whose count satisfies `want`; returns how many
/// lines were checked.
fn check_digests(want: impl Fn(usize) -> bool) -> usize {
    let seeds = kat_seeds();
    let mut checked = 0;
    for line in DIGESTS.lines().filter(|l| !l.starts_with('#')) {
        let f: [&str; 7] = {
            let mut it = line.split(' ');
            core::array::from_fn(|_| it.next().expect("7 fields"))
        };
        let count: usize = f[1].parse().expect("count");
        if !want(count) {
            continue;
        }
        let seed = &seeds[count];
        let mut seed_prefix = [0u8; 4];
        hex_into(f[2], &mut seed_prefix);
        assert_eq!(seed[..4], seed_prefix, "seed derivation, count {count}");

        let out = runner(f[0])(seed);
        let mut d = [0u8; 32];
        hex_into(f[3], &mut d);
        assert_eq!(out.pk, d, "{} count {count}: pk", f[0]);
        hex_into(f[4], &mut d);
        assert_eq!(out.sk, d, "{} count {count}: sk", f[0]);
        hex_into(f[5], &mut d);
        assert_eq!(out.ct, d, "{} count {count}: ct", f[0]);
        hex_into(f[6], &mut d[..out.ss_len]);
        assert_eq!(
            out.ss[..out.ss_len],
            d[..out.ss_len],
            "{} count {count}: ss",
            f[0]
        );
        checked += 1;
    }
    checked
}

/// Counts 0 and 1 of all twelve official KAT files.
#[test]
fn kat_first_counts() {
    assert_eq!(check_digests(|c| c < 2), 24);
}

/// All 100 counts of all twelve official KAT files (1 200 vectors).
#[test]
#[ignore = "slow (1 200 KAT vectors); run with --release -- --ignored"]
fn kat_all_counts() {
    assert_eq!(check_digests(|_| true), 1200);
}

/// Parses `key = hex` lines of a verbatim `.rsp` entry.
fn rsp_field<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(" = ")))
        .expect("field")
}

macro_rules! full_entry_test {
    ($test:ident, $file:literal, $dk:ident, $ek:ident, $ct:ident) => {
        /// Count 0 compared field by field against the verbatim `.rsp` entry.
        #[test]
        fn $test() {
            let text = include_str!($file);
            let mut seed = [0u8; 48];
            hex_into(rsp_field(text, "seed"), &mut seed);
            assert_eq!(seed, kat_seeds()[0]);
            let mut drbg = NistKatDrbg::new(&seed);
            let (dk, ek) = $dk::generate(&mut drbg);
            let (ct, ss) = ek.encapsulate(&mut drbg);

            let mut want_pk = [0u8; $ek::BYTES];
            hex_into(rsp_field(text, "pk"), &mut want_pk);
            assert!(ek.as_bytes() == &want_pk, "pk");
            let mut want_sk = [0u8; $dk::DECAPS_KEY_BYTES];
            hex_into(rsp_field(text, "sk"), &mut want_sk);
            assert!(dk.as_bytes() == &want_sk, "sk");
            let mut want_ct = [0u8; $ct::BYTES];
            hex_into(rsp_field(text, "ct"), &mut want_ct);
            assert!(ct.as_bytes() == &want_ct, "ct");
            let mut want_ss = [0u8; $dk::SHARED_SECRET_BYTES];
            hex_into(rsp_field(text, "ss"), &mut want_ss);
            assert_eq!(ss, want_ss);

            // The byte constructors round-trip the official encodings.
            let dk2 = $dk::from_bytes_validated(want_sk).expect("valid sk");
            let ek2 = $ek::from_bytes(want_pk);
            assert!(ek2 == ek);
            let ct2 = $ct::from_bytes(want_ct);
            assert_eq!(dk2.decapsulate(&ct2), want_ss);
        }
    };
}

full_entry_test!(
    kat_full_frodo640_aes,
    "../../testdata/frodokem_640_aes_count0.rsp",
    FrodoKem640AesDecapsKey,
    FrodoKem640AesEncapsKey,
    FrodoKem640AesCiphertext
);
full_entry_test!(
    kat_full_efrodo640_shake,
    "../../testdata/efrodokem_640_shake_count0.rsp",
    EFrodoKem640ShakeDecapsKey,
    EFrodoKem640ShakeEncapsKey,
    EFrodoKem640ShakeCiphertext
);

/// `SHAKE(ct ‖ s)` with the set's XOF — the implicit-rejection secret.
fn rejection_secret(shake256: bool, ct: &[u8], s: &[u8], out: &mut [u8]) {
    if shake256 {
        let mut h = Shake256::new();
        h.update(ct);
        h.update(s);
        h.finalize_xof().read(out);
    } else {
        let mut h = Shake128::new();
        h.update(ct);
        h.update(s);
        h.finalize_xof().read(out);
    }
}

macro_rules! behaviour_tests {
    ($module:ident, $dk:ident, $ek:ident, $ct:ident, $shake256:expr) => {
        mod $module {
            use super::*;

            fn pair() -> ($dk, $ek) {
                let mut seed = [0u8; $dk::KEYGEN_SEED_BYTES];
                for (i, b) in seed.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(13).wrapping_add(7);
                }
                $dk::from_seed(&seed)
            }

            #[test]
            fn implicit_rejection() {
                let (dk, ek) = pair();
                let (ct, ss) = ek.encapsulate_deterministic(&[0x42; $ek::ENCAPS_SEED_BYTES]);
                let s = &dk.as_bytes()[..$dk::SHARED_SECRET_BYTES];
                // Flip a bit in c1, in c2, and (when present) in the salt.
                let salt = $ek::ENCAPS_SEED_BYTES - $dk::SHARED_SECRET_BYTES;
                let last = if salt > 0 {
                    $ct::BYTES - 1
                } else {
                    $ct::BYTES / 2
                };
                let positions = [0, $ct::BYTES - salt - 1, last];
                for pos in positions {
                    let mut bad = ct.to_bytes();
                    bad[pos] ^= 0x01;
                    let bad = $ct::from_bytes(bad);
                    let got = dk.decapsulate(&bad);
                    assert_ne!(got, ss, "tampered byte {pos} accepted");
                    let mut want = [0u8; $dk::SHARED_SECRET_BYTES];
                    rejection_secret($shake256, bad.as_bytes(), s, &mut want);
                    assert_eq!(got, want, "rejection secret, byte {pos}");
                }
                assert_eq!(dk.decapsulate(&ct), ss);
            }

            #[test]
            fn deterministic_and_randomized() {
                let (dk, ek) = pair();
                let seed = [7u8; $ek::ENCAPS_SEED_BYTES];
                let (c1, s1) = ek.encapsulate_deterministic(&seed);
                let (c2, s2) = ek.encapsulate_deterministic(&seed);
                assert!(c1 == c2 && s1 == s2);
                let mut entropy = [0u8; 48];
                entropy[0] = 1;
                let mut rng = NistKatDrbg::new(&entropy);
                let (c3, s3) = ek.encapsulate(&mut rng);
                assert!(c3 != c1 && s3 != s1);
                assert_eq!(dk.decapsulate(&c3), s3);
            }

            #[test]
            fn byte_constructors() {
                let (dk, ek) = pair();
                assert_eq!(
                    $ek::try_from_slice(&ek.as_bytes()[1..]),
                    Err(Error::InvalidLength)
                );
                assert!($ek::try_from_slice(ek.as_bytes()).unwrap() == ek);
                assert!(matches!(
                    $dk::try_from_slice(&dk.as_bytes()[1..]),
                    Err(Error::InvalidLength)
                ));
                assert!($dk::try_from_slice(dk.as_bytes()).is_ok());
                assert_eq!($ct::try_from_slice(&[0u8; 3]), Err(Error::InvalidLength));

                // A corrupted pkh, or an S entry outside the sampler's
                // range, is rejected by the validating constructor.
                let mut bad = dk.to_bytes();
                bad[$dk::DECAPS_KEY_BYTES - 1] ^= 1;
                assert!(matches!(
                    $dk::from_bytes_validated(bad),
                    Err(Error::InvalidKey)
                ));
                let mut bad = dk.to_bytes();
                let s_off = $dk::SHARED_SECRET_BYTES + $dk::ENCAPS_KEY_BYTES;
                bad[s_off..s_off + 2].copy_from_slice(&0x4000u16.to_le_bytes());
                assert!(matches!(
                    $dk::from_bytes_validated(bad),
                    Err(Error::InvalidKey)
                ));
                // Sampler extremes (±max) are accepted.
                let mut ok = dk.to_bytes();
                ok[s_off..s_off + 2].copy_from_slice(&(-1i16).to_le_bytes());
                assert!($dk::from_bytes_validated(ok).is_ok());
            }
        }
    };
}

behaviour_tests!(
    frodo640_aes,
    FrodoKem640AesDecapsKey,
    FrodoKem640AesEncapsKey,
    FrodoKem640AesCiphertext,
    false
);
behaviour_tests!(
    frodo976_shake,
    FrodoKem976ShakeDecapsKey,
    FrodoKem976ShakeEncapsKey,
    FrodoKem976ShakeCiphertext,
    true
);
behaviour_tests!(
    efrodo640_shake,
    EFrodoKem640ShakeDecapsKey,
    EFrodoKem640ShakeEncapsKey,
    EFrodoKem640ShakeCiphertext,
    false
);
behaviour_tests!(
    efrodo1344_aes,
    EFrodoKem1344AesDecapsKey,
    EFrodoKem1344AesEncapsKey,
    EFrodoKem1344AesCiphertext,
    true
);
