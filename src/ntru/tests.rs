//! NTRU tests: official round-3 KATs (`PQCkemKAT_*.rsp` from the
//! `NIST-PQ-Submission-NTRU-20201016` package) plus behavioural checks.

use super::*;

#[cfg(feature = "cipher")]
fn hex(s: &str) -> impl Iterator<Item = u8> + '_ {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(move |i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
}

#[cfg(feature = "cipher")]
fn hex_array<const L: usize>(s: &str) -> [u8; L] {
    let mut out = [0u8; L];
    let mut n = 0;
    for (o, b) in out.iter_mut().zip(hex(s)) {
        *o = b;
        n += 1;
    }
    assert_eq!(n, L);
    assert_eq!(s.len(), 2 * L);
    out
}

#[cfg(feature = "cipher")]
fn hex_eq(bytes: &[u8], s: &str) -> bool {
    bytes.len() * 2 == s.len() && bytes.iter().copied().eq(hex(s))
}

macro_rules! set_tests {
    ($modname:ident, $file:literal, $marker:ident, $dk:ident, $ek:ident, $ct:ident) => {
        mod $modname {
            use super::*;

            #[cfg(feature = "cipher")]
            const FULL: &str = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/ntru/",
                $file,
                "_full.rsp"
            ));
            #[cfg(feature = "cipher")]
            const DIGESTS: &str = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/ntru/",
                $file,
                "_digests.txt"
            ));

            /// Runs one KAT count: `(pk, sk, ct, ss)` from the KAT DRBG.
            #[cfg(feature = "cipher")]
            fn run(seed: &[u8; 48]) -> ($ek, $dk, $ct, [u8; 32]) {
                let mut rng = crate::rng::nist_kat::NistKatDrbg::new(seed);
                let (dk, ek) = $dk::generate(&mut rng);
                let (ct, ss) = ek.encapsulate(&mut rng);
                assert_eq!(dk.decapsulate(&ct), ss, "decapsulation mismatch");
                (ek, dk, ct, ss)
            }

            #[cfg(feature = "cipher")]
            #[test]
            fn kat_full_entries() {
                let mut seen = 0;
                for block in FULL.split("\n\n").filter(|b| b.contains("seed")) {
                    let field = |k: &str| {
                        block
                            .lines()
                            .find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix(" = ")))
                            .expect("field")
                    };
                    let (ek, dk, ct, ss) = run(&hex_array(field("seed")));
                    assert!(hex_eq(&ek.to_bytes(), field("pk")), "pk");
                    assert!(hex_eq(&dk.to_bytes(), field("sk")), "sk");
                    assert!(hex_eq(&ct.to_bytes(), field("ct")), "ct");
                    assert!(hex_eq(&ss, field("ss")), "ss");
                    seen += 1;
                }
                assert_eq!(seen, 2);
            }

            #[cfg(feature = "cipher")]
            fn kat_digests(limit: usize) {
                use crate::hash::sha3_256;
                let mut seen = 0;
                for line in DIGESTS.lines().filter(|l| !l.starts_with('#')).take(limit) {
                    let f: [&str; 6] = {
                        let mut it = line.split(' ');
                        core::array::from_fn(|_| it.next().expect("column"))
                    };
                    let (ek, dk, ct, ss) = run(&hex_array(f[1]));
                    assert!(
                        hex_eq(&sha3_256(&ek.to_bytes()), f[2]),
                        "pk, count {}",
                        f[0]
                    );
                    assert!(
                        hex_eq(&sha3_256(&dk.to_bytes()), f[3]),
                        "sk, count {}",
                        f[0]
                    );
                    assert!(
                        hex_eq(&sha3_256(&ct.to_bytes()), f[4]),
                        "ct, count {}",
                        f[0]
                    );
                    assert!(hex_eq(&sha3_256(&ss), f[5]), "ss, count {}", f[0]);
                    seen += 1;
                }
                assert_eq!(seen, limit);
            }

            #[cfg(feature = "cipher")]
            #[test]
            fn kat_digests_first() {
                kat_digests(3);
            }

            #[cfg(feature = "cipher")]
            #[test]
            #[ignore = "all 100 official KAT counts; run with --release --ignored"]
            fn kat_digests_all() {
                kat_digests(100);
            }

            #[test]
            fn sizes() {
                assert_eq!($ek::BYTES, $marker::ENCAPS_KEY_BYTES);
                assert_eq!($dk::BYTES, $marker::DECAPS_KEY_BYTES);
                assert_eq!($ct::BYTES, $marker::CIPHERTEXT_BYTES);
            }

            #[test]
            fn implicit_rejection_and_parsing() {
                let mut seed = [0u8; $marker::SEED_BYTES];
                for (i, b) in seed.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(97).wrapping_add(13);
                }
                let prf = [0x5au8; PRF_KEY_BYTES];
                let (dk, ek) = $dk::from_seed(&seed, &prf);
                seed.reverse();
                let (ct, ss) = ek.encapsulate_deterministic(&seed);
                assert_eq!(dk.decapsulate(&ct), ss);

                // Round trips through the parsers.
                let dk2 = $dk::from_slice(&dk.to_bytes()).expect("sk");
                let ek2 = $ek::from_slice(&ek.to_bytes()).expect("pk");
                let ct2 = $ct::from_slice(&ct.to_bytes()).expect("ct");
                assert_eq!(ek2, ek);
                assert_eq!(dk2.decapsulate(&ct2), ss);
                assert_eq!($ek::from_slice(&[0u8; 3]), Err(Error::InvalidLength));
                assert!(matches!(
                    $dk::from_slice(&[0u8; 3]),
                    Err(Error::InvalidLength)
                ));
                assert_eq!($ct::from_slice(&[]), Err(Error::InvalidLength));
                let mut bad = dk.to_bytes();
                bad[0] = 0xff; // 0xff > 3^5 - 1
                assert!(matches!($dk::from_slice(&bad), Err(Error::InvalidEncoding)));

                // A modified ciphertext is implicitly rejected:
                // ss = SHA3-256(prf || ct).
                let mut bytes = ct.to_bytes();
                bytes[7] ^= 0x10;
                let mut h = [0u8; PRF_KEY_BYTES + $ct::BYTES];
                h[..PRF_KEY_BYTES].copy_from_slice(&prf);
                h[PRF_KEY_BYTES..].copy_from_slice(&bytes);
                let rejected = dk.decapsulate(&$ct::from_bytes(bytes));
                assert_ne!(rejected, ss);
                assert_eq!(rejected, crate::hash::sha3_256(&h));
            }
        }
    };
}

set_tests!(
    hps2048509,
    "ntruhps2048509",
    NtruHps2048509,
    NtruHps2048509DecapsKey,
    NtruHps2048509EncapsKey,
    NtruHps2048509Ciphertext
);
set_tests!(
    hps2048677,
    "ntruhps2048677",
    NtruHps2048677,
    NtruHps2048677DecapsKey,
    NtruHps2048677EncapsKey,
    NtruHps2048677Ciphertext
);
set_tests!(
    hps4096821,
    "ntruhps4096821",
    NtruHps4096821,
    NtruHps4096821DecapsKey,
    NtruHps4096821EncapsKey,
    NtruHps4096821Ciphertext
);
set_tests!(
    hrss701,
    "ntruhrss701",
    NtruHrss701,
    NtruHrss701DecapsKey,
    NtruHrss701EncapsKey,
    NtruHrss701Ciphertext
);
