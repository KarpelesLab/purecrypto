//! SQIsign tests against the official round-3 KATs (`KAT/*.rsp` of the
//! reference implementation, tag `nist-v3`).

use super::*;

struct KatRecord {
    sk: alloc::vec::Vec<u8>,
    sig: alloc::vec::Vec<u8>,
}

fn unhex(s: &str) -> alloc::vec::Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_kat(text: &str) -> alloc::vec::Vec<KatRecord> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut it = l.split(' ');
            let sk = unhex(it.next().unwrap());
            let sig = unhex(it.next().unwrap());
            KatRecord { sk, sig }
        })
        .collect()
}

/// The `(seed, msg)` stream of `PQCgenKAT_sign.c`.
#[cfg(feature = "cipher")]
fn kat_inputs(n: usize) -> alloc::vec::Vec<([u8; 48], alloc::vec::Vec<u8>)> {
    use crate::rng::RngCore;
    use crate::rng::nist_kat::NistKatDrbg;
    let mut entropy = [0u8; 48];
    for (i, b) in entropy.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut drbg = NistKatDrbg::new(&entropy);
    let mut out = alloc::vec::Vec::new();
    for i in 0..n {
        let mut seed = [0u8; 48];
        drbg.fill_bytes(&mut seed);
        let mut msg = alloc::vec![0u8; 33 * (i + 1)];
        drbg.fill_bytes(&mut msg);
        out.push((seed, msg));
    }
    out
}

const KAT1: &str = include_str!("../../testdata/sqisign/lvl1.kat");
const KAT3: &str = include_str!("../../testdata/sqisign/lvl3.kat");
const KAT5: &str = include_str!("../../testdata/sqisign/lvl5.kat");

macro_rules! verify_kat_test {
    ($name:ident, $kat:expr, $pk:ident, $count:expr) => {
        verify_kat_test!($name, $kat, $pk, $count,);
    };
    ($name:ident, $kat:expr, $pk:ident, $count:expr, $(#[$attr:meta])*) => {
        #[cfg(feature = "cipher")]
        #[test]
        $(#[$attr])*
        fn $name() {
            let recs = parse_kat($kat);
            assert_eq!(recs.len(), 100);
            let inputs = kat_inputs($count);
            for (i, (rec, (_seed, msg))) in recs.iter().zip(inputs.iter()).enumerate() {
                let pk = $pk::from_bytes(&rec.sk[..$pk::LEN]).unwrap();
                assert!(pk.verify(msg, &rec.sig), "count {i}");
                // A flipped message bit must not verify.
                let mut bad = msg.clone();
                bad[0] ^= 1;
                assert!(!pk.verify(&bad, &rec.sig), "count {i} (tampered)");
            }
        }
    };
}

// All 100 official vectors per level, plus a tampered-message rejection each.
verify_kat_test!(verify_kat_lvl1, KAT1, SqisignL1PublicKey, 100);
verify_kat_test!(verify_kat_lvl3, KAT3, SqisignL3PublicKey, 100);
verify_kat_test!(verify_kat_lvl5, KAT5, SqisignL5PublicKey, 100);
