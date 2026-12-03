//! Known-answer and behavioural tests.
//!
//! The KATs are the official NTRU Prime round-3 files
//! (`ntruprime-20201007/KAT/kem/<set>/kat_kem.rsp`, 100 entries each),
//! reproduced through the NIST `PQCgenKAT` AES-256 CTR_DRBG: the per-count
//! seeds are regenerated from the harness's fixed entropy `0..48`, then each
//! entry runs `keypair` → `enc` → `dec` from `randombytes_init(seed)`.
//! `testdata/ntruprime/kat_first.rsp` holds each set's first entry in full;
//! `kat_digests.txt` holds SHA3-256 digests of `pk`, `sk`, `ct` (and `ss`
//! itself) for every entry.

use super::*;
use crate::hash::{Digest, Sha3_256};
use crate::rng::nist_kat::NistKatDrbg;

const FIRST: &str = include_str!("../../testdata/ntruprime/kat_first.rsp");
const DIGESTS: &str = include_str!("../../testdata/ntruprime/kat_digests.txt");

/// One KAT entry's outputs, in fixed buffers (the tests run without
/// `alloc` too).
struct Out {
    pk: [u8; 2100],
    pkl: usize,
    sk: [u8; 3100],
    skl: usize,
    ct: [u8; 2000],
    ctl: usize,
    ss: [u8; 32],
}

impl Out {
    fn new() -> Self {
        Out {
            pk: [0; 2100],
            pkl: 0,
            sk: [0; 3100],
            skl: 0,
            ct: [0; 2000],
            ctl: 0,
            ss: [0; 32],
        }
    }
}

fn hex_into(s: &str, out: &mut [u8]) -> usize {
    let b = s.as_bytes();
    assert!(b.len().is_multiple_of(2) && b.len() / 2 <= out.len());
    let nib = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("bad hex"),
    };
    for (i, o) in out.iter_mut().take(b.len() / 2).enumerate() {
        *o = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
    }
    b.len() / 2
}

fn sha3(x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(x);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finalize().as_ref());
    out
}

/// Runs one PQCgenKAT_kem entry for `set` from its 48-byte `seed`, checking
/// that decapsulation agrees with encapsulation.
fn run(set: &str, seed: &[u8; 48]) -> Out {
    macro_rules! dispatch {
        ($($name:literal => $dk:ident, $ct:ident;)*) => {
            match set {
                $($name => {
                    let mut rng = NistKatDrbg::new(seed);
                    let (dk, ek) = $dk::generate_unbuffered(&mut rng);
                    let (ct, ss) = ek.encapsulate_unbuffered(&mut rng);
                    assert_eq!(dk.decapsulate(&ct), ss, "{set}: decapsulation mismatch");
                    assert_eq!(dk.encapsulation_key(), ek);
                    let _ = $ct::BYTES;
                    let mut o = Out::new();
                    o.pkl = ek.as_bytes().len();
                    o.pk[..o.pkl].copy_from_slice(ek.as_bytes());
                    let sk = dk.to_bytes();
                    o.skl = sk.len();
                    o.sk[..o.skl].copy_from_slice(&sk);
                    o.ctl = ct.as_bytes().len();
                    o.ct[..o.ctl].copy_from_slice(ct.as_bytes());
                    o.ss = ss;
                    o
                })*
                _ => panic!("unknown set {set}"),
            }
        };
    }
    dispatch! {
        "sntrup653" => Sntrup653DecapsKey, Sntrup653Ciphertext;
        "sntrup761" => Sntrup761DecapsKey, Sntrup761Ciphertext;
        "sntrup857" => Sntrup857DecapsKey, Sntrup857Ciphertext;
        "sntrup953" => Sntrup953DecapsKey, Sntrup953Ciphertext;
        "sntrup1013" => Sntrup1013DecapsKey, Sntrup1013Ciphertext;
        "sntrup1277" => Sntrup1277DecapsKey, Sntrup1277Ciphertext;
        "ntrulpr653" => Ntrulpr653DecapsKey, Ntrulpr653Ciphertext;
        "ntrulpr761" => Ntrulpr761DecapsKey, Ntrulpr761Ciphertext;
        "ntrulpr857" => Ntrulpr857DecapsKey, Ntrulpr857Ciphertext;
        "ntrulpr953" => Ntrulpr953DecapsKey, Ntrulpr953Ciphertext;
        "ntrulpr1013" => Ntrulpr1013DecapsKey, Ntrulpr1013Ciphertext;
        "ntrulpr1277" => Ntrulpr1277DecapsKey, Ntrulpr1277Ciphertext;
    }
}

/// The PQCgenKAT per-count seeds: entropy `0..48`, then one 48-byte
/// `randombytes` call per count.
fn kat_seeds() -> [[u8; 48]; 100] {
    let mut entropy = [0u8; 48];
    for (i, b) in entropy.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut drbg = NistKatDrbg::new(&entropy);
    let mut seeds = [[0u8; 48]; 100];
    for s in seeds.iter_mut() {
        drbg.fill_bytes(s);
    }
    seeds
}

/// Checks `count` entries of the digest file against fresh runs; `filter`
/// picks which `(set, count)` pairs to run.
fn check_digests(filter: impl Fn(&str, usize) -> bool) -> usize {
    let seeds = kat_seeds();
    let mut checked = 0;
    for line in DIGESTS.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let mut it = line.split(' ');
        let set = it.next().unwrap();
        let count: usize = it.next().unwrap().parse().unwrap();
        if !filter(set, count) {
            continue;
        }
        let mut want = [[0u8; 32]; 4];
        for w in want.iter_mut() {
            assert_eq!(hex_into(it.next().unwrap(), w), 32);
        }
        let o = run(set, &seeds[count]);
        assert_eq!(sha3(&o.pk[..o.pkl]), want[0], "{set} count {count}: pk");
        assert_eq!(sha3(&o.sk[..o.skl]), want[1], "{set} count {count}: sk");
        assert_eq!(sha3(&o.ct[..o.ctl]), want[2], "{set} count {count}: ct");
        assert_eq!(o.ss, want[3], "{set} count {count}: ss");
        checked += 1;
    }
    checked
}

#[test]
fn kat_first_entry_all_sets_in_full() {
    let seeds = kat_seeds();
    let mut n = 0;
    for block in FIRST.split("\n\n") {
        let mut set = "";
        let mut seed = [0u8; 48];
        let mut want = Out::new();
        for line in block.lines() {
            if line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once(" = ") else {
                continue;
            };
            match k {
                "set" => set = v,
                "count" => assert_eq!(v, "0"),
                "seed" => assert_eq!(hex_into(v, &mut seed), 48),
                "pk" => want.pkl = hex_into(v, &mut want.pk),
                "sk" => want.skl = hex_into(v, &mut want.sk),
                "ct" => want.ctl = hex_into(v, &mut want.ct),
                "ss" => assert_eq!(hex_into(v, &mut want.ss), 32),
                _ => panic!("unexpected key {k}"),
            }
        }
        if set.is_empty() {
            continue;
        }
        // The regenerated seed matches the file's.
        assert_eq!(seed, seeds[0]);
        let o = run(set, &seed);
        assert_eq!(&o.pk[..o.pkl], &want.pk[..want.pkl], "{set}: pk");
        assert_eq!(&o.sk[..o.skl], &want.sk[..want.skl], "{set}: sk");
        assert_eq!(&o.ct[..o.ctl], &want.ct[..want.ctl], "{set}: ct");
        assert_eq!(o.ss, want.ss, "{set}: ss");
        n += 1;
    }
    assert_eq!(n, 12);
}

#[test]
fn kat_digests_sample() {
    // A few further counts per set in debug builds; the full sweep is the
    // ignored release test below.
    assert_eq!(check_digests(|_, c| c < 6 || c == 57 || c == 99), 96);
}

#[test]
#[ignore = "slow in debug builds: run with `cargo test --release --features ntruprime -- --ignored ntruprime`"]
fn kat_digests_all_counts() {
    assert_eq!(check_digests(|_, _| true), 1200);
}

/// A small deterministic RNG for the behavioural tests.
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

macro_rules! behaviour_test {
    ($name:ident, $dk:ident, $ek:ident, $ct:ident, $lpr:expr) => {
        #[test]
        fn $name() {
            let mut rng = TestRng(0x9e37_79b9_7f4a_7c15);
            let (dk, ek) = $dk::generate(&mut rng);
            let (ct, ss) = ek.encapsulate(&mut rng);
            assert_eq!(dk.decapsulate(&ct), ss);

            // Byte round trips.
            let dk2 = $dk::from_bytes(&dk.to_bytes()).unwrap();
            let ek2 = $ek::from_bytes(&ek.to_bytes()).unwrap();
            let ct2 = $ct::from_bytes(&ct.to_bytes()).unwrap();
            assert_eq!(ek2, ek);
            assert_eq!(dk2.decapsulate(&ct2), ss);
            assert_eq!(dk2.encapsulation_key(), ek);

            // Wrong lengths.
            assert_eq!(
                $ek::from_bytes(&[0u8; 3]).unwrap_err(),
                Error::InvalidLength
            );
            assert_eq!(
                $dk::from_bytes(&[0u8; 3]).unwrap_err(),
                Error::InvalidLength
            );
            assert_eq!(
                $ct::from_bytes(&[0u8; 3]).unwrap_err(),
                Error::InvalidLength
            );

            // Malformed secret keys: a `3` small field, a stale pk hash.
            let mut bad = dk.to_bytes();
            bad[0] |= 3;
            assert_eq!($dk::from_bytes(&bad).unwrap_err(), Error::InvalidSecretKey);
            let mut bad = dk.to_bytes();
            let n = bad.len();
            bad[n - 1] ^= 1;
            assert_eq!($dk::from_bytes(&bad).unwrap_err(), Error::InvalidSecretKey);

            // Implicit rejection: any modified ciphertext (including just
            // the confirmation hash) gives Hash0(rho-input ‖ c'), never the
            // real key.
            let sk = dk.to_bytes();
            for pos in [0, ct.as_bytes().len() - 1] {
                let mut c = ct.to_bytes();
                c[pos] ^= 0x01;
                let c = $ct::from_array(c);
                let k = dk.decapsulate(&c);
                assert_ne!(k, ss);
                let rho_start = <$dk>::ENCAPS_KEY_BYTES + <$dk>::PK_OFFSET;
                let rho = &sk[rho_start..sk.len() - 32];
                let input = if $lpr {
                    let mut x = [0u8; 32];
                    x.copy_from_slice(rho);
                    x
                } else {
                    kem::hash_prefix(3, &[rho])
                };
                assert_eq!(k, kem::hash_prefix(0, &[&input, c.as_bytes()]));
            }
        }
    };
}

behaviour_test!(
    behaviour_sntrup653,
    Sntrup653DecapsKey,
    Sntrup653EncapsKey,
    Sntrup653Ciphertext,
    false
);
behaviour_test!(
    behaviour_sntrup761,
    Sntrup761DecapsKey,
    Sntrup761EncapsKey,
    Sntrup761Ciphertext,
    false
);
behaviour_test!(
    behaviour_sntrup1277,
    Sntrup1277DecapsKey,
    Sntrup1277EncapsKey,
    Sntrup1277Ciphertext,
    false
);
behaviour_test!(
    behaviour_ntrulpr653,
    Ntrulpr653DecapsKey,
    Ntrulpr653EncapsKey,
    Ntrulpr653Ciphertext,
    true
);
behaviour_test!(
    behaviour_ntrulpr761,
    Ntrulpr761DecapsKey,
    Ntrulpr761EncapsKey,
    Ntrulpr761Ciphertext,
    true
);
behaviour_test!(
    behaviour_ntrulpr1277,
    Ntrulpr1277DecapsKey,
    Ntrulpr1277EncapsKey,
    Ntrulpr1277Ciphertext,
    true
);
