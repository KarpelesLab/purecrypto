//! Official round-4 KATs and API tests.

use alloc::vec;
use alloc::vec::Vec;

use super::params::*;
use super::*;

const KAT: &str = include_str!("../../testdata/mceliece_kat.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Reproduces the first `counts` official KAT entries of `set`: key
/// generation, encapsulation and decapsulation from the PQCgenKAT DRBG
/// seeded with the entry's `seed`, with the reference `randombytes` call
/// pattern (one 32-byte call for keygen, one call per FixedWeight attempt).
#[cfg(feature = "cipher")]
fn run_kat<P: Params>(set: &str, counts: usize) {
    use crate::rng::nist_kat::NistKatDrbg;
    let mut seen = 0;
    for line in KAT.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        if f[0] != set {
            continue;
        }
        let count: usize = f[1].parse().unwrap();
        if count >= counts {
            continue;
        }
        let seed: [u8; 48] = unhex(f[2]).try_into().unwrap();
        let mut drbg = NistKatDrbg::new(&seed);
        let mut delta = [0u8; 32];
        drbg.fill_bytes(&mut delta);

        let mut pk = vec![0u8; P::PK_BYTES];
        let mut sk = vec![0u8; P::SK_BYTES];
        keygen::keypair::<P>(&mut pk, &mut sk, &delta);
        assert_eq!(
            crate::hash::sha3_256(&pk).to_vec(),
            unhex(f[3]),
            "{set} count {count}: pk"
        );
        assert_eq!(
            crate::hash::sha3_256(&sk).to_vec(),
            unhex(f[4]),
            "{set} count {count}: sk"
        );

        let mut ct = vec![0u8; P::CT_BYTES];
        let ss = kem::encap::<P, _>(&mut ct, &pk, &mut drbg);
        assert_eq!(ct, unhex(f[5]), "{set} count {count}: ct");
        assert_eq!(ss.to_vec(), unhex(f[6]), "{set} count {count}: ss");

        assert_eq!(kem::decap::<P>(&sk, &ct), ss, "{set} count {count}: decap");

        // Implicit rejection: a corrupted ciphertext decapsulates to a
        // different, deterministic key.
        ct[0] ^= 1;
        let bad = kem::decap::<P>(&sk, &ct);
        assert_ne!(bad, ss);
        assert_eq!(bad, kem::decap::<P>(&sk, &ct));
        seen += 1;
    }
    assert_eq!(seen, counts.min(10), "{set}: KAT entries found");
}

macro_rules! kat_tests {
    ($($name:ident, $full:ident, $p:ty, $set:literal;)*) => {$(
        /// First official KAT entry.
        #[cfg(feature = "cipher")]
        #[test]
        fn $name() {
            run_kat::<$p>($set, 1);
        }

        /// All ten official KAT entries.
        #[cfg(feature = "cipher")]
        #[test]
        #[ignore = "slow: all 10 official KAT entries (run in release)"]
        fn $full() {
            run_kat::<$p>($set, 10);
        }
    )*};
}

kat_tests! {
    kat_348864, kat_348864_all, P348864, "348864";
    kat_348864f, kat_348864f_all, P348864f, "348864f";
    kat_460896, kat_460896_all, P460896, "460896";
    kat_460896f, kat_460896f_all, P460896f, "460896f";
    kat_6688128, kat_6688128_all, P6688128, "6688128";
    kat_6688128f, kat_6688128f_all, P6688128f, "6688128f";
    kat_6960119, kat_6960119_all, P6960119, "6960119";
    kat_6960119f, kat_6960119f_all, P6960119f, "6960119f";
    kat_8192128, kat_8192128_all, P8192128, "8192128";
    kat_8192128f, kat_8192128f_all, P8192128f, "8192128f";
}

#[test]
fn sizes_match_the_specification() {
    assert_eq!(McEliece348864::PUBLIC_KEY_BYTES, 261_120);
    assert_eq!(McEliece348864::SECRET_KEY_BYTES, 6_492);
    assert_eq!(McEliece348864::CIPHERTEXT_BYTES, 96);
    assert_eq!(McEliece460896f::PUBLIC_KEY_BYTES, 524_160);
    assert_eq!(McEliece460896f::SECRET_KEY_BYTES, 13_608);
    assert_eq!(McEliece460896f::CIPHERTEXT_BYTES, 156);
    assert_eq!(McEliece6688128::PUBLIC_KEY_BYTES, 1_044_992);
    assert_eq!(McEliece6688128::SECRET_KEY_BYTES, 13_932);
    assert_eq!(McEliece6688128::CIPHERTEXT_BYTES, 208);
    assert_eq!(McEliece6960119::PUBLIC_KEY_BYTES, 1_047_319);
    assert_eq!(McEliece6960119::SECRET_KEY_BYTES, 13_948);
    assert_eq!(McEliece6960119::CIPHERTEXT_BYTES, 194);
    assert_eq!(McEliece8192128f::PUBLIC_KEY_BYTES, 1_357_824);
    assert_eq!(McEliece8192128f::SECRET_KEY_BYTES, 14_120);
    assert_eq!(McEliece8192128f::CIPHERTEXT_BYTES, 208);
}

#[test]
fn encoding_checks() {
    // mceliece6960119: mt = 1547 and n - mt = 5413 are not multiples of 8.
    let mut ct = [0u8; 194];
    assert!(McEliece6960119Ciphertext::from_bytes(&ct).is_ok());
    ct[193] = 0x08; // bit 1547 - 1544 = 3 is padding
    assert_eq!(
        McEliece6960119Ciphertext::from_bytes(&ct),
        Err(Error::InvalidEncoding)
    );
    assert_eq!(
        McEliece6960119Ciphertext::from_bytes(&ct[..193]),
        Err(Error::InvalidLength)
    );
    let mut pk = vec![0u8; McEliece6960119::PUBLIC_KEY_BYTES];
    assert!(McEliece6960119PublicKey::from_bytes(&pk).is_ok());
    pk[677 - 1] = 0x20; // last byte of row 0: 5413 % 8 = 5 used bits
    assert_eq!(
        McEliece6960119PublicKey::from_bytes(&pk).unwrap_err(),
        Error::InvalidEncoding
    );
    assert_eq!(
        McEliece348864SecretKey::from_bytes(&[0u8; 10]).unwrap_err(),
        Error::InvalidLength
    );
    let sk = vec![0u8; McEliece348864::SECRET_KEY_BYTES];
    assert_eq!(
        McEliece348864SecretKey::from_bytes(&sk).unwrap_err(),
        Error::InvalidEncoding
    );
}

/// Debug-friendly end-to-end check on the smallest set: one key pair,
/// encapsulation (random and deterministic), decapsulation and the
/// byte-encoding round trips.
#[test]
fn round_trip_348864() {
    let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(&[7u8; 48], b"", b"");
    let (sk, pk) = McEliece348864SecretKey::generate(&mut rng);
    let (ct, ss) = pk.encapsulate(&mut rng);
    assert_eq!(sk.decapsulate(&ct), ss);

    let sk2 = McEliece348864SecretKey::from_bytes(sk.as_bytes()).unwrap();
    let pk2 = McEliece348864PublicKey::from_bytes(&pk.to_bytes()).unwrap();
    let ct2 = McEliece348864Ciphertext::from_bytes(ct.as_bytes()).unwrap();
    assert_eq!(pk2, pk);
    assert_eq!(sk2.decapsulate(&ct2), ss);

    let mut e = [0u8; 3488 / 8];
    for i in 0..64 {
        e[i * 5] |= 1 << (i % 8);
    }
    let (ct3, ss3) = pk.encapsulate_deterministic(&e).unwrap();
    assert_eq!(sk.decapsulate(&ct3), ss3);
    e[0] ^= 2;
    assert_eq!(
        pk.encapsulate_deterministic(&e).unwrap_err(),
        Error::InvalidErrorVector
    );
}
