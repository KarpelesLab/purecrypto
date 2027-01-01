//! SQIsign tests against the official round-3 KATs (`KAT/*.rsp` of the
//! reference implementation, tag `nist-v3`).
//!
//! `testdata/sqisign/lvlN.kat` keeps, per `count`, the secret key (which
//! starts with the public key) and the detached signature; the `seed` and
//! `msg` fields are regenerated from the `PQCgenKAT_sign.c` DRBG stream, and
//! the full-KAT tests rebuild the whole `.rsp` text and compare its SHA-256
//! with the digest of the official file recorded in the `.kat` header.

use super::*;
#[cfg(feature = "cipher")]
use alloc::string::String;
use alloc::vec::Vec;

struct KatRecord {
    sk: Vec<u8>,
    sig: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[cfg(feature = "cipher")]
fn hex_upper(b: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(2 * b.len());
    for x in b {
        write!(s, "{x:02X}").unwrap();
    }
    s
}

fn parse_kat(text: &str) -> Vec<KatRecord> {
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

#[cfg(feature = "cipher")]
fn rsp_digest(text: &str) -> Vec<u8> {
    let line = text
        .lines()
        .find(|l| l.starts_with("# rsp-sha256 "))
        .unwrap();
    unhex(line.trim_start_matches("# rsp-sha256 "))
}

/// The `(seed, msg)` stream of `PQCgenKAT_sign.c`.
#[cfg(feature = "cipher")]
fn kat_inputs(n: usize) -> Vec<([u8; 48], Vec<u8>)> {
    use crate::rng::RngCore;
    use crate::rng::nist_kat::NistKatDrbg;
    let mut entropy = [0u8; 48];
    for (i, b) in entropy.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut drbg = NistKatDrbg::new(&entropy);
    let mut out = Vec::new();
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
#[cfg(feature = "cipher")]
const KAT3: &str = include_str!("../../testdata/sqisign/lvl3.kat");
#[cfg(feature = "cipher")]
const KAT5: &str = include_str!("../../testdata/sqisign/lvl5.kat");

macro_rules! verify_kat_test {
    ($name:ident, $kat:expr, $pk:ident) => {
        /// All 100 official vectors, plus tampered-message and
        /// tampered-signature rejections for each.
        #[cfg(feature = "cipher")]
        #[test]
        fn $name() {
            let recs = parse_kat($kat);
            assert_eq!(recs.len(), 100);
            let inputs = kat_inputs(100);
            for (i, (rec, (_seed, msg))) in recs.iter().zip(inputs.iter()).enumerate() {
                let pk = $pk::from_bytes(&rec.sk[..$pk::LEN]).unwrap();
                assert!(pk.verify(msg, &rec.sig), "count {i}");
                let mut bad = msg.clone();
                bad[0] ^= 1;
                assert!(!pk.verify(&bad, &rec.sig), "count {i} (tampered msg)");
                let mut bad_sig = rec.sig.clone();
                bad_sig[$pk::SIGNATURE_LEN - 3] ^= 1;
                assert!(!pk.verify(msg, &bad_sig), "count {i} (tampered sig)");
            }
        }
    };
}

verify_kat_test!(verify_kat_lvl1, KAT1, SqisignL1PublicKey);
verify_kat_test!(verify_kat_lvl3, KAT3, SqisignL3PublicKey);
verify_kat_test!(verify_kat_lvl5, KAT5, SqisignL5PublicKey);

/// Runs `PQCgenKAT_sign.c` for the first `n` counts: key generation and
/// signing from the per-count DRBG, compared with the stored vectors; when
/// `n == 100` also rebuilds the `.rsp` text and checks its digest. Signing
/// goes through the unhedged core, with the reference's `randombytes` draw.
#[cfg(feature = "cipher")]
macro_rules! sign_kat {
    ($kat:expr, $sk:ident, $pk:ident, $name:literal, $n:expr) => {{
        use crate::rng::RngCore;
        use crate::rng::nist_kat::NistKatDrbg;
        use core::fmt::Write;
        let recs = parse_kat($kat);
        let inputs = kat_inputs($n);
        let mut rsp = String::new();
        rsp.push_str(concat!("# ", $name, "\n\n"));
        for (i, (rec, (seed, msg))) in recs.iter().zip(inputs.iter()).enumerate() {
            let mut drbg = NistKatDrbg::new(seed);
            let (sk, pk) = $sk::generate(&mut drbg);
            assert_eq!(hex_upper(sk.to_bytes()), hex_upper(&rec.sk), "sk, count {i}");
            assert_eq!(pk.to_bytes(), &rec.sk[..$pk::LEN], "pk, count {i}");
            let mut sig_seed = [0u8; SEED_SIZE];
            drbg.fill_bytes(&mut sig_seed);
            let sig = sk.sign_with_seed(&sig_seed, msg).unwrap();
            assert_eq!(hex_upper(&sig), hex_upper(&rec.sig), "sig, count {i}");
            assert!(pk.verify(msg, &sig), "verify, count {i}");
            write!(
                rsp,
                "count = {i}\nseed = {}\nmlen = {}\nmsg = {}\npk = {}\nsk = {}\nsmlen = {}\nsm = {}{}\n\n",
                hex_upper(seed),
                msg.len(),
                hex_upper(msg),
                hex_upper(pk.to_bytes()),
                hex_upper(sk.to_bytes()),
                sig.len() + msg.len(),
                hex_upper(&sig),
                hex_upper(msg)
            )
            .unwrap();
        }
        if $n == 100 {
            assert_eq!(crate::hash::sha256(rsp.as_bytes()).to_vec(), rsp_digest($kat), "rsp digest");
        }
    }};
}

// Debug-profile smoke tests: the first official vector of each level
// (key generation + signing + verification).
#[cfg(feature = "cipher")]
#[test]
fn sign_kat_lvl1_first() {
    sign_kat!(
        KAT1,
        SqisignL1PrivateKey,
        SqisignL1PublicKey,
        "SQIsign_p324_3",
        1
    );
}

#[cfg(feature = "cipher")]
#[test]
fn sign_kat_lvl3_first() {
    sign_kat!(
        KAT3,
        SqisignL3PrivateKey,
        SqisignL3PublicKey,
        "SQIsign_p500_27",
        1
    );
}

#[cfg(feature = "cipher")]
#[test]
fn sign_kat_lvl5_first() {
    sign_kat!(
        KAT5,
        SqisignL5PrivateKey,
        SqisignL5PublicKey,
        "SQIsign_p664_17",
        1
    );
}

// The complete official KAT files, byte for byte (run with `--release
// --ignored`).
#[cfg(feature = "cipher")]
#[test]
#[ignore = "slow: 100 key generations and signatures; run with --release --ignored"]
fn sign_kat_lvl1_full() {
    sign_kat!(
        KAT1,
        SqisignL1PrivateKey,
        SqisignL1PublicKey,
        "SQIsign_p324_3",
        100
    );
}

#[cfg(feature = "cipher")]
#[test]
#[ignore = "slow: 100 key generations and signatures; run with --release --ignored"]
fn sign_kat_lvl3_full() {
    sign_kat!(
        KAT3,
        SqisignL3PrivateKey,
        SqisignL3PublicKey,
        "SQIsign_p500_27",
        100
    );
}

#[cfg(feature = "cipher")]
#[test]
#[ignore = "slow: 100 key generations and signatures; run with --release --ignored"]
fn sign_kat_lvl5_full() {
    sign_kat!(
        KAT5,
        SqisignL5PrivateKey,
        SqisignL5PublicKey,
        "SQIsign_p664_17",
        100
    );
}

/// The public `sign` derives its seed from the RNG output, the secret key
/// and the message: with an RNG that repeats itself, two messages (or two
/// keys) still get unrelated seeds, and so commitments.
#[test]
fn signing_seed_is_hedged() {
    struct Stuck;
    impl RngCore for Stuck {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(7);
        }
    }
    impl CryptoRng for Stuck {}

    let rnd = [7u8; SEED_SIZE];
    let label = "purecrypto/SQIsign-I/hedge/v1";
    let secret: [u8; lvl1::params::SECRETKEY_BYTES - lvl1::params::PUBLICKEY_BYTES] =
        core::array::from_fn(|i| i as u8);
    let seed = hedged_seed(label, &rnd, &secret, b"abc");
    // Computed with Python's hashlib.
    assert_eq!(
        seed[..],
        unhex(
            "fe59e69475d82a6e330e1cb103c8bf0ff863886d4d0fb4f1a1a2a72ee7ff9618796ec1315abe715d65621811d27ddbdc"
        )
    );
    assert_ne!(*seed, *hedged_seed(label, &rnd, &secret, b"abd"));
    assert_ne!(*seed, *hedged_seed(label, &rnd, &secret[1..], b"abc"));
    assert_ne!(*seed, *hedged_seed(label, &[8; SEED_SIZE], &secret, b"abc"));

    let rec = parse_kat(KAT1).swap_remove(0);
    let sk = SqisignL1PrivateKey::from_bytes(&rec.sk).unwrap();
    let pk = sk.public_key();
    let secret = &rec.sk[SqisignL1PublicKey::LEN..];
    for msg in [&b"first"[..], b"second"] {
        let sig = sk.sign(&mut Stuck, msg).unwrap();
        assert!(pk.verify(msg, &sig));
        let seed = hedged_seed(label, &rnd, secret, msg);
        assert_eq!(sk.sign_with_seed(&seed, msg).unwrap(), sig);
        assert_ne!(sk.sign_with_seed(&rnd, msg).unwrap(), sig);
    }
}

#[test]
fn rejects_bad_lengths_and_noncanonical() {
    let recs = parse_kat(KAT1);
    let pkb = &recs[0].sk[..SqisignL1PublicKey::LEN];
    assert_eq!(
        SqisignL1PublicKey::from_bytes(&pkb[1..]).unwrap_err(),
        Error::InvalidLength
    );
    let mut bad = pkb.to_vec();
    // p = 3·2^324 − 1: an all-ones real part is ≥ p.
    for b in bad[..lvl1::params::FP_ENCODED_BYTES].iter_mut() {
        *b = 0xff;
    }
    assert_eq!(
        SqisignL1PublicKey::from_bytes(&bad).unwrap_err(),
        Error::Malformed
    );
    let pk = SqisignL1PublicKey::from_bytes(pkb).unwrap();
    assert!(!pk.verify(b"m", &recs[0].sig[1..]));
    assert_eq!(
        SqisignL1PrivateKey::from_bytes(&recs[0].sk[1..]).unwrap_err(),
        Error::InvalidLength
    );
    let sk = SqisignL1PrivateKey::from_bytes(&recs[0].sk).unwrap();
    assert_eq!(sk.public_key(), pk);
}

/// Runs `f` on its own thread and fails if it takes longer than a minute
/// (a hostile input must not keep the verifier busy; without the limit a
/// regression would hang the whole suite instead of failing).
#[cfg(feature = "std")]
fn within_a_minute<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// A curve coefficient with `Re(A²) = 2` makes every candidate of the
/// torsion-basis hint search a square, and the hint byte `0x01` starts that
/// search: verification must give up and reject, for the signature's
/// auxiliary curve as for the public key. `A = √2 = 2^((p+1)/4) mod p` is
/// canonical and not `±2`, so nothing rejects it earlier.
#[cfg(feature = "std")]
macro_rules! hint_search_terminates_test {
    ($name:ident, $lvl:ident, $kat:expr, $pk:ident) => {
        #[test]
        fn $name() {
            use $lvl::fp::Fp;
            use $lvl::params::{FP_ENCODED_BYTES, FP2_ENCODED_BYTES};
            let rec = parse_kat($kat).swap_remove(0);
            let root = Fp::set_small(2).sqrt();
            assert_ne!(root.sqr().is_equal(&Fp::set_small(2)), 0);
            let mut a = [0u8; FP2_ENCODED_BYTES];
            root.encode(&mut a[..FP_ENCODED_BYTES]);

            let pk = $pk::from_bytes(&rec.sk[..$pk::LEN]).unwrap();
            let mut sig = rec.sig.clone();
            sig[..FP2_ENCODED_BYTES].copy_from_slice(&a);
            sig[$pk::SIGNATURE_LEN - 2] = 0x01;
            assert!(!within_a_minute("hostile E_aux", move || pk.verify(b"m", &sig)));

            let mut pkb = [0u8; $pk::LEN];
            pkb[..FP2_ENCODED_BYTES].copy_from_slice(&a);
            pkb[FP2_ENCODED_BYTES] = 0x01;
            let pk = $pk::from_bytes(&pkb).unwrap();
            let sig = rec.sig.clone();
            assert!(!within_a_minute("hostile public key", move || pk.verify(b"m", &sig)));
        }
    };
}

#[cfg(feature = "std")]
hint_search_terminates_test!(hint_search_terminates_lvl1, lvl1, KAT1, SqisignL1PublicKey);
#[cfg(all(feature = "std", feature = "cipher"))]
hint_search_terminates_test!(hint_search_terminates_lvl3, lvl3, KAT3, SqisignL3PublicKey);
#[cfg(all(feature = "std", feature = "cipher"))]
hint_search_terminates_test!(hint_search_terminates_lvl5, lvl5, KAT5, SqisignL5PublicKey);

/// The exact level-I encodings of the hostile auxiliary curve, so that the
/// test above does not rest on the field code alone.
#[cfg(feature = "std")]
#[test]
fn hint_search_terminates_lvl1_bytes() {
    const SQRT2: &str =
        "b852d6a4b2a807efe7b9cd802e594e3dd348ca25ff61d22b2c1a42cfb936227bf8b5d6ca3aa4a6da05";
    let rec = parse_kat(KAT1).swap_remove(0);
    let pk = SqisignL1PublicKey::from_bytes(&rec.sk[..SqisignL1PublicKey::LEN]).unwrap();
    let mut sig = rec.sig.clone();
    sig[..41].copy_from_slice(&unhex(SQRT2));
    sig[41..82].fill(0);
    sig[198] = 0x01;
    assert!(!within_a_minute("hostile E_aux", move || pk.verify(b"m", &sig)));
}

/// Documents a known property, not a bug to be "fixed" silently: SQIsign
/// signatures are **not strongly unforgeable**. In each basis-change matrix
/// entry the top bit (`2^(f−1)`, `f = RESPONSE_BITS + HD_EXTRA_TORSION`) is
/// unconstrained once the first nonzero entry is fixed; setting it shifts
/// the kernel generator by a 2-torsion point, leaving the kernel, and so the
/// recovered commitment and challenge, unchanged. The reference verifier
/// accepts these encodings too and honest reference signers emit arbitrary
/// values in that bit, so rejecting them would break interoperability. If
/// this test starts failing, verification acceptance changed: make sure that
/// was deliberate and update the module docs.
#[cfg(feature = "cipher")]
#[test]
fn signatures_are_malleable() {
    use lvl1::params::{FP2_ENCODED_BYTES, HD_EXTRA_TORSION, RESPONSE_BITS, RESPONSE_BYTES};
    let recs = parse_kat(KAT1);
    let inputs = kat_inputs(1);
    let msg = &inputs[0].1;
    let pk = SqisignL1PublicKey::from_bytes(&recs[0].sk[..SqisignL1PublicKey::LEN]).unwrap();
    assert!(pk.verify(msg, &recs[0].sig));
    let top = RESPONSE_BITS + HD_EXTRA_TORSION - 1;
    let mut sig = recs[0].sig.clone();
    for e in 1..4 {
        sig[FP2_ENCODED_BYTES + RESPONSE_BYTES * e + top / 8] ^= 1 << (top % 8);
    }
    assert_ne!(sig, recs[0].sig);
    assert!(
        pk.verify(msg, &sig),
        "a second encoding of the same signature verifies (not SUF-CMA)"
    );
}

/// Every official secret key passes the structural checks of `from_bytes`.
#[test]
fn kat_secret_keys_are_well_formed() {
    for rec in parse_kat(KAT1) {
        SqisignL1PrivateKey::from_bytes(&rec.sk).unwrap();
    }
    #[cfg(feature = "cipher")]
    {
        for rec in parse_kat(KAT3) {
            SqisignL3PrivateKey::from_bytes(&rec.sk).unwrap();
        }
        for rec in parse_kat(KAT5) {
            SqisignL5PrivateKey::from_bytes(&rec.sk).unwrap();
        }
    }
}

/// Corrupted secret keys are rejected on import, and signing from their raw
/// bytes fails cleanly (it used to divide by zero or loop forever).
#[test]
fn corrupted_secret_keys_fail_cleanly() {
    use lvl1::params::{FP_ENCODED_BYTES, PUBLICKEY_BYTES, SIGNATURE_BYTES};
    let recs = parse_kat(KAT1);
    let mat = PUBLICKEY_BYTES + 3 * FP_ENCODED_BYTES;
    for n in 0..5 {
        let mut skb = recs[0].sk.clone();
        match n {
            // zeroed basis-change matrix
            0 => skb[mat..].fill(0),
            // zero ideal norm
            1 => skb[PUBLICKEY_BYTES..PUBLICKEY_BYTES + FP_ENCODED_BYTES].fill(0),
            // even ideal norm
            2 => skb[PUBLICKEY_BYTES] &= 0xfe,
            // whole secret ideal zeroed
            3 => skb[PUBLICKEY_BYTES..mat].fill(0),
            // ideal coordinate no longer matching the norm
            _ => skb[PUBLICKEY_BYTES + FP_ENCODED_BYTES] ^= 1,
        }
        assert_eq!(
            SqisignL1PrivateKey::from_bytes(&skb).unwrap_err(),
            Error::Malformed,
            "corruption {n}"
        );
        let mut sig = [0u8; SIGNATURE_BYTES];
        assert!(
            !lvl1::sign::sign(&[n as u8; SEED_SIZE], &skb, b"m", &mut sig),
            "corruption {n}"
        );
    }
}

/// A structurally valid secret key that does not match its public key
/// (secret ideal of norm 3) fails to sign, without panicking.
#[test]
fn mismatched_secret_key_does_not_panic() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use lvl1::params::{FP_ENCODED_BYTES, PUBLICKEY_BYTES};
    let recs = parse_kat(KAT1);
    let mut skb = recs[0].sk.clone();
    skb[PUBLICKEY_BYTES..PUBLICKEY_BYTES + 3 * FP_ENCODED_BYTES].fill(0);
    skb[PUBLICKEY_BYTES] = 3;
    let sk = SqisignL1PrivateKey::from_bytes(&skb).unwrap();
    let mut rng = HmacDrbg::<Sha256>::new(b"sqisign mismatched key", &[], &[]);
    assert_eq!(sk.sign(&mut rng, b"m"), Err(Error::SigningFailed));
}

/// Two honest key pairs with their secret parts exchanged: every step of
/// signing succeeds and only the check of the finished signature can tell
/// that it does not verify. It must not be released.
#[test]
fn unverifiable_signatures_are_not_released() {
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use lvl1::params::{PUBLICKEY_BYTES, SIGNATURE_BYTES};
    let recs = parse_kat(KAT1);
    let mut skb = recs[0].sk.clone();
    skb[..PUBLICKEY_BYTES].copy_from_slice(&recs[1].sk[..PUBLICKEY_BYTES]);
    let sk = SqisignL1PrivateKey::from_bytes(&skb).unwrap();
    let mut rng = HmacDrbg::<Sha256>::new(b"sqisign swapped keys", &[], &[]);
    assert_eq!(sk.sign(&mut rng, b"m"), Err(Error::SigningFailed));
    let mut sig = [0xaau8; SIGNATURE_BYTES];
    assert!(!lvl1::sign::sign(&[7; SEED_SIZE], &skb, b"m", &mut sig));
    assert_eq!(sig, [0u8; SIGNATURE_BYTES]);
    // The same secret part with its own public key signs.
    assert!(lvl1::sign::sign(
        &[7; SEED_SIZE],
        &recs[0].sk,
        b"m",
        &mut sig
    ));
}
