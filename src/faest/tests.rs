//! FAEST tests: the official NIST round-3 KATs, table self-checks, and
//! round-trip / tamper tests.

use alloc::string::String;
use alloc::vec::Vec;

use super::params::{Params, SETS};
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

/// The `.rsp` file name stem of a set.
fn kat_name(set: ParamSet) -> &'static str {
    match set {
        ParamSet::Faest128s => "128s",
        ParamSet::Faest128f => "128f",
        ParamSet::Faest192s => "192s",
        ParamSet::Faest192f => "192f",
        ParamSet::Faest256s => "256s",
        ParamSet::Faest256f => "256f",
        ParamSet::FaestEm128s => "em_128s",
        ParamSet::FaestEm128f => "em_128f",
        ParamSet::FaestEm192s => "em_192s",
        ParamSet::FaestEm192f => "em_192f",
        ParamSet::FaestEm256s => "em_256s",
        ParamSet::FaestEm256f => "em_256f",
    }
}

const DIGESTS: &str = include_str!("../../testdata/faest/faest_kat_digests.txt");

/// The `(seed, msg)` of every count of a `PQCgenKAT_sign` run: the master
/// DRBG on entropy `0..47` emits `seed` (48 bytes) then `msg`
/// (`33 · (count + 1)` bytes) per count.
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

/// Runs `crypto_sign_keypair` + `crypto_sign` + `crypto_sign_open` of the
/// reference harness for one count: returns `(pk, sk, sm)`.
fn run_kat(set: ParamSet, seed: &[u8; 48], msg: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use crate::rng::nist_kat::NistKatDrbg;
    let mut drbg = NistKatDrbg::new(seed);
    let (sk, pk) = PrivateKey::generate(set, &mut drbg);
    let sig = sk.sign(&mut drbg, msg);
    assert!(
        pk.verify(msg, &sig),
        "{}: own signature rejected",
        set.name()
    );
    let mut sm = msg.to_vec();
    sm.extend_from_slice(&sig);
    (pk.to_bytes().to_vec(), sk.to_bytes().to_vec(), sm)
}

/// Checks counts `counts` of `set` against the digest file.
fn check_digests(set: ParamSet, counts: core::ops::Range<usize>) {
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

    // The KAT signature verifies through the parsed public key, and the
    // parsed private key re-derives the same public key.
    let pk2 = PublicKey::from_bytes(set, &pk).expect("pk");
    assert!(pk2.verify(&msg, &sm[msg.len()..]));
    let sk2 = PrivateKey::from_bytes(set, &sk).expect("sk");
    assert_eq!(sk2.public_key(), pk2);
}

#[test]
fn kat_faest_128f_count0_full() {
    check_full_entry(
        ParamSet::Faest128f,
        include_str!("../../testdata/faest/faest_128f_count0.rsp"),
    );
}

#[test]
fn kat_faest_em_128f_count0_full() {
    check_full_entry(
        ParamSet::FaestEm128f,
        include_str!("../../testdata/faest/faest_em_128f_count0.rsp"),
    );
}

/// One count of every set (debug-friendly: the `f` sets and λ = 128 `s`).
#[test]
fn kat_digests_first_count() {
    for set in [
        ParamSet::Faest128s,
        ParamSet::Faest192f,
        ParamSet::Faest256f,
        ParamSet::FaestEm128s,
        ParamSet::FaestEm192f,
        ParamSet::FaestEm256f,
    ] {
        check_digests(set, 1..2);
    }
}

/// All 100 counts of all twelve sets (run with `--release --ignored`).
#[test]
#[ignore = "slow: 1200 FAEST key generations + signatures; run in release"]
fn kat_digests_all() {
    for set in ParamSet::ALL {
        check_digests(set, 0..100);
    }
}

/// Differential check against signatures produced by the reference C
/// implementation (`faest-ref`), read from the file named by
/// `FAEST_DIFF_VECTORS`: lines `set sk msg rho sig` in hex (`-` = empty).
/// Covers what the KATs do not: empty messages, no `rho` (deterministic
/// signing) and a non-standard `rho` length.
#[cfg(feature = "std")]
#[test]
#[ignore = "needs FAEST_DIFF_VECTORS from a local reference build"]
fn differential_vs_reference() {
    let path = std::env::var("FAEST_DIFF_VECTORS").expect("FAEST_DIFF_VECTORS");
    let data = std::fs::read_to_string(path).expect("read vectors");
    let unhex = |s: &str| if s == "-" { Vec::new() } else { hex(s) };
    let mut n = 0;
    for line in data.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let set = ParamSet::ALL[f[0].parse::<usize>().expect("set")];
        let sk = PrivateKey::from_bytes(set, &unhex(f[1])).expect("sk");
        let (msg, rho, sig) = (unhex(f[2]), unhex(f[3]), unhex(f[4]));
        assert_eq!(sk.sign_with_rho(&msg, &rho), sig, "{} line {n}", set.name());
        assert!(sk.public_key().verify(&msg, &sig));
        n += 1;
    }
    assert!(n > 0);
}

#[test]
fn table_layout_matches_parameters() {
    for p in SETS.iter() {
        let (need, have) = p.table_bytes();
        assert_eq!(need, have, "{}", p.name);
        assert_eq!(p.l(), (0..p.tau).map(|i| p.leaves(i)).sum::<usize>());
        let ellb = p.ell / 8;
        assert_eq!(
            (p.tau - 1) * ellb
                + super::params::N_MASK * p.n_mult_bytes()
                + 4 * p.lambda_bytes()
                + ellb
                + (super::params::D_ZK - 1) * p.lambda_bytes()
                + p.com_size() * p.tau
                + p.t_open * p.lambda_bytes()
                + p.lambda_bytes()
                + 16
                + 4,
            p.sig_size,
            "{}",
            p.name
        );
    }
}

/// Polynomial helpers over GF(2) on `u64`-limb vectors, for the table
/// self-check.
fn pmul(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = alloc::vec![0u64; a.len() + b.len()];
    for (i, &ai) in a.iter().enumerate() {
        for bit in 0..64 {
            if (ai >> bit) & 1 == 1 {
                let s = 64 * i + bit;
                for (j, &bj) in b.iter().enumerate() {
                    let w = s / 64 + j;
                    let o = s % 64;
                    out[w] ^= bj << o;
                    if o != 0 {
                        out[w + 1] ^= bj >> (64 - o);
                    }
                }
            }
        }
    }
    out
}

fn deg(a: &[u64]) -> Option<usize> {
    (0..64 * a.len())
        .rev()
        .find(|&i| (a[i / 64] >> (i % 64)) & 1 == 1)
}

fn pmod(a: &[u64], m: &[u64]) -> Vec<u64> {
    let mut r = a.to_vec();
    let dm = deg(m).expect("nonzero modulus");
    while let Some(d) = deg(&r) {
        if d < dm {
            break;
        }
        let s = d - dm;
        for (j, &mj) in m.iter().enumerate() {
            let w = s / 64 + j;
            let o = s % 64;
            if w < r.len() {
                r[w] ^= mj << o;
            }
            if o != 0 && w + 1 < r.len() {
                r[w + 1] ^= mj >> (64 - o);
            }
        }
    }
    r
}

/// Appendix B.6: `ToBits(x^i · Δ) = W_tree · res_τ(x^i, Δ) ⊕ W_gate · ((F ·
/// x^i) ∗ (G · e_j))` on every basis pair, plus the CRT property of `W_crt`.
fn check_tables(p: &Params, stride_i: usize, stride_j: usize) {
    let lambda = p.lambda;
    let nd = p.n_delta();
    let limbs = lambda / 64;
    let mut field_poly = alloc::vec![0u64; limbs + 1];
    field_poly[0] = if lambda == 256 { 0x425 } else { 0x87 };
    field_poly[limbs] = 1;
    let (f, g, wt, wg, wc) = (p.f(), p.g(), p.w_tree(), p.w_gate(), p.w_crt());
    let moduli: Vec<u64> = (0..p.tau).map(|t| p.tree_modulus(t)).collect();
    // M_tree = Π M_i.
    let mut prod = alloc::vec![1u64];
    for &m in &moduli {
        prod = pmul(&prod, &[m]);
    }
    let mt = p.m_tree();
    for w in 0..mt.words {
        assert_eq!(
            prod.get(w).copied().unwrap_or(0),
            mt.word(0, w),
            "{}: M_tree",
            p.name
        );
    }
    for j in (0..nd).step_by(stride_j) {
        // Δ = W_crt · e_j: column j of W_crt.
        let mut delta = alloc::vec![0u64; limbs];
        for r in 0..lambda {
            if wc.bit(r, j) == 1 {
                delta[r / 64] |= 1 << (r % 64);
            }
        }
        // CRT: Δ mod M_t is x^b for the tree t owning bit j, else 0.
        let mut start = 0;
        for (t, &m) in moduli.iter().enumerate() {
            let d = p.depth(t);
            let res = pmod(&delta, &[m]);
            let expect = if (start..start + d).contains(&j) {
                1u64 << (j - start)
            } else {
                0
            };
            assert_eq!(res[0], expect, "{}: W_crt column {j}, tree {t}", p.name);
            start += d;
        }
        for i in (0..lambda).step_by(stride_i) {
            let mut xi = alloc::vec![0u64; limbs];
            xi[i / 64] = 1 << (i % 64);
            let full = pmul(&xi, &delta);
            let expect = pmod(&full, &field_poly);
            // res_τ(x^i, Δ): concatenated residues mod each tree modulus.
            let mut res_bits = alloc::vec![0u8; nd];
            let mut pos = 0;
            for (t, &m) in moduli.iter().enumerate() {
                let r = pmod(&full, &[m]);
                for b in 0..p.depth(t) {
                    res_bits[pos + b] = ((r[0] >> b) & 1) as u8;
                }
                pos += p.depth(t);
            }
            let gates: Vec<u8> = (0..p.n_mult).map(|e| f.bit(e, i) & g.bit(e, j)).collect();
            for r in 0..lambda {
                let mut bit = 0u8;
                for (c, &rb) in res_bits.iter().enumerate() {
                    bit ^= wt.bit(r, c) & rb;
                }
                for (e, &gb) in gates.iter().enumerate() {
                    bit ^= wg.bit(r, e) & gb;
                }
                assert_eq!(
                    bit as u64,
                    (expect[r / 64] >> (r % 64)) & 1,
                    "{}: product bit {r} of x^{i} · Δ_{j}",
                    p.name
                );
            }
        }
    }
}

#[test]
fn tables_bilinear_identity_sampled() {
    // A sparse sample of basis pairs for every distinct table set.
    for set in [
        ParamSet::Faest128s,
        ParamSet::Faest128f,
        ParamSet::Faest192s,
        ParamSet::Faest192f,
        ParamSet::Faest256s,
        ParamSet::Faest256f,
        ParamSet::FaestEm192s,
        ParamSet::FaestEm192f,
    ] {
        check_tables(set.params(), 37, 29);
    }
}

#[test]
#[ignore = "slow: every basis pair of every table set; run in release"]
fn tables_bilinear_identity_full() {
    for set in [
        ParamSet::Faest128s,
        ParamSet::Faest128f,
        ParamSet::Faest192s,
        ParamSet::Faest192f,
        ParamSet::Faest256s,
        ParamSet::Faest256f,
        ParamSet::FaestEm192s,
        ParamSet::FaestEm192f,
    ] {
        check_tables(set.params(), 1, 1);
    }
}

fn test_rng(seed: u8) -> crate::rng::HmacDrbg<crate::hash::Sha256> {
    crate::rng::HmacDrbg::new(&[seed; 32], b"faest", b"tests")
}

#[test]
fn round_trip_and_tamper() {
    for set in [ParamSet::FaestEm128f, ParamSet::Faest128f] {
        let mut rng = test_rng(1);
        let (sk, pk) = PrivateKey::generate(set, &mut rng);
        let msg = b"FAEST round trip";
        let sig = sk.sign(&mut rng, msg);
        assert_eq!(sig.len(), set.signature_size());
        assert!(pk.verify(msg, &sig));
        assert!(!pk.verify(b"FAEST round trip!", &sig));
        assert!(!pk.verify(msg, &sig[..sig.len() - 1]));
        // Flip one bit in each component region.
        for pos in [
            0,
            sig.len() / 3,
            sig.len() / 2,
            sig.len() - 40,
            sig.len() - 20,
            sig.len() - 1,
        ] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x01;
            assert!(
                !pk.verify(msg, &bad),
                "{}: tampered byte {pos} accepted",
                set.name()
            );
        }
        // Another key's public key rejects it.
        let (_, pk2) = PrivateKey::generate(set, &mut rng);
        assert!(!pk2.verify(msg, &sig));

        // Deterministic signing is deterministic and verifies.
        let d1 = sk.sign_deterministic(msg);
        let d2 = sk.sign_deterministic(msg);
        assert_eq!(d1, d2);
        assert!(pk.verify(msg, &d1));

        // Encodings round-trip.
        let sk2 = PrivateKey::from_bytes(set, sk.to_bytes()).expect("sk");
        assert_eq!(sk2.public_key(), pk);
        let pk3 = PublicKey::from_bytes(set, pk.to_bytes()).expect("pk");
        assert_eq!(pk3, pk);
    }
}

#[test]
fn key_validation() {
    let set = ParamSet::Faest128f;
    let mut rng = test_rng(2);
    let (sk, _) = PrivateKey::generate(set, &mut rng);
    let mut bytes = sk.to_bytes().to_vec();
    assert!(PrivateKey::from_bytes(set, &bytes[1..]).is_err());
    bytes[16] |= 3; // both low key bits set
    assert_eq!(
        PrivateKey::from_bytes(set, &bytes).unwrap_err(),
        super::Error::InvalidKey
    );
    assert!(PublicKey::from_bytes(set, &[0u8; 31]).is_err());
    let pk = PublicKey::from_bytes(set, &[0u8; 32]).expect("pk");
    assert!(!pk.verify(b"", &alloc::vec![0u8; set.signature_size()]));
    assert!(!pk.verify(b"", &[]));
}

/// Random signatures (with the grinding bits cleared so they reach the
/// decommitment parser and the full verifier) are rejected without panics.
#[test]
fn garbage_signatures_rejected() {
    use crate::rng::RngCore;
    let mut rng = test_rng(4);
    for set in [ParamSet::Faest128f, ParamSet::FaestEm128f] {
        let (_, pk) = PrivateKey::generate(set, &mut rng);
        let p = set.params();
        let lb = p.lambda_bytes();
        let chall3 = p.sig_size - 4 - 16 - lb;
        for trial in 0..4 {
            let mut sig = alloc::vec![0u8; p.sig_size];
            rng.fill_bytes(&mut sig);
            // Zero the ground bits of chall3.
            for bit in p.n_delta()..p.lambda {
                sig[chall3 + bit / 8] &= !(1 << (bit % 8));
            }
            if trial % 2 == 1 {
                // A well-formed (zero) padding of the decommitment.
                let decom_end = chall3;
                let pad = 4 * lb;
                sig[decom_end - pad..decom_end].fill(0);
            }
            assert!(!pk.verify(b"msg", &sig));
        }
    }
}

#[test]
fn sizes() {
    for set in ParamSet::ALL {
        // Key generation is one OWF evaluation: cheap for every set.
        let mut rng = test_rng(3);
        let (sk, pk) = PrivateKey::generate(set, &mut rng);
        assert_eq!(sk.to_bytes().len(), set.private_key_size());
        assert_eq!(pk.to_bytes().len(), set.public_key_size());
    }
}
