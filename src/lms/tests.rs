//! RFC 8554 Appendix F known-answer tests plus stateful-safety tests.

use super::*;
use crate::hash::Sha256;
use crate::rng::HmacDrbg;

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut v = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        v.push((hi << 4) | lo);
        i += 2;
    }
    v
}

/// Parses the KAT file into (label -> list of hex fields).
fn kat() -> alloc::collections::BTreeMap<alloc::string::String, Vec<Vec<u8>>> {
    use alloc::string::ToString;
    let mut m = alloc::collections::BTreeMap::new();
    for line in include_str!("../../testdata/lms_rfc8554.kat").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.split_whitespace();
        let label = it.next().unwrap().to_string();
        let fields: Vec<Vec<u8>> = it.map(unhex).collect();
        m.insert(label, fields);
    }
    m
}

/// RFC 8554 Test Case 1 (two-level HSS, H5/W8 over H5/W8): verify accepts.
#[test]
fn rfc8554_tc1_verify() {
    let k = kat();
    let pubk = &k["tc1_pub"][0];
    let msg = &k["tc1_msg"][0];
    let sig = &k["tc1_sig"][0];
    assert!(verify_hss(pubk, msg, sig), "TC1 HSS verify must accept");

    // Through the typed API.
    let hpk = HssPublicKey::from_bytes(pubk).unwrap();
    assert!(hpk.verify(msg, sig));

    // Tampered signature is rejected (flip a byte in the OTS region).
    let mut bad = sig.clone();
    bad[40] ^= 1;
    assert!(!verify_hss(pubk, msg, &bad), "tampered TC1 sig must reject");

    // Wrong message is rejected.
    let mut other = msg.clone();
    other[0] ^= 1;
    assert!(!verify_hss(pubk, &other, sig), "wrong msg must reject");
}

/// RFC 8554 Test Case 2 (two-level HSS, H10/W4 over H5/W8): verify accepts.
#[test]
fn rfc8554_tc2_verify() {
    let k = kat();
    let pubk = &k["tc2_pub"][0];
    let msg = &k["tc2_msg"][0];
    let sig = &k["tc2_sig"][0];
    assert!(verify_hss(pubk, msg, sig), "TC2 HSS verify must accept");

    let mut bad = sig.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(!verify_hss(pubk, msg, &bad), "tampered TC2 sig must reject");

    let mut other = msg.clone();
    other[0] ^= 1;
    assert!(!verify_hss(pubk, &other, sig), "wrong msg must reject");
}

/// `verify_hss` bounds the raw level count to RFC 8554's `1 <= L <= 8`, like
/// `HssPublicKey::from_bytes` does, even when fed raw out-of-range bytes.
#[test]
fn verify_hss_rejects_out_of_range_levels() {
    let k = kat();
    let msg = &k["tc1_msg"][0];
    let sig = &k["tc1_sig"][0];
    for levels in [0u32, 9, u32::MAX] {
        let mut pubk = k["tc1_pub"][0].clone();
        pubk[..4].copy_from_slice(&levels.to_be_bytes());
        let mut s = sig.clone();
        s[..4].copy_from_slice(&levels.wrapping_sub(1).to_be_bytes());
        assert!(!verify_hss(&pubk, msg, &s), "L = {levels} must reject");
    }
}

/// Extracts the LM-OTS randomizer `C` (the n bytes right after the 4-byte type)
/// from the LMS signature that starts at `off` in an HSS signature.
fn extract_c(sig: &[u8], off: usize) -> [u8; N] {
    // LMS sig: u32(q) || u32(ots_type) || C(n) || ...
    let mut c = [0u8; N];
    c.copy_from_slice(&sig[off + 8..off + 8 + N]);
    c
}

/// Returns the byte length of the LMS signature prefixing `buf` (mirrors the
/// production helper, but in the test module for locating field offsets).
fn lms_len(buf: &[u8]) -> usize {
    super::lms_sig_len(buf).unwrap()
}

/// RFC 8554 Test Case 2 signing: with the vector's seeds and the leaf indices
/// and randomizers `C` pinned from the published signature, `sign` reproduces
/// the exact signature bytes.
#[test]
fn rfc8554_tc2_sign_reproduces() {
    let k = kat();
    let pubk = &k["tc2_pub"][0];
    let msg = &k["tc2_msg"][0];
    let sig = &k["tc2_sig"][0];
    let priv_fields = &k["tc2_priv"];
    let top_seed = &priv_fields[0];
    let top_i = &priv_fields[1];
    let l2_seed = &priv_fields[2];
    let l2_i = &priv_fields[3];

    let mut ti = [0u8; 16];
    ti.copy_from_slice(top_i);
    let mut ts = [0u8; N];
    ts.copy_from_slice(top_seed);
    let mut li = [0u8; 16];
    li.copy_from_slice(l2_i);
    let mut ls = [0u8; N];
    ls.copy_from_slice(l2_seed);

    let mut key = HssPrivateKey::from_levels(&[
        (LmsType::Sha256M32H10, LmotsType::Sha256N32W4, ti, ts),
        (LmsType::Sha256M32H5, LmotsType::Sha256N32W8, li, ls),
    ])
    .unwrap();

    // The generated public key must match the vector.
    assert_eq!(key.public_key().to_bytes(), &pubk[..], "TC2 public key");

    // Locate the two per-level C values and leaf indices q in the vector.
    // HSS sig layout: u32(Nspk) || sig[0] || pub[1] || sig[1].
    let sig0_off = 4;
    let q0 = u32::from_be_bytes([
        sig[sig0_off],
        sig[sig0_off + 1],
        sig[sig0_off + 2],
        sig[sig0_off + 3],
    ]);
    let c0 = extract_c(sig, sig0_off);
    let sig0_len = lms_len(&sig[sig0_off..]);
    let pub1_off = sig0_off + sig0_len;
    let sig1_off = pub1_off + 24 + N;
    let q1 = u32::from_be_bytes([
        sig[sig1_off],
        sig[sig1_off + 1],
        sig[sig1_off + 2],
        sig[sig1_off + 3],
    ]);
    let c1 = extract_c(sig, sig1_off);

    // Re-sign the child tree with the vector's top leaf and randomizer, then
    // park the bottom level on the vector's leaf.
    key.set_q(0, q0);
    key.resign_child_with_c(0, &c0);
    key.set_q(1, q1);

    let produced = key.sign_with_c(msg, &c1).unwrap();
    assert_eq!(
        produced,
        sig[..],
        "TC2 sign must reproduce the RFC signature"
    );
    assert!(verify_hss(pubk, msg, &produced));
    assert_eq!(produced.len(), key.signature_len());
}

/// Single-tree LMS roundtrip + reject (uses the L=1 path internally via tree).
#[test]
fn lms_roundtrip_and_reject() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-roundtrip", b"nonce", &[]);
    let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    let pk = sk.public_key();
    let sig = sk.sign(&mut rng, b"purecrypto lms").unwrap();
    assert!(pk.verify(b"purecrypto lms", &sig));
    assert!(verify_lms(pk.to_bytes(), b"purecrypto lms", &sig));
    assert!(!pk.verify(b"other message", &sig));

    let mut bad = sig.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(!pk.verify(b"purecrypto lms", &bad));
}

/// Two consecutive signs consume distinct leaf indices `q`.
#[test]
fn lms_distinct_q() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-q", b"n", &[]);
    let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    let pk = sk.public_key();
    assert_eq!(sk.remaining(), 32);
    let s0 = sk.sign(&mut rng, b"m0").unwrap();
    assert_eq!(sk.remaining(), 31);
    let s1 = sk.sign(&mut rng, b"m1").unwrap();
    assert_eq!(sk.remaining(), 30);
    // q is the first 4 bytes of the LMS signature.
    let q0 = u32::from_be_bytes([s0[0], s0[1], s0[2], s0[3]]);
    let q1 = u32::from_be_bytes([s1[0], s1[1], s1[2], s1[3]]);
    assert_eq!(q0, 0);
    assert_eq!(q1, 1);
    assert!(pk.verify(b"m0", &s0));
    assert!(pk.verify(b"m1", &s1));
}

/// Reload from serialized bytes resumes at the persisted `q`.
#[test]
fn lms_reload_resumes_q() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-reload", b"n", &[]);
    let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    let _ = sk.sign(&mut rng, b"a").unwrap();
    let _ = sk.sign(&mut rng, b"b").unwrap();
    let bytes = sk.to_bytes();
    assert_eq!(bytes.len(), 92, "new root-bearing private-key length");

    let mut reloaded = LmsPrivateKey::from_bytes(&bytes).unwrap();
    assert_eq!(reloaded.remaining(), 30);
    let s = reloaded.sign(&mut rng, b"c").unwrap();
    let q = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    assert_eq!(q, 2, "reload must resume at persisted q");
}

/// Exhausting an LMS tree errors rather than reusing `q`.
#[test]
fn lms_exhaustion_errors() {
    // Use the smallest tree (H5 = 32 leaves) but fast-forward q via reload.
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-exhaust", b"n", &[]);
    let sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    let mut bytes = sk.to_bytes();
    // Set q = 32 (= leaves), the exhausted state. Layout is
    // type(4) type(4) I(16) seed(32) q(4) root(32), so q precedes the root.
    let qoff = 4 + 4 + 16 + N;
    bytes[qoff..qoff + 4].copy_from_slice(&32u32.to_be_bytes());
    let mut exhausted = LmsPrivateKey::from_bytes(&bytes).unwrap();
    assert_eq!(exhausted.remaining(), 0);
    assert_eq!(exhausted.sign(&mut rng, b"x"), Err(Error::Exhausted));
}

/// Every leaf of a tree signs from the node cache and verifies, including
/// after a reload (which rebuilds the cache lazily) part-way through.
#[test]
fn lms_every_leaf_signs_from_cache() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-all-leaves", b"n", &[]);
    let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W2, &mut rng);
    let pk = sk.public_key();
    for q in 0..16u32 {
        let s = sk.sign(&mut rng, b"leaf").unwrap();
        assert_eq!(u32::from_be_bytes([s[0], s[1], s[2], s[3]]), q);
        assert!(pk.verify(b"leaf", &s), "leaf {q}");
    }
    let mut sk = LmsPrivateKey::from_bytes(&sk.to_bytes()).unwrap();
    for q in 16..32u32 {
        let s = sk.sign(&mut rng, b"leaf").unwrap();
        assert_eq!(u32::from_be_bytes([s[0], s[1], s[2], s[3]]), q);
        assert!(pk.verify(b"leaf", &s), "leaf {q} after reload");
    }
    assert_eq!(sk.sign(&mut rng, b"leaf"), Err(Error::Exhausted));
}

/// A reloaded key whose stored root was corrupted fails closed on its first
/// signature — the rebuilt cache disagrees with the root — without consuming
/// a leaf, and keeps failing the same way.
#[test]
fn lms_reload_refuses_corrupted_root_without_burning_a_leaf() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-bad-root", b"n", &[]);
    let sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    let mut bytes = sk.to_bytes();
    bytes[28 + N + 3] ^= 0x40; // inside the appended root
    let mut bad = LmsPrivateKey::from_bytes(&bytes).expect("root is trusted at load");
    assert_eq!(bad.remaining(), 32);
    assert_eq!(bad.sign(&mut rng, b"m"), Err(Error::Tampered));
    assert_eq!(bad.remaining(), 32, "no leaf may be consumed");
    assert_eq!(bad.sign(&mut rng, b"m"), Err(Error::Tampered));
    let mut sig = alloc::vec![0u8; bad.signature_len()];
    assert_eq!(
        bad.sign_into(&mut rng, b"m", &mut sig),
        Err(Error::Tampered)
    );
}

// ===================================================================
// HSS
// ===================================================================

/// Two-level `H5/W1` over `H5/W1`: the cheapest configuration whose bottom
/// tree can be exhausted (and regenerated) many times inside a debug test.
fn small_hss(tag: &[u8]) -> (HssPrivateKey, HmacDrbg<Sha256>) {
    let mut rng = HmacDrbg::<Sha256>::new(tag, b"n", &[]);
    let sk = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W1),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W1),
        ],
        &mut rng,
    )
    .unwrap();
    (sk, rng)
}

/// Returns `(q of sig[0], I of pub[1], q of sig[1])` from a two-level HSS
/// signature `u32(Nspk) || sig[0] || pub[1] || sig[1]`.
fn two_level_leaves(sig: &[u8]) -> (u32, [u8; 16], u32) {
    let sig0_off = 4;
    let q0 = u32::from_be_bytes(sig[sig0_off..sig0_off + 4].try_into().unwrap());
    let pub1_off = sig0_off + lms_len(&sig[sig0_off..]);
    let mut i1 = [0u8; 16];
    i1.copy_from_slice(&sig[pub1_off + 8..pub1_off + 24]);
    let sig1_off = pub1_off + 24 + N;
    let q1 = u32::from_be_bytes(sig[sig1_off..sig1_off + 4].try_into().unwrap());
    (q0, i1, q1)
}

/// Returns the bottom-level LMS signature's leaf index `q` from a two-level
/// HSS signature.
fn bottom_leaf_q(sig: &[u8]) -> u32 {
    two_level_leaves(sig).2
}

/// Byte length of the upper-level part (`sig[0] || pub[1]`) of a two-level
/// HSS signature, i.e. everything before the bottom LMS signature.
fn upper_end(sig: &[u8]) -> usize {
    4 + lms_len(&sig[4..]) + 24 + N
}

/// HSS roundtrip, reload, and per-signature state advance.
#[test]
fn hss_roundtrip_and_reload() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-roundtrip", b"n", &[]);
    let mut sk = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
        ],
        &mut rng,
    )
    .unwrap();
    let pk = sk.public_key();
    assert_eq!(pk.to_bytes().len(), 60);
    // Full RFC 8554 capacity: 32 bottom trees of 32 leaves each.
    assert_eq!(sk.remaining(), 32 * 32);

    let s0 = sk.sign(&mut rng, b"hss-0").unwrap();
    assert_eq!(s0.len(), sk.signature_len());
    assert!(pk.verify(b"hss-0", &s0));
    assert!(!pk.verify(b"hss-x", &s0));
    assert_eq!(sk.remaining(), 32 * 32 - 1);

    // Serialize, reload, continue: distinct signatures, both verify.
    let bytes = sk.to_bytes();
    let mut reloaded = HssPrivateKey::from_bytes(&bytes).unwrap();
    assert_eq!(reloaded.remaining(), 32 * 32 - 1);
    let s1 = reloaded.sign(&mut rng, b"hss-1").unwrap();
    assert!(pk.verify(b"hss-1", &s1));
    assert_ne!(s0, s1);
    assert_eq!(bottom_leaf_q(&s1), 1);
}

/// HSS L=1 is the degenerate single-tree case and still verifies.
#[test]
fn hss_single_level() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-l1", b"n", &[]);
    let mut sk =
        HssPrivateKey::generate(&[(LmsType::Sha256M32H5, LmotsType::Sha256N32W8)], &mut rng)
            .unwrap();
    let pk = sk.public_key();
    assert_eq!(sk.remaining(), 32);
    let sig = sk.sign(&mut rng, b"single").unwrap();
    // Nspk must be 0 for L=1.
    assert_eq!(&sig[..4], &[0, 0, 0, 0]);
    assert_eq!(sig.len(), sk.signature_len());
    assert!(pk.verify(b"single", &sig));
}

/// `signature_len` matches the emitted length for mixed parameter sets.
#[test]
fn hss_signature_len_matches_emitted() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-siglen", b"n", &[]);
    let mut sk = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W4),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W1),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
        ],
        &mut rng,
    )
    .unwrap();
    let expected = 4
        + signature_len(LmsType::Sha256M32H5, LmotsType::Sha256N32W4)
        + PUBKEY_LEN
        + signature_len(LmsType::Sha256M32H5, LmotsType::Sha256N32W1)
        + PUBKEY_LEN
        + signature_len(LmsType::Sha256M32H5, LmotsType::Sha256N32W8);
    assert_eq!(sk.signature_len(), expected);
    let sig = sk.sign(&mut rng, b"len").unwrap();
    assert_eq!(sig.len(), expected);
    assert!(sk.public_key().verify(b"len", &sig));
}

/// SECURITY REGRESSION (RFC 8554 / SP 800-208 LM-OTS reuse) — now over the
/// *full* RFC 8554 capacity.
///
/// A two-level key issues exactly `2^h_top * 2^h_bottom` signatures. Every
/// one must use a distinct bottom one-time key `(I_bottom, q_bottom)`, every
/// bottom tree must be signed by a distinct top leaf, and the key must then
/// fail closed with `Error::Exhausted` rather than wrap.
#[test]
fn hss_full_capacity_never_reuses_a_one_time_key() {
    use alloc::collections::BTreeSet;
    let (mut key, mut rng) = small_hss(b"hss-no-reuse");
    let pk = key.public_key();
    assert_eq!(key.remaining(), 1024);

    let mut bottom_keys: BTreeSet<([u8; 16], u32)> = BTreeSet::new();
    let mut top_leaves: BTreeSet<u32> = BTreeSet::new();
    let mut tree_of_top_leaf: alloc::collections::BTreeMap<u32, [u8; 16]> = Default::default();
    let mut count = 0u32;
    loop {
        let msg = alloc::format!("msg-{count}");
        match key.sign(&mut rng, msg.as_bytes()) {
            Ok(sig) => {
                assert!(pk.verify(msg.as_bytes(), &sig), "signature {count}");
                let (q0, i1, q1) = two_level_leaves(&sig);
                assert!(
                    bottom_keys.insert((i1, q1)),
                    "bottom one-time key ({i1:02x?}, {q1}) re-used at signature {count}"
                );
                // A top leaf signs exactly one bottom tree.
                let prev = tree_of_top_leaf.insert(q0, i1);
                assert!(
                    prev.is_none_or(|p| p == i1),
                    "top leaf {q0} signed two trees"
                );
                top_leaves.insert(q0);
                assert_eq!(q0, count / 32, "top leaf advances every 32 signatures");
                assert_eq!(q1, count % 32);
                assert_eq!(key.remaining(), 1023 - count as u64);
                count += 1;
            }
            Err(Error::Exhausted) => break,
            Err(e) => panic!("unexpected error {e:?}"),
        }
    }
    assert_eq!(
        count, 1024,
        "must issue exactly 2^h_top * 2^h_bottom signatures"
    );
    assert_eq!(bottom_keys.len(), 1024);
    assert_eq!(top_leaves.len(), 32, "all 32 top leaves used exactly once");
    assert_eq!(key.remaining(), 0);
    assert_eq!(key.sign(&mut rng, b"after").err(), Some(Error::Exhausted));
    // Serialized exhausted state reloads as exhausted.
    let mut reloaded = HssPrivateKey::from_bytes(&key.to_bytes()).unwrap();
    assert_eq!(reloaded.remaining(), 0);
    assert_eq!(
        reloaded.sign(&mut rng, b"after").err(),
        Some(Error::Exhausted)
    );
}

/// Exhausting the bottom tree replaces it (RFC 8554 §6.2): the next signature
/// carries a new bottom public key signed by the next top leaf, and the new
/// tree's `I` is the deterministic child derivation from that leaf.
#[test]
fn hss_bottom_rollover_regenerates_the_bottom_tree() {
    let (mut key, mut rng) = small_hss(b"hss-rollover");
    let pk = key.public_key();
    let mut last = Vec::new();
    for _ in 0..32 {
        last = key.sign(&mut rng, b"m").unwrap();
    }
    let (q0, i_first, q1) = two_level_leaves(&last);
    assert_eq!((q0, q1), (0, 31));
    assert_eq!(key.remaining(), 1024 - 32);

    let s = key.sign(&mut rng, b"after-rollover").unwrap();
    assert!(pk.verify(b"after-rollover", &s));
    let (q0, i_second, q1) = two_level_leaves(&s);
    assert_eq!(
        (q0, q1),
        (1, 0),
        "second top leaf signs a fresh bottom tree"
    );
    assert_ne!(i_first, i_second, "the replacement tree has a fresh I");
    assert_eq!(
        i_second,
        ots::derive_child(&key.levels[0].i_id, &key.levels[0].seed, 1).0,
        "child I must follow the reference derivation from the parent leaf"
    );
    assert_eq!(key.remaining(), 1024 - 33);
    // The reserved-first discipline: the serialized top q is already 2.
    let reloaded = HssPrivateKey::from_bytes(&key.to_bytes()).unwrap();
    assert_eq!(reloaded.levels[0].q, 2);
    assert_eq!(reloaded.levels[1].q, 1);
}

/// Three levels: exhausting the middle tree replaces it from the top level,
/// which then replaces the bottom tree in turn.
#[test]
fn hss_three_levels_regenerate_middle_tree() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-l3", b"n", &[]);
    let mut key = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W1),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W1),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W1),
        ],
        &mut rng,
    )
    .unwrap();
    let pk = key.public_key();
    assert_eq!(key.remaining(), 32 * 32 * 32);
    assert_eq!(key.levels[0].q, 1);
    assert_eq!(key.levels[1].q, 1);
    assert_eq!(key.levels[2].q, 0);

    let mut last = Vec::new();
    for i in 0..1025u32 {
        last = key.sign(&mut rng, b"m").unwrap();
        if i % 97 == 0 {
            assert!(pk.verify(b"m", &last), "signature {i}");
        }
    }
    assert!(pk.verify(b"m", &last));
    // Signature 1024 is the first of the second middle tree.
    let sig0_len = lms_len(&last[4..]);
    let sig1_off = 4 + sig0_len + PUBKEY_LEN;
    let sig2_off = sig1_off + lms_len(&last[sig1_off..]) + PUBKEY_LEN;
    let q = |off: usize| u32::from_be_bytes(last[off..off + 4].try_into().unwrap());
    assert_eq!((q(4), q(sig1_off), q(sig2_off)), (1, 0, 0));
    assert_eq!(key.levels[0].q, 2);
    assert_eq!(key.levels[1].q, 1);
    assert_eq!(key.levels[2].q, 1);
    assert_eq!(key.remaining(), 32 * 32 * 32 - 1025);
    // Reload and keep going.
    let mut reloaded = HssPrivateKey::from_bytes(&key.to_bytes()).unwrap();
    assert_eq!(reloaded.remaining(), 32 * 32 * 32 - 1025);
    let s = reloaded.sign(&mut rng, b"again").unwrap();
    assert!(pk.verify(b"again", &s));
}

/// The upper-level signature is produced once per child tree and cached: it
/// is byte-identical across calls and across a serialize/reload cycle, so a
/// non-bottom one-time key is never exposed under two randomizers.
#[test]
fn hss_upper_level_signature_is_cached() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-upper-det", b"n", &[]);
    let mut key = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
        ],
        &mut rng,
    )
    .unwrap();
    let pk = key.public_key();

    let s0 = key.sign(&mut rng, b"det-0").unwrap();
    let s1 = key.sign(&mut rng, b"det-1").unwrap();
    assert!(pk.verify(b"det-0", &s0));
    assert!(pk.verify(b"det-1", &s1));

    let end = upper_end(&s0);
    assert_eq!(
        s0[..end],
        s1[..end],
        "upper-level LM-OTS signature must be byte-identical across sign() calls"
    );

    let mut reloaded = HssPrivateKey::from_bytes(&key.to_bytes()).unwrap();
    let s2 = reloaded.sign(&mut rng, b"det-2").unwrap();
    assert!(pk.verify(b"det-2", &s2));
    assert_eq!(
        s0[..end],
        s2[..end],
        "upper-level signature must survive serialize/reload unchanged"
    );

    // The bottom-level signatures differ (distinct leaves and messages).
    assert_ne!(s0[end..], s1[end..]);
}

// -------------------------------------------------------------------
// Serialization: v3 round-trip, tamper detection, older-format mapping.
// -------------------------------------------------------------------

/// Each level's 92-byte block from a `v3` serialization, with every
/// non-bottom `q` reset to `0` — which is what every pre-`v3` format stored.
/// Only meaningful for a key whose upper levels are still on their initial
/// trees (signed with leaf `0`).
fn legacy_blocks(sk: &HssPrivateKey) -> Vec<Vec<u8>> {
    let v3 = sk.to_bytes();
    assert_eq!(&v3[..4], HSS_V3_MAGIC);
    let l = u32::from_be_bytes(v3[4..8].try_into().unwrap()) as usize;
    (0..l)
        .map(|i| {
            let off = 8 + i * HSS_LEVEL_LEN;
            let mut b = v3[off..off + HSS_LEVEL_LEN].to_vec();
            if i + 1 < l {
                b[56..60].copy_from_slice(&0u32.to_be_bytes());
            }
            b
        })
        .collect()
}

/// The untagged root-bearing `v1` form: `u32(L) || L * 92`.
fn v1_bytes(sk: &HssPrivateKey) -> Vec<u8> {
    let blocks = legacy_blocks(sk);
    let mut v = (blocks.len() as u32).to_be_bytes().to_vec();
    for b in &blocks {
        v.extend_from_slice(b);
    }
    v
}

/// The tagged `v2` form: `v1 || HMAC(seed0, "…-v2" || I0 || v1)`.
fn v2_bytes(sk: &HssPrivateKey) -> Vec<u8> {
    let mut v = v1_bytes(sk);
    let mut i0 = [0u8; 16];
    i0.copy_from_slice(&v[12..28]);
    let mut seed0 = [0u8; N];
    seed0.copy_from_slice(&v[28..28 + N]);
    let tag = privkey_tag(HSS_TAG_DOMAIN_V2, &v, &i0, &seed0);
    v.extend_from_slice(&tag);
    v
}

/// The root-less legacy form: `u32(L) || L * 60`.
fn legacy_bytes(sk: &HssPrivateKey) -> Vec<u8> {
    let blocks = legacy_blocks(sk);
    let mut v = (blocks.len() as u32).to_be_bytes().to_vec();
    for b in &blocks {
        v.extend_from_slice(&b[..HSS_LEGACY_LEVEL_LEN]);
    }
    v
}

/// Recomputes the `v3` tag of a (possibly edited) serialization, so tests
/// can reach the checks behind the tag.
fn retag_v3(bytes: &mut [u8]) {
    let n = bytes.len();
    let (body, tag) = bytes.split_at_mut(n - TAG_LEN);
    let mut i0 = [0u8; 16];
    i0.copy_from_slice(&body[16..32]);
    let mut seed0 = [0u8; N];
    seed0.copy_from_slice(&body[32..32 + N]);
    tag.copy_from_slice(&privkey_tag(HSS_TAG_DOMAIN_V3, body, &i0, &seed0));
}

/// `v3` round-trips: stored per-level state reproduces the public key, the
/// leaf indices and the cached upper signatures, so re-serializing a loaded
/// key yields the identical bytes and the loaded key signs verifiably.
#[test]
fn hss_v3_roundtrip() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-v3", b"n", &[]);
    let mut sk = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H10, LmotsType::Sha256N32W4),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
        ],
        &mut rng,
    )
    .unwrap();
    let pk = sk.public_key();
    let _ = sk.sign(&mut rng, b"warmup").unwrap();

    let bytes = sk.to_bytes();
    assert_eq!(&bytes[..4], b"HSS3");
    assert_eq!(
        bytes.len(),
        8 + 2 * HSS_LEVEL_LEN
            + signature_len(LmsType::Sha256M32H10, LmotsType::Sha256N32W4)
            + TAG_LEN,
        "v3 = magic || L || level blocks || cached upper signature || tag"
    );
    let mut reloaded = HssPrivateKey::from_bytes(&bytes).unwrap();
    assert_eq!(reloaded.public_key().to_bytes(), pk.to_bytes());
    assert_eq!(reloaded.remaining(), sk.remaining());
    assert_eq!(reloaded.to_bytes(), bytes, "serialization is canonical");
    let s = reloaded.sign(&mut rng, b"after-reload").unwrap();
    assert!(pk.verify(b"after-reload", &s));
    assert_eq!(bottom_leaf_q(&s), 1);
}

/// A truncated or extended tag is rejected, and the tag itself is authenticated.
#[test]
fn hss_tag_must_verify() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-tag", b"n", &[]);
    let sk = HssPrivateKey::generate(&[(LmsType::Sha256M32H5, LmotsType::Sha256N32W8)], &mut rng)
        .unwrap();
    let good = sk.to_bytes();
    for i in [0usize, 7, 31] {
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - 32 + i] ^= 0x80;
        assert_eq!(
            HssPrivateKey::from_bytes(&bad).err(),
            Some(Error::Tampered),
            "a corrupted tag byte {i} must be refused"
        );
    }
    // Even a single-level key's top root is authenticated by the tag.
    let mut bad = good.clone();
    let root_off = 8 + 4 + 4 + 16 + N + 4;
    bad[root_off] ^= 0x01;
    assert_eq!(HssPrivateKey::from_bytes(&bad).err(), Some(Error::Tampered));
    // Length edits are caught before the tag is even checked.
    assert_eq!(
        HssPrivateKey::from_bytes(&good[..good.len() - 1]).err(),
        Some(Error::Malformed)
    );
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(
        HssPrivateKey::from_bytes(&longer).err(),
        Some(Error::Malformed)
    );
}

/// SECURITY REGRESSION (HSS key-file tampering).
///
/// Every byte of a `v3` file — level blocks and the cached upper signatures —
/// is covered by the tag, so any edit is refused. In the untagged `v1` form
/// the child level's stored root is recomputed from its seed, so an edited
/// child typecode / `I` / root is still refused.
#[test]
fn hss_from_bytes_rejects_tampered_child_level() {
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-tamper", b"n", &[]);
    let sk = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
        ],
        &mut rng,
    )
    .unwrap();
    let good = sk.to_bytes();
    let sig0_len = signature_len(LmsType::Sha256M32H5, LmotsType::Sha256N32W8);
    assert_eq!(good.len(), 8 + 2 * HSS_LEVEL_LEN + sig0_len + TAG_LEN);
    assert!(HssPrivateKey::from_bytes(&good).is_ok());

    // (a) v3: every byte is authenticated.
    let child = 8 + HSS_LEVEL_LEN;
    let sig0 = 8 + 2 * HSS_LEVEL_LEN;
    for off in [
        4,                   // L
        8 + 3,               // top lms typecode
        8 + 56,              // top q
        child + 3,           // child lms typecode
        child + 7,           // child ots typecode
        child + 8,           // child I
        child + 24,          // child seed
        child + 56,          // child q
        child + 60,          // child root
        child + 92 - 1,      // child root (last byte)
        sig0,                // cached upper signature: q
        sig0 + 8,            // cached upper signature: C
        sig0 + sig0_len - 1, // cached upper signature: last path node
    ] {
        let mut t = good.clone();
        t[off] ^= 0x01;
        assert!(
            matches!(
                HssPrivateKey::from_bytes(&t),
                Err(Error::Tampered) | Err(Error::Malformed)
            ),
            "v3: flipping byte {off} must be refused"
        );
    }

    // (b) untagged v1: the seed-derived root recompute still catches a
    // changed child typecode / I / root.
    let v1 = v1_bytes(&sk);
    let child = 4 + HSS_LEVEL_LEN;
    for (what, off) in [
        ("lms typecode", child + 3),
        ("ots typecode", child + 7),
        ("I", child + 8),
        ("I (last byte)", child + 23),
        ("root", child + 60),
        ("root (last byte)", child + HSS_LEVEL_LEN - 1),
    ] {
        let mut t = v1.clone();
        t[off] ^= 0x01;
        assert!(
            matches!(
                HssPrivateKey::from_bytes(&t),
                Err(Error::Tampered) | Err(Error::Malformed)
            ),
            "untagged: flipping the child {what} must be refused"
        );
    }
    // ... and a corrupted TOP root is caught when the top tree is built to
    // sign the child (a tampered public value can only self-DoS).
    let mut t = v1.clone();
    t[4 + 60] ^= 0x01;
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Tampered));

    // The unmodified untagged form still loads (compatibility).
    let loaded = HssPrivateKey::from_bytes(&v1).expect("untagged v1 key must still load");
    assert_eq!(loaded.public_key().to_bytes(), sk.public_key().to_bytes());
}

/// Behind the tag, `v3` loading also verifies each cached upper signature
/// against the levels it links and requires its leaf to be already reserved:
/// a re-tagged file with a corrupted signature or a rewound parent index is
/// refused.
#[test]
fn hss_v3_rejects_bad_upper_signature_and_rewound_index() {
    let (sk, _) = small_hss(b"hss-v3-inner");
    let good = sk.to_bytes();
    assert!(HssPrivateKey::from_bytes(&good).is_ok());
    let sig0 = 8 + 2 * HSS_LEVEL_LEN;

    // Corrupt a path node of the cached upper signature, re-tag.
    let mut t = good.clone();
    t[sig0 + 40] ^= 0x01;
    retag_v3(&mut t);
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Tampered));

    // Rewind the top level's q to 0: the cached signature uses leaf 0, which
    // would then be "unused" and re-signed later.
    let mut t = good.clone();
    t[8 + 56..8 + 60].copy_from_slice(&0u32.to_be_bytes());
    retag_v3(&mut t);
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Tampered));

    // Swap the child level for one with a different seed (root recomputed
    // consistently): the parent's cached signature no longer matches.
    let mut t = good.clone();
    let other = LmsPrivateKey::from_seed(
        LmsType::Sha256M32H5,
        LmotsType::Sha256N32W1,
        &[0x99u8; 16],
        &[0x77u8; N],
    );
    let child = 8 + HSS_LEVEL_LEN;
    t[child..child + HSS_LEVEL_LEN].copy_from_slice(&other.to_bytes_array());
    retag_v3(&mut t);
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Tampered));

    // Re-tagging alone (no edit) still loads — the helper is sound.
    let mut t = good.clone();
    retag_v3(&mut t);
    assert!(HssPrivateKey::from_bytes(&t).is_ok());
}

/// A persisted pre-`v3` multi-level key with an advanced higher level is
/// rejected: those formats never produced one, so it can only be a
/// pre-mitigation (already-wrapped) key that would re-use one-time keys.
#[test]
fn hss_from_bytes_rejects_advanced_higher_level_in_legacy_formats() {
    let (sk, _) = small_hss(b"hss-reject");
    let mut v1 = v1_bytes(&sk);
    let top_q_off = 4 + 56;
    v1[top_q_off..top_q_off + 4].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        HssPrivateKey::from_bytes(&v1).err(),
        Some(Error::Malformed),
        "advanced higher-level q must be rejected as a reuse-prone state"
    );
}

/// Backward compatibility: `v2` (tagged), `v1` (untagged) and root-less
/// legacy files map onto the current structure — same public key, same
/// capacity, and the upper-level signature they implied (leaf `0`,
/// deterministic `C`) reproduced exactly, so the re-saved `v3` bytes equal
/// those of the key that was serialized.
#[test]
fn hss_older_formats_map_onto_current_structure() {
    let (mut sk, mut rng) = small_hss(b"hss-older-formats");
    let pk = sk.public_key();
    let v3 = sk.to_bytes();
    // The older forms describe the fresh key (bottom q = 0); capture them
    // before the reference signature consumes a leaf.
    let forms = [
        ("v2", v2_bytes(&sk)),
        ("v1", v1_bytes(&sk)),
        ("legacy", legacy_bytes(&sk)),
    ];
    let reference = sk.sign(&mut rng, b"ref").unwrap();
    let end = upper_end(&reference);

    for (name, bytes) in forms {
        let mut loaded =
            HssPrivateKey::from_bytes(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(loaded.public_key().to_bytes(), pk.to_bytes(), "{name}");
        assert_eq!(loaded.levels[0].q, 1, "{name}: child signed with leaf 0");
        assert_eq!(loaded.remaining(), 1024, "{name}");
        assert_eq!(
            loaded.to_bytes(),
            v3,
            "{name}: re-saved bytes are the v3 form"
        );
        let s = loaded.sign(&mut rng, b"mapped").unwrap();
        assert!(pk.verify(b"mapped", &s), "{name}");
        assert_eq!(
            s[..end],
            reference[..end],
            "{name}: identical upper signature"
        );
    }
    // A v2 file with a corrupted tag is refused before any tree is built.
    let mut bad = v2_bytes(&sk);
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert_eq!(HssPrivateKey::from_bytes(&bad).err(), Some(Error::Tampered));
}

/// Legacy formats refuse to derive a tall tree; loads that derive nothing
/// accept any height instantly.
#[test]
fn hss_legacy_height_cap() {
    // Legacy root-less single-level H20 blob -> rejected without recompute.
    let mut legacy = Vec::new();
    legacy.extend_from_slice(&1u32.to_be_bytes()); // L = 1
    legacy.extend_from_slice(&LmsType::Sha256M32H20.typecode().to_be_bytes());
    legacy.extend_from_slice(&LmotsType::Sha256N32W8.typecode().to_be_bytes());
    legacy.extend_from_slice(&[0u8; 16]);
    legacy.extend_from_slice(&[0u8; N]);
    legacy.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(legacy.len(), 4 + 60);
    assert_eq!(
        HssPrivateKey::from_bytes(&legacy).err(),
        Some(Error::LegacyKeyTooTall),
        "legacy H20 level must be rejected, not recomputed"
    );

    // Same single-level H20 in the untagged root-bearing form loads
    // instantly: a bottom level's stored root is trusted until it signs.
    let mut v1 = legacy.clone();
    v1.extend_from_slice(&[0x7cu8; N]);
    assert_eq!(v1.len(), 4 + 92);
    let loaded = HssPrivateKey::from_bytes(&v1).expect("v1 H20 must load, no recompute");
    assert_eq!(loaded.levels(), 1);

    // An untagged two-level file whose TOP level is H20 would have to build
    // that tree to sign the child: refused without doing so.
    let mut two = Vec::new();
    two.extend_from_slice(&2u32.to_be_bytes());
    two.extend_from_slice(&v1[4..]); // H20 top block (q = 0, root)
    two.extend_from_slice(&LmsType::Sha256M32H5.typecode().to_be_bytes());
    two.extend_from_slice(&LmotsType::Sha256N32W8.typecode().to_be_bytes());
    two.extend_from_slice(&[1u8; 16]);
    two.extend_from_slice(&[2u8; N]);
    two.extend_from_slice(&0u32.to_be_bytes());
    two.extend_from_slice(&[3u8; N]);
    assert_eq!(two.len(), 4 + 2 * 92);
    assert_eq!(
        HssPrivateKey::from_bytes(&two).err(),
        Some(Error::LegacyKeyTooTall)
    );

    // A v3 file with an H25 top level loads with no derivation at all.
    let mut rng = HmacDrbg::<Sha256>::new(b"hss-v3-tall", b"n", &[]);
    let small = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
        ],
        &mut rng,
    )
    .unwrap();
    let mut tall = small.to_bytes();
    // Relabel the top level as H25 and pad its cached signature's path to 25
    // nodes; the tag is recomputed, the signature will not verify.
    tall[8..12].copy_from_slice(&LmsType::Sha256M32H25.typecode().to_be_bytes());
    let sig0 = 8 + 2 * HSS_LEVEL_LEN;
    let old_len = signature_len(LmsType::Sha256M32H5, LmotsType::Sha256N32W8);
    let mut sig = tall[sig0..sig0 + old_len].to_vec();
    let lms_type_off = 4 + LmotsType::Sha256N32W8.sig_len();
    sig[lms_type_off..lms_type_off + 4]
        .copy_from_slice(&LmsType::Sha256M32H25.typecode().to_be_bytes());
    sig.resize(
        signature_len(LmsType::Sha256M32H25, LmotsType::Sha256N32W8),
        0,
    );
    tall.splice(sig0..sig0 + old_len, sig);
    retag_v3(&mut tall);
    assert_eq!(
        HssPrivateKey::from_bytes(&tall).err(),
        Some(Error::Tampered),
        "the relabelled upper signature cannot verify — but nothing was derived"
    );
}

/// A root-bearing legacy HSS file for the given per-level parameter sets, with
/// arbitrary secrets and roots: the `v1` form, or `v2` if `tagged`.
fn crafted_legacy_hss(params: &[(LmsType, LmotsType)], tagged: bool) -> Vec<u8> {
    let mut v = (params.len() as u32).to_be_bytes().to_vec();
    for (i, (lms, ots)) in params.iter().enumerate() {
        v.extend_from_slice(&lms.typecode().to_be_bytes());
        v.extend_from_slice(&ots.typecode().to_be_bytes());
        v.extend_from_slice(&[i as u8; 16]); // I
        v.extend_from_slice(&[0x40 + i as u8; N]); // seed
        v.extend_from_slice(&0u32.to_be_bytes()); // q
        v.extend_from_slice(&[0x7c; N]); // root
    }
    if tagged {
        // Everything the tag needs is in the file, so its author can make one.
        let tag = privkey_tag(HSS_TAG_DOMAIN_V2, &v, &[0u8; 16], &[0x40; N]);
        v.extend_from_slice(&tag);
    }
    v
}

/// The `v2` tag is keyed by a seed the file carries, so it must not buy an
/// unbounded derivation: a crafted, correctly tagged 220-byte file with a tall
/// top level is refused instead of costing 2^25 LM-OTS key generations. The
/// limit is on the whole file, so several medium levels do not add up to a
/// long derivation either.
#[test]
fn hss_legacy_derivation_is_bounded_for_tagged_files_too() {
    use LmotsType::Sha256N32W8 as W8;
    use LmsType::{
        Sha256M32H5 as H5, Sha256M32H10 as H10, Sha256M32H15 as H15, Sha256M32H20 as H20,
        Sha256M32H25 as H25,
    };
    let too_tall = Some(Error::LegacyKeyTooTall);

    let crafted = crafted_legacy_hss(&[(H25, W8), (H5, W8)], true);
    assert_eq!(crafted.len(), 220);
    assert_eq!(HssPrivateKey::from_bytes(&crafted).err(), too_tall);
    let crafted = crafted_legacy_hss(&[(H20, W8), (H5, W8)], true);
    assert_eq!(HssPrivateKey::from_bytes(&crafted).err(), too_tall);
    // The cheaper levels in front must not be derived before refusing.
    let crafted = crafted_legacy_hss(&[(H15, W8), (H20, W8), (H5, W8)], true);
    assert_eq!(HssPrivateKey::from_bytes(&crafted).err(), too_tall);

    // Eight levels that are each within the per-tree height.
    let crafted = crafted_legacy_hss(&[(H15, W8); 8], true);
    assert_eq!(HssPrivateKey::from_bytes(&crafted).err(), too_tall);
    let crafted = crafted_legacy_hss(&[(H15, W8); 8], false);
    assert_eq!(HssPrivateKey::from_bytes(&crafted).err(), too_tall);
    let rootless: Vec<u8> = core::iter::once(&crafted[..4])
        .chain(
            crafted[4..]
                .chunks(HSS_LEVEL_LEN)
                .map(|b| &b[..HSS_LEGACY_LEVEL_LEN]),
        )
        .flatten()
        .copied()
        .collect();
    assert_eq!(rootless.len(), 4 + 8 * HSS_LEGACY_LEVEL_LEN);
    assert_eq!(HssPrivateKey::from_bytes(&rootless).err(), too_tall);

    // A level that loading does not derive is not counted: a tagged file's
    // bottom level, whatever its height.
    let bottom_only = crafted_legacy_hss(&[(H25, W8)], true);
    assert!(HssPrivateKey::from_bytes(&bottom_only).is_ok());

    // The boundary, on trees small enough to derive: a two-level key needs one
    // tree from `v2` and both from the untagged formats.
    let (sk, _) = small_hss(b"hss-legacy-limit");
    for (bytes, leaves) in [
        (v2_bytes(&sk), 32),
        (v1_bytes(&sk), 64),
        (legacy_bytes(&sk), 64),
    ] {
        assert_eq!(
            HssPrivateKey::from_bytes_limited(&bytes, leaves - 1).err(),
            too_tall
        );
        let loaded = HssPrivateKey::from_bytes_limited(&bytes, leaves).unwrap();
        assert_eq!(loaded.to_bytes(), sk.to_bytes());
    }
    // The public limit admits an H15/H15 key in every format.
    assert_eq!(HSS_LEGACY_MAX_LEAVES, 2 * H15.leaves());
    assert!(H10.leaves() * 8 < HSS_LEGACY_MAX_LEAVES);
}

/// The opt-in migration constructor lifts only the derivation limit: it loads
/// what `from_bytes` loads, to the same key, and still authenticates the file
/// and checks its framing.
#[test]
fn hss_migrate_legacy_lifts_only_the_derivation_limit() {
    use LmotsType::Sha256N32W8 as W8;
    use LmsType::{Sha256M32H5 as H5, Sha256M32H25 as H25};

    let (sk, _) = small_hss(b"hss-migrate");
    for bytes in [
        v2_bytes(&sk),
        v1_bytes(&sk),
        legacy_bytes(&sk),
        sk.to_bytes(),
        sk.to_bytes_with_cache(),
    ] {
        let migrated = HssPrivateKey::from_bytes_migrate_legacy(&bytes).unwrap();
        assert_eq!(migrated.to_bytes(), sk.to_bytes());
    }

    let mut bad_tag = v2_bytes(&sk);
    *bad_tag.last_mut().unwrap() ^= 1;
    assert_eq!(
        HssPrivateKey::from_bytes_migrate_legacy(&bad_tag).err(),
        Some(Error::Tampered)
    );

    // `from_bytes` stops at the H25 level; the migration constructor goes on
    // to the next one — whose typecode is made invalid here, so that the test
    // sees it get there without paying for the tree.
    let mut tall = crafted_legacy_hss(&[(H25, W8), (H5, W8)], false);
    tall[4 + HSS_LEVEL_LEN..8 + HSS_LEVEL_LEN].copy_from_slice(&0xffu32.to_be_bytes());
    assert_eq!(
        HssPrivateKey::from_bytes(&tall).err(),
        Some(Error::LegacyKeyTooTall)
    );
    assert_eq!(
        HssPrivateKey::from_bytes_migrate_legacy(&tall).err(),
        Some(Error::Malformed)
    );
}

/// Wrong-length or wrongly-framed HSS blobs are rejected as `Malformed`.
#[test]
fn hss_from_bytes_rejects_bad_length() {
    // L=2 but neither 4+2*60 nor 4+2*92 bytes long.
    let mut blob = alloc::vec![0u8; 4 + 2 * 70];
    blob[..4].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        HssPrivateKey::from_bytes(&blob).err(),
        Some(Error::Malformed)
    );
    // v3 magic with a bad level count, or too short for its levels.
    for (l, len) in [
        (0u32, 8 + 92),
        (9, 8 + 92),
        (1, 8 + 92),
        (2, 8 + 2 * 92 + 32),
    ] {
        let mut blob = alloc::vec![0u8; len];
        blob[..4].copy_from_slice(HSS_V3_MAGIC);
        blob[4..8].copy_from_slice(&l.to_be_bytes());
        assert_eq!(
            HssPrivateKey::from_bytes(&blob).err(),
            Some(Error::Malformed),
            "v3 L={l} len={len}"
        );
    }
    assert_eq!(
        HssPrivateKey::from_bytes(b"HSS").err(),
        Some(Error::Malformed)
    );
    assert_eq!(
        HssPrivateKey::from_bytes(b"HSS3").err(),
        Some(Error::Malformed)
    );
}

/// The leaf index is reserved BEFORE the signature is produced (SP 800-208
/// §8.1). If signing aborts part-way — here the bottom level's randomizer RNG
/// panics — the state must still have moved past the leaf, so the next call
/// cannot re-sign it.
#[cfg(feature = "std")]
#[test]
fn hss_aborted_sign_still_burns_its_leaf() {
    struct PanicRng;
    impl crate::rng::RngCore for PanicRng {
        fn fill_bytes(&mut self, _dest: &mut [u8]) {
            panic!("rng failure mid-sign");
        }
    }

    let mut rng = HmacDrbg::<Sha256>::new(b"hss-abort", b"n", &[]);
    let mut key = HssPrivateKey::generate(
        &[
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
            (LmsType::Sha256M32H5, LmotsType::Sha256N32W8),
        ],
        &mut rng,
    )
    .unwrap();
    let pk = key.public_key();
    assert_eq!(key.remaining(), 1024);

    // Silence the panic message for this deliberate unwind.
    let prev = std::panic::take_hook();
    std::panic::set_hook(alloc::boxed::Box::new(|_| {}));
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        key.sign(&mut PanicRng, b"aborted")
    }));
    std::panic::set_hook(prev);
    assert!(res.is_err(), "the panicking rng must unwind out of sign");

    // Leaf 0 was consumed by the aborted attempt; the next signature is on
    // leaf 1 and still verifies.
    assert_eq!(
        key.remaining(),
        1023,
        "aborted sign must have burnt its leaf"
    );
    let sig = key.sign(&mut rng, b"after-abort").unwrap();
    assert_eq!(bottom_leaf_q(&sig), 1, "leaf 0 must never be signed again");
    assert!(pk.verify(b"after-abort", &sig));
}

// ===================================================================
// Root-bearing LMS serialization: fast-load path, backward compat, height cap.
// ===================================================================

/// Builds the legacy 60-byte LMS serialization (no appended root) for a key,
/// by truncating off the 32-byte root the new `to_bytes` appends.
fn lms_legacy_bytes(sk: &LmsPrivateKey) -> Vec<u8> {
    let mut b = sk.to_bytes();
    assert_eq!(b.len(), 92);
    b.truncate(60);
    b
}

/// New-format LMS round-trips: same public key and resumes at the persisted q,
/// and the loaded key signs verifiably (the stored-root fast path is correct).
#[test]
fn lms_new_format_roundtrip() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-newfmt", b"n", &[]);
    // H10 exercises a non-trivial (1024-leaf) tree on the stored-root path.
    let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H10, LmotsType::Sha256N32W4, &mut rng);
    let _ = sk.sign(&mut rng, b"warmup").unwrap();
    let pk = sk.public_key();

    let bytes = sk.to_bytes();
    assert_eq!(bytes.len(), 92);
    let mut reloaded = LmsPrivateKey::from_bytes(&bytes).unwrap();
    assert_eq!(
        reloaded.public_key().to_bytes(),
        pk.to_bytes(),
        "stored root must reproduce the public key"
    );
    assert_eq!(reloaded.remaining(), sk.remaining());
    let s = reloaded.sign(&mut rng, b"after-reload").unwrap();
    assert!(pk.verify(b"after-reload", &s));
    let q = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    assert_eq!(q, 1, "must resume at persisted q");
}

/// Backward compatibility: a hand-truncated legacy 60-byte LMS blob still loads
/// (recomputing the root) and yields the correct public key.
#[test]
fn lms_legacy_60_byte_load() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-legacy", b"n", &[]);
    let sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    let pk = sk.public_key();
    let legacy = lms_legacy_bytes(&sk);
    assert_eq!(legacy.len(), 60);
    let loaded = LmsPrivateKey::from_bytes(&legacy).unwrap();
    assert_eq!(
        loaded.public_key().to_bytes(),
        pk.to_bytes(),
        "legacy recompute path must reproduce the public key"
    );
}

/// The legacy recompute path rejects a tree taller than H15 (CPU-DoS guard),
/// while the new root-bearing format accepts any height (no recompute).
#[test]
fn lms_legacy_height_cap() {
    // Hand-build a legacy 60-byte H25 blob (typecode 9). The recompute path
    // must refuse it WITHOUT attempting the O(2^25) keygen.
    let mut legacy = Vec::with_capacity(60);
    legacy.extend_from_slice(&LmsType::Sha256M32H25.typecode().to_be_bytes());
    legacy.extend_from_slice(&LmotsType::Sha256N32W8.typecode().to_be_bytes());
    legacy.extend_from_slice(&[0u8; 16]); // I
    legacy.extend_from_slice(&[0u8; N]); // seed
    legacy.extend_from_slice(&0u32.to_be_bytes()); // q
    assert_eq!(legacy.len(), 60);
    assert_eq!(
        LmsPrivateKey::from_bytes(&legacy).err(),
        Some(Error::LegacyKeyTooTall),
        "legacy H25 must be rejected, not recomputed"
    );

    // The same H25 typecode in the NEW 92-byte format loads instantly: the
    // appended root is trusted (arbitrary 32 bytes here), no recompute.
    let mut new = legacy.clone();
    new.extend_from_slice(&[0x5au8; N]); // arbitrary trusted root
    assert_eq!(new.len(), 92);
    let loaded =
        LmsPrivateKey::from_bytes(&new).expect("new-format H25 must load with no recompute");
    assert_eq!(loaded.lms_type(), LmsType::Sha256M32H25);
    // The trusted root flows straight into the public key.
    assert_eq!(&loaded.public_key().to_bytes()[24..24 + N], &[0x5au8; N]);
}

/// A non-trivial (H10, 1024-leaf) legacy blob loads via the recompute path and
/// reproduces the public key. (The H15 cap boundary itself is covered by
/// `lms_legacy_height_cap`; an actual H15+ keygen is too slow for `debug` CI.)
#[test]
fn lms_legacy_multilevel_recompute_load() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-h10-legacy", b"n", &[]);
    let sk = LmsPrivateKey::generate(LmsType::Sha256M32H10, LmotsType::Sha256N32W4, &mut rng);
    let pk = sk.public_key();
    let legacy = lms_legacy_bytes(&sk);
    let loaded = LmsPrivateKey::from_bytes(&legacy).expect("H10 legacy blob must load");
    assert_eq!(loaded.public_key().to_bytes(), pk.to_bytes());
}

/// Wrong-length LMS blobs are rejected as `Malformed` (not 60 or 92).
#[test]
fn lms_from_bytes_rejects_bad_length() {
    for len in [0usize, 59, 61, 91, 93, 120] {
        let blob = alloc::vec![0u8; len];
        assert_eq!(
            LmsPrivateKey::from_bytes(&blob).err(),
            Some(Error::Malformed)
        );
    }
}

/// Same reservation order for a single-tree key: `q` moves before `tree::sign`
/// runs, and the emitted signature carries the reserved (pre-advance) leaf.
#[test]
fn lms_signature_carries_reserved_leaf() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-reserve", b"n", &[]);
    let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    let pk = sk.public_key();
    for expected_q in 0..3u32 {
        let sig = sk.sign(&mut rng, b"m").unwrap();
        let q = u32::from_be_bytes([sig[0], sig[1], sig[2], sig[3]]);
        assert_eq!(q, expected_q);
        assert_eq!(sk.remaining(), 32 - u64::from(expected_q) - 1);
        assert!(pk.verify(b"m", &sig));
    }
}

/// Verification binds both typecodes of the signature to the public key's and
/// rejects any length that does not match them (RFC 8554 §5.4.2 / §4.6 step 2).
#[test]
fn lms_verify_rejects_typecode_mismatch_and_wrong_length() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-typecode", b"n", &[]);
    let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W4, &mut rng);
    let pk = sk.public_key();
    let sig = sk.sign(&mut rng, b"typed").unwrap();
    assert!(pk.verify(b"typed", &sig));
    let ots_len = LmotsType::Sha256N32W4.sig_len();

    // LM-OTS typecode in the signature != the key's (W4 -> W8 / W2 / unknown).
    for bad_ots in [4u32, 2, 0, 5, u32::MAX] {
        let mut s = sig.clone();
        s[4..8].copy_from_slice(&bad_ots.to_be_bytes());
        assert!(
            !pk.verify(b"typed", &s),
            "ots typecode {bad_ots} must reject"
        );
    }
    // LMS typecode in the signature != the key's (H5 -> H10 / unknown).
    let lms_off = 4 + ots_len;
    for bad_lms in [6u32, 0, 4, 10, u32::MAX] {
        let mut s = sig.clone();
        s[lms_off..lms_off + 4].copy_from_slice(&bad_lms.to_be_bytes());
        assert!(
            !pk.verify(b"typed", &s),
            "lms typecode {bad_lms} must reject"
        );
    }
    // Any length other than the exact one is rejected — including a valid
    // signature with a trailing byte, and one truncated by a single byte.
    assert!(!pk.verify(b"typed", &sig[..sig.len() - 1]));
    let mut longer = sig.clone();
    longer.push(0);
    assert!(!pk.verify(b"typed", &longer));
    assert!(!pk.verify(b"typed", &[]));
    assert!(!pk.verify(b"typed", &sig[..7]));
    // Leaf index >= 2^h is rejected even if everything else parses.
    let mut s = sig.clone();
    s[..4].copy_from_slice(&32u32.to_be_bytes());
    assert!(!pk.verify(b"typed", &s), "q = 2^h must reject");

    // A public key with a mismatching pair (W8 instead of W4) rejects too.
    let mut pk_bytes = pk.to_bytes().to_vec();
    pk_bytes[4..8].copy_from_slice(&4u32.to_be_bytes());
    assert!(!verify_lms(&pk_bytes, b"typed", &sig));
    // ... and an unknown typecode in the key is refused at parse time.
    pk_bytes[4..8].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(
        LmsPublicKey::from_bytes(&pk_bytes).err(),
        Some(Error::InvalidKey)
    );
    assert!(!verify_lms(&pk_bytes, b"typed", &sig));
}

/// Sign/verify round-trip for every LM-OTS width. The RFC 8554 vectors only
/// pin `W4` and `W8`; this keeps `coef` / `Cksm` (`w = 1, 2`) consistent
/// between the signer and the verifier, and checks each is length-exact.
#[test]
fn lms_all_ots_widths_roundtrip() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-widths", b"n", &[]);
    for ots in [
        LmotsType::Sha256N32W1,
        LmotsType::Sha256N32W2,
        LmotsType::Sha256N32W4,
        LmotsType::Sha256N32W8,
    ] {
        let mut sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, ots, &mut rng);
        let pk = sk.public_key();
        let sig = sk.sign(&mut rng, b"width").unwrap();
        assert_eq!(sig.len(), signature_len(LmsType::Sha256M32H5, ots));
        assert!(pk.verify(b"width", &sig), "{ots:?}");
        assert!(!pk.verify(b"other", &sig), "{ots:?}");
        // Corrupt one Winternitz chain element: the recovered public key changes.
        let mut bad = sig.clone();
        bad[4 + 4 + N + 5] ^= 1;
        assert!(!pk.verify(b"width", &bad), "{ots:?}");
    }
}

// ===================================================================
// Cached serializations (LMS `LMC1`, HSS `v4`) and `warm_cache`
// ===================================================================

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use crate::hash::Digest;
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize()
}

/// The RFC 8554 Test Case 2 key material: `((I, seed) top, (I, seed) bottom)`.
fn tc2_seeds() -> ([u8; 16], [u8; N], [u8; 16], [u8; N]) {
    let k = kat();
    let pf = &k["tc2_priv"];
    let mut ti = [0u8; 16];
    ti.copy_from_slice(&pf[1]);
    let mut ts = [0u8; N];
    ts.copy_from_slice(&pf[0]);
    let mut li = [0u8; 16];
    li.copy_from_slice(&pf[3]);
    let mut ls = [0u8; N];
    ls.copy_from_slice(&pf[2]);
    (ti, ts, li, ls)
}

/// An `H10/W1` key whose cache has a 7-level top tier, so that bottom
/// subtrees (8 leaves each) exist on a tree small enough for a debug build —
/// the shape production only reaches with `H20`/`H25`.
fn two_tier_lms(i_id: &[u8; 16], seed: &[u8; N]) -> LmsPrivateKey {
    let (lms, ots) = (LmsType::Sha256M32H10, LmotsType::Sha256N32W1);
    let cache = tree::NodeCache::build_with_top_levels(lms, ots, i_id, seed, 7);
    LmsPrivateKey {
        lms_type: lms,
        ots_type: ots,
        i_id: *i_id,
        seed: *seed,
        q: 0,
        root: cache.root(),
        cache: Some(cache),
    }
}

/// Length of the cache section of a two-tier `H10` cache with `T = 7`.
const TWO_TIER_H10_CACHE_LEN: usize = 4 + 255 * N + 4 + 15 * N;

/// Recomputes the tag of a (possibly edited) cached LMS serialization.
fn retag_lmc(bytes: &mut [u8]) {
    let n = bytes.len();
    let (body, tag) = bytes.split_at_mut(n - TAG_LEN);
    let mut i = [0u8; 16];
    i.copy_from_slice(&body[12..28]);
    let mut seed = [0u8; N];
    seed.copy_from_slice(&body[28..28 + N]);
    tag.copy_from_slice(&privkey_tag(LMS_CACHED_TAG_DOMAIN, body, &i, &seed));
}

/// Recomputes the tag of a (possibly edited) `v4` HSS serialization.
fn retag_v4(bytes: &mut [u8]) {
    let n = bytes.len();
    let (body, tag) = bytes.split_at_mut(n - TAG_LEN);
    let mut i0 = [0u8; 16];
    i0.copy_from_slice(&body[16..32]);
    let mut seed0 = [0u8; N];
    seed0.copy_from_slice(&body[32..32 + N]);
    tag.copy_from_slice(&privkey_tag(HSS_TAG_DOMAIN_V4, body, &i0, &seed0));
}

/// The plain serializations are byte-for-byte what the previous release
/// wrote (goldens taken before the cached forms existed), and a trip through
/// the cached form does not change them.
#[test]
fn plain_serializations_are_unchanged_goldens() {
    let (ti, ts, li, ls) = tc2_seeds();
    let hss = HssPrivateKey::from_levels(&[
        (LmsType::Sha256M32H10, LmotsType::Sha256N32W4, ti, ts),
        (LmsType::Sha256M32H5, LmotsType::Sha256N32W8, li, ls),
    ])
    .unwrap();
    let v3 = hss.to_bytes();
    assert_eq!(v3.len(), 2732);
    assert_eq!(
        sha256(&v3),
        unhex("ac37e06723adf0a0740a77c7c2e8acfa141fe31ba48baa4c4840227781aa19ef")[..],
        "HSS v3 golden"
    );
    let reloaded = HssPrivateKey::from_bytes(&hss.to_bytes_with_cache()).unwrap();
    assert!(reloaded.cache_is_warm());
    assert_eq!(reloaded.to_bytes(), v3);

    let lms = LmsPrivateKey::from_seed(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &li, &ls);
    let plain = lms.to_bytes();
    assert_eq!(plain.len(), PRIVKEY_LEN);
    assert_eq!(
        sha256(&plain),
        unhex("91982e43f50364845158d32911a1425b60b7e86a458d4aa19d907fe9ae2de4f6")[..],
        "LMS plain golden"
    );
    let reloaded = LmsPrivateKey::from_bytes(&lms.to_bytes_with_cache()).unwrap();
    assert!(reloaded.cache_is_warm());
    assert_eq!(reloaded.to_bytes(), plain);
    assert_eq!(reloaded.to_bytes_array()[..], plain[..]);
}

/// The cached LMS form round-trips both tiers and, re-persisted after every
/// signature as a CLI does, signs byte-identically to a key that rebuilt its
/// cache from the seed — across bottom-subtree boundaries in both.
#[test]
fn lms_cached_form_roundtrip_signs_identically_across_subtree_boundaries() {
    let mut sk = two_tier_lms(&[0xa1u8; 16], &[0xb2u8; N]);
    let pk = sk.public_key();
    // The twin rebuilds a full-tree cache lazily from the plain form.
    let mut cold = LmsPrivateKey::from_bytes(&sk.to_bytes()).unwrap();
    assert!(!cold.cache_is_warm());
    for i in 0..3u8 {
        let c = [i; N];
        assert_eq!(
            sk.sign_with_c(b"m", &c).unwrap(),
            cold.sign_with_c(b"m", &c).unwrap()
        );
    }
    assert!(cold.cache_is_warm());

    let bytes = sk.to_bytes_with_cache();
    assert_eq!(&bytes[..4], b"LMC1");
    assert_eq!(&bytes[4..4 + PRIVKEY_LEN], &sk.to_bytes_array()[..]);
    assert_eq!(bytes[4 + PRIVKEY_LEN], 1);
    assert_eq!(
        bytes.len(),
        4 + PRIVKEY_LEN + 1 + TWO_TIER_H10_CACHE_LEN + TAG_LEN
    );
    let mut warm = LmsPrivateKey::from_bytes(&bytes).unwrap();
    assert!(warm.cache_is_warm());
    assert_eq!(warm.remaining(), sk.remaining());
    assert_eq!(warm.public_key(), pk);
    // The bottom subtree of the last-signed leaf (2) came along.
    assert_eq!(
        warm.cache.as_ref().unwrap().bottom_root(),
        Some((1024 + 2) >> 3)
    );
    assert_eq!(
        warm.to_bytes_with_cache(),
        bytes,
        "cached form is canonical"
    );

    // Leaves 3 ..= 20 cross the 8-leaf subtree boundaries at 8 and 16.
    for i in 3..21u32 {
        let c = [i as u8; N];
        let a = warm.sign_with_c(b"m", &c).unwrap();
        let b = cold.sign_with_c(b"m", &c).unwrap();
        assert_eq!(a, b, "leaf {i}");
        assert_eq!(u32::from_be_bytes(a[..4].try_into().unwrap()), i);
        assert!(pk.verify(b"m", &a));
        warm = LmsPrivateKey::from_bytes(&warm.to_bytes_with_cache()).unwrap();
        assert!(warm.cache_is_warm(), "leaf {i}");
        assert_eq!(
            warm.cache.as_ref().unwrap().bottom_root(),
            Some((1024 + i) >> 3),
            "leaf {i}"
        );
    }
    assert_eq!(warm.remaining(), cold.remaining());
    assert_eq!(warm.to_bytes(), cold.to_bytes());

    // A key whose cache is not built is written without one, and loads as
    // the plain form would.
    let plain = LmsPrivateKey::from_bytes(&cold.to_bytes()).unwrap();
    assert!(!plain.cache_is_warm());
    let no_cache = plain.to_bytes_with_cache();
    assert_eq!(no_cache.len(), 4 + PRIVKEY_LEN + 1 + TAG_LEN);
    assert_eq!(no_cache[4 + PRIVKEY_LEN], 0);
    let reloaded = LmsPrivateKey::from_bytes(&no_cache).unwrap();
    assert!(!reloaded.cache_is_warm());
    assert_eq!(reloaded.to_bytes(), cold.to_bytes());
}

/// Every byte of a cached LMS file is under the tag; what the tag cannot
/// vouch for (a writer who holds the seed) is caught by the structural
/// checks: the cached root must be the stored root, the bottom subtree must
/// hang off the top tier, and the framing must be one this build accepts.
#[test]
fn lms_cached_form_rejects_tampering() {
    let mut sk = two_tier_lms(&[0xc3u8; 16], &[0xd4u8; N]);
    for i in 0..5u8 {
        sk.sign_with_c(b"m", &[i; N]).unwrap();
    }
    let good = sk.to_bytes_with_cache();
    assert!(LmsPrivateKey::from_bytes(&good).is_ok());
    let n = good.len();
    const HEAD: usize = 4 + PRIVKEY_LEN + 1;
    let top_nodes = HEAD + 4;
    let bottom = top_nodes + 255 * N;

    // Any flipped byte fails the tag: a top-tier node, the bottom root id, a
    // bottom node, the flag, the leaf index, the tag itself.
    for off in [
        top_nodes + 5,
        top_nodes + 200 * N + 3,
        bottom + 1,
        bottom + 4 + 9 * N,
        HEAD - 1,
        4 + 24 + N + 3,
        n - 1,
        n - TAG_LEN,
    ] {
        let mut bad = good.clone();
        bad[off] ^= 0x01;
        assert_eq!(
            LmsPrivateKey::from_bytes(&bad).err(),
            Some(Error::Tampered),
            "offset {off}"
        );
    }
    // Length changes fail too (a shortened body hashes differently, a longer
    // one moves the tag).
    assert!(LmsPrivateKey::from_bytes(&good[..n - 1]).is_err());
    let mut longer = good.clone();
    longer.push(0);
    assert!(LmsPrivateKey::from_bytes(&longer).is_err());
    assert_eq!(
        LmsPrivateKey::from_bytes(&good[..HEAD + TAG_LEN - 1]).err(),
        Some(Error::Malformed)
    );

    // Retagged edits — beyond the threat model, but still refused.
    let stored_root = 4 + 28 + N;
    let mut t = good.clone();
    t[stored_root + 7] ^= 0x01;
    retag_lmc(&mut t);
    assert_eq!(
        LmsPrivateKey::from_bytes(&t).err(),
        Some(Error::Tampered),
        "stored root disagrees with the cached root"
    );
    let mut t = good.clone();
    t[top_nodes + 7] ^= 0x01; // cached root, node 1
    retag_lmc(&mut t);
    assert_eq!(
        LmsPrivateKey::from_bytes(&t).err(),
        Some(Error::Tampered),
        "cached root disagrees with the stored root"
    );
    let mut t = good.clone();
    t[bottom + 4 + 7] ^= 0x01; // bottom subtree root, local node 1
    retag_lmc(&mut t);
    assert_eq!(
        LmsPrivateKey::from_bytes(&t).err(),
        Some(Error::Tampered),
        "bottom subtree not linked to the top tier"
    );
    let mut t = good.clone();
    t[HEAD + 3] = 11; // T = 11: taller top tier than the tree
    retag_lmc(&mut t);
    assert_eq!(LmsPrivateKey::from_bytes(&t).err(), Some(Error::Malformed));
    let mut t = good.clone();
    t[HEAD - 1] = 2;
    retag_lmc(&mut t);
    assert_eq!(LmsPrivateKey::from_bytes(&t).err(), Some(Error::Malformed));
    let mut t = good.clone();
    t[HEAD - 1] = 0; // "no cache" but cache bytes follow
    retag_lmc(&mut t);
    assert_eq!(LmsPrivateKey::from_bytes(&t).err(), Some(Error::Malformed));

    // The tampered stored root is also caught by a cache-less load, at the
    // first signature, with no leaf burnt (the pre-existing check).
    let mut plain = sk.to_bytes();
    plain[28 + N + 7] ^= 0x01;
    let mut bad = LmsPrivateKey::from_bytes(&plain).unwrap();
    assert_eq!(bad.warm_cache(), Err(Error::Tampered));
    assert_eq!(bad.remaining(), sk.remaining());
}

/// `warm_cache` builds the cache once, is idempotent, refuses a corrupted
/// root without consuming a leaf, and copes with an exhausted key.
#[test]
fn lms_warm_cache() {
    let mut rng = HmacDrbg::<Sha256>::new(b"lms-warm", b"n", &[]);
    let sk = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W8, &mut rng);
    assert!(sk.cache_is_warm(), "generation builds the cache");
    let pk = sk.public_key();
    let bytes = sk.to_bytes();

    let mut cold = LmsPrivateKey::from_bytes(&bytes).unwrap();
    assert!(!cold.cache_is_warm());
    assert_eq!(cold.to_bytes_with_cache()[4 + PRIVKEY_LEN], 0);
    cold.warm_cache().unwrap();
    assert!(cold.cache_is_warm());
    cold.warm_cache().unwrap();
    assert_eq!(cold.remaining(), 32, "warming consumes nothing");
    let cached = cold.to_bytes_with_cache();
    assert_eq!(cached[4 + PRIVKEY_LEN], 1);
    assert_eq!(cached.len(), 4 + PRIVKEY_LEN + 1 + 4 + 63 * N + TAG_LEN);
    let s = cold.sign(&mut rng, b"m").unwrap();
    assert!(pk.verify(b"m", &s));
    assert_eq!(
        LmsPrivateKey::from_bytes(&cached).unwrap().to_bytes(),
        bytes,
        "the cached form written before signing carries the pre-signature state"
    );

    // Corrupted root: refused, nothing built, nothing consumed.
    let mut corrupt = bytes.clone();
    corrupt[28 + N + 3] ^= 0x40;
    let mut bad = LmsPrivateKey::from_bytes(&corrupt).unwrap();
    assert_eq!(bad.warm_cache(), Err(Error::Tampered));
    assert!(!bad.cache_is_warm());
    assert_eq!(bad.remaining(), 32);

    // Exhausted key: the top tier still builds (so the cached form carries
    // it), and signing still reports exhaustion.
    let mut exhausted = bytes.clone();
    exhausted[24 + N..28 + N].copy_from_slice(&32u32.to_be_bytes());
    let mut ex = LmsPrivateKey::from_bytes(&exhausted).unwrap();
    ex.warm_cache().unwrap();
    assert!(ex.cache_is_warm());
    assert_eq!(ex.sign(&mut rng, b"m"), Err(Error::Exhausted));
    let ex = LmsPrivateKey::from_bytes(&ex.to_bytes_with_cache()).unwrap();
    assert!(ex.cache_is_warm());
    assert_eq!(ex.remaining(), 0);
}

/// `v4` round-trips every level's cache, keeps `to_bytes` (`v3`) identical,
/// and — re-persisted after each signature — signs byte-identically to a
/// `v3`-loaded key through a bottom-tree exhaustion and replacement.
#[test]
fn hss_v4_roundtrip_signs_identically_through_tree_replacement() {
    let (mut sk, _) = small_hss(b"hss-v4");
    let pk = sk.public_key();
    for i in 0..3u8 {
        sk.sign_with_c(b"m", &[i; N]).unwrap();
    }
    let v3 = sk.to_bytes();
    let v4 = sk.to_bytes_with_cache();
    assert_eq!(&v4[..4], b"HSS4");
    assert_eq!(&v4[4..v3.len() - TAG_LEN], &v3[4..v3.len() - TAG_LEN]);
    assert_eq!(v4.len(), v3.len() + 2 * (1 + 4 + 63 * N));

    let mut warm = HssPrivateKey::from_bytes(&v4).unwrap();
    assert!(warm.cache_is_warm());
    assert_eq!(warm.public_key(), pk);
    assert_eq!(warm.remaining(), sk.remaining());
    assert_eq!(warm.to_bytes(), v3, "v3 is unaffected by the cache");
    assert_eq!(warm.to_bytes_with_cache(), v4, "v4 is canonical");

    let mut cold = HssPrivateKey::from_bytes(&v3).unwrap();
    assert!(!cold.cache_is_warm());

    // 3 used of 32 bottom leaves: 40 more signatures exhaust the bottom tree
    // and continue in its replacement (signed by the top level's leaf 1).
    for i in 0..40u8 {
        let c = [i; N];
        let a = warm.sign_with_c(b"m", &c).unwrap();
        let b = cold.sign_with_c(b"m", &c).unwrap();
        assert_eq!(a, b, "signature {i}");
        assert!(pk.verify(b"m", &a));
        warm = HssPrivateKey::from_bytes(&warm.to_bytes_with_cache()).unwrap();
        assert!(warm.cache_is_warm(), "signature {i}");
    }
    let a = warm.sign_with_c(b"m", &[0xff; N]).unwrap();
    assert_eq!(a, cold.sign_with_c(b"m", &[0xff; N]).unwrap());
    assert_eq!(
        two_level_leaves(&a).0,
        1,
        "signing continues in the replacement tree"
    );
    assert_eq!(warm.to_bytes(), cold.to_bytes());

    // Older formats still load, cache-less (`sk` is still on its initial
    // trees, which is what those formats could express).
    for bytes in [v1_bytes(&sk), v2_bytes(&sk), legacy_bytes(&sk)] {
        let loaded = HssPrivateKey::from_bytes(&bytes).unwrap();
        assert_eq!(loaded.public_key(), pk);
    }
}

/// A `v4` file carries whichever caches are built: none after a `v3` load,
/// only the bottom level's after one signature, all after `warm_cache`.
#[test]
fn hss_v4_carries_partial_caches_and_warm_cache_completes_them() {
    let (sk, mut rng) = small_hss(b"hss-v4-partial");
    let per_cache = 1 + 4 + 63 * N;
    let base = sk.to_bytes().len();

    let mut cold = HssPrivateKey::from_bytes(&sk.to_bytes()).unwrap();
    assert!(!cold.cache_is_warm());
    let none = cold.to_bytes_with_cache();
    assert_eq!(none.len(), base + 2);
    let loaded = HssPrivateKey::from_bytes(&none).unwrap();
    assert!(!loaded.levels[0].cache_is_warm());
    assert!(!loaded.levels[1].cache_is_warm());

    cold.sign(&mut rng, b"m").unwrap();
    assert!(!cold.levels[0].cache_is_warm());
    assert!(cold.levels[1].cache_is_warm());
    let bottom_only = cold.to_bytes_with_cache();
    assert_eq!(bottom_only.len(), base + 1 + per_cache);
    let mut loaded = HssPrivateKey::from_bytes(&bottom_only).unwrap();
    assert!(!loaded.levels[0].cache_is_warm());
    assert!(loaded.levels[1].cache_is_warm());
    assert!(!loaded.cache_is_warm());

    loaded.warm_cache().unwrap();
    assert!(loaded.cache_is_warm());
    assert_eq!(loaded.remaining(), cold.remaining());
    let all = loaded.to_bytes_with_cache();
    assert_eq!(all.len(), base + 2 * per_cache);
    assert!(HssPrivateKey::from_bytes(&all).unwrap().cache_is_warm());
    assert_eq!(loaded.to_bytes(), cold.to_bytes());
}

/// The `v4` tag covers the cache sections; a root that disagrees with a
/// level's cache is refused even with a valid tag; framing errors are
/// malformed.
#[test]
fn hss_v4_rejects_tampering() {
    let (mut sk, mut rng) = small_hss(b"hss-v4-tamper");
    sk.sign(&mut rng, b"m").unwrap();
    let good = sk.to_bytes_with_cache();
    assert!(HssPrivateKey::from_bytes(&good).is_ok());
    let n = good.len();
    let caches = sk.to_bytes().len() - TAG_LEN;
    let per_cache = 1 + 4 + 63 * N;

    for off in [
        caches + 5,                 // level 0 root node
        caches + 5 + 40 * N + 3,    // a level 0 node
        caches + per_cache + 5 + 7, // level 1 root node
        n - 1,                      // tag
    ] {
        let mut bad = good.clone();
        bad[off] ^= 0x01;
        assert_eq!(
            HssPrivateKey::from_bytes(&bad).err(),
            Some(Error::Tampered),
            "offset {off}"
        );
    }
    // A flipped flag changes the framing, which is checked before the tag.
    let mut bad = good.clone();
    bad[caches] ^= 0x01;
    assert_eq!(
        HssPrivateKey::from_bytes(&bad).err(),
        Some(Error::Malformed)
    );
    assert!(HssPrivateKey::from_bytes(&good[..n - 1]).is_err());
    assert!(HssPrivateKey::from_bytes(&good[..caches]).is_err());

    // Retagged: level 1's stored root edited (its cache no longer matches).
    // The upper signature over level 1's public key fails first — either way
    // the file is refused as tampered.
    let mut t = good.clone();
    t[8 + HSS_LEVEL_LEN + 28 + N] ^= 0x01;
    retag_v4(&mut t);
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Tampered));
    // Retagged: level 0's cached root edited (the stored root and the upper
    // signature are untouched, so only the root-versus-cache check catches it).
    let mut t = good.clone();
    t[caches + 5 + 3] ^= 0x01;
    retag_v4(&mut t);
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Tampered));
    // Retagged: an unknown flag value, and a `T` the tree cannot have.
    let mut t = good.clone();
    t[caches] = 2;
    retag_v4(&mut t);
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Malformed));
    let mut t = good.clone();
    t[caches + 4] = 6;
    retag_v4(&mut t);
    assert_eq!(HssPrivateKey::from_bytes(&t).err(), Some(Error::Malformed));
    // A `v4` body under a `v3` magic (or vice versa) never verifies.
    let mut t = good.clone();
    t[..4].copy_from_slice(b"HSS3");
    assert!(HssPrivateKey::from_bytes(&t).is_err());
    let mut t = sk.to_bytes();
    t[..4].copy_from_slice(b"HSS4");
    assert!(HssPrivateKey::from_bytes(&t).is_err());
}
