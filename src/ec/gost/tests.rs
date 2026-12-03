//! Official vectors and property tests for GOST R 34.10-2012 / VKO.
//!
//! Sources:
//! * RFC 7091 §7 — the GOST R 34.10-2012 Annex A.1 example (256-bit test
//!   curve, fixed `d`, `e`, `k`):
//!   <https://www.rfc-editor.org/rfc/rfc7091#section-7>
//! * GOST R 34.10-2012 Annex A.2 — the 512-bit example (curve, `d` and `Q`
//!   as reprinted in RFC 9215 Appendix D.3 / E; `e`, `k`, `r`, `s` from the
//!   standard, and `r` is also the second half of every RFC 9215 D.3
//!   signature).
//! * RFC 9215 Appendix D — nine test certificates / CSRs / CRLs signed with
//!   Streebog over the 2001 test, TC26-256-A and 512 test curves:
//!   <https://www.rfc-editor.org/rfc/rfc9215#appendix-D>
//! * RFC 4491 §4.2 — a GOST R 34.10-2001 certificate (GOST R 34.11-94
//!   CryptoPro hash, XchA curve): <https://www.rfc-editor.org/rfc/rfc4491#section-4.2>
//! * RFC 7836 Appendix B items 7–8 — VKO_GOSTR3410_2012_256 / _512:
//!   <https://www.rfc-editor.org/rfc/rfc7836#appendix-B>
//! * RFC 9189 Appendix A.1.3 — VKO_256 on CryptoPro-A (K_EXP) and VKO_512 on
//!   TC26 512 paramSetC (K_Exp_MAC ‖ K_Exp_ENC):
//!   <https://www.rfc-editor.org/rfc/rfc9189#appendix-A.1.3>
//! * RFC 9367 Appendix A.1.2 / A.2.2 — TLS 1.3 ECDHE on GC512C and GC256B:
//!   <https://www.rfc-editor.org/rfc/rfc9367#appendix-A>

use super::*;
use crate::bignum::MontModulus;
use crate::ec::weierstrass::CurveParams;
use crate::hash::Sha256;
use crate::rng::HmacDrbg;
use crate::test_util::from_hex;

/// Decodes a hex string of at most 512 bytes into `buf`.
fn unhex<'a>(s: &str, buf: &'a mut [u8; 512]) -> &'a [u8] {
    let n = s.len() / 2;
    assert!(s.len().is_multiple_of(2) && n <= buf.len());
    for (i, out) in buf.iter_mut().enumerate().take(n) {
        *out = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    &buf[..n]
}

fn rev<const N: usize>(mut b: [u8; N]) -> [u8; N] {
    b.reverse();
    b
}

/// `x ‖ y` little-endian from big-endian hex coordinates.
fn pub_le<const N: usize, const N2: usize>(x: &str, y: &str) -> [u8; N2] {
    let mut out = [0u8; N2];
    out[..N].copy_from_slice(&rev(from_hex::<N>(x)));
    out[N..].copy_from_slice(&rev(from_hex::<N>(y)));
    out
}

fn drbg(label: &[u8]) -> HmacDrbg<Sha256> {
    HmacDrbg::<Sha256>::new(label, b"gost-test-nonce", &[])
}

// --- parameters ---------------------------------------------------------

#[test]
fn parameter_sets_are_consistent() {
    for &ps in ParamSet256::ALL {
        let c = ps.curve();
        let (gx, gy) = c.engine.to_affine(&c.engine.generator()).unwrap();
        assert!(c.engine.is_on_curve(&gx, &gy), "{ps:?}");
        assert!(c.engine.in_subgroup(&gx, &gy), "{ps:?}: [q]P != O");
        assert_eq!(ParamSet256::from_oid(ps.oid()), Some(ps));
        assert_eq!(ps.twisted_edwards().is_some(), ps == ParamSet256::A);
        assert_eq!(ps.cofactor(), if ps == ParamSet256::A { 4 } else { 1 });
    }
    for &ps in ParamSet512::ALL {
        let c = ps.curve();
        let (gx, gy) = c.engine.to_affine(&c.engine.generator()).unwrap();
        assert!(c.engine.is_on_curve(&gx, &gy), "{ps:?}");
        assert!(c.engine.in_subgroup(&gx, &gy), "{ps:?}: [q]P != O");
        assert_eq!(ParamSet512::from_oid(ps.oid()), Some(ps));
        assert_eq!(ps.twisted_edwards().is_some(), ps == ParamSet512::C);
        assert_eq!(ps.cofactor(), if ps == ParamSet512::C { 4 } else { 1 });
    }
    // CryptoPro / exchange aliases (RFC 9215 Appendix C).
    assert_eq!(
        ParamSet256::from_oid(oid::CRYPTOPRO_2001_A),
        Some(ParamSet256::B)
    );
    assert_eq!(
        ParamSet256::from_oid(oid::CRYPTOPRO_2001_XCHA),
        Some(ParamSet256::B)
    );
    assert_eq!(
        ParamSet256::from_oid(oid::CRYPTOPRO_2001_B),
        Some(ParamSet256::C)
    );
    assert_eq!(
        ParamSet256::from_oid(oid::CRYPTOPRO_2001_C),
        Some(ParamSet256::D)
    );
    assert_eq!(
        ParamSet256::from_oid(oid::CRYPTOPRO_2001_XCHB),
        Some(ParamSet256::D)
    );
    assert_eq!(ParamSet256::from_oid(oid::TC26_512_PARAMSET_A), None);
    assert_eq!(ParamSet512::from_oid(oid::TC26_256_PARAMSET_A), None);
}

/// RFC 7836 §5.2: `a`, `b` follow from `(e, d)`, and the Edwards base point
/// `(u, v)` maps to the Weierstrass generator `(x, y)`.
fn check_edwards<const L: usize, const N: usize, C: CurveParams<L>>(ed: &TwistedEdwardsForm<N>) {
    let f = MontModulus::new(C::P);
    let int = |b: &[u8; N]| Uint::<L>::from_be_bytes(b);
    let (e, d, u, v) = (int(&ed.e), int(&ed.d), int(&ed.u), int(&ed.v));
    let small = |n: u64| Uint::<L>::from_u64(n);
    let inv = |x: &Uint<L>| crate::bignum::inv_mod(x, &C::P).unwrap();
    let mul = |a: &Uint<L>, b: &Uint<L>| f.mul_mod(a, b);
    // The Edwards equation at the base point.
    let (u2, v2) = (mul(&u, &u), mul(&v, &v));
    let lhs = f.add_mod(&mul(&e, &u2), &v2);
    let rhs = f.add_mod(&Uint::ONE, &mul(&d, &mul(&u2, &v2)));
    assert_eq!(lhs, rhs);
    // s = (e − d)/4, t = (e + d)/6; a = s² − 3t², b = 2t³ − t·s².
    let s = mul(&f.sub_mod(&e, &d), &inv(&small(4)));
    let t = mul(&f.add_mod(&e, &d), &inv(&small(6)));
    let (s2, t2) = (mul(&s, &s), mul(&t, &t));
    assert_eq!(f.sub_mod(&s2, &mul(&small(3), &t2)), C::A);
    let t3 = mul(&t2, &t);
    assert_eq!(f.sub_mod(&f.add_mod(&t3, &t3), &mul(&t, &s2)), C::B);
    // (u, v) ↦ (s(1 + v)/(1 − v) + t, s(1 + v)/((1 − v)u)).
    let one_plus_v = f.add_mod(&Uint::ONE, &v);
    let one_minus_v = f.sub_mod(&Uint::ONE, &v);
    let num = mul(&s, &one_plus_v);
    let x = f.add_mod(&mul(&num, &inv(&one_minus_v)), &t);
    let y = mul(&num, &inv(&mul(&one_minus_v, &u)));
    assert_eq!((x, y), (C::GX, C::GY));
}

#[test]
fn twisted_edwards_forms_match_weierstrass() {
    check_edwards::<4, 32, params::Tc26A256Params>(&ParamSet256::A.twisted_edwards().unwrap());
    check_edwards::<8, 64, params::Tc26C512Params>(&ParamSet512::C.twisted_edwards().unwrap());
}

// --- GOST R 34.10-2012 Annex A examples ---------------------------------

#[test]
fn rfc7091_example_256() {
    let d = from_hex::<32>("7a929ade789bb9be10ed359dd39a72c11b60961f49397eee1d19ce9891ec3b28");
    let key = Gost256PrivateKey::from_be_bytes(ParamSet256::Test, &d).unwrap();
    assert_eq!(key.to_bytes()[..], rev(d)[..]);
    let q = key.public_key();
    assert_eq!(
        q.to_bytes(),
        pub_le::<32, 64>(
            "7f2b49e270db6d90d8595bec458b50c58585ba1d4e9b788f6689dbd8e56fd80b",
            "26f1b489d6701dd185c8413a977b3cbbaf64d1c593d26627dffb101a87ff77da",
        )
    );
    // e is given as an integer; the hash code is its little-endian encoding.
    let digest = rev(from_hex::<32>(
        "2dfbc1b372d89a1188c09c52e0eec61fce52032ab1022e8e67ece6672b043ee5",
    ));
    let k = from_hex::<32>("77105c9b20bcd3122823c8cf6fcc7b956de33814e95b7fe64fed924594dceab3");
    let sig = key.sign_digest_with_k(&digest, &k).unwrap();
    assert_eq!(
        sig.r(),
        &from_hex::<32>("41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493")
    );
    assert_eq!(
        sig.s(),
        &from_hex::<32>("01456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40")
    );
    q.verify_digest(&digest, &sig).unwrap();
    // Wire format: s ‖ r.
    let wire = sig.to_bytes();
    assert_eq!(&wire[..32], sig.s());
    assert_eq!(&wire[32..], sig.r());
    assert_eq!(Gost256Signature::from_bytes(&wire), sig);
    // A different hash code fails.
    let mut bad = digest;
    bad[0] ^= 1;
    assert_eq!(q.verify_digest(&bad, &sig), Err(Error::Verification));
}

#[test]
fn gost_annex_a2_example_512() {
    let d = from_hex::<64>(concat!(
        "0ba6048aadae241ba40936d47756d7c93091a0e8514669700ee7508e508b1020",
        "72e8123b2200a0563322dad2827e2714a2636b7bfd18aadfc62967821fa18dd4",
    ));
    let key = Gost512PrivateKey::from_be_bytes(ParamSet512::Test, &d).unwrap();
    let q = key.public_key();
    assert_eq!(
        q.to_bytes(),
        pub_le::<64, 128>(
            concat!(
                "115dc5bc96760c7b48598d8ab9e740d4c4a85a65be33c1815b5c320c854621dd",
                "5a515856d13314af69bc5b924c8b4ddff75c45415c1d9dd9dd33612cd530efe1",
            ),
            concat!(
                "37c7c90cd40b0f5621dc3ac1b751cfa0e2634fa0503b3d52639f5d7fb72afd61",
                "ea199441d943ffe7f0c70a2759a3cdb84c114e1f9339fdf27f35eca93677beec",
            ),
        )
    );
    let digest = rev(from_hex::<64>(concat!(
        "3754f3cfacc9e0615c4f4a7c4d8dab531b09b6f9c170c533a71d147035b0c591",
        "7184ee536593f4414339976c647c5d5a407adedb1d560c4fc6777d2972075b8c",
    )));
    let k = from_hex::<64>(concat!(
        "0359e7f4b1410feacc570456c6801496946312120b39d019d455986e364f3658",
        "86748ed7a44b3e794434006011842286212273a6d14cf70ea3af71bb1ae679f1",
    ));
    let sig = key.sign_digest_with_k(&digest, &k).unwrap();
    assert_eq!(
        sig.r(),
        &from_hex::<64>(concat!(
            "2f86fa60a081091a23dd795e1e3c689ee512a3c82ee0dcc2643c78eea8fcacd3",
            "5492558486b20f1c9ec197c90699850260c93bcbcd9c5c3317e19344e173ae36",
        ))
    );
    assert_eq!(
        sig.s(),
        &from_hex::<64>(concat!(
            "1081b394696ffe8e6585e7a9362d26b6325f56778aadbc081c0bfbe933d52ff5",
            "823ce288e8c4f362526080df7f70ce406a6eeb1f56919cb92a9853bde73e5b4a",
        ))
    );
    q.verify_digest(&digest, &sig).unwrap();
}

// --- RFC 9215 Appendix D: signed certificates, CSRs and CRLs ------------

include!("test_vectors.rs");

/// Verifies one RFC 9215 object (TBS bytes + `s ‖ r` signature) and, when
/// `k` is the Annex A nonce the RFC reused, re-signs it byte for byte.
fn rfc9215_256(
    ps: ParamSet256,
    key: &Gost256PrivateKey,
    tbs: &str,
    sig: &str,
    k: Option<[u8; 32]>,
) {
    let (mut tb, mut sb) = ([0u8; 512], [0u8; 512]);
    let tbs = unhex(tbs, &mut tb);
    let sig = Gost256Signature::from_bytes(unhex(sig, &mut sb).try_into().unwrap());
    let q = key.public_key();
    assert_eq!(q.params(), ps);
    q.verify(tbs, &sig).unwrap();
    if let Some(k) = k {
        let resigned = key.sign_digest_with_k(&streebog256(tbs), &k).unwrap();
        assert_eq!(resigned, sig);
    }
    let mut tampered = [0u8; 512];
    tampered[..tbs.len()].copy_from_slice(tbs);
    tampered[tbs.len() / 2] ^= 0x01;
    assert_eq!(
        q.verify(&tampered[..tbs.len()], &sig),
        Err(Error::Verification)
    );
}

#[test]
fn rfc9215_d1_test_curve_256() {
    let d = from_hex::<32>("7a929ade789bb9be10ed359dd39a72c11b60961f49397eee1d19ce9891ec3b28");
    let key = Gost256PrivateKey::from_be_bytes(ParamSet256::Test, &d).unwrap();
    // The SubjectPublicKeyInfo OCTET STRING of D.1.1.
    let spki: [u8; 64] = from_hex(concat!(
        "0bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7f",
        "da77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126",
    ));
    assert_eq!(key.public_key().to_bytes(), spki);
    assert_eq!(
        Gost256PublicKey::from_bytes(ParamSet256::Test, &spki).unwrap(),
        key.public_key()
    );
    let k = from_hex::<32>("77105c9b20bcd3122823c8cf6fcc7b956de33814e95b7fe64fed924594dceab3");
    for (tbs, sig) in [
        (TEST256_CSR_TBS, TEST256_CSR_SIG),
        (TEST256_CERT_TBS, TEST256_CERT_SIG),
        (TEST256_CRL_TBS, TEST256_CRL_SIG),
    ] {
        rfc9215_256(ParamSet256::Test, &key, tbs, sig, Some(k));
    }
}

#[test]
fn rfc9215_d2_tc26_256_a() {
    let d = from_hex::<32>("3a929ade789bb9be10ed359dd39a72c10b87c83f80be18b85c041f4325b62ec1");
    let key = Gost256PrivateKey::from_be_bytes(ParamSet256::A, &d).unwrap();
    let spki: [u8; 64] = from_hex(concat!(
        "742795d4bee884ddf2850fec03ea3faf1844e01d9da60b645093a55e26dfc399",
        "78f596cf4d4d0c6cf1d18943d94493d16b9ec0a16d512d2e127cc4691a6318e2",
    ));
    assert_eq!(key.public_key().to_bytes(), spki);
    assert_eq!(
        spki,
        pub_le::<32, 64>(
            "99c3df265ea59350640ba69d1de04418af3fea03ec0f85f2dd84e8bed4952774",
            "e218631a69c47c122e2d516da1c09e6bd19344d94389d1f16c0c4d4dcf96f578",
        )
    );
    for (tbs, sig) in [
        (TC26A256_CSR_TBS, TC26A256_CSR_SIG),
        (TC26A256_CERT_TBS, TC26A256_CERT_SIG),
        (TC26A256_CRL_TBS, TC26A256_CRL_SIG),
    ] {
        rfc9215_256(ParamSet256::A, &key, tbs, sig, None);
    }
}

#[test]
fn rfc9215_d3_test_curve_512() {
    let d = from_hex::<64>(concat!(
        "0ba6048aadae241ba40936d47756d7c93091a0e8514669700ee7508e508b1020",
        "72e8123b2200a0563322dad2827e2714a2636b7bfd18aadfc62967821fa18dd4",
    ));
    let key = Gost512PrivateKey::from_be_bytes(ParamSet512::Test, &d).unwrap();
    let spki: [u8; 128] = from_hex(concat!(
        "e1ef30d52c6133ddd99d1d5c41455cf7df4d8b4c925bbc69af1433d15658515a",
        "dd2146850c325c5b81c133be655aa8c4d440e7b98a8d59487b0c7696bcc55d11",
        "ecbe7736a9ec357ff2fd39931f4e114cb8cda359270ac7f0e7ff43d9419419ea",
        "61fd2ab77f5d9f63523d3b50a04f63e2a0cf51b7c13adc21560f0bd40cc9c737",
    ));
    let q = key.public_key();
    assert_eq!(q.to_bytes(), spki);
    let k = from_hex::<64>(concat!(
        "0359e7f4b1410feacc570456c6801496946312120b39d019d455986e364f3658",
        "86748ed7a44b3e794434006011842286212273a6d14cf70ea3af71bb1ae679f1",
    ));
    for (tbs, sig) in [
        (TEST512_CSR_TBS, TEST512_CSR_SIG),
        (TEST512_CERT_TBS, TEST512_CERT_SIG),
        (TEST512_CRL_TBS, TEST512_CRL_SIG),
    ] {
        let (mut tb, mut sb) = ([0u8; 512], [0u8; 512]);
        let tbs = unhex(tbs, &mut tb);
        let sig = Gost512Signature::from_bytes(unhex(sig, &mut sb).try_into().unwrap());
        q.verify(tbs, &sig).unwrap();
        assert_eq!(key.sign_digest_with_k(&streebog512(tbs), &k).unwrap(), sig);
    }
}

/// RFC 4491 §4.2: GOST R 34.10-2001 (GOST R 34.11-94 with the CryptoPro
/// S-boxes) on CryptoPro-XchA — the same signature equation, verified
/// through `verify_digest`.
#[cfg(feature = "legacy-hashes")]
#[test]
fn rfc4491_gost2001_certificate() {
    use crate::hash::gost94_cryptopro;
    let d = from_hex::<32>("0b293be050d0082bdae785631a6bab68f35b42786d6dda56afaf169891040f77");
    let ps = ParamSet256::from_oid(oid::CRYPTOPRO_2001_XCHA).unwrap();
    let key = Gost256PrivateKey::from_be_bytes(ps, &d).unwrap();
    let q = key.public_key();
    assert_eq!(
        q.to_bytes(),
        pub_le::<32, 64>(
            "577e324fe70f2b6df45c437a0305e5fd2c89318c13cd0875401a026075689584",
            "601aeacabc660fdfb0cbc7567ebba6ea8de40fae857c9ad0038895b916cceb8f",
        )
    );
    let (mut tb, mut sb) = ([0u8; 512], [0u8; 512]);
    let tbs = unhex(RFC4491_CERT_TBS, &mut tb);
    let sig = Gost256Signature::from_bytes(unhex(RFC4491_CERT_SIG, &mut sb).try_into().unwrap());
    assert_eq!(
        sig.r(),
        &from_hex::<32>("c1de176e8d1bec71b593f3dd36935577688989176220f4dab131d5b51c33dee2")
    );
    q.verify_digest(&gost94_cryptopro(tbs), &sig).unwrap();
}

// --- VKO / ECDHE ----------------------------------------------------------

/// RFC 7836 Appendix B, examples 7 and 8 (512-bit paramSetA keys).
#[test]
fn rfc7836_vko_examples() {
    let ukm = from_hex::<8>("1d80603c8544c727");
    let xa = from_hex::<64>(concat!(
        "c990ecd972fce84ec4db022778f50fcac726f46708384b8d458304962d7147f8",
        "c2db41cef22c90b102f2968404f9b9be6d47c79692d81826b32b8daca43cb667",
    ));
    let pa = from_hex::<128>(concat!(
        "aab0eda4abff21208d18799fb9a8556654ba783070eba10cb9abb253ec56dcf5",
        "d3ccba6192e464e6e5bcb6dea137792f2431f6c897eb1b3c0cc14327b1adc0a7",
        "914613a3074e363aedb204d38d3563971bd8758e878c9db11403721b48002d38",
        "461f92472d40ea92f9958c0ffa4c93756401b97f89fdbe0b5e46e4a4631cdb5a",
    ));
    let yb = from_hex::<64>(concat!(
        "48c859f7b6f11585887cc05ec6ef1390cfea739b1a18c0d4662293ef63b79e3b",
        "8014070b44918590b4b996acfea4edfbbbcccc8c06edd8bf5bda92a51392d0db",
    ));
    let pb = from_hex::<128>(concat!(
        "192fe183b9713a077253c72c8735de2ea42a3dbc66ea317838b65fa32523cd5e",
        "fca974eda7c863f4954d1147f1f2b25c395fce1c129175e876d132e94ed5a651",
        "04883b414c9b592ec4dc84826f07d0b6d9006dda176ce48c391e3f97d102e03b",
        "b598bf132a228a45f7201aba08fc524a2d77e43a362ab022ad4028f75bde3b79",
    ));
    let ps = ParamSet512::A;
    // Private keys and UKM are printed little-endian.
    let a = Gost512PrivateKey::from_bytes(ps, &xa).unwrap();
    let b = Gost512PrivateKey::from_bytes(ps, &yb).unwrap();
    assert_eq!(a.public_key().to_bytes(), pa);
    assert_eq!(b.public_key().to_bytes(), pb);
    let pa = Gost512PublicKey::from_bytes(ps, &pa).unwrap();
    let pb = Gost512PublicKey::from_bytes(ps, &pb).unwrap();
    let kek256 = from_hex::<32>("c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221");
    assert_eq!(*a.vko_256(&pb, &ukm).unwrap(), kek256);
    assert_eq!(*b.vko_256(&pa, &ukm).unwrap(), kek256);
    let kek512 = from_hex::<64>(concat!(
        "79f002a96940ce7bde3259a52e015297adaad84597a0d205b50e3e1719f97bfa",
        "7ee1d2661fa9979a5aa235b558a7e6d9f88f982dd63fc35a8ec0dd5e242d3bdf",
    ));
    assert_eq!(*a.vko_512(&pb, &ukm).unwrap(), kek512);
    assert_eq!(*b.vko_512(&pa, &ukm).unwrap(), kek512);
}

/// RFC 9189 A.1.3.1: K_EXP = VKO_256(d_eph, Q_s, UKM) on CryptoPro-A.
#[test]
fn rfc9189_vko_256_cryptopro_a() {
    let ps = ParamSet256::from_oid(oid::CRYPTOPRO_2001_A).unwrap();
    let ds = from_hex::<32>("5f308355dfd6a8acaee0837b100a3b1f6d63fb29b78ef27d3967757f0527144c");
    let de = from_hex::<32>("a5c77c7482373de16ce4a6f73cce7f78471493ff2c0709b8b706c9e8a25e6c1e");
    let s = Gost256PrivateKey::from_be_bytes(ps, &ds).unwrap();
    let e = Gost256PrivateKey::from_be_bytes(ps, &de).unwrap();
    assert_eq!(
        s.public_key().to_bytes(),
        pub_le::<32, 64>(
            "6531d4a72e655bfc9dfb94293b26070282fabf10d5c49b7366148c60e0bf8167",
            "37f8cc71dc5d917fc4a66f7826e727508270b4ffc266c26cd4363e77b553a5b8",
        )
    );
    assert_eq!(
        e.public_key().to_bytes(),
        pub_le::<32, 64>(
            "a8f36d63d262a203978f1b3b6795cdbbf1ae7fb8ef7f47f1f18871c198e00793",
            "34ca5d6b4485640ea195435993beb1f8b016ed610496b5cc175ac2ea1f14f887",
        )
    );
    // UKM = INT(H[1..16]) is printed as a big-endian integer.
    let ukm = rev(from_hex::<16>("c3ef0428d4b7a1f4c5025f2e65dd2b2e"));
    let k_exp = from_hex::<32>("1e585490e865ffd18f18d7c0a04d0ee84f1a5d797cefada01b1e3b7fdb90e029");
    assert_eq!(*e.vko_256(&s.public_key(), &ukm).unwrap(), k_exp);
    assert_eq!(*s.vko_256(&e.public_key(), &ukm).unwrap(), k_exp);
}

/// RFC 9189 A.1.3.2: K_Exp_MAC ‖ K_Exp_ENC = VKO_512(d_eph, Q_s, UKM) on
/// TC26 512 paramSetC (twisted Edwards, cofactor 4).
#[test]
fn rfc9189_vko_512_paramset_c() {
    let ps = ParamSet512::C;
    let ds = from_hex::<64>(concat!(
        "12fd7a70067479a0f66c59f9a25534adfbc7abfd3cc72d79806f8b402601644b",
        "3005ed365a2d8989a8ccae640d5fc08dd27dfbbfe137cf528e1ac6d445192e01",
    ));
    let de = from_hex::<64>(concat!(
        "150acd11b66dd695ad18418fa7a2dc636b7e29dca24536aabc826ee3175bb1fa",
        "dc3aa0d01d3092e120b0fcf7eb872f4b7e26ea17849d689222a48cf95a6e4831",
    ));
    let s = Gost512PrivateKey::from_be_bytes(ps, &ds).unwrap();
    let e = Gost512PrivateKey::from_be_bytes(ps, &de).unwrap();
    assert_eq!(
        s.public_key().to_bytes(),
        pub_le::<64, 128>(
            concat!(
                "f14589da479ad972c66563669b3ff58092e6a30a288bf447cd9ff6c3133e9724",
                "7a9706b267703c9b4e239f0d7c7e3310c22d2752b35bd2e4fd39b8f11deb833a",
            ),
            concat!(
                "f305e95b36502d4e60a1059fb20ab30bfc7c95727f3a2c04b1dfddb53b0413f2",
                "99f2dfe66a5e1ccb4101a7a01d612be6bd78e1e3b3d567ebb16abe587a11f4ea",
            ),
        )
    );
    assert_eq!(
        e.public_key().to_bytes(),
        pub_le::<64, 128>(
            concat!(
                "c941be5193189b476d5a0334114a3e04bbe5b37c738ae40f150b334135288664",
                "febfc5622818894a07b1f7ad60e28480b4b637b90ea7d4ba980186b605d75bc6",
            ),
            concat!(
                "a154f7b93e8148652011f4fd52c9a06a6471adb28d0a949ae26bc786de874153",
                "abc00b35164f3214a8a83c00ece27831b093528456234efe766224fc2a7e9abe",
            ),
        )
    );
    let ukm = rev(from_hex::<16>("c3ef0428d4b7a1f4c5025f2e65dd2b2e"));
    let keys = from_hex::<64>(concat!(
        "7dac56e48a4dc170faa8fcbae20db845450cccc4c6328bdc8d01157cefa2a5f1",
        "1f1cbad8866166f01ffaab0152e24bf4609d5f46a5c899c787900d08b9fcad24",
    ));
    assert_eq!(*e.vko_512(&s.public_key(), &ukm).unwrap(), keys);
    assert_eq!(*s.vko_512(&e.public_key(), &ukm).unwrap(), keys);
}

/// RFC 9367 A.1.2: ECDHE on GC512C (= TC26 512 paramSetC).
#[test]
fn rfc9367_ecdhe_gc512c() {
    let ps = ParamSet512::C;
    let dc = Gost512PrivateKey::from_bytes(ps, &[0x04; 64]).unwrap();
    let ds = Gost512PrivateKey::from_bytes(
        ps,
        &from_hex::<64>(concat!(
            "aa3ca4f4a50ac05b3742b135b530a9f22ae4f5e185301dec832e77ba3bcd6af1",
            "8484848484848484848484848484848484848484848484848484848484848404",
        )),
    )
    .unwrap();
    let qs = from_hex::<128>(concat!(
        "2f3c663fe74735a1c421160df0f43266185fd30b6e5d6e88fc4061faeacab338",
        "b10a1bd20cb0b4ee757e74a0027d409fe937f01633a1e3f9a5518defd0f89f9d",
        "3d9f6cc651413dec2c74366d83c47ee1de4e421f65cd1163e94ea0c2e19ed45d",
        "35558b937d9bfdc5ecc2b2a21b4ec3d53b29579a8fd5e074811028fbcf17994f",
    ));
    let qc = from_hex::<128>(concat!(
        "05eebdf3ddc1d2f5f3822433241284e77641487938ea88721f26203e9792b5cb",
        "97eb70ef02e8f72b7491d4f2cfdc332adf7f1778e854a88ddc2113fec527a151",
        "71a04cb0c573793a7aef9bbca486b6b046b2149b46f4332903e5b7c438add05e",
        "185efbf45557475a8ccbf6aced1a2eb416f916729d7cef9cbd8334989304afae",
    ));
    assert_eq!(dc.public_key().to_bytes(), qc);
    assert_eq!(ds.public_key().to_bytes(), qs);
    let secret = from_hex::<64>(concat!(
        "4de60d21ea8fb9220d146423b490da40ccebc43bc589db79b831a47d6b063007",
        "dd03405a1b7976b623dcaa69b011ae106e7e4174385f8626e121b5994363c99f",
    ));
    let qs = Gost512PublicKey::from_bytes(ps, &qs).unwrap();
    let qc = Gost512PublicKey::from_bytes(ps, &qc).unwrap();
    assert_eq!(*dc.ecdhe(&qs).unwrap(), secret);
    assert_eq!(*ds.ecdhe(&qc).unwrap(), secret);
}

/// RFC 9367 A.2.2: ECDHE on GC256B (= CryptoPro-A = TC26 256 paramSetB).
#[test]
fn rfc9367_ecdhe_gc256b() {
    let ps = ParamSet256::B;
    let dc = Gost256PrivateKey::from_bytes(ps, &[0x02; 32]).unwrap();
    let ds = Gost256PrivateKey::from_bytes(ps, &[0x83; 32]).unwrap();
    let qs = from_hex::<64>(concat!(
        "3d2fb067e106cc9980fb8842811164ba708bbb5038d5edfbee1d5e5dfbe6f74f",
        "1931217c67c2bdf46253db9ce3487241f2dbd84e2dabdf65455851b0b19aefec",
    ));
    let qc = from_hex::<64>(concat!(
        "d35aa795c452450949591d60e7d5c076056d6646f3b80708cdc2e7034de85f68",
        "d1122dc32a3b986d40ff910622a06c1226d9ec3a7d3a52e0a37c282c47602a43",
    ));
    assert_eq!(dc.public_key().to_bytes(), qc);
    assert_eq!(ds.public_key().to_bytes(), qs);
    let secret = from_hex::<32>("985a8659d55a8d48e0e6771396580b2cdcda37e92aee1814d10e1bf2a44f0d24");
    let qs = Gost256PublicKey::from_bytes(ps, &qs).unwrap();
    let qc = Gost256PublicKey::from_bytes(ps, &qc).unwrap();
    assert_eq!(*dc.ecdhe(&qs).unwrap(), secret);
    assert_eq!(*ds.ecdhe(&qc).unwrap(), secret);
}

// --- properties and edge cases --------------------------------------------

#[test]
fn round_trip_every_parameter_set() {
    let mut rng = drbg(b"round-trip");
    for &ps in ParamSet256::ALL {
        let a = Gost256PrivateKey::generate(ps, &mut rng);
        let b = Gost256PrivateKey::generate(ps, &mut rng);
        let sig = a.sign(b"GOST R 34.10-2012", &mut rng).unwrap();
        let qa = Gost256PublicKey::from_bytes(ps, &a.public_key().to_bytes()).unwrap();
        qa.verify(b"GOST R 34.10-2012", &sig).unwrap();
        assert_eq!(
            qa.verify(b"GOST R 34.10-2001", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            b.public_key().verify(b"GOST R 34.10-2012", &sig),
            Err(Error::Verification)
        );
        let again = Gost256PrivateKey::from_bytes(ps, &a.to_bytes()).unwrap();
        assert_eq!(again.public_key(), a.public_key());
        let ukm = [0xa5; 8];
        assert_eq!(
            *a.vko_256(&b.public_key(), &ukm).unwrap(),
            *b.vko_256(&a.public_key(), &ukm).unwrap()
        );
    }
    for &ps in ParamSet512::ALL {
        let a = Gost512PrivateKey::generate(ps, &mut rng);
        let b = Gost512PrivateKey::generate(ps, &mut rng);
        let sig = a.sign(b"GOST R 34.10-2012", &mut rng).unwrap();
        let qa = Gost512PublicKey::from_bytes(ps, &a.public_key().to_bytes()).unwrap();
        qa.verify(b"GOST R 34.10-2012", &sig).unwrap();
        assert_eq!(
            qa.verify(b"GOST R 34.10-2001", &sig),
            Err(Error::Verification)
        );
        let ukm = [0x5a; 16];
        assert_eq!(
            *a.vko_512(&b.public_key(), &ukm).unwrap(),
            *b.vko_512(&a.public_key(), &ukm).unwrap()
        );
    }
}

/// An RNG stuck at all zeros never yields a nonce in `[1, q − 1]`; signing
/// must return an error instead of spinning forever.
#[test]
fn stuck_rng_sign_errors_instead_of_hanging() {
    struct ZeroRng;
    impl crate::rng::RngCore for ZeroRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0);
        }
    }
    impl crate::rng::CryptoRng for ZeroRng {}

    let mut rng = drbg(b"stuck-rng");
    let a = Gost256PrivateKey::generate(ParamSet256::ALL[0], &mut rng);
    assert_eq!(
        a.sign(b"msg", &mut ZeroRng).unwrap_err(),
        Error::InvalidInput
    );
    let b = Gost512PrivateKey::generate(ParamSet512::ALL[0], &mut rng);
    assert_eq!(
        b.sign(b"msg", &mut ZeroRng).unwrap_err(),
        Error::InvalidInput
    );
}

#[test]
fn signature_range_checks() {
    let mut rng = drbg(b"range");
    let key = Gost256PrivateKey::generate(ParamSet256::B, &mut rng);
    let q = key.public_key();
    let sig = key.sign(b"m", &mut rng).unwrap();
    let order = {
        let mut b = [0u8; 32];
        ParamSet256::B
            .curve()
            .engine
            .subgroup_order()
            .write_be_bytes(&mut b);
        b
    };
    for (r, s) in [
        ([0u8; 32], *sig.s()),
        (*sig.r(), [0u8; 32]),
        (order, *sig.s()),
        (*sig.r(), order),
        ([0xff; 32], *sig.s()),
    ] {
        let bad = Gost256Signature::from_components(&r, &s);
        assert_eq!(q.verify(b"m", &bad), Err(Error::Verification));
    }
}

/// A hash code that is `≡ 0 (mod q)` is signed as `e = 1`.
#[test]
fn zero_hash_maps_to_one() {
    let mut rng = drbg(b"e-zero");
    let key = Gost256PrivateKey::generate(ParamSet256::C, &mut rng);
    let mut q_le = [0u8; 32];
    ParamSet256::C
        .curve()
        .engine
        .subgroup_order()
        .write_le_bytes(&mut q_le);
    let mut one = [0u8; 32];
    one[0] = 1;
    let sig = key.sign_digest(&q_le, &mut rng).unwrap();
    key.public_key().verify_digest(&one, &sig).unwrap();
    key.public_key().verify_digest(&q_le, &sig).unwrap();
}

#[test]
fn private_key_range() {
    let ps = ParamSet256::A;
    let mut q = [0u8; 32];
    ps.curve().engine.subgroup_order().write_le_bytes(&mut q);
    assert_eq!(
        Gost256PrivateKey::from_bytes(ps, &[0; 32]).err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        Gost256PrivateKey::from_bytes(ps, &q).err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        Gost256PrivateKey::from_bytes(ps, &[0xff; 32]).err(),
        Some(Error::InvalidInput)
    );
    q[0] -= 1;
    assert!(Gost256PrivateKey::from_bytes(ps, &q).is_ok());
}

#[test]
fn public_key_validation() {
    let mut rng = drbg(b"validate");
    let key = Gost256PrivateKey::generate(ParamSet256::D, &mut rng);
    let mut enc = key.public_key().to_bytes();
    enc[40] ^= 1;
    assert_eq!(
        Gost256PublicKey::from_bytes(ParamSet256::D, &enc).err(),
        Some(Error::InvalidInput)
    );
    // Coordinates must be below p.
    assert!(Gost256PublicKey::from_bytes(ParamSet256::D, &[0xff; 64]).is_err());
    // A valid point on one curve is not a key on another.
    let good = key.public_key().to_bytes();
    assert!(Gost256PublicKey::from_bytes(ParamSet256::B, &good).is_err());
}

/// On the cofactor-4 curves, a point outside the order-`q` subgroup (`P + T`
/// for a torsion point `T`) is rejected, so VKO never multiplies by it.
#[test]
fn cofactor_curves_reject_torsion_points() {
    fn torsion_shifted<const L: usize>(curve: &params::GostCurve<L>) -> (Uint<L>, Uint<L>) {
        let eng = &curve.engine;
        let q = *eng.subgroup_order();
        let mut x = 1u64;
        loop {
            if let Some((rx, ry)) = eng.decompress(&Uint::from_u64(x), false) {
                // T = [q]R has order dividing 4; skip R already in the
                // subgroup.
                let t = eng.scalar_mul(&q, &eng.lift_affine(&rx, &ry));
                if eng.to_affine(&t).is_some() {
                    let shifted = eng.point_add(&eng.generator(), &t);
                    return eng.to_affine(&shifted).unwrap();
                }
            }
            x += 1;
        }
    }
    let (x, y) = torsion_shifted(ParamSet256::A.curve());
    let c = ParamSet256::A.curve();
    assert!(c.engine.is_on_curve(&x, &y));
    let mut enc = [0u8; 64];
    x.write_le_bytes(&mut enc[..32]);
    y.write_le_bytes(&mut enc[32..]);
    assert_eq!(
        Gost256PublicKey::from_bytes(ParamSet256::A, &enc).err(),
        Some(Error::InvalidInput)
    );
    let (x, y) = torsion_shifted(ParamSet512::C.curve());
    assert!(ParamSet512::C.curve().engine.is_on_curve(&x, &y));
    let mut enc = [0u8; 128];
    x.write_le_bytes(&mut enc[..64]);
    y.write_le_bytes(&mut enc[64..]);
    assert_eq!(
        Gost512PublicKey::from_bytes(ParamSet512::C, &enc).err(),
        Some(Error::InvalidInput)
    );
}

#[test]
fn vko_input_checks() {
    let mut rng = drbg(b"vko");
    let a = Gost512PrivateKey::generate(ParamSet512::B, &mut rng);
    let b = Gost512PrivateKey::generate(ParamSet512::B, &mut rng);
    let other = Gost512PrivateKey::generate(ParamSet512::A, &mut rng);
    let pb = b.public_key();
    assert_eq!(a.vko_256(&pb, &[]).err(), Some(Error::InvalidInput));
    assert_eq!(a.vko_256(&pb, &[1; 65]).err(), Some(Error::InvalidInput));
    assert_eq!(a.vko_256(&pb, &[0; 8]).err(), Some(Error::InvalidInput));
    assert_eq!(
        a.vko_512(&other.public_key(), &[1]).err(),
        Some(Error::InvalidInput)
    );
    // UKM = q is ≡ 0.
    let mut q = [0u8; 64];
    ParamSet512::B
        .curve()
        .engine
        .subgroup_order()
        .write_le_bytes(&mut q);
    assert_eq!(a.vko_512(&pb, &q).err(), Some(Error::InvalidInput));
    // Default UKM = 1 and an 8-byte UKM of 1 agree; ecdhe is its x.
    let mut one8 = [0u8; 8];
    one8[0] = 1;
    assert_eq!(
        *a.vko_256(&pb, &[1]).unwrap(),
        *a.vko_256(&pb, &one8).unwrap()
    );
    assert_eq!(
        a.ecdhe(&pb).unwrap()[..],
        a.vko_point(&pb, &[1]).unwrap()[..64]
    );
}

#[test]
fn debug_hides_the_scalar() {
    let key = Gost256PrivateKey::from_bytes(ParamSet256::B, &[0x42; 32]).unwrap();
    let s = alloc_free_format(&key);
    assert!(s.starts_with("Gost256PrivateKey"));
    assert!(!s.contains("42"));
}

/// `format!` without `alloc`: writes into a fixed buffer.
fn alloc_free_format(v: &dyn ::core::fmt::Debug) -> FixedStr {
    use ::core::fmt::Write;
    let mut out = FixedStr {
        buf: [0; 256],
        len: 0,
    };
    write!(out, "{v:?}").unwrap();
    out
}

struct FixedStr {
    buf: [u8; 256],
    len: usize,
}

impl FixedStr {
    fn as_str(&self) -> &str {
        ::core::str::from_utf8(&self.buf[..self.len]).unwrap()
    }
    fn starts_with(&self, p: &str) -> bool {
        self.as_str().starts_with(p)
    }
    fn contains(&self, p: &str) -> bool {
        self.as_str().contains(p)
    }
}

impl ::core::fmt::Write for FixedStr {
    fn write_str(&mut self, s: &str) -> ::core::fmt::Result {
        let end = self.len + s.len();
        if end > self.buf.len() {
            return Err(::core::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
