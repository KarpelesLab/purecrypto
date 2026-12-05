//! Constant-time verification under Valgrind memcheck (the ctgrind / TIMECOP
//! technique used by libsodium, BoringSSL and PQClean).
//!
//! Every case below derives its inputs from a fixed seed, marks the secret
//! ones *undefined* with `purecrypto::ct::classify` (a Valgrind client
//! request, compiled in by the hidden `__ct-check` feature), runs the
//! operation, and marks the public results *defined* again with
//! `ct::declassify` before comparing or printing them. Under
//! `valgrind --tool=memcheck` any conditional branch or memory address
//! computed from a secret — in the real optimized binary, after LLVM has done
//! whatever it likes with the source — is reported as "Conditional jump or
//! move depends on uninitialised value(s)" or "Use of uninitialised value of
//! size N", and `--error-exitcode=1` fails the run.
//!
//! Run natively (`cargo test --all-features --test ct_valgrind`) the client
//! requests are no-ops and this is a plain smoke test of the same code paths.
//! CI (`.github/workflows/ct-valgrind.yml`) builds it in release mode and
//! runs it under memcheck on x86_64, aarch64, i686 and armv7 Linux — the
//! 64-bit targets both with the CPU dispatch they detect (AES-NI / PMULL /
//! AVX2 / SHA extensions) and with every dispatch site forced onto its
//! portable kernel (`PURECRYPTO_CT_FORCE_PORTABLE=1`, see
//! `ct::force_portable`), and once more built without the precomputed
//! Ed25519 / P-256 base-point tables.
//!
//! Usage: `ct_valgrind [--positive-control] [--list] [FILTER...]`. With
//! filters, only cases whose name contains one of them run. A few opt-in
//! cases (`OPT_IN_CASES`: `sqisign_lvl3_full`, `sqisign_lvl5_full`) are too
//! slow under memcheck for every CI job; they are excluded from the default
//! run and run only when a filter names them exactly (CI runs them in a step
//! of its own on the 64-bit jobs). With
//! `--positive-control`, runs a deliberately variable-time function instead,
//! which memcheck MUST flag — CI asserts that it does, which is what makes a
//! clean run of the real cases meaningful. With `CT_REQUIRE_VALGRIND=1` in
//! the environment the harness refuses to run outside Valgrind, so a broken
//! CI invocation cannot pass vacuously.
//!
//! Secrets enter a case in one of three ways: as classified byte arrays
//! (keys, seeds, plaintexts, traffic secrets), through [`TaintRng`] — an
//! HMAC-DRBG whose every output byte is classified, so key generation and
//! hedged signing see secret randomness exactly as they would from `OsRng` —
//! or by classifying the secret parts of an imported key (RSA limbs, a JWK's
//! private fields, a Falcon key's expanded buffers through
//! `ct::hooks::falcon_classify_private_key`, and the in-place classifiers of
//! the NTRU Prime, HQC and BIKE decapsulation keys, whose import validates
//! the encoding). Public halves of a key (an
//! ML-DSA `rho`/`tr`, an SLH-DSA `PK.root`, an XMSS `PUB_SEED`) are
//! declassified by the harness, because they *are* the public key, and
//! randomness that is published (a PSS salt, an LM-OTS randomizer, a Falcon
//! salt) comes from a public RNG. The declassification points inside the
//! library are listed in `docs/validation.md` ("Declassification points").
//!
//! The protocol record layers and key schedules (TLS 1.2/1.3, DTLS 1.2/1.3,
//! QUIC) are reached through `purecrypto::ct::hooks`, thin `__ct-check`-only
//! entry points into the crate-private code (a handshake would drag public
//! values through the same paths).
//!
//! Deliberately NOT covered — accepted variable-time residuals documented in
//! `docs/validation.md`, which this harness would (correctly) flag:
//!
//! * legacy CBC / MAC-then-encrypt record protection (`tls-legacy`, Lucky13
//!   residue), PBES2 CBC-PAD and the PKCS#12 archives built on it;
//! * DES/3DES and Blowfish / `bcrypt_pbkdf` (key-dependent S-box tables), and
//!   the table-driven hashes (Streebog, Whirlpool, MD2, ...);
//! * Falcon key generation and secret-key import (variable-time NTRU solve);
//! * Argon2d/Argon2id data-dependent addressing and scrypt's `Integerify`;
//! * FF1's radix arithmetic on the digits (data-dependent by construction).
//!
//! Also not covered: the `halfagg` module (no secret inputs).

use std::hint::black_box;
use std::time::Instant;

use purecrypto::ct::{
    self, Choice, ConditionallyNegatable, ConditionallySelectable, ConstantTimeEq,
    ConstantTimeGreater, ConstantTimeLess, classify, declassify,
};
use purecrypto::rng::{CryptoRng, HmacDrbg, RngCore};

use purecrypto::ct::hooks::{self, Suite};

use purecrypto::ascon::{Ascon128, Ascon128a, AsconAead128};
use purecrypto::bignum::{BoxedUint, Uint};
use purecrypto::bls;
use purecrypto::bls12_377;
use purecrypto::bn254;
use purecrypto::chunked::{self, Cobblestone128};
use purecrypto::cipher::{
    Aegis128, Aegis128L, Aes128, Aes128Ccm, Aes128Eax, Aes128Kw, Aes128Kwp, Aes128Xts, Aes192,
    Aes256, Aes256GcmSiv, AesCmac128, AesSiv, Aez, Aria128, BlockCipher, BlockCipher64,
    Camellia128, Cbc, Cfb, ChaCha20, ChaCha20Poly1305, Ctr, Gcm, Gmac, Idea, Morus640, Morus1280,
    Ofb, Poly1305, Salsa20, Seed, Sm4, Tea, XChaCha20, XChaCha20Poly1305, XSalsa20,
    XSalsa20Poly1305, Xtea, Xxtea, hchacha20, hsalsa20, kwp_ciphertext_len,
};
use purecrypto::dh::{DhPrivateKey, group14};
use purecrypto::dsa::{self, DsaPrivateKey};
use purecrypto::ec::CurveId;
use purecrypto::ec::boxed::{BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey};
use purecrypto::ec::ecdh::EcdhPrivateKey;
use purecrypto::ec::ecdsa::EcdsaPrivateKey;
use purecrypto::ec::ed448::Ed448PrivateKey;
use purecrypto::ec::ed25519::Ed25519PrivateKey;
use purecrypto::ec::ristretto255::{RistrettoPoint, Scalar as RistrettoScalar};
use purecrypto::ec::secp256k1::ProjectivePoint as Secp256k1ProjectivePoint;
use purecrypto::ec::secp256k1::Scalar as Secp256k1Scalar;
use purecrypto::ec::secp256k1::schnorr;
use purecrypto::ec::secp256k1_ecdsa::Secp256k1EcdsaPrivateKey;
use purecrypto::ec::sm2::Sm2PrivateKey;
use purecrypto::ec::x448::X448PrivateKey;
use purecrypto::ec::x25519::X25519PrivateKey;
use purecrypto::falcon::{Degree as FalconDegree, FalconPrivateKey};
use purecrypto::hash::{
    Blake2b512, Blake3, Digest, HmacSha256, HmacSha512, Kmac128, Sha3_256, Sha256, Sha384, Sha512,
    Shake128, Sm3, shake256,
};
use purecrypto::hpke::{self, CipherSuite, HpkeAead, HpkeKdf, HpkeKem};
use purecrypto::jose::{Enc, Jwe, Jwk, JwkKey, Jws, KeyAlg, SigAlg};
use purecrypto::kdf::argon2::{Argon2Params, Argon2Type, argon2};
use purecrypto::kdf::pbes2::{self, CipherChoice, KdfChoice, Pbes2Params};
use purecrypto::kdf::{HmacSha256Prf, hkdf, kbkdf_counter, pbkdf2};
use purecrypto::lms::{HssPrivateKey, LmotsType, LmsPrivateKey, LmsType};
use purecrypto::mac::{SipHash24, Umac64, Umac128, Vmac64, Vmac128};
use purecrypto::mldsa::{MlDsa44PrivateKey, MlDsa65PrivateKey, MlDsa87PrivateKey};
use purecrypto::mlkem::{
    MlKem512DecapsKey, MlKem768Ciphertext, MlKem768DecapsKey, MlKem1024DecapsKey,
};
use purecrypto::rsa::{BoxedRsaPrivateKey, RsaPrivateKey};
use purecrypto::sdith::{ParamSet as SdithParamSet, PrivateKey as SdithPrivateKey};
use purecrypto::slhdsa::{self, ParamSet};
use purecrypto::uov::{self, ParamSet as UovParamSet};
use purecrypto::xmss::{XmssMtParamSet, XmssMtPrivateKey, XmssParamSet, XmssPrivateKey};
use purecrypto::zkp::pedersen::{Commitment, Generator};
use purecrypto::zkp::sign_to_contract as s2c;
use purecrypto::zkp::surjection::SurjectionProof;
use purecrypto::zkp::{adaptor, rangeproof, whitelist};

use purecrypto::csidh::{Csidh512PrivateKey, Csidh512PublicKey};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Deterministic, non-constant bytes from `tag` (a tiny xorshift; the values
/// only need to be fixed and irregular, not random).
fn fixed_bytes<const N: usize>(tag: u64) -> [u8; N] {
    let mut s = 0x9E37_79B9_7F4A_7C15u64 ^ tag.wrapping_mul(0xD1B5_4A32_D192_ED03);
    let mut out = [0u8; N];
    for b in out.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = (s >> 24) as u8;
    }
    black_box(out)
}

/// [`fixed_bytes`], classified as secret.
fn secret_bytes<const N: usize>(tag: u64) -> [u8; N] {
    let out = fixed_bytes::<N>(tag);
    classify(&out);
    out
}

/// Marks a whole value as public and returns it (for results the harness is
/// about to inspect).
fn public<T: ?Sized>(v: &T) -> &T {
    ct::declassify_val(v);
    v
}

/// A deterministic CSPRNG whose every output byte is classified secret, so
/// the code consuming it (key generation, nonces, blinding, hedging) is
/// checked exactly as it runs on `OsRng` output.
struct TaintRng(HmacDrbg<Sha256>);

impl TaintRng {
    fn new(tag: u64) -> Self {
        TaintRng(HmacDrbg::new(&tag.to_le_bytes(), b"ct_valgrind", b"taint"))
    }
}

impl RngCore for TaintRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
        classify(dest);
    }
}

impl CryptoRng for TaintRng {}

/// A deterministic CSPRNG with *public* output, for the public side of a
/// test (encrypting to a key, making a peer).
fn public_rng(tag: u64) -> HmacDrbg<Sha256> {
    HmacDrbg::new(&tag.to_le_bytes(), b"ct_valgrind", b"public")
}

/// Short hex prefix of a public result, for the log.
fn hex8(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// A [`BoxedUint`] whose limbs are classified secret.
fn secret_uint(v: &BoxedUint) -> BoxedUint {
    let out = BoxedUint::from_be_bytes(&v.to_be_bytes(v.bit_len().div_ceil(8)));
    ct::classify_val(out.as_limbs());
    out
}

// ---------------------------------------------------------------------------
// UOV
// ---------------------------------------------------------------------------

/// UOV key generation from a secret `seed_sk` (via [`TaintRng`]) and signing
/// with a public salt: `O`, `S`, the vinegar vector and the linear system are
/// secret; `seed_pk`, the public key, the per-attempt accept bit and the
/// signature are declassified (library-side for the first three).
fn uov_case(set: UovParamSet, tag: u64) -> String {
    let (sk, pk) = uov::PrivateKey::generate(set, &mut TaintRng::new(tag));
    declassify(pk.to_bytes());
    let sig = sk
        .sign(&mut public_rng(tag + 1), b"ct_valgrind message")
        .expect("signing");
    declassify(&sig);
    // A restored key: the whole encoding (`esk` or `csk`) classified.
    let sk2 = uov::PrivateKey::from_bytes(set, sk.to_bytes()).expect("length");
    classify(sk2.to_bytes());
    let sig2 = sk2
        .sign(&mut public_rng(tag + 2), b"ct_valgrind message 2")
        .expect("signing");
    declassify(&sig2);
    assert!(pk.verify(&sig, b"ct_valgrind message"));
    assert!(pk.verify(&sig2, b"ct_valgrind message 2"));
    format!("pk={} sig={}", hex8(pk.to_bytes()), hex8(&sig))
}

fn uov_is_pkc_skc() -> String {
    uov_case(UovParamSet::IsPkcSkc, 9300)
}

fn uov_ip_pkc() -> String {
    uov_case(UovParamSet::IpPkc, 9310)
}

fn uov_ip_pkc_skc() -> String {
    uov_case(UovParamSet::IpPkcSkc, 9320)
}

// ---------------------------------------------------------------------------
// ct:: primitives
// ---------------------------------------------------------------------------

fn ct_primitives() -> String {
    let a = secret_bytes::<32>(1);
    let mut b = a;
    b[31] ^= 1;
    classify(&b);

    let eq_self = a.ct_eq(&a);
    let eq_other = a.ct_eq(&b);
    let x = u64::from_le_bytes(a[..8].try_into().unwrap());
    let y = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let lt = x.ct_lt(&y);
    let gt = x.ct_gt(&y);
    let sel = u64::conditional_select(&x, &y, lt);
    let mut sa = x;
    let mut sb = y;
    u64::conditional_swap(&mut sa, &mut sb, gt);
    let mut neg = (x as i64) >> 3;
    neg.conditional_negate(eq_other);
    let combo: Choice = (eq_self & !eq_other) | (lt ^ gt);
    let byte_eq = a[0].ct_eq(&b[0]);
    let arr_sel = <[u8; 32]>::conditional_select(&a, &b, combo);

    let r = [
        ct::declassify_value(eq_self).unwrap_u8(),
        ct::declassify_value(eq_other).unwrap_u8(),
        ct::declassify_value(combo).unwrap_u8(),
        ct::declassify_value(byte_eq).unwrap_u8(),
    ];
    let words = [
        ct::declassify_value(sel),
        ct::declassify_value(sa ^ sb),
        ct::declassify_value(neg as u64),
    ];
    assert_eq!(r[0], 1);
    assert_eq!(r[1], 0);
    assert_eq!(r[2], 1);
    format!(
        "eq={}{} combo={} sel={:016x} swap={:016x} neg={:016x} arr={}",
        r[0],
        r[1],
        r[2],
        words[0],
        words[1],
        words[2],
        hex8(public(&arr_sel))
    )
}

// ---------------------------------------------------------------------------
// Symmetric
// ---------------------------------------------------------------------------

fn aes_block<C: BlockCipher>(cipher: &C) -> String {
    let mut block = secret_bytes::<16>(3);
    let orig = block;
    cipher.encrypt_block(&mut block);
    let ct_hex = hex8(public(&block));
    cipher.decrypt_block(&mut block);
    let back = ct::declassify_value(block.ct_eq(&orig));
    assert!(bool::from(back));
    ct_hex
}

fn block64<C: BlockCipher64>(cipher: &C) -> String {
    let mut block = secret_bytes::<8>(608);
    let orig = block;
    cipher.encrypt_block(&mut block);
    let ct_hex = hex8(public(&block));
    cipher.decrypt_block(&mut block);
    let back = ct::declassify_value(block.ct_eq(&orig));
    assert!(bool::from(back));
    ct_hex
}

fn aes128_block() -> String {
    aes_block(&Aes128::new(&secret_bytes::<16>(2)))
}

fn aes256_block() -> String {
    aes_block(&Aes256::new(&secret_bytes::<32>(4)))
}

fn aes192_block() -> String {
    aes_block(&Aes192::new(&secret_bytes::<24>(120)))
}

fn camellia128_block() -> String {
    aes_block(&Camellia128::new(&secret_bytes::<16>(121)))
}

fn aria128_block() -> String {
    aes_block(&Aria128::new(&secret_bytes::<16>(122)))
}

fn sm4_block() -> String {
    aes_block(&Sm4::new(&secret_bytes::<16>(123)))
}

/// Seal, open with the right tag, open with a wrong tag.
fn aead_roundtrip(
    seal: impl Fn(&mut [u8]) -> [u8; 16],
    open: impl Fn(&mut [u8], &[u8; 16]) -> bool,
) -> String {
    let pt = secret_bytes::<100>(5);
    let mut buf = pt;
    let tag = seal(&mut buf);
    // Ciphertext and tag are public outputs.
    declassify(&buf);
    declassify(&tag);
    let out = format!("ct={} tag={}", hex8(&buf), hex8(&tag));
    let sealed = buf;

    let mut good = sealed;
    assert!(open(&mut good, &tag), "authentic ciphertext must open");
    assert!(bool::from(ct::declassify_value(good.ct_eq(&pt))));

    let mut bad_tag = tag;
    bad_tag[15] ^= 0x80;
    let mut forged = sealed;
    assert!(!open(&mut forged, &bad_tag), "forged tag must be rejected");
    // On rejection the buffer holds the (public) ciphertext again, or has
    // been wiped (AES-GCM-SIV decrypts before it can verify); memcheck
    // cannot see that re-applying the keystream cancelled it.
    declassify(&forged);
    assert!(
        forged == sealed || forged.iter().all(|&b| b == 0),
        "buffer must hold the ciphertext or be wiped"
    );
    out
}

fn aes128_gcm() -> String {
    let gcm = Gcm::new(Aes128::new(&secret_bytes::<16>(6)));
    let nonce = fixed_bytes::<12>(7);
    aead_roundtrip(
        |b| gcm.encrypt(&nonce, b"aad", b),
        |b, t| gcm.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

fn aes256_gcm() -> String {
    let gcm = Gcm::new(Aes256::new(&secret_bytes::<32>(8)));
    let nonce = fixed_bytes::<12>(9);
    aead_roundtrip(
        |b| gcm.encrypt(&nonce, b"aad", b),
        |b, t| gcm.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

/// AES-GCM over a message long enough for the stitched AES-CTR ⊕ GHASH bulk
/// kernel (AES-NI + PCLMULQDQ on x86_64, FEAT_AES + PMULL on aarch64): the
/// fused loop only runs over whole 128-byte groups, which the 100-byte
/// `aead_roundtrip` message never reaches. 300 bytes = two fused groups plus
/// a 44-byte tail through the generic CTR/GHASH path, for both the one-group
/// hash lag of encryption and the hash-before-XOR of decryption (including
/// the ciphertext-restoring re-encryption on a rejected tag).
fn aes_gcm_fused() -> String {
    fn run<C: BlockCipher>(gcm: &Gcm<C>, nonce: &[u8; 12], seed: u64) -> String {
        let pt = secret_bytes::<300>(seed);
        let mut buf = pt;
        let tag = gcm.encrypt(nonce, b"aad", &mut buf);
        declassify(&buf);
        declassify(&tag);
        let out = format!("ct={} tag={}", hex8(&buf), hex8(&tag));
        let sealed = buf;

        let mut good = sealed;
        assert!(gcm.decrypt(nonce, b"aad", &mut good, &tag).is_ok());
        assert!(bool::from(ct::declassify_value(good[..].ct_eq(&pt[..]))));

        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        let mut forged = sealed;
        assert!(gcm.decrypt(nonce, b"aad", &mut forged, &bad_tag).is_err());
        declassify(&forged);
        assert_eq!(
            forged[..],
            sealed[..],
            "rejection must restore the ciphertext"
        );
        out
    }
    let g128 = Gcm::new(Aes128::new(&secret_bytes::<16>(530)));
    let g256 = Gcm::new(Aes256::new(&secret_bytes::<32>(531)));
    let nonce = fixed_bytes::<12>(532);
    format!("{} {}", run(&g128, &nonce, 533), run(&g256, &nonce, 534))
}

fn chacha20_poly1305() -> String {
    let aead = ChaCha20Poly1305::new(&secret_bytes::<32>(10));
    let nonce = fixed_bytes::<12>(11);
    aead_roundtrip(
        |b| aead.encrypt(&nonce, b"aad", b),
        |b, t| aead.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

fn xchacha20_poly1305() -> String {
    let aead = XChaCha20Poly1305::new(&secret_bytes::<32>(12));
    let nonce = fixed_bytes::<24>(13);
    aead_roundtrip(
        |b| aead.encrypt(&nonce, b"aad", b),
        |b, t| aead.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

/// The ChaCha20 stream variants on their own: the original 64-bit-nonce
/// layout and the OpenSSL counter carry (both starting just below the 2³²
/// boundary, so the wrap-splitting runs on secret data), the fallible RFC 8439
/// form, and XChaCha20 with its HChaCha20 subkey.
fn chacha20_streams() -> String {
    let key = secret_bytes::<32>(9100);
    let pt = secret_bytes::<300>(9101);
    let c = ChaCha20::new(&key);
    let mut out = Vec::new();
    let mut run = |f: &dyn Fn(&mut [u8])| {
        let mut buf = pt;
        f(&mut buf);
        declassify(&buf);
        out.push(hex8(&buf));
        f(&mut buf);
        assert!(bool::from(ct::declassify_value(buf.ct_eq(&pt))));
    };
    let n8 = fixed_bytes::<8>(9102);
    let n12 = fixed_bytes::<12>(9103);
    let n24 = fixed_bytes::<24>(9104);
    run(&|b| c.apply_keystream_djb(&n8, 0xffff_fffe, b).unwrap());
    run(&|b| c.apply_keystream_carry(&n12, 0xffff_fffe, b).unwrap());
    run(&|b| c.try_apply_keystream(&n12, 1, b).unwrap());
    let x = XChaCha20::new(&key);
    run(&|b| x.apply_keystream(&n24, 0, b).unwrap());
    let sub = hchacha20(&key, &fixed_bytes::<16>(9105));
    out.push(hex8(public(&sub)));
    out.join(" ")
}

/// Salsa20 (across the 2³² counter carry), XSalsa20 and HSalsa20.
fn salsa20_streams() -> String {
    let key = secret_bytes::<32>(9110);
    let pt = secret_bytes::<300>(9111);
    let s = Salsa20::new(&key);
    let x = XSalsa20::new(&key);
    let n8 = fixed_bytes::<8>(9112);
    let n24 = fixed_bytes::<24>(9113);
    let mut out = Vec::new();
    let mut run = |f: &dyn Fn(&mut [u8])| {
        let mut buf = pt;
        f(&mut buf);
        declassify(&buf);
        out.push(hex8(&buf));
        f(&mut buf);
        assert!(bool::from(ct::declassify_value(buf.ct_eq(&pt))));
    };
    run(&|b| s.apply_keystream(&n8, 0xffff_fffe, b).unwrap());
    run(&|b| x.apply_keystream(&n24, 0, b).unwrap());
    let sub = hsalsa20(&key, &fixed_bytes::<16>(9114));
    out.push(hex8(public(&sub)));
    out.join(" ")
}

fn xsalsa20_poly1305() -> String {
    let sb = XSalsa20Poly1305::new(&secret_bytes::<32>(9120));
    let nonce = fixed_bytes::<24>(9121);
    aead_roundtrip(
        |b| sb.encrypt(&nonce, b),
        |b, t| sb.decrypt(&nonce, b, t).is_ok(),
    )
}

fn aes256_gcm_siv() -> String {
    let aead = Aes256GcmSiv::new(&secret_bytes::<32>(100));
    let nonce = fixed_bytes::<12>(101);
    aead_roundtrip(
        |b| aead.encrypt(&nonce, b"aad", b),
        |b, t| aead.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

fn aes128_ccm() -> String {
    let aead = Aes128Ccm::new(Aes128::new(&secret_bytes::<16>(102)));
    let nonce = fixed_bytes::<12>(103);
    aead_roundtrip(
        |b| aead.encrypt(&nonce, b"aad", b),
        |b, t| aead.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

fn aes128_eax() -> String {
    let aead = Aes128Eax::new(Aes128::new(&secret_bytes::<16>(104)));
    let nonce = fixed_bytes::<16>(105);
    aead_roundtrip(
        |b| aead.encrypt(&nonce, b"aad", b),
        |b, t| aead.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

fn aegis128l() -> String {
    let aead = Aegis128L::new(&secret_bytes::<16>(106));
    let nonce = fixed_bytes::<16>(107);
    aead_roundtrip(
        |b| aead.encrypt(&nonce, b"aad", b),
        |b, t| aead.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

fn ascon_aead128() -> String {
    let aead = AsconAead128::new(&secret_bytes::<16>(108));
    let nonce = fixed_bytes::<16>(109);
    aead_roundtrip(
        |b| aead.encrypt(&nonce, b"aad", b),
        |b, t| aead.decrypt(&nonce, b"aad", b, t).is_ok(),
    )
}

fn aes_cmac() -> String {
    let mut mac = AesCmac128::new(Aes128::new(&secret_bytes::<16>(110)));
    mac.update(&secret_bytes::<77>(111));
    hex8(public(&mac.finalize()))
}

fn kmac128() -> String {
    let key = secret_bytes::<32>(124);
    let msg = secret_bytes::<150>(125);
    let mut out = [0u8; 32];
    let mut m = Kmac128::new(&key, b"ct");
    m.update(&msg);
    m.finalize_into(&mut out);
    let mut expected = out;
    declassify(&expected);
    let mut m = Kmac128::new(&key, b"ct");
    m.update(&msg);
    let ok = m.verify(&expected);
    expected[0] ^= 1;
    let mut m = Kmac128::new(&key, b"ct");
    m.update(&msg);
    let bad = m.verify(&expected);
    assert!(bool::from(ct::declassify_value(ok)));
    assert!(!bool::from(ct::declassify_value(bad)));
    hex8(public(&out))
}

fn siphash24() -> String {
    let key = secret_bytes::<16>(126);
    let msg = secret_bytes::<45>(127);
    let mut h = SipHash24::new(&key);
    h.update(&msg);
    hex8(public(&h.finalize()))
}

fn poly1305() -> String {
    let key = secret_bytes::<32>(14);
    let msg = secret_bytes::<1333>(15);
    let mut p = Poly1305::new(&key);
    // Chunked so that every scalar path runs on tainted data: the leftover
    // buffer, the four-stripe (>= 512 B) and two-stripe (>= 64 B) radix-2^44
    // loops on 64-bit targets, the single-block step, and the padded final
    // block. On x86_64 with AVX2 the >= 256 B runs go through the vector
    // kernel instead; `PURECRYPTO_CT_FORCE_PORTABLE=1` covers the scalar ones.
    p.update(&msg[..17]);
    p.update(&msg[17..617]);
    p.update(&msg[617..717]);
    p.update(&msg[717..]);
    hex8(public(&p.finish()))
}

fn hmac_sha256() -> String {
    let key = secret_bytes::<40>(16);
    let msg = secret_bytes::<200>(17);
    let tag = HmacSha256::mac(&key, &msg);
    let mut expected = tag;
    declassify(&expected);
    let ok = HmacSha256::new(&key).chain(&msg).verify(&expected);
    expected[0] ^= 1;
    let bad = HmacSha256::new(&key).chain(&msg).verify(&expected);
    // The verdicts are the public outputs of `verify`.
    assert!(bool::from(ct::declassify_value(ok)));
    assert!(!bool::from(ct::declassify_value(bad)));
    hex8(public(&tag))
}

fn hmac_sha512() -> String {
    let key = secret_bytes::<200>(18);
    let msg = secret_bytes::<300>(19);
    let tag = HmacSha512::mac(&key, &msg);
    let mut expected = tag;
    declassify(&expected);
    let ok = HmacSha512::new(&key).chain(&msg).verify(&expected);
    expected[63] ^= 1;
    let bad = HmacSha512::new(&key).chain(&msg).verify(&expected);
    assert!(bool::from(ct::declassify_value(ok)));
    assert!(!bool::from(ct::declassify_value(bad)));
    hex8(public(&tag))
}

/// Short messages (one padded block) take the raw-compression
/// `Digest::hmac_short` path in `Hmac::finalize` / `mac_parts`: the
/// key-derived states and the block template must stay branch-free.
fn hmac_sha256_short() -> String {
    let key = secret_bytes::<32>(160);
    let msg = secret_bytes::<40>(161);
    let tag = HmacSha256::mac(&key, &msg);
    let mut expected = tag;
    declassify(&expected);
    let ok = HmacSha256::new(&key).chain(&msg).verify(&expected);
    expected[5] ^= 1;
    let bad = HmacSha256::new(&key).chain(&msg).verify(&expected);
    assert!(bool::from(ct::declassify_value(ok)));
    assert!(!bool::from(ct::declassify_value(bad)));
    hex8(public(&tag))
}

fn hmac_sha512_short() -> String {
    let key = secret_bytes::<64>(162);
    let msg = secret_bytes::<100>(163);
    let tag = HmacSha512::mac(&key, &msg);
    hex8(public(&tag))
}

/// HMAC-DRBG with a secret seed: `generate` (with and without additional
/// input) and `reseed` run `HMAC(K, V)` and `HMAC(K, V ‖ sep ‖ …)` on the
/// short path with tainted K and V.
fn hmac_drbg_sha256() -> String {
    let entropy = secret_bytes::<32>(164);
    let additional = secret_bytes::<16>(165);
    let mut drbg = HmacDrbg::<Sha256>::new(&entropy, b"nonce", b"ct_valgrind");
    let mut out = [0u8; 48];
    drbg.generate(&mut out, &[]);
    drbg.generate(&mut out[..16], &additional);
    drbg.reseed(&entropy, b"");
    drbg.generate(&mut out, &[]);
    hex8(public(&out))
}

fn hkdf_sha256() -> String {
    let ikm = secret_bytes::<32>(20);
    let mut okm = [0u8; 80];
    hkdf::<Sha256>(b"salt", &ikm, b"info", &mut okm);
    hex8(public(&okm))
}

fn pbkdf2_sha256() -> String {
    let password = secret_bytes::<20>(112);
    let mut out = [0u8; 48];
    pbkdf2::<Sha256>(&password, b"salt", 3, &mut out);
    hex8(public(&out))
}

/// Argon2i only: its addressing is data-independent by design (Argon2d/id
/// are the documented exclusion).
fn argon2i() -> String {
    let params = Argon2Params {
        t_cost: 2,
        m_cost_kib: 64,
        parallelism: 1,
        variant: Argon2Type::Argon2i,
        version: 0x13,
    };
    let password = secret_bytes::<16>(113);
    let mut out = [0u8; 32];
    argon2(&params, &password, b"saltsalt", b"", b"", &mut out).expect("valid params");
    hex8(public(&out))
}

fn sha2() -> String {
    let data = secret_bytes::<1000>(21);
    let a = Sha256::digest(&data);
    let b = Sha384::digest(&data[..129]);
    let c = Sha512::digest(&data);
    format!(
        "sha256={} sha384={} sha512={}",
        hex8(public(&a)),
        hex8(public(&b)),
        hex8(public(&c))
    )
}

fn sha3_shake() -> String {
    let data = secret_bytes::<1000>(22);
    let a = Sha3_256::digest(&data);
    let mut x = [0u8; 200];
    shake256(&data[..137], &mut x);
    format!(
        "sha3-256={} shake256={}",
        hex8(public(&a)),
        hex8(public(&x))
    )
}

fn blake2b_sm3() -> String {
    let data = secret_bytes::<300>(128);
    let a = Blake2b512::digest(&data);
    let b = Sm3::digest(&data);
    format!("blake2b={} sm3={}", hex8(public(&a)), hex8(public(&b)))
}

fn blake3() -> String {
    // Several chunks, so the multi-chunk (SIMD) path runs.
    let data = secret_bytes::<5000>(23);
    hex8(public(&Blake3::digest(&data)))
}

// ---------------------------------------------------------------------------
// Elliptic curves
// ---------------------------------------------------------------------------

fn x25519() -> String {
    let sk = X25519PrivateKey::from_bytes(secret_bytes::<32>(30));
    let peer = X25519PrivateKey::from_bytes(fixed_bytes::<32>(31)).public_key();
    let pk = sk.public_key();
    let shared = sk.diffie_hellman(&peer).expect("non-degenerate peer");
    format!("pk={} ss={}", hex8(public(&pk)), hex8(public(&shared)))
}

fn x448() -> String {
    let sk = X448PrivateKey::from_bytes(secret_bytes::<56>(32));
    let peer = X448PrivateKey::from_bytes(fixed_bytes::<56>(33)).public_key();
    let pk = sk.public_key();
    let shared = sk.diffie_hellman(&peer).expect("non-degenerate peer");
    format!("pk={} ss={}", hex8(public(&pk)), hex8(public(&shared)))
}

fn hpke_case(kem: HpkeKem, aead: HpkeAead, tag: u64) -> String {
    let suite = CipherSuite::new(kem, HpkeKdf::HkdfSha256, aead);
    // Recipient key from secret randomness; the encoded public key is public.
    let (sk_r, pk_r) = kem
        .generate_key_pair(&mut TaintRng::new(tag))
        .expect("keygen");
    declassify(&pk_r);
    let pt = secret_bytes::<40>(tag + 1);
    // The ephemeral KEM key is secret randomness too.
    let (enc, ct) = hpke::seal(
        &mut TaintRng::new(tag + 2),
        suite,
        &pk_r,
        b"info",
        b"aad",
        &pt,
    )
    .expect("seal");
    declassify(&enc);
    declassify(&ct);
    let got = hpke::open(suite, &enc, &sk_r, b"info", b"aad", &ct).expect("open");
    declassify(&got);
    declassify(&pt);
    assert_eq!(got, pt);
    let mut bad = ct.clone();
    bad[3] ^= 1;
    assert!(hpke::open(suite, &enc, &sk_r, b"info", b"aad", &bad).is_err());
    format!("enc={} ct={}", hex8(&enc), hex8(&ct))
}

fn hpke_x25519_chacha() -> String {
    hpke_case(
        HpkeKem::DhkemX25519HkdfSha256,
        HpkeAead::ChaCha20Poly1305,
        130,
    )
}

fn hpke_p256_aes128gcm() -> String {
    hpke_case(HpkeKem::DhkemP256HkdfSha256, HpkeAead::Aes128Gcm, 133)
}

fn bls12381_sign() -> String {
    let mut raw = secret_bytes::<32>(136);
    // Keep the scalar below the 255-bit group order.
    raw[0] &= 0x0f;
    raw[31] &= 0x0f;
    let sk = bls::SecretKey::from_bytes(&raw).expect("scalar in range");
    let pk = sk.public_key().to_bytes();
    let sig = sk
        .sign(bls::Scheme::Basic, b"ct_valgrind message")
        .to_bytes();
    format!("pk={} sig={}", hex8(public(&pk)), hex8(public(&sig)))
}

/// A secret BN254 scalar (64 classified bytes, reduced: no rejection branch).
fn bn254_scalar(seed: u64) -> bn254::Fr {
    bn254::Fr::from_bytes_wide(&secret_bytes::<64>(seed))
}

fn bn254_g1_mul() -> String {
    let k = bn254_scalar(260);
    let p = bn254::G1::generator().mul(&k).to_uncompressed();
    format!("kG1={}", hex8(public(&p)))
}

fn bn254_g2_mul() -> String {
    let k = bn254_scalar(261);
    let q = bn254::G2::generator().mul(&k).to_uncompressed();
    format!("kG2={}", hex8(public(&q)))
}

fn bn254_gt_pow() -> String {
    // The base is public (a pairing of the generators); the exponent secret.
    let e = bn254::pairing(&bn254::G1::generator(), &bn254::G2::generator());
    let k = bn254_scalar(262);
    let t = e.pow(&k).to_bytes();
    format!("e^k={}", hex8(public(&t)))
}

/// A secret BLS12-377 scalar from 64 classified bytes (wide reduction, so
/// no rejection on secret data).
fn bls12377_scalar(tag: u64) -> bls12_377::Fr {
    bls12_377::Fr::from_bytes_wide(&secret_bytes::<64>(tag))
}

fn bls12377_g1_mul() -> String {
    let k = bls12377_scalar(7701);
    let p = bls12_377::G1::generator() * k;
    let q = bls12_377::G1::hash_to_curve(b"public point", b"ct_valgrind") * k;
    let (pc, qc) = (p.to_compressed(), q.to_compressed());
    format!("kG={} kQ={}", hex8(public(&pc)), hex8(public(&qc)))
}

fn bls12377_g2_mul() -> String {
    let k = bls12377_scalar(7702);
    let p = (bls12_377::G2::generator() * k).to_compressed();
    format!("kG={}", hex8(public(&p)))
}

fn bls12377_gt_pow() -> String {
    let k = bls12377_scalar(7703);
    let e = bls12_377::pairing(&bls12_377::G1::generator(), &bls12_377::G2::generator());
    let t = e.pow(&k).to_bytes();
    format!("e^k={}", hex8(public(&t)))
}

fn bn254_hash_to_curve() -> String {
    // A secret message (as in an OPRF or a blinded credential).
    let msg = secret_bytes::<48>(263);
    let p = bn254::hash_to_g1(&msg, b"ct_valgrind BN254G1").to_uncompressed();
    let q = bn254::hash_to_g2(&msg, b"ct_valgrind BN254G2").to_uncompressed();
    let p2 = bn254::encode_to_g1(&msg, b"ct_valgrind BN254G1 NU").to_uncompressed();
    format!(
        "h1={} h2={} e1={}",
        hex8(public(&p)),
        hex8(public(&q)),
        hex8(public(&p2))
    )
}

fn bls12377_hash_to_curve() -> String {
    let msg = secret_bytes::<48>(7704);
    let dst = b"QUUX-V01-CS02-with-BLS12377G1_XMD:SHA-256_SSWU_RO_";
    let h1 = bls12_377::hash_to_g1(&msg, dst).to_compressed();
    let e1 = bls12_377::encode_to_g1(&msg, dst).to_compressed();
    let h2 = bls12_377::hash_to_g2(&msg, dst).to_compressed();
    format!(
        "h1={} e1={} h2={}",
        hex8(public(&h1)),
        hex8(public(&e1)),
        hex8(public(&h2))
    )
}

/// BN254 BLS (`min_sig`): KeyGen from a secret IKM, then Basic and
/// Message Augmentation signing and a proof of possession.
fn bn254_bls_sign() -> String {
    use bn254::min_sig::{Scheme, SecretKey};
    let ikm = secret_bytes::<32>(264);
    let sk = SecretKey::generate(&ikm, b"ct_valgrind").expect("32-byte IKM");
    let pk = sk.public_key().to_bytes();
    let s1 = sk.sign(Scheme::Basic, b"ct_valgrind message").to_bytes();
    let s2 = sk
        .sign(Scheme::MessageAugmentation, b"ct_valgrind message")
        .to_bytes();
    let pop = sk.pop_prove().to_bytes();
    format!(
        "pk={} sig={} aug={} pop={}",
        hex8(public(&pk)),
        hex8(public(&s1)),
        hex8(public(&s2)),
        hex8(public(&pop))
    )
}

/// BLS12-377 BLS (`min_pk`): the same operations with keys in G1.
fn bls12377_bls_sign() -> String {
    use bls12_377::min_pk::{Scheme, SecretKey};
    let ikm = secret_bytes::<32>(7705);
    let sk = SecretKey::generate(&ikm, b"ct_valgrind").expect("32-byte IKM");
    let pk = sk.public_key().to_bytes();
    let s1 = sk.sign(Scheme::Basic, b"ct_valgrind message").to_bytes();
    let s2 = sk
        .sign(Scheme::MessageAugmentation, b"ct_valgrind message")
        .to_bytes();
    let pop = sk.pop_prove().to_bytes();
    format!(
        "pk={} sig={} aug={} pop={}",
        hex8(public(&pk)),
        hex8(public(&s1)),
        hex8(public(&s2)),
        hex8(public(&pop))
    )
}

fn lms_h5_sign() -> String {
    let seed = secret_bytes::<32>(137);
    let mut sk = LmsPrivateKey::from_seed(
        LmsType::Sha256M32H5,
        LmotsType::Sha256N32W4,
        &fixed_bytes::<16>(138),
        &seed,
    );
    let pk = sk.public_key();
    declassify(pk.to_bytes());
    // The LM-OTS randomizer `C` is published in the signature (RFC 8554
    // §4.5) and drives the public chain lengths, so it is public randomness.
    let sig = sk
        .sign(&mut public_rng(139), b"ct_valgrind message")
        .expect("fresh key");
    declassify(&sig);
    assert!(pk.verify(b"ct_valgrind message", &sig));
    format!("pk={} sig={}", hex8(pk.to_bytes()), hex8(&sig))
}

fn ed25519_sign() -> String {
    let sk = Ed25519PrivateKey::from_bytes(secret_bytes::<32>(34));
    let pk = sk.public_key().to_bytes();
    let sig = sk.sign(b"ct_valgrind message").to_bytes();
    format!("pk={} sig={}", hex8(public(&pk)), hex8(public(&sig)))
}

fn ed448_sign() -> String {
    let sk = Ed448PrivateKey::from_bytes(secret_bytes::<57>(35));
    let pk = sk.public_key().to_bytes();
    let sig = sk.sign(b"ct_valgrind message").to_bytes();
    format!("pk={} sig={}", hex8(public(&pk)), hex8(public(&sig)))
}

fn p256_ecdsa_sign() -> String {
    let sk = EcdsaPrivateKey::from_bytes(&secret_bytes::<32>(36)).expect("scalar in range");
    let pk = sk.public_key().to_sec1();
    let sig = sk
        .sign::<Sha256>(b"ct_valgrind message")
        .unwrap()
        .to_bytes();
    format!("pk={} sig={}", hex8(public(&pk)), hex8(public(&sig)))
}

fn p256_ecdh() -> String {
    let sk = EcdhPrivateKey::from_bytes(&secret_bytes::<32>(37)).expect("scalar in range");
    let peer = EcdhPrivateKey::from_bytes(&fixed_bytes::<32>(38))
        .unwrap()
        .public_key();
    let pk = sk.public_key().to_sec1();
    let shared = sk.diffie_hellman(&peer).expect("valid peer");
    format!("pk={} ss={}", hex8(public(&pk)), hex8(public(&shared)))
}

fn p256_keygen() -> String {
    let mut rng = TaintRng::new(39);
    let sk = EcdsaPrivateKey::generate(&mut rng);
    hex8(public(&sk.public_key().to_sec1()))
}

fn p384_ecdsa_sign() -> String {
    let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P384, &secret_bytes::<48>(114))
        .expect("scalar in range");
    let sig = sk.sign::<Sha384>(b"ct_valgrind message").unwrap();
    let sig = sig.to_bytes(CurveId::P384);
    format!("sig={}", hex8(public(&sig[..])))
}

fn p384_ecdh() -> String {
    let sk = BoxedEcdhPrivateKey::from_bytes(CurveId::P384, &secret_bytes::<48>(115))
        .expect("scalar in range");
    let peer = BoxedEcdhPrivateKey::from_bytes(CurveId::P384, &fixed_bytes::<48>(116))
        .unwrap()
        .public_key();
    let shared = sk.diffie_hellman(&peer).expect("valid peer");
    format!("ss={}", hex8(public(&shared[..])))
}

/// ECDSA signing and ECDH on custom curves from explicit parameters: the
/// runtime-built engine (modulus read from memory) at two limbs on
/// secp112r2, whose cofactor 4 also sends `r = x mod n` through the long
/// division, and at four on brainpoolP256t1.
#[cfg(feature = "ec-custom")]
fn ec_custom_curves() -> String {
    use purecrypto::ec::BoxedCurve;
    let curves: [(&[u8], u8, u64); 2] = [
        (
            include_bytes!("../testdata/ec-explicit/params-secp112r2.der"),
            0x1f,
            140,
        ),
        (
            include_bytes!("../testdata/ec-explicit/params-brainpoolP256t1.der"),
            0x7f,
            142,
        ),
    ];
    let mut out = String::new();
    for (der, top_mask, tag) in curves {
        let curve = BoxedCurve::from_der(der).expect("valid explicit curve");
        let len = curve.order_len();
        let mut raw = secret_bytes::<32>(tag)[..len].to_vec();
        raw[0] &= top_mask;
        let sk = BoxedEcdsaPrivateKey::from_bytes(&curve, &raw).expect("scalar in range");
        let sig = sk.sign::<Sha256>(b"ct_valgrind message").unwrap();
        let sig = sig.to_bytes(&curve);
        let mut peer = fixed_bytes::<32>(tag + 1)[..len].to_vec();
        peer[0] &= top_mask;
        let peer = BoxedEcdhPrivateKey::from_bytes(&curve, &peer)
            .unwrap()
            .public_key();
        let shared = BoxedEcdhPrivateKey::from(sk)
            .diffie_hellman(&peer)
            .expect("valid peer");
        out.push_str(&format!(
            "sig={} ss={} ",
            hex8(public(&sig[..])),
            hex8(public(&shared[..]))
        ));
    }
    out
}

/// sect283k1 ECDH: the binary-field López–Dahab ladder, with the GF(2^m)
/// multiplication on the carry-less multiply instruction where detected
/// and on the bit-sliced software kernel under `force_portable`.
#[cfg(feature = "legacy-ec")]
fn sect283k1_ecdh() -> String {
    use purecrypto::ec::binary::{BinaryCurveId, BinaryPrivateKey};
    let mut raw = secret_bytes::<36>(126);
    // The order is 281 bits: clear the top bits to stay in range.
    raw[0] = 0;
    raw[1] &= 0x01;
    let sk = BinaryPrivateKey::from_bytes(BinaryCurveId::Sect283k1, &raw).expect("scalar in range");
    let mut peer_raw = fixed_bytes::<36>(127);
    peer_raw[0] = 0;
    peer_raw[1] &= 0x01;
    let peer = BinaryPrivateKey::from_bytes(BinaryCurveId::Sect283k1, &peer_raw)
        .unwrap()
        .public_key();
    let pk = sk.public_key().to_sec1(false);
    let shared = sk.diffie_hellman(&peer).expect("valid peer");
    format!(
        "pk={} ss={}",
        hex8(public(&pk[..])),
        hex8(public(&shared[..]))
    )
}

/// Binary-curve ECDSA signing and ECDH beyond sect283k1: a two-limb field
/// (sect113r1), an even-degree pentanomial field with a 16-bit cofactor
/// (c2pnb176v1, which also sends `r = x mod n` through a wide reduction),
/// a trinomial X9.62 field (c2tnb431r1) and the widest one (sect571r1) —
/// the ladder for `k·G` and `d·Q`, RFC 6979, and the arithmetic mod `n`.
#[cfg(feature = "legacy-ec")]
fn binary_curves() -> String {
    use purecrypto::ec::binary::{BinaryCurveId, BinaryPrivateKey};
    let mut out = String::new();
    for (curve, tag) in [
        (BinaryCurveId::Sect113r1, 150),
        (BinaryCurveId::C2pnb176v1, 152),
        (BinaryCurveId::C2tnb431r1, 154),
        (BinaryCurveId::Sect571r1, 156),
    ] {
        let len = curve.scalar_len();
        // One bit below the order's top bit keeps the scalar in range.
        let top_mask = (1u16 << ((curve.order_bits() - 1) % 8)) as u8 - 1;
        let mut raw = secret_bytes::<72>(tag)[..len].to_vec();
        raw[0] &= top_mask;
        let sk = BinaryPrivateKey::from_bytes(curve, &raw).expect("scalar in range");
        let mut peer_raw = fixed_bytes::<72>(tag + 1)[..len].to_vec();
        peer_raw[0] &= top_mask;
        let peer = BinaryPrivateKey::from_bytes(curve, &peer_raw)
            .unwrap()
            .public_key();
        let sig = sk
            .sign::<Sha256>(b"ct_valgrind message")
            .unwrap()
            .to_bytes();
        let shared = sk.diffie_hellman(&peer).expect("valid peer");
        out.push_str(&format!(
            "sig={} ss={} ",
            hex8(public(&sig[..])),
            hex8(public(&shared[..]))
        ));
    }
    out
}

fn sm2_sign() -> String {
    let sk = Sm2PrivateKey::from_bytes(&secret_bytes::<32>(117)).expect("scalar in range");
    let sig = sk
        .sign(
            b"ct_valgrind message",
            b"1234567812345678",
            &mut TaintRng::new(118),
        )
        .unwrap();
    let sig = sig.to_bytes();
    format!("sig={}", hex8(public(&sig[..])))
}

/// The runtime-curve API on the two curves it routes to the fixed backends
/// (P-256, secp256k1): public key, RFC 6979 signing (plus low-S recoverable
/// signing on P-256) and ECDH.
fn boxed_fixed_curves() -> String {
    let mut out = String::new();
    for (i, curve) in [CurveId::P256, CurveId::Secp256k1].into_iter().enumerate() {
        let tag = 600 + 2 * i as u64;
        let sk = BoxedEcdsaPrivateKey::from_bytes(curve, &secret_bytes::<32>(tag))
            .expect("scalar in range");
        let pk = sk.public_key().to_sec1();
        let sig = sk.sign::<Sha256>(b"ct_valgrind message").unwrap();
        let sig = sig.to_bytes(curve);
        if curve == CurveId::P256 {
            let (rsig, recid) = sk
                .sign_recoverable::<Sha256>(b"ct_valgrind message")
                .unwrap();
            let rsig = rsig.to_bytes(curve);
            out += &format!("rsig={} v={} ", hex8(public(&rsig[..])), public(&recid));
        }
        let peer = BoxedEcdhPrivateKey::from_bytes(curve, &fixed_bytes::<32>(tag + 1))
            .unwrap()
            .public_key();
        let shared = BoxedEcdhPrivateKey::from(sk)
            .diffie_hellman(&peer)
            .expect("valid peer");
        out += &format!(
            "pk={} sig={} ss={} ",
            hex8(public(&pk[..])),
            hex8(public(&sig[..])),
            hex8(public(&shared[..]))
        );
    }
    out
}

fn ffdh_group14() -> String {
    let sk = DhPrivateKey::from_bytes(group14(), &secret_bytes::<32>(119)).expect("in range");
    let peer = DhPrivateKey::from_bytes(group14(), &fixed_bytes::<32>(120))
        .unwrap()
        .public_key();
    let shared = sk.shared_secret(&peer).expect("valid peer");
    format!("ss={}", hex8(public(shared.as_bytes())))
}

fn secp256k1_ecdsa_sign() -> String {
    let sk =
        Secp256k1EcdsaPrivateKey::from_bytes(&secret_bytes::<32>(40)).expect("scalar in range");
    let pk = sk.public_key().to_sec1();
    let sig = sk
        .sign::<Sha256>(b"ct_valgrind message")
        .unwrap()
        .to_bytes();
    format!("pk={} sig={}", hex8(public(&pk)), hex8(public(&sig)))
}

/// Recoverable secp256k1 signing: the low-S normalisation and the recovery
/// id branch only on the published `s` and `R`.
fn secp256k1_ecdsa_sign_recoverable() -> String {
    let sk =
        Secp256k1EcdsaPrivateKey::from_bytes(&secret_bytes::<32>(41)).expect("scalar in range");
    let (sig, recid) = sk
        .sign_recoverable::<Sha256>(b"ct_valgrind message")
        .unwrap();
    let sig = sig.to_bytes();
    format!("sig={} recid={}", hex8(public(&sig)), public(&[recid])[0])
}

/// The safegcd inversions on tainted inputs: `Scalar::invert` (mod `n`)
/// directly, and the base-field inverse (mod `p`) through `to_affine` of a
/// secret multiple of `G`. The P-256 safegcd (both moduli) runs on secret
/// data inside `p256_ecdsa_sign` (`k⁻¹`, and `to_affine` of `k·G`).
fn secp256k1_safegcd_invert() -> String {
    let k = Secp256k1Scalar::from_bytes_be_reduce(&secret_bytes::<32>(42));
    let inv = k.invert().to_bytes_be();
    let pt = Secp256k1ProjectivePoint::mul_generator(&k).double();
    let x = pt.to_affine().expect("k != 0").x_bytes();
    format!("inv={} x={}", hex8(public(&inv)), hex8(public(&x)))
}

// ---------------------------------------------------------------------------
// RSA
// ---------------------------------------------------------------------------

const RSA_PEM: &str = include_str!("../testdata/rsa2048_test_a.pem");

/// The fixed 2048-bit test key, rebuilt with its private components (`d`,
/// `p`, `q`) classified secret. `n` and `e` stay public.
fn rsa_key() -> BoxedRsaPrivateKey {
    let parsed = BoxedRsaPrivateKey::from_pkcs1_pem(RSA_PEM).expect("test key parses");
    let (p, q) = parsed.primes().expect("test key has primes");
    BoxedRsaPrivateKey::from_components_with_primes(
        parsed.modulus().clone(),
        parsed.public_key().exponent().clone(),
        secret_uint(parsed.private_exponent()),
        secret_uint(p),
        secret_uint(q),
    )
}

fn rsa2048_pss_sign() -> String {
    let key = rsa_key();
    // The PSS salt is public: anyone holding the signature and the public
    // key recovers it (RFC 8017 §9.1.2), so it is drawn from the public RNG.
    let sig = key
        .sign_pss::<Sha256, _>(b"ct_valgrind message", &mut public_rng(50))
        .expect("sign");
    declassify(&sig);
    key.public_key()
        .verify_pss::<Sha256>(b"ct_valgrind message", &sig)
        .expect("signature verifies");
    hex8(&sig)
}

fn rsa2048_oaep_decrypt() -> String {
    let key = rsa_key();
    let msg = fixed_bytes::<48>(51);
    let ct = key
        .public_key()
        .encrypt_oaep::<Sha256, _>(&msg, b"label", &mut public_rng(52))
        .expect("encrypt");
    let pt = key.decrypt_oaep::<Sha256>(&ct, b"label").expect("decrypt");
    declassify(&pt);
    assert_eq!(pt, msg);
    let mut bad = ct.clone();
    bad[100] ^= 0x01;
    let rejected = key.decrypt_oaep::<Sha256>(&bad, b"label").is_err();
    assert!(rejected);
    format!("pt={} tampered-rejected={rejected}", hex8(&pt))
}

fn rsa2048_pkcs1v15_implicit() -> String {
    let key = rsa_key();
    let msg = fixed_bytes::<48>(53);
    let ct = key
        .public_key()
        .encrypt_pkcs1v15(&msg, &mut public_rng(54))
        .expect("encrypt");
    let pt = key.decrypt_pkcs1v15_implicit(&ct).expect("decrypt");
    declassify(&pt);
    assert_eq!(pt, msg);
    // A ciphertext that does not decrypt to valid padding: the implicit
    // rejection path returns a synthetic message instead of an error.
    let mut bad = ct.clone();
    bad[0] ^= 0x01;
    let synthetic = key.decrypt_pkcs1v15_implicit(&bad).expect("no error");
    declassify(&synthetic);
    assert_ne!(synthetic, msg);
    format!("pt={} synthetic={}", hex8(&pt), hex8(&synthetic))
}

fn rsa2048_pkcs1v15_explicit() -> String {
    let key = rsa_key();
    let msg = fixed_bytes::<48>(56);
    let ct = key
        .public_key()
        .encrypt_pkcs1v15(&msg, &mut public_rng(57))
        .expect("encrypt");
    let pt = key.decrypt_pkcs1v15(&ct).expect("decrypt");
    declassify(&pt);
    assert_eq!(pt, msg);
    // The explicit-error API: the verdict is its (public) result.
    let mut bad = ct.clone();
    bad[0] ^= 0x01;
    let rejected = key.decrypt_pkcs1v15(&bad).is_err();
    format!("pt={} tampered-rejected={rejected}", hex8(&pt))
}

fn rsa2048_pkcs1v15_session() -> String {
    let key = rsa_key();
    let msg = fixed_bytes::<48>(58);
    let ct = key
        .public_key()
        .encrypt_pkcs1v15(&msg, &mut public_rng(59))
        .expect("encrypt");
    // TLS 1.2 RSA key transport: fixed expected length, synthetic output on
    // any padding failure.
    let pt = key.decrypt_pkcs1v15_session(&ct, 48).expect("decrypt");
    declassify(&pt);
    assert_eq!(pt, msg);
    let mut bad = ct.clone();
    bad[0] ^= 0x01;
    let synthetic = key.decrypt_pkcs1v15_session(&bad, 48).expect("no error");
    declassify(&synthetic);
    assert_ne!(synthetic, msg);
    format!("pt={} synthetic={}", hex8(&pt), hex8(&synthetic))
}

fn rsa2048_keygen() -> String {
    let mut rng = TaintRng::new(55);
    let key = BoxedRsaPrivateKey::generate(2048, BoxedUint::from_u64(65537), &mut rng, 0);
    let n = key.modulus().to_be_bytes(256);
    hex8(public(&n[..]))
}

/// A fixed-width `Uint` whose limbs are classified secret.
fn secret_fixed<const L: usize>(v: &Uint<L>) -> Uint<L> {
    let copy = *v;
    ct::classify_val(&copy);
    copy
}

/// The fixed-width (`Uint<32>`, allocator-free) private key: the CRT
/// derivation at construction (`dP`, `dQ`, `qInv`, the primes' Montgomery
/// contexts at their significant width) and the CRT private operation with
/// its fault check, plus the full-width blinded path a key without primes
/// takes. Same key as `rsa_key`, with `d`, `p`, `q` classified.
fn rsa2048_fixed_sign() -> String {
    let parsed = RsaPrivateKey::<32>::from_pkcs1_pem(RSA_PEM).expect("test key parses");
    let (p, q) = parsed.primes();
    let key = RsaPrivateKey::<32>::from_components_with_primes(
        *parsed.modulus(),
        *parsed.exponent(),
        secret_fixed(parsed.private_exponent()),
        secret_fixed(p),
        secret_fixed(q),
    );
    let sig = key
        .sign_pkcs1v15::<Sha256>(b"ct_valgrind message")
        .expect("sign");
    declassify(&sig);
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"ct_valgrind message", &sig)
        .expect("signature verifies");
    // Without primes: blinding is off (no φ(n)), the plain full-width ladder
    // runs on the classified exponent.
    let bare = RsaPrivateKey::<32>::from_components(
        *parsed.modulus(),
        *parsed.exponent(),
        secret_fixed(parsed.private_exponent()),
    );
    let sig2 = bare
        .sign_pkcs1v15::<Sha256>(b"ct_valgrind message")
        .expect("sign");
    declassify(&sig2);
    assert_eq!(sig, sig2);
    hex8(&sig)
}

// ---------------------------------------------------------------------------
// Post-quantum
// ---------------------------------------------------------------------------

fn mlkem768_keygen() -> String {
    let d = secret_bytes::<32>(60);
    let z = secret_bytes::<32>(61);
    let (_dk, ek) = MlKem768DecapsKey::from_seeds(&d, &z);
    hex8(public(&ek.to_bytes()[..]))
}

/// ML-KEM-768 decapsulation key from public seeds, re-imported with its
/// secret parts (`dk_PKE` and the implicit-rejection seed `z`) classified;
/// the embedded `ek` and `H(ek)` are public.
fn mlkem768_dk() -> (MlKem768DecapsKey, purecrypto::mlkem::MlKem768EncapsKey) {
    let (dk, ek) = MlKem768DecapsKey::from_seeds(&fixed_bytes::<32>(62), &fixed_bytes::<32>(63));
    let bytes = dk.to_bytes();
    let dk = MlKem768DecapsKey::from_bytes(bytes);
    let raw = dk.to_bytes();
    // `to_bytes` copies, so classify the copy we re-import.
    classify(&raw[..1152]);
    classify(&raw[raw.len() - 32..]);
    (MlKem768DecapsKey::from_bytes(raw), ek)
}

fn mlkem768_encaps() -> String {
    let (_dk, ek) = MlKem768DecapsKey::from_seeds(&fixed_bytes::<32>(66), &fixed_bytes::<32>(67));
    let (ct, ss) = ek.encapsulate(&mut TaintRng::new(68));
    let ct = ct.to_bytes();
    format!("ct={} ss={}", hex8(public(&ct[..])), hex8(public(&ss)))
}

fn mlkem768_decaps() -> String {
    let (dk, ek) = mlkem768_dk();
    let (ct, ss) = ek.encapsulate_deterministic(&fixed_bytes::<32>(64));
    let got = dk.decapsulate(&ct);
    declassify(&got);
    assert_eq!(got, ss);
    hex8(&got)
}

fn mlkem768_decaps_implicit_reject() -> String {
    let (dk, ek) = mlkem768_dk();
    let (ct, ss) = ek.encapsulate_deterministic(&fixed_bytes::<32>(65));
    let mut raw = ct.to_bytes();
    raw[7] ^= 0x10;
    let got = dk.decapsulate(&MlKem768Ciphertext::from_bytes(raw));
    declassify(&got);
    assert_ne!(got, ss);
    hex8(&got)
}

fn mlkem512_1024() -> String {
    let (dk, ek) =
        MlKem512DecapsKey::from_seeds(&secret_bytes::<32>(140), &secret_bytes::<32>(141));
    let (ct, ss) = ek.encapsulate_deterministic(&fixed_bytes::<32>(142));
    let got = dk.decapsulate(&ct);
    // `ek` derives from the secret seed here, so `ss` is tainted too.
    declassify(&got);
    declassify(&ss);
    assert_eq!(got, ss);
    let (dk, ek) =
        MlKem1024DecapsKey::from_seeds(&secret_bytes::<32>(143), &secret_bytes::<32>(144));
    let (ct, ss) = ek.encapsulate_deterministic(&fixed_bytes::<32>(145));
    let got2 = dk.decapsulate(&ct);
    declassify(&got2);
    declassify(&ss);
    assert_eq!(got2, ss);
    format!("ss512={} ss1024={}", hex8(&got), hex8(&got2))
}

fn mldsa44_87_sign() -> String {
    let (sk, pk) = MlDsa44PrivateKey::from_seed(&secret_bytes::<32>(146));
    let sig = sk.sign_deterministic(b"ct_valgrind message", b"").unwrap();
    declassify(&sig);
    declassify(pk.to_bytes());
    assert!(pk.verify(&sig, b"ct_valgrind message", b""));
    let (sk, pk) = MlDsa87PrivateKey::from_seed(&secret_bytes::<32>(147));
    let sig2 = sk.sign_deterministic(b"ct_valgrind message", b"").unwrap();
    declassify(&sig2);
    declassify(pk.to_bytes());
    assert!(pk.verify(&sig2, b"ct_valgrind message", b""));
    format!("sig44={} sig87={}", hex8(&sig), hex8(&sig2))
}

/// Composite ML-DSA (RFC 10073): key generation from a tainted RNG (ML-DSA
/// seed and ECDSA / EdDSA scalar), the private-key encoding and its parse
/// back, and deterministic plus hedged signing. Only the public key and the
/// signatures are declassified.
#[cfg(feature = "mldsa-composite")]
fn composite_mldsa() -> String {
    use purecrypto::mldsa::composite::{
        CompositeAlgorithm, CompositePrivateKey, CompositePublicKey,
    };
    let mut out = String::new();
    for (i, alg) in [
        CompositeAlgorithm::MlDsa65EcdsaP384Sha512,
        CompositeAlgorithm::MlDsa87Ed448Shake256,
    ]
    .into_iter()
    .enumerate()
    {
        let sk = CompositePrivateKey::generate(alg, &mut TaintRng::new(150 + i as u64));
        let raw = sk.to_bytes();
        let sk = CompositePrivateKey::from_bytes(alg, &raw).expect("round trip");
        let pkb = sk.public_key().to_bytes();
        let pk = CompositePublicKey::from_bytes(alg, public(&pkb[..])).unwrap();
        let sig = sk.sign_deterministic(b"ct_valgrind message", b"").unwrap();
        declassify(&sig);
        pk.verify(b"ct_valgrind message", b"", &sig).unwrap();
        let sig2 = sk
            .sign(
                &mut TaintRng::new(152 + i as u64),
                b"ct_valgrind message",
                b"ctx",
            )
            .unwrap();
        declassify(&sig2);
        pk.verify(b"ct_valgrind message", b"ctx", &sig2).unwrap();
        out.push_str(&format!("{alg}: pk={} sig={} ", hex8(&pkb), hex8(&sig)));
    }
    out
}

fn mldsa65_keygen() -> String {
    let (_sk, pk) = MlDsa65PrivateKey::from_seed(&secret_bytes::<32>(70));
    hex8(public(pk.to_bytes()))
}

/// ML-DSA-65 key with its secret parts classified. The encoded private key is
/// `rho ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0`; `rho` (the matrix seed) and `tr = H(pk)`
/// are public — they are, or are derived only from, the public key.
fn mldsa65_sk() -> (MlDsa65PrivateKey, purecrypto::mldsa::MlDsa65PublicKey) {
    let (sk, pk) = MlDsa65PrivateKey::from_seed(&fixed_bytes::<32>(71));
    let bytes = sk.to_bytes();
    classify(&bytes[32..64]);
    classify(&bytes[128..]);
    (sk, pk)
}

fn mldsa65_sign_deterministic() -> String {
    let (sk, pk) = mldsa65_sk();
    let sig = sk.sign_deterministic(b"ct_valgrind message", b"").unwrap();
    declassify(&sig);
    assert!(pk.verify(&sig, b"ct_valgrind message", b""));
    hex8(&sig)
}

fn mldsa65_sign_hedged() -> String {
    let (sk, pk) = mldsa65_sk();
    let sig = sk
        .sign(&mut TaintRng::new(72), b"ct_valgrind message", b"ctx")
        .unwrap();
    declassify(&sig);
    assert!(pk.verify(&sig, b"ct_valgrind message", b"ctx"));
    hex8(&sig)
}

/// QR-UOV key generation and signing, with `seed_sk` and the signing seeds
/// (`seed_y`, `seed_r`, `seed_sol`) drawn from a [`TaintRng`]: one set per
/// field and both ring degrees. The library itself declassifies `seed_pk`,
/// the public key, the rank of the signing system, each salt and its
/// consistency verdict, and the signature (all public by design).
fn qruov_sign() -> String {
    use purecrypto::qruov::{ParamSet as Qr, PrivateKey};
    let mut out = Vec::new();
    for (set, tag) in [
        (Qr::Cat1Q127L3Aes, 610),
        (Qr::Cat1Q31L10Shake, 611),
        (Qr::Cat1Q7L10Aes, 612),
    ] {
        let (sk, pk) = PrivateKey::generate(set, &mut TaintRng::new(tag));
        let sig = sk
            .sign(&mut TaintRng::new(tag + 100), b"ct_valgrind message")
            .unwrap();
        assert!(pk.verify(public(&sig[..]), b"ct_valgrind message"));
        out.push(format!(
            "pk={} sig={}",
            hex8(public(pk.to_bytes())),
            hex8(&sig)
        ));
    }
    out.join(" ")
}

fn slhdsa_case(set: ParamSet, tag: u64) -> String {
    let sk_seed = secret_bytes::<16>(tag);
    let sk_prf = secret_bytes::<16>(tag + 1);
    let pk_seed = fixed_bytes::<16>(tag + 2);
    let (sk, pk) = slhdsa::PrivateKey::from_seeds(set, &sk_seed, &sk_prf, &pk_seed);
    // `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`: the root is the public key.
    declassify(&sk.to_bytes()[48..64]);
    declassify(pk.to_bytes());
    let sig = sk.sign_deterministic(b"ct_valgrind message", b"").unwrap();
    declassify(&sig);
    assert!(pk.verify(&sig, b"ct_valgrind message", b""));
    format!("pk={} sig={}", hex8(pk.to_bytes()), hex8(&sig))
}

fn slhdsa_sha2_128f() -> String {
    slhdsa_case(ParamSet::Sha2_128f, 80)
}

fn slhdsa_shake_128f() -> String {
    slhdsa_case(ParamSet::Shake_128f, 90)
}

fn slhdsa_sha2_128s() -> String {
    slhdsa_case(ParamSet::Sha2_128s, 150)
}

/// Falcon-512 signing with the expanded key's buffers classified.
/// Key generation (the variable-time NTRU solve) runs on public randomness
/// first: it is the documented residual, not what this case checks.
fn falcon512_sign() -> String {
    let sk = FalconPrivateKey::generate(FalconDegree::Falcon512, &mut public_rng(160));
    let pk = sk.public_key();
    hooks::falcon_classify_private_key(&sk);
    let sig = sk.sign(b"ct_valgrind message", &mut SaltPublicRng::new(161));
    declassify(&sig);
    assert!(
        pk.verify(b"ct_valgrind message", &sig)
            .expect("well-formed")
    );
    format!("sig={}", hex8(&sig))
}

/// An RNG whose first `fill_bytes` call (Falcon's 40-byte salt `r`, which
/// is published in the signature and hashed with the message into the public
/// target point) is public and every later byte (the Gaussian sampler's
/// randomness) secret.
struct SaltPublicRng {
    rng: TaintRng,
    salt_drawn: bool,
}

impl SaltPublicRng {
    fn new(tag: u64) -> Self {
        SaltPublicRng {
            rng: TaintRng::new(tag),
            salt_drawn: false,
        }
    }
}

impl RngCore for SaltPublicRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.rng.fill_bytes(dest);
        if !self.salt_drawn {
            self.salt_drawn = true;
            declassify(dest);
        }
    }
}

impl CryptoRng for SaltPublicRng {}

fn xmss_sign() -> String {
    // SK_SEED ‖ SK_PRF ‖ PUB_SEED: the last third is public-key material.
    let seed = secret_bytes::<96>(170);
    declassify(&seed[64..]);
    let mut sk = XmssPrivateKey::from_seed(XmssParamSet::Sha2_10_256, &seed);
    let pk = sk.public_key();
    declassify(pk.to_bytes());
    let sig = sk.sign(b"ct_valgrind message").expect("fresh key");
    declassify(&sig);
    assert!(pk.verify(b"ct_valgrind message", &sig));
    format!("pk={} sig={}", hex8(pk.to_bytes()), hex8(&sig))
}

fn xmssmt_sign() -> String {
    let seed = secret_bytes::<96>(171);
    declassify(&seed[64..]);
    let mut sk = XmssMtPrivateKey::from_seed(XmssMtParamSet::Sha2_20_2_256, &seed);
    let pk = sk.public_key();
    declassify(pk.to_bytes());
    let sig = sk.sign(b"ct_valgrind message").expect("fresh key");
    declassify(&sig);
    assert!(pk.verify(b"ct_valgrind message", &sig));
    format!("pk={} sig={}", hex8(pk.to_bytes()), hex8(&sig))
}

fn hss_l2_sign() -> String {
    let levels = [
        (
            LmsType::Sha256M32H5,
            LmotsType::Sha256N32W4,
            fixed_bytes::<16>(172),
            secret_bytes::<32>(173),
        ),
        (
            LmsType::Sha256M32H5,
            LmotsType::Sha256N32W4,
            fixed_bytes::<16>(174),
            secret_bytes::<32>(175),
        ),
    ];
    let mut sk = HssPrivateKey::from_levels(&levels).expect("valid levels");
    let pk = sk.public_key();
    declassify(pk.to_bytes());
    // The LM-OTS randomizers are published in the signature (see lms_h5).
    let sig = sk
        .sign(&mut public_rng(176), b"ct_valgrind message")
        .expect("fresh key");
    declassify(&sig);
    assert!(pk.verify(b"ct_valgrind message", &sig));
    format!("pk={} sig={}", hex8(pk.to_bytes()), hex8(&sig))
}

/// SDitH v3 key generation and signing: the RSD sampler, syndrome and
/// witness encoding on secret seeds, then the GGM tree, the VOLE expansion
/// (AES-128 for category I, Rijndael-256 for category III), the transposed
/// VOLE and the masked MUX-tree prover on the secret witness. The salt and
/// root seed come from the tainted RNG; the published `seed_pk ‖ y` prefix
/// of the key is declassified as the public key it is. The library itself
/// declassifies `h_aux` and `h_piop` (hashes the verifier
/// recomputes from the signature) and the sampler's reject bit.
fn sdith_sign() -> String {
    let mut out = String::new();
    for (set, tag) in [
        (SdithParamSet::L1Fast, 180),
        (SdithParamSet::L3FastCipherPow, 182),
    ] {
        let (sk, pk) = SdithPrivateKey::generate(set, &mut TaintRng::new(tag));
        declassify(pk.to_bytes());
        declassify(&sk.to_bytes()[..set.public_key_size()]);
        let sig = sk.sign(&mut TaintRng::new(tag + 1), b"ct_valgrind message");
        declassify(&sig);
        assert!(pk.verify(&sig, b"ct_valgrind message"));
        out += &format!("{}={} ", set.name(), hex8(&sig[sig.len() - 40..]));
    }
    out
}

// ---------------------------------------------------------------------------
// Protocol record layers and key schedules (through `ct::hooks`)
// ---------------------------------------------------------------------------

const SUITES: [Suite; 3] = [
    Suite::Aes128GcmSha256,
    Suite::Aes256GcmSha384,
    Suite::ChaCha20Poly1305Sha256,
];

/// The suite's hash length: the length of its traffic secrets.
fn hash_len(suite: Suite) -> usize {
    if suite == Suite::Aes256GcmSha384 {
        48
    } else {
        32
    }
}

/// The suite's AEAD key length.
fn key_len(suite: Suite) -> usize {
    if suite == Suite::Aes128GcmSha256 {
        16
    } else {
        32
    }
}

/// A copy of `v`, marked public, for comparing a secret against a result.
fn public_copy<const N: usize>(v: &[u8; N]) -> [u8; N] {
    let out = *v;
    declassify(&out);
    out
}

fn tls13_key_schedule() -> String {
    let mut out = Vec::new();
    for (i, suite) in SUITES.into_iter().enumerate() {
        let n = hash_len(suite);
        let tag = 200 + 10 * i as u64;
        let ecdhe = secret_bytes::<32>(tag);
        let psk = secret_bytes::<48>(tag + 1);
        // Transcript hashes are public.
        let th = fixed_bytes::<144>(tag + 2);
        let ks = hooks::tls::tls13_key_schedule(
            suite,
            (i != 0).then_some(&psk[..n]),
            false,
            Some(&ecdhe),
            &th[..n],
            &th[48..48 + n],
            &th[96..96 + n],
        );
        out.push(hex8(public(&ks[..])));
        let next = hooks::tls::tls13_next_traffic_secret(suite, &ks[..n]);
        out.push(hex8(public(&next[..])));
        // RFC 8446 §4.2.9 `psk_ke` (no (EC)DHE input, §7.1 zero string)
        // with an external PSK (§4.2.11, `"ext binder"`): the PSK is then
        // the only secret in the schedule.
        let ks = hooks::tls::tls13_key_schedule(
            suite,
            Some(&psk[..n]),
            true,
            None,
            &th[..n],
            &th[48..48 + n],
            &th[96..96 + n],
        );
        out.push(hex8(public(&ks[..])));
    }
    out.join(" ")
}

fn tls13_finished() -> String {
    let mut out = Vec::new();
    for (i, suite) in SUITES.into_iter().enumerate() {
        let n = hash_len(suite);
        let key = secret_bytes::<48>(230 + i as u64);
        let th = fixed_bytes::<48>(235 + i as u64);
        let (vd, _) = hooks::tls::tls13_finished(suite, &key[..n], &th[..n], &[]);
        declassify(&vd);
        let (_, ok) = hooks::tls::tls13_finished(suite, &key[..n], &th[..n], &vd);
        let mut bad = vd.clone();
        bad[n - 1] ^= 1;
        let (_, rejected) = hooks::tls::tls13_finished(suite, &key[..n], &th[..n], &bad);
        // The verdicts are the public outcome the engines branch on.
        assert!(bool::from(ct::declassify_value(ok)));
        assert!(!bool::from(ct::declassify_value(rejected)));
        out.push(hex8(&vd));
    }
    out.join(" ")
}

fn tls13_record_case(suite: Suite, tag: u64) -> String {
    let secret = secret_bytes::<48>(tag);
    let secret = &secret[..hash_len(suite)];
    let content = secret_bytes::<300>(tag + 1);
    let expected = public_copy(&content);

    let rec = hooks::tls::tls13_seal(suite, secret, 23, &content, 0).expect("seal");
    declassify(&rec);
    let (ty, got) = hooks::tls::tls13_open(suite, secret, &rec).expect("authentic record");
    declassify(&got);
    assert_eq!((ty, &got[..]), (23, &expected[..]));

    // RFC 8446 §5.4 padding: the receiver must find the type byte under it
    // without its position showing in the timing.
    let padded = hooks::tls::tls13_seal(suite, secret, 22, &content[..100], 157).expect("seal");
    declassify(&padded);
    let (ty2, got2) = hooks::tls::tls13_open(suite, secret, &padded).expect("authentic record");
    declassify(&got2);
    assert_eq!((ty2, &got2[..]), (22, &expected[..100]));

    let mut bad = rec.clone();
    bad[40] ^= 0x04;
    assert!(hooks::tls::tls13_open(suite, secret, &bad).is_err());
    format!("rec={} padded={}", hex8(&rec[5..]), hex8(&padded[5..]))
}

fn tls13_record_aes128() -> String {
    tls13_record_case(Suite::Aes128GcmSha256, 240)
}

fn tls13_record_aes256() -> String {
    tls13_record_case(Suite::Aes256GcmSha384, 243)
}

fn tls13_record_chacha() -> String {
    tls13_record_case(Suite::ChaCha20Poly1305Sha256, 246)
}

fn tls12_prf_finished() -> String {
    let mut out = Vec::new();
    for (i, suite) in [Suite::Aes128GcmSha256, Suite::Aes256GcmSha384]
        .into_iter()
        .enumerate()
    {
        let tag = 250 + 10 * i as u64;
        let premaster = secret_bytes::<48>(tag);
        let cr = fixed_bytes::<32>(tag + 1);
        let sr = fixed_bytes::<32>(tag + 2);
        let session_hash = fixed_bytes::<48>(tag + 3);
        let n = hash_len(suite);
        let classic = hooks::tls::tls12_key_block(suite, &premaster, &cr, &sr, None);
        let ems =
            hooks::tls::tls12_key_block(suite, &premaster, &cr, &sr, Some(&session_hash[..n]));
        let mut master = [0u8; 48];
        master.copy_from_slice(&ems[..48]);
        let (vd, _) =
            hooks::tls::tls12_finished(suite, &master, b"client finished", &session_hash[..n], &[]);
        declassify(&vd);
        let (_, ok) =
            hooks::tls::tls12_finished(suite, &master, b"client finished", &session_hash[..n], &vd);
        let mut bad = vd;
        bad[0] ^= 0x20;
        let (_, rejected) = hooks::tls::tls12_finished(
            suite,
            &master,
            b"client finished",
            &session_hash[..n],
            &bad,
        );
        assert!(bool::from(ct::declassify_value(ok)));
        assert!(!bool::from(ct::declassify_value(rejected)));
        out.push(format!(
            "kb={} ems-kb={} fin={}",
            hex8(public(&classic[48..])),
            hex8(public(&ems[48..])),
            hex8(&vd)
        ));
    }
    out.join(" ")
}

fn tls12_records() -> String {
    let mut out = Vec::new();
    for (i, suite) in SUITES.into_iter().enumerate() {
        let tag = 270 + 10 * i as u64;
        let key = secret_bytes::<32>(tag);
        let key = &key[..key_len(suite)];
        // The write IV comes from the key block: secret. A 4-byte GCM salt
        // or the 12-byte ChaCha20-Poly1305 IV (RFC 7905 §2).
        let iv = secret_bytes::<12>(tag + 1);
        let iv = &iv[..hooks::tls::tls12_fixed_iv_len(suite)];
        let payload = secret_bytes::<200>(tag + 2);
        let expected = public_copy(&payload);
        let frag = hooks::tls::tls12_seal(suite, key, iv, 23, &payload).expect("seal");
        declassify(&frag);
        // GCM fragments carry the 8-byte explicit nonce; ChaCha20's do not.
        let explicit = hooks::tls::tls12_record_iv_len(suite);
        assert_eq!(frag.len(), explicit + payload.len() + 16);
        let len = (frag.len() as u16).to_be_bytes();
        let header = [23, 3, 3, len[0], len[1]];
        let got = hooks::tls::tls12_open(suite, key, iv, &header, &frag).expect("authentic");
        declassify(&got);
        assert_eq!(got, expected);
        let mut bad = frag.clone();
        bad[30] ^= 1;
        assert!(hooks::tls::tls12_open(suite, key, iv, &header, &bad).is_err());
        out.push(hex8(&frag[explicit..]));
    }
    out.join(" ")
}

fn dtls12_records() -> String {
    let mut out = Vec::new();
    for (i, suite) in SUITES.into_iter().enumerate() {
        let tag = 300 + 10 * i as u64;
        let key = secret_bytes::<32>(tag);
        let key = &key[..key_len(suite)];
        let iv = secret_bytes::<12>(tag + 1);
        let iv = &iv[..hooks::tls::tls12_fixed_iv_len(suite)];
        let payload = secret_bytes::<150>(tag + 2);
        let expected = public_copy(&payload);
        let epoch_seq = (1u64 << 48) | 0x2a;
        let frag = hooks::dtls::dtls12_seal(suite, key, iv, epoch_seq, 23, &payload).expect("seal");
        declassify(&frag);
        let explicit = hooks::tls::tls12_record_iv_len(suite);
        assert_eq!(frag.len(), explicit + payload.len() + 16);
        let got =
            hooks::dtls::dtls12_open(suite, key, iv, epoch_seq, 23, &frag).expect("authentic");
        declassify(&got);
        assert_eq!(got, expected);
        let mut bad = frag.clone();
        bad[frag.len() - 1] ^= 1;
        assert!(hooks::dtls::dtls12_open(suite, key, iv, epoch_seq, 23, &bad).is_err());
        out.push(hex8(&frag[explicit..]));
    }
    out.join(" ")
}

fn dtls13_records() -> String {
    let mut out = Vec::new();
    for (i, suite) in SUITES.into_iter().enumerate() {
        let tag = 330 + 10 * i as u64;
        let secret = secret_bytes::<48>(tag);
        let secret = &secret[..hash_len(suite)];
        let payload = secret_bytes::<150>(tag + 1);
        let expected = public_copy(&payload);
        let (epoch, seq) = (3u16, 0x1234u64);
        let wire =
            hooks::dtls::dtls13_seal(suite, secret, epoch, seq, &[], 23, &payload).expect("seal");
        declassify(&wire);
        let (got_seq, ty, got) =
            hooks::dtls::dtls13_open(suite, secret, epoch, seq - 1, 0, &wire).expect("authentic");
        declassify(&got);
        assert_eq!((got_seq, ty, &got[..]), (seq, 23, &expected[..]));
        let mut bad = wire.clone();
        bad[20] ^= 1;
        assert!(hooks::dtls::dtls13_open(suite, secret, epoch, seq - 1, 0, &bad).is_err());
        out.push(hex8(&wire));
    }
    out.join(" ")
}

/// DTLS 1.2 records carrying a connection ID (RFC 9146 §4, §5.3): the
/// `DTLSInnerPlaintext` wrapping, the CID additional data, and the
/// constant-time strip of the inner content type and padding on the way
/// back. The CID is public (it travels in the clear in every record
/// header), the key, IV and content are secret.
fn dtls12_cid_records() -> String {
    let mut out = Vec::new();
    let cid = [0xc1, 0xd2, 0xe3, 0xf4, 0x05];
    for (i, suite) in SUITES.into_iter().enumerate() {
        let tag = 360 + 10 * i as u64;
        let key = secret_bytes::<32>(tag);
        let key = &key[..key_len(suite)];
        let iv = secret_bytes::<12>(tag + 1);
        let iv = &iv[..hooks::tls::tls12_fixed_iv_len(suite)];
        let payload = secret_bytes::<150>(tag + 2);
        let expected = public_copy(&payload);
        let epoch_seq = (1u64 << 48) | 0x2a;
        let frag = hooks::dtls::dtls12_cid_seal(suite, key, iv, epoch_seq, &cid, 23, &payload)
            .expect("seal");
        declassify(&frag);
        let explicit = hooks::tls::tls12_record_iv_len(suite);
        assert_eq!(frag.len(), explicit + payload.len() + 1 + 16);
        let (ty, got) = hooks::dtls::dtls12_cid_open(suite, key, iv, epoch_seq, &cid, &frag)
            .expect("authentic");
        declassify(&got);
        assert_eq!((ty, &got[..]), (23, &expected[..]));
        let mut bad = frag.clone();
        bad[frag.len() - 1] ^= 1;
        assert!(hooks::dtls::dtls12_cid_open(suite, key, iv, epoch_seq, &cid, &bad).is_err());
        // Another CID: the additional data no longer matches.
        let other = [0xc1, 0xd2, 0xe3, 0xf4, 0x06];
        assert!(hooks::dtls::dtls12_cid_open(suite, key, iv, epoch_seq, &other, &frag).is_err());
        out.push(hex8(&frag[explicit..]));
    }
    out.join(" ")
}

/// DTLS 1.3 records with a connection ID in the unified header (RFC 9147
/// §4, §9): the header parsed with the receiver's CID length, the CID in
/// the AEAD additional data, sequence-number encryption unaffected.
fn dtls13_cid_records() -> String {
    let mut out = Vec::new();
    let cid = [0xa1, 0xb2, 0xc3];
    for (i, suite) in SUITES.into_iter().enumerate() {
        let tag = 390 + 10 * i as u64;
        let secret = secret_bytes::<48>(tag);
        let secret = &secret[..hash_len(suite)];
        let payload = secret_bytes::<150>(tag + 1);
        let expected = public_copy(&payload);
        let (epoch, seq) = (3u16, 0x1234u64);
        let wire =
            hooks::dtls::dtls13_seal(suite, secret, epoch, seq, &cid, 23, &payload).expect("seal");
        declassify(&wire);
        // C bit set, the CID right after the first byte.
        assert_eq!(wire[0] & 0b0001_0000, 0b0001_0000);
        assert_eq!(&wire[1..4], &cid);
        let (got_seq, ty, got) =
            hooks::dtls::dtls13_open(suite, secret, epoch, seq - 1, 3, &wire).expect("authentic");
        declassify(&got);
        assert_eq!((got_seq, ty, &got[..]), (seq, 23, &expected[..]));
        let mut bad = wire.clone();
        bad[20] ^= 1;
        assert!(hooks::dtls::dtls13_open(suite, secret, epoch, seq - 1, 3, &bad).is_err());
        // A receiver with no CID negotiated refuses the C bit outright.
        assert!(hooks::dtls::dtls13_open(suite, secret, epoch, seq - 1, 0, &wire).is_err());
        out.push(hex8(&wire));
    }
    out.join(" ")
}

fn quic_packets() -> String {
    use purecrypto::quic::QuicVersion;
    let mut out = Vec::new();
    // Cover both QUIC versions: v2 (RFC 9369) uses the same primitives with
    // different HKDF labels, so the constant-time property must hold there too.
    for (i, suite) in SUITES.into_iter().enumerate() {
        for version in [QuicVersion::V1, QuicVersion::V2] {
            let tag = 360 + 10 * i as u64;
            let secret = secret_bytes::<48>(tag);
            let secret = &secret[..hash_len(suite)];
            let payload = secret_bytes::<120>(tag + 1);
            let expected = public_copy(&payload);
            let dcid = fixed_bytes::<8>(tag + 2);
            let pn = 0x1a_2b3c;
            let pkt = hooks::quic::protect(version, suite, secret, &dcid, pn, 3, true, &payload)
                .expect("seal");
            declassify(&pkt);
            let (got_pn, first, got) =
                hooks::quic::unprotect(version, suite, secret, dcid.len(), pn - 5, &pkt)
                    .expect("authentic");
            declassify(&got);
            assert_eq!((got_pn, first & 0x04, &got[..]), (pn, 0x04, &expected[..]));
            let mut bad = pkt.clone();
            bad[40] ^= 1;
            assert!(
                hooks::quic::unprotect(version, suite, secret, dcid.len(), pn - 5, &bad).is_err()
            );
            let next = hooks::quic::key_update(version, suite, secret);
            out.push(format!(
                "{version} pkt={} ku={}",
                hex8(&pkt),
                hex8(public(&next[..]))
            ));
        }
    }
    out.join(" ")
}

/// ML-KEM-1024 decapsulation key with its secret parts classified, as
/// [`mlkem768_dk`] does for ML-KEM-768 (`dk_PKE` is 1536 bytes here).
fn mlkem1024_dk() -> MlKem1024DecapsKey {
    let (dk, _) = MlKem1024DecapsKey::from_seeds(&fixed_bytes::<32>(380), &fixed_bytes::<32>(381));
    let raw = dk.to_bytes();
    classify(&raw[..1536]);
    let n = raw.len();
    classify(&raw[n - 32..]);
    MlKem1024DecapsKey::from_bytes(raw)
}

/// The RFC 10024 hybrids and secp521r1 as the TLS 1.3 / DTLS 1.3 / QUIC
/// engines run them (`tls::crypto::kex`): the client's scalar and
/// decapsulation key are secret, so is the server's randomness (its
/// ephemeral scalar and the ML-KEM encapsulation coins); the shares are
/// public, the shared secrets are compared after declassification.
fn tls13_kex_hybrids() -> String {
    let mut out = Vec::new();

    // SecP256r1MLKEM768.
    let mut d = secret_bytes::<32>(382);
    d[0] &= 0x7f;
    let ec = BoxedEcdhPrivateKey::from_bytes(CurveId::P256, &d).expect("scalar in range");
    let (dk, _) = mlkem768_dk();
    let cshare = hooks::kex::p256_mlkem768_client_share(&ec, &dk);
    declassify(&cshare);
    let (sshare, ss_server) =
        hooks::kex::p256_mlkem768_server(&mut TaintRng::new(383), &cshare).expect("valid share");
    declassify(&sshare);
    let ss_client = hooks::kex::p256_mlkem768_client(&ec, &dk, &sshare).expect("valid share");
    declassify(&ss_client);
    declassify(&ss_server);
    assert_eq!(ss_client, ss_server);
    out.push(format!("p256mlkem768={}", hex8(&ss_client)));

    // SecP384r1MLKEM1024.
    let mut d = secret_bytes::<48>(384);
    d[0] &= 0x7f;
    let ec = BoxedEcdhPrivateKey::from_bytes(CurveId::P384, &d).expect("scalar in range");
    let dk = mlkem1024_dk();
    let cshare = hooks::kex::p384_mlkem1024_client_share(&ec, &dk);
    declassify(&cshare);
    let (sshare, ss_server) =
        hooks::kex::p384_mlkem1024_server(&mut TaintRng::new(385), &cshare).expect("valid share");
    declassify(&sshare);
    let ss_client = hooks::kex::p384_mlkem1024_client(&ec, &dk, &sshare).expect("valid share");
    declassify(&ss_client);
    declassify(&ss_server);
    assert_eq!(ss_client, ss_server);
    out.push(format!("p384mlkem1024={}", hex8(&ss_client)));

    // secp521r1.
    let mut d = secret_bytes::<66>(386);
    d[0] &= 0x01;
    let ec = BoxedEcdhPrivateKey::from_bytes(CurveId::P521, &d).expect("scalar in range");
    let cshare = ec.public_key().to_sec1();
    declassify(&cshare);
    let (sshare, ss_server) =
        hooks::kex::secp521r1_server(&mut TaintRng::new(387), &cshare).expect("valid share");
    declassify(&sshare);
    let ss_client = hooks::kex::secp521r1_client(&ec, &sshare).expect("valid share");
    declassify(&ss_client);
    declassify(&ss_server);
    assert_eq!(ss_client, ss_server);
    out.push(format!("secp521r1={}", hex8(&ss_client)));

    out.join(" ")
}

// ---------------------------------------------------------------------------
// secp256k1 extensions, ristretto255, more curves, DSA, RSA variants
// ---------------------------------------------------------------------------

/// A secp256k1 secret key (below the group order: top byte cleared).
fn secp256k1_secret(tag: u64) -> [u8; 32] {
    let mut sk = secret_bytes::<32>(tag);
    sk[0] &= 0x7f;
    sk[31] |= 1;
    sk
}

/// The compressed public key of a public secp256k1 scalar.
fn secp256k1_pub(sk: &[u8; 32]) -> [u8; 33] {
    let pk = s2c::public_key(sk).expect("valid scalar");
    *public(&pk)
}

fn bip340_sign() -> String {
    let sk = secp256k1_secret(400);
    let aux = secret_bytes::<32>(401);
    let pk = schnorr::public_key(&sk).expect("valid scalar");
    declassify(&pk);
    let sig = schnorr::sign(&sk, b"ct_valgrind message", &aux).expect("sign");
    declassify(&sig);
    schnorr::verify(&pk, b"ct_valgrind message", &sig).expect("verifies");
    format!("pk={} sig={}", hex8(&pk), hex8(&sig))
}

fn zkp_sign_to_contract() -> String {
    let sk = secp256k1_secret(402);
    let msg = fixed_bytes::<32>(403);
    let data = fixed_bytes::<32>(404);
    let (sig, opening) = s2c::sign_with_commitment(&sk, &msg, &data).expect("sign");
    declassify(&sig);
    let opening = opening.to_bytes();
    declassify(&opening);
    let opening = s2c::Opening::from_bytes(&opening).expect("valid opening");
    s2c::verify_commitment(&sig, &data, &opening).expect("commitment opens");
    format!("sig={}", hex8(&sig))
}

fn zkp_adaptor() -> String {
    let sk = secp256k1_secret(405);
    let y = secp256k1_secret(406);
    let pk = s2c::public_key(&sk).expect("valid scalar");
    declassify(&pk);
    let enckey = s2c::public_key(&y).expect("valid scalar");
    declassify(&enckey);
    let msg = fixed_bytes::<32>(407);
    let asig = adaptor::encrypt(&sk, &enckey, &msg).expect("encrypt");
    declassify(&asig);
    adaptor::verify(&asig, &pk, &enckey, &msg).expect("adaptor verifies");
    let sig = adaptor::decrypt(&asig, &y).expect("decrypt");
    declassify(&sig);
    let recovered = adaptor::recover(&enckey, &asig, &sig).expect("recover");
    declassify(&recovered);
    assert_eq!(recovered, public_copy(&y));
    format!("asig={} sig={}", hex8(&asig), hex8(&sig))
}

fn zkp_pedersen_rangeproof() -> String {
    let blind = secp256k1_secret(408);
    let nonce = secret_bytes::<32>(409);
    let value = u64::from_le_bytes(secret_bytes::<8>(410)) & 0xff;
    let commit = Commitment::new(value, &blind).expect("commit");
    let c = commit.serialize();
    declassify(&c);
    let commit = Commitment::parse(&c).expect("valid commitment");
    // An 8-bit range proof hides `value` in [0, 256).
    let proof = rangeproof::sign(
        &commit,
        &blind,
        &nonce,
        value,
        0,
        0,
        8,
        &[],
        &[],
        &Generator::h(),
    )
    .expect("prove");
    declassify(&proof);
    let (min, max) = rangeproof::verify(&commit, &proof, &[], &Generator::h()).expect("verifies");
    format!(
        "commit={} proof={} range=[{min},{max}]",
        hex8(&c),
        hex8(&proof)
    )
}

fn zkp_surjection() -> String {
    let tags: Vec<[u8; 32]> = (0..3).map(|i| fixed_bytes::<32>(411 + i)).collect();
    let blinds: Vec<[u8; 32]> = (0..3).map(|i| secp256k1_secret(420 + i)).collect();
    let out_blind = secp256k1_secret(425);
    // The generators are published; the blinds that made them are secret.
    let gens: Vec<Generator> = (0..3)
        .map(|i| {
            let g = Generator::from_asset_tag_blinded(&tags[i], &blinds[i]).expect("gen");
            Generator::parse(public(&g.serialize())).expect("valid generator")
        })
        .collect();
    let out = Generator::from_asset_tag_blinded(&tags[1], &out_blind).expect("gen");
    let out = Generator::parse(public(&out.serialize())).expect("valid generator");
    let seed = fixed_bytes::<32>(426);
    let (mut proof, idx) =
        SurjectionProof::initialize(&tags, 2, &tags[1], 100, &seed).expect("initialize");
    // Which input the output spends is what the proof hides: the ring
    // position must not drive a branch or an address.
    let secret_idx = idx;
    ct::classify_val(&secret_idx);
    proof
        .generate(&gens, &out, secret_idx, &blinds[idx], &out_blind)
        .expect("generate");
    let bytes = proof.serialize();
    declassify(&bytes);
    let proof = SurjectionProof::parse(&bytes).expect("parse");
    proof.verify(&gens, &out).expect("verifies");
    format!("proof={}", hex8(&bytes))
}

fn zkp_whitelist() -> String {
    let n = 3;
    let index = 1;
    let online: Vec<[u8; 32]> = (0..n).map(|i| fixed_bytes::<32>(430 + i)).collect();
    let offline: Vec<[u8; 32]> = (0..n).map(|i| fixed_bytes::<32>(440 + i)).collect();
    let sub = fixed_bytes::<32>(450);
    let scalar = |b: &[u8; 32]| Secp256k1Scalar::from_bytes_be_reduce(b);
    let on_pk: Vec<[u8; 33]> = online
        .iter()
        .map(|k| secp256k1_pub(&scalar(k).to_bytes_be()))
        .collect();
    let off_pk: Vec<[u8; 33]> = offline
        .iter()
        .map(|k| secp256k1_pub(&scalar(k).to_bytes_be()))
        .collect();
    let sub_pk = secp256k1_pub(&scalar(&sub).to_bytes_be());
    let online_sk = scalar(&online[index]).to_bytes_be();
    let summed_sk = scalar(&offline[index]).add(&scalar(&sub)).to_bytes_be();
    classify(&online_sk);
    classify(&summed_sk);
    // The signer's ring position is what the proof hides.
    let secret_index = index;
    ct::classify_val(&secret_index);
    let proof = whitelist::sign(
        &online_sk,
        &summed_sk,
        &on_pk,
        &off_pk,
        &sub_pk,
        secret_index,
        &mut TaintRng::new(451),
    )
    .expect("sign");
    let bytes = proof.to_bytes();
    declassify(&bytes);
    let proof = whitelist::Whitelist::from_bytes(&bytes).expect("parse");
    whitelist::verify(&proof, &on_pk, &off_pk, &sub_pk).expect("verifies");
    format!("proof={}", hex8(&bytes))
}

fn ristretto255_mul() -> String {
    let wide = secret_bytes::<64>(460);
    let s = RistrettoScalar::from_bytes_mod_order(&wide);
    let p = RistrettoPoint::mul_base(&s).compress().to_bytes();
    declassify(&p);
    let q = RistrettoPoint::from_uniform_bytes(&fixed_bytes::<64>(461));
    let shared = q.mul(&s).compress().to_bytes();
    format!("pk={} ss={}", hex8(&p), hex8(public(&shared)))
}

fn boxed_curve_case(curve: CurveId, tag: u64) -> String {
    let n = curve.order_len();
    let mut d = vec![0u8; n];
    d.copy_from_slice(&secret_bytes::<66>(tag)[..n]);
    // Keep the scalar below the group order.
    d[0] &= if curve == CurveId::P521 { 0x01 } else { 0x7f };
    let sk = BoxedEcdsaPrivateKey::from_bytes(curve, &d).expect("scalar in range");
    let sig = sk.sign::<Sha512>(b"ct_valgrind message").expect("sign");
    let sig = sig.to_bytes(curve);
    let dh = BoxedEcdhPrivateKey::from_bytes(curve, &d).expect("scalar in range");
    let mut peer = fixed_bytes::<66>(tag + 1)[..n].to_vec();
    peer[0] &= 0x01;
    let peer = BoxedEcdhPrivateKey::from_bytes(curve, &peer)
        .expect("scalar in range")
        .public_key();
    let shared = dh.diffie_hellman(&peer).expect("valid peer");
    format!(
        "sig={} ss={}",
        hex8(public(&sig[..])),
        hex8(public(&shared[..]))
    )
}

fn p521_ecdsa_ecdh() -> String {
    boxed_curve_case(CurveId::P521, 470)
}

fn brainpoolp256r1_ecdsa_ecdh() -> String {
    boxed_curve_case(CurveId::BrainpoolP256r1, 472)
}

fn secp256k1_ecdh() -> String {
    let d = secp256k1_secret(474);
    let sk = BoxedEcdhPrivateKey::from_bytes(CurveId::Secp256k1, &d).expect("scalar in range");
    let mut peer = fixed_bytes::<32>(475);
    peer[0] &= 0x7f;
    let peer = BoxedEcdhPrivateKey::from_bytes(CurveId::Secp256k1, &peer)
        .expect("scalar in range")
        .public_key();
    let shared = sk.diffie_hellman(&peer).expect("valid peer");
    format!("ss={}", hex8(public(&shared[..])))
}

fn dsa2048_sign() -> String {
    let mut x = secret_bytes::<32>(480);
    x[0] &= 0x3f;
    x[31] |= 1;
    let sk = DsaPrivateKey::from_be_bytes(dsa::test_params_2048_256(), &x).expect("x in range");
    let sig = sk.sign::<Sha256>(b"ct_valgrind message").expect("sign");
    let der = sig.to_der();
    declassify(&der);
    format!("sig={}", hex8(&der))
}

fn sm2_encrypt_decrypt() -> String {
    let sk = Sm2PrivateKey::from_bytes(&secret_bytes::<32>(481)).expect("scalar in range");
    let pk = sk.public_key();
    let msg = secret_bytes::<48>(482);
    let expected = public_copy(&msg);
    // The ephemeral key is secret randomness.
    let ct = pk.encrypt(&msg, &mut TaintRng::new(483)).expect("encrypt");
    declassify(&ct);
    let pt = sk.decrypt(&ct).expect("decrypt");
    declassify(&pt);
    assert_eq!(pt, expected);
    let mut bad = ct.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(sk.decrypt(&bad).is_err());
    format!("ct={}", hex8(&ct))
}

const RSA3_TXT: &str =
    include_str!("../testdata/wycheproof/rsa_three_primes_oaep_2048_sha1_mgf1sha1.txt");

/// The hex string following `key` in the Wycheproof three-prime key JSON.
fn json_hex(key: &str) -> BoxedUint {
    let start = RSA3_TXT.find(key).expect("key present") + key.len();
    let end = start + RSA3_TXT[start..].find('"').expect("closing quote");
    let hex = &RSA3_TXT[start..end];
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    BoxedUint::from_be_bytes(&bytes)
}

fn rsa2048_three_prime() -> String {
    let key = BoxedRsaPrivateKey::from_components_with_other_primes(
        json_hex("\"modulus\":\""),
        json_hex("\"publicExponent\":\""),
        secret_uint(&json_hex("\"privateExponent\":\"")),
        secret_uint(&json_hex("\"prime1\":\"")),
        secret_uint(&json_hex("\"prime2\":\"")),
        vec![secret_uint(&json_hex("\"otherPrimeInfos\":[[\""))],
    );
    assert_eq!(key.num_primes(), 3);
    let sig = key
        .sign_pss::<Sha256, _>(b"ct_valgrind message", &mut public_rng(484))
        .expect("sign");
    declassify(&sig);
    key.public_key()
        .verify_pss::<Sha256>(b"ct_valgrind message", &sig)
        .expect("signature verifies");
    let msg = fixed_bytes::<32>(485);
    let ct = key
        .public_key()
        .encrypt_oaep::<Sha256, _>(&msg, b"", &mut public_rng(486))
        .expect("encrypt");
    let pt = key.decrypt_oaep::<Sha256>(&ct, b"").expect("decrypt");
    declassify(&pt);
    assert_eq!(pt, msg);
    format!("sig={} pt={}", hex8(&sig), hex8(&pt))
}

fn rsa2048_pss_shake() -> String {
    let key = rsa_key();
    let sig = key
        .sign_pss_shake::<Shake128, _>(b"ct_valgrind message", &mut public_rng(487))
        .expect("sign");
    declassify(&sig);
    key.public_key()
        .verify_pss_shake::<Shake128>(b"ct_valgrind message", &sig)
        .expect("signature verifies");
    hex8(&sig)
}

// ---------------------------------------------------------------------------
// More symmetric modes, MACs, KDFs and envelopes
// ---------------------------------------------------------------------------

fn aes_stream_modes() -> String {
    let key = secret_bytes::<16>(500);
    let iv = fixed_bytes::<16>(501);
    let pt = secret_bytes::<96>(502);
    let expected = public_copy(&pt);
    let mut out = Vec::new();

    let mut buf = pt;
    Cbc::new(Aes128::new(&key), &iv)
        .encrypt(&mut buf)
        .expect("block multiple");
    declassify(&buf);
    out.push(hex8(&buf));
    Cbc::new(Aes128::new(&key), &iv)
        .decrypt(&mut buf)
        .expect("block multiple");
    assert!(bool::from(ct::declassify_value(buf.ct_eq(&pt))));

    let mut buf = pt;
    Ctr::new(Aes128::new(&key), &iv).apply_keystream(&mut buf);
    declassify(&buf);
    out.push(hex8(&buf));
    Ctr::new(Aes128::new(&key), &iv).apply_keystream(&mut buf);
    declassify(&buf);
    assert_eq!(buf, expected);

    let mut buf = pt;
    Cfb::new(Aes128::new(&key), &iv).encrypt(&mut buf);
    declassify(&buf);
    out.push(hex8(&buf));
    Cfb::new(Aes128::new(&key), &iv).decrypt(&mut buf);
    declassify(&buf);
    assert_eq!(buf, expected);

    let mut buf = pt;
    Ofb::new(Aes128::new(&key), &iv).apply_keystream(&mut buf);
    declassify(&buf);
    out.push(hex8(&buf));
    Ofb::new(Aes128::new(&key), &iv).apply_keystream(&mut buf);
    declassify(&buf);
    assert_eq!(buf, expected);
    out.join(" ")
}

fn aes128_xts() -> String {
    let xts = Aes128Xts::new_from_key_bytes(&secret_bytes::<32>(503)).expect("distinct halves");
    let pt = secret_bytes::<100>(504);
    let expected = public_copy(&pt);
    let mut buf = pt;
    // A partial final block, so ciphertext stealing runs.
    xts.encrypt_sector(7, &mut buf).expect("valid length");
    declassify(&buf);
    let out = hex8(&buf);
    xts.decrypt_sector(7, &mut buf).expect("valid length");
    declassify(&buf);
    assert_eq!(buf, expected);
    out
}

fn aes_key_wrap() -> String {
    let kek = secret_bytes::<16>(505);
    let cek = secret_bytes::<32>(506);
    let expected = public_copy(&cek);
    let kw = Aes128Kw::new(Aes128::new(&kek));
    let mut wrapped = [0u8; 40];
    kw.wrap(&cek, &mut wrapped).expect("wrap");
    declassify(&wrapped);
    let mut unwrapped = [0u8; 32];
    kw.unwrap(&wrapped, &mut unwrapped).expect("authentic");
    declassify(&unwrapped);
    assert_eq!(unwrapped, expected);
    let mut bad = wrapped;
    bad[20] ^= 1;
    assert!(kw.unwrap(&bad, &mut unwrapped).is_err());

    let kwp = Aes128Kwp::new(Aes128::new(&kek));
    let mut wrapped_p = [0u8; 40];
    kwp.wrap(&cek[..27], &mut wrapped_p[..kwp_ciphertext_len(27)])
        .expect("wrap");
    let wrapped_p = &wrapped_p[..kwp_ciphertext_len(27)];
    declassify(wrapped_p);
    let mut out = [0u8; 40];
    let n = kwp.unwrap(wrapped_p, &mut out).expect("authentic");
    declassify(&out);
    assert_eq!(&out[..n], &expected[..27]);
    let mut bad = wrapped_p.to_vec();
    bad[3] ^= 1;
    assert!(kwp.unwrap(&bad, &mut out).is_err());
    format!("kw={} kwp={}", hex8(&wrapped), hex8(wrapped_p))
}

fn aes_siv() -> String {
    let siv = AesSiv::new(&secret_bytes::<32>(507));
    let pt = secret_bytes::<70>(508);
    let expected = public_copy(&pt);
    let ct = siv.seal(&[b"ad1", b"ad2"], &pt);
    declassify(&ct);
    let got = siv.open(&[b"ad1", b"ad2"], &ct).expect("authentic");
    declassify(&got);
    assert_eq!(got, expected);
    let mut bad = ct.clone();
    bad[2] ^= 1;
    assert!(siv.open(&[b"ad1", b"ad2"], &bad).is_err());
    hex8(&ct)
}

fn gmac_umac_vmac() -> String {
    let key = secret_bytes::<16>(509);
    let msg = secret_bytes::<300>(510);
    let mut g = Gmac::new(Aes128::new(&key), &fixed_bytes::<12>(511));
    g.update(&msg);
    let gtag = g.finalize();
    let nonce = fixed_bytes::<8>(512);
    let utag = Umac64::compute(&key, &msg, &nonce);
    let mut u = Umac128::new(&key);
    u.update(&msg);
    let utag2 = public_copy(&u.finalize(&nonce));
    let mut u = Umac128::new(&key);
    u.update(&msg);
    assert!(u.verify(&nonce, &utag2));
    let vtag = Vmac64::compute(&key, &msg, &nonce).expect("valid nonce");
    let vtag2 = public_copy(
        &Vmac128::new(&key)
            .chain(&msg)
            .finalize(&nonce)
            .expect("valid nonce"),
    );
    assert!(Vmac128::new(&key).chain(&msg).verify(&nonce, &vtag2));
    format!(
        "gmac={} umac={} vmac={}",
        hex8(public(&gtag)),
        hex8(public(&utag)),
        hex8(public(&vtag))
    )
}

fn aez() -> String {
    let aez = Aez::new(&secret_bytes::<48>(513));
    let pt = secret_bytes::<60>(514);
    let expected = public_copy(&pt);
    let nonce = fixed_bytes::<12>(515);
    let ct = aez.encrypt(&nonce, &[b"ad"], 16, &pt);
    declassify(&ct);
    let got = aez.decrypt(&nonce, &[b"ad"], 16, &ct).expect("authentic");
    declassify(&got);
    assert_eq!(got, expected);
    let mut bad = ct.clone();
    bad[5] ^= 1;
    assert!(aez.decrypt(&nonce, &[b"ad"], 16, &bad).is_err());
    // A message with core i-block pairs (every 32 bytes while 64 remain,
    // so 60 bytes has none): 300 bytes is nine pairs, one full group of the
    // register-resident AES4 pass kernels plus a single, with a fragment.
    let long = secret_bytes::<300>(516);
    let expected_long = public_copy(&long);
    let ct_long = aez.encrypt(&nonce, &[b"ad"], 16, &long);
    declassify(&ct_long);
    let got = aez
        .decrypt(&nonce, &[b"ad"], 16, &ct_long)
        .expect("authentic");
    declassify(&got);
    assert_eq!(got, expected_long);
    format!("{} {}", hex8(&ct), hex8(&ct_long))
}

fn c2sp_chunked() -> String {
    let key = secret_bytes::<16>(518);
    let msg = secret_bytes::<200>(519);
    let expected = public_copy(&msg);
    // The salt is published at the front of the ciphertext.
    let ct = chunked::encrypt::<Cobblestone128>(&key, b"ctx", &msg, &mut public_rng(520))
        .expect("encrypt");
    declassify(&ct);
    let pt = chunked::decrypt::<Cobblestone128>(&key, b"ctx", &ct).expect("authentic");
    declassify(&pt);
    assert_eq!(pt, expected);
    let mut bad = ct.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(chunked::decrypt::<Cobblestone128>(&key, b"ctx", &bad).is_err());
    hex8(&ct[24..])
}

fn legacy_aeads() -> String {
    let mut out = Vec::new();
    let key = secret_bytes::<32>(521);
    let k16: [u8; 16] = key[..16].try_into().unwrap();
    let nonce = fixed_bytes::<16>(522);
    let run = |seal: &dyn Fn(&mut [u8]) -> [u8; 16],
               open: &dyn Fn(&mut [u8], &[u8; 16]) -> bool| {
        aead_roundtrip(seal, open)
    };
    out.push(run(
        &|b| Morus640::new(&k16).encrypt(&nonce, b"aad", b),
        &|b, t| Morus640::new(&k16).decrypt(&nonce, b"aad", b, t).is_ok(),
    ));
    out.push(run(
        &|b| Morus1280::new(&key).encrypt(&nonce, b"aad", b),
        &|b, t| Morus1280::new(&key).decrypt(&nonce, b"aad", b, t).is_ok(),
    ));
    out.push(run(
        &|b| Aegis128::new(&k16).encrypt(&nonce, b"aad", b),
        &|b, t| Aegis128::new(&k16).decrypt(&nonce, b"aad", b, t).is_ok(),
    ));
    out.push(run(
        &|b| Ascon128::new(&k16).encrypt(&nonce, b"aad", b),
        &|b, t| Ascon128::new(&k16).decrypt(&nonce, b"aad", b, t).is_ok(),
    ));
    out.push(run(
        &|b| Ascon128a::new(&k16).encrypt(&nonce, b"aad", b),
        &|b, t| Ascon128a::new(&k16).decrypt(&nonce, b"aad", b, t).is_ok(),
    ));
    let n12 = fixed_bytes::<12>(523);
    out.push(run(
        &|b| Gcm::new(Seed::new(&k16)).encrypt(&n12, b"aad", b),
        &|b, t| {
            Gcm::new(Seed::new(&k16))
                .decrypt(&n12, b"aad", b, t)
                .is_ok()
        },
    ));
    out.push(aes_block(&Seed::new(&k16)));
    out.push(block64(&Tea::new(&k16)));
    out.push(block64(&Xtea::new(&k16)));
    out.push(block64(&Idea::new(&k16)));
    let mut msg = secret_bytes::<20>(607);
    let orig = msg;
    Xxtea::new(&k16).encrypt(&mut msg).expect("whole words");
    out.push(hex8(public(&msg)));
    Xxtea::new(&k16).decrypt(&mut msg).expect("whole words");
    assert!(bool::from(ct::declassify_value(msg.ct_eq(&orig))));
    out.join(" ")
}

fn kbkdf_hmac_drbg() -> String {
    let ki = secret_bytes::<32>(524);
    let mut okm = [0u8; 48];
    kbkdf_counter::<HmacSha256Prf>(&ki, b"label", b"context", &mut okm).expect("kbkdf");
    // HMAC-DRBG seeded with secret entropy: its state and output are secret.
    let mut drbg = HmacDrbg::<Sha256>::new(&secret_bytes::<32>(525), b"nonce", b"pers");
    let mut a = [0u8; 64];
    drbg.generate(&mut a, b"");
    drbg.reseed(&secret_bytes::<32>(526), b"more");
    let mut b = [0u8; 40];
    drbg.generate(&mut b, b"additional");
    format!(
        "kbkdf={} drbg={}{}",
        hex8(public(&okm)),
        hex8(public(&a)),
        hex8(public(&b))
    )
}

fn pbes2_gcm() -> String {
    let inner = secret_bytes::<64>(527);
    let expected = public_copy(&inner);
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let password = secret_bytes::<16>(528);
    // Salt and nonce are published in the envelope.
    let blob = pbes2::encrypt(&inner, &password, &params, &mut public_rng(529));
    declassify(&blob);
    let got = pbes2::decrypt_authenticated(&blob, &password).expect("authentic");
    declassify(&got);
    assert_eq!(got, expected);
    let mut wrong = password;
    wrong[0] ^= 1;
    assert!(pbes2::decrypt_authenticated(&blob, &wrong).is_err());
    hex8(&blob[blob.len() - 16..])
}

/// Marks a JWK's private material secret. A JWK is a serialization format:
/// it holds its key in the minimal big-endian encoding the format
/// prescribes, so a key is built here from public bytes and its private
/// fields are classified afterwards (the encoding's length — the bit
/// length of `d`, `p`, `q` — is public in JWK by construction).
fn classify_jwk(jwk: &Jwk) {
    match jwk.key() {
        JwkKey::Oct(k) => classify(k),
        JwkKey::Rsa {
            private: Some(parts),
            ..
        } => {
            classify(parts.d());
            classify(parts.p().expect("CRT key"));
            classify(parts.q().expect("CRT key"));
        }
        JwkKey::Ec { d: Some(d), .. } | JwkKey::Okp { d: Some(d), .. } => classify(d),
        _ => panic!("not a private JWK"),
    }
}

fn jose_jwe_decrypt() -> String {
    let mut out = Vec::new();
    let pt = b"ct_valgrind JWE payload";
    // Symmetric keys: the token is made with a public copy of the key (the
    // encryption side is not what this case checks) and opened with the
    // secret one.
    let raw = fixed_bytes::<32>(530);
    for (alg, key_alg) in [(KeyAlg::Dir, "A256GCM"), (KeyAlg::A256KW, "A256KW")] {
        let enc_key = Jwk::oct(&raw).with_alg(key_alg).expect("alg");
        let token = Jwe::encrypt_compact(&enc_key, alg, Enc::A256Gcm, pt, &mut public_rng(531))
            .expect("encrypt");
        let dec_key = Jwk::oct(&raw).with_alg(key_alg).expect("alg");
        classify_jwk(&dec_key);
        let got = Jwe::parse(&token)
            .expect("parse")
            .decrypt(&dec_key)
            .expect("decrypt");
        declassify(&got);
        assert_eq!(got, pt);
        out.push(token[token.len() - 12..].to_string());
    }
    // ECDH-ES+A256KW to a P-256 key, RSA-OAEP-256 to the RSA test key.
    let mut d = fixed_bytes::<32>(532);
    d[0] &= 0x7f;
    let ec = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).expect("scalar in range");
    let rsa = BoxedRsaPrivateKey::from_pkcs1_pem(RSA_PEM).expect("test key parses");
    for (jwk, alg, tag) in [
        (
            Jwk::from_ec_private(&ec).expect("jwk"),
            KeyAlg::EcdhEsA256KW,
            533,
        ),
        (Jwk::from_rsa_private(&rsa), KeyAlg::RsaOaep256, 534),
    ] {
        let token = Jwe::encrypt_compact(
            &jwk.to_public().expect("public half"),
            alg,
            Enc::A256Gcm,
            pt,
            &mut public_rng(tag),
        )
        .expect("encrypt");
        classify_jwk(&jwk);
        let got = Jwe::parse(&token)
            .expect("parse")
            .decrypt(&jwk)
            .expect("decrypt");
        declassify(&got);
        assert_eq!(got, pt);
        out.push(token[token.len() - 12..].to_string());
    }
    out.join(" ")
}

fn jose_jws_sign() -> String {
    let mut out = Vec::new();
    let hs = Jwk::oct(&fixed_bytes::<32>(535));
    let mut d = fixed_bytes::<32>(536);
    d[0] &= 0x7f;
    let es = Jwk::from_ec_private(
        &BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).expect("scalar in range"),
    )
    .expect("jwk");
    let ed = Jwk::from_ed25519_private(&Ed25519PrivateKey::from_bytes(fixed_bytes::<32>(537)));
    for (key, alg) in [
        (&hs, SigAlg::HS256),
        (&es, SigAlg::ES256),
        (&ed, SigAlg::EdDSA),
    ] {
        let verify_key = if alg == SigAlg::HS256 {
            key.clone()
        } else {
            key.to_public().expect("public half")
        };
        classify_jwk(key);
        let token = Jws::sign_compact(key, alg, b"ct_valgrind payload", &mut public_rng(538))
            .expect("sign");
        let parsed = Jws::parse(&token).expect("parse");
        // HS256 verification recomputes the MAC under the secret key; the
        // verdict is its public result.
        let ok = parsed.verify(&verify_key).is_ok();
        assert!(ok);
        out.push(token[token.len() - 12..].to_string());
    }
    out.join(" ")
}

// ---------------------------------------------------------------------------
// 2026-11/12 additions: NTRU, NTRU Prime, FrodoKEM, HQC, BIKE, Classic
// McEliece, MAYO, CROSS, FAEST, GOST R 34.10-2012, SQIsign
// ---------------------------------------------------------------------------

/// Decapsulates an honest ciphertext and the same ciphertext with one bit
/// flipped (the implicit-rejection path), the decapsulation key having been
/// classified by the caller. Both shared secrets are declassified only once
/// the call has returned.
fn kem_decaps_pair<const SS: usize>(
    ct: &[u8],
    ss: &[u8; SS],
    decaps: impl Fn(&[u8]) -> [u8; SS],
) -> String {
    let got = decaps(ct);
    declassify(&got);
    assert_eq!(&got, ss);
    let mut bad = ct.to_vec();
    bad[ct.len() / 2] ^= 0x04;
    let rej = decaps(&bad);
    declassify(&rej);
    assert_ne!(&rej, ss);
    format!("ss={} rej={}", hex8(&got), hex8(&rej))
}

fn ntru_keygen_encaps() -> String {
    use purecrypto::ntru::NtruHps2048677DecapsKey as Dk;
    let (_dk, ek) = Dk::generate(&mut TaintRng::new(700));
    let kg = hex8(public(&ek.to_bytes()[..]));
    let (_dk, ek) = Dk::generate(&mut public_rng(701));
    let (ct, ss) = ek.encapsulate(&mut TaintRng::new(702));
    format!(
        "pk={kg} ct={} ss={}",
        hex8(public(&ct.to_bytes()[..])),
        hex8(public(&ss))
    )
}

/// NTRU decapsulation keys (`f ‖ f⁻¹ mod 3 ‖ h⁻¹ mod q ‖ prf_key`, all
/// secret) for an HPS and the HRSS set; import does not inspect the bytes.
fn ntru_decaps() -> String {
    use purecrypto::ntru::{
        NtruHps2048677Ciphertext, NtruHps2048677DecapsKey, NtruHrss701Ciphertext,
        NtruHrss701DecapsKey,
    };
    let (dk, ek) = NtruHps2048677DecapsKey::generate(&mut public_rng(703));
    let raw = dk.to_bytes();
    classify(&raw);
    let dk = NtruHps2048677DecapsKey::from_bytes(raw);
    let (ct, ss) = ek.encapsulate(&mut public_rng(704));
    let hps = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        dk.decapsulate(&NtruHps2048677Ciphertext::from_slice(c).unwrap())
    });
    let (dk, ek) = NtruHrss701DecapsKey::generate(&mut public_rng(705));
    let raw = dk.to_bytes();
    classify(&raw);
    let dk = NtruHrss701DecapsKey::from_bytes(raw);
    let (ct, ss) = ek.encapsulate(&mut public_rng(706));
    let hrss = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        dk.decapsulate(&NtruHrss701Ciphertext::from_slice(c).unwrap())
    });
    format!("hps677 {hps} hrss701 {hrss}")
}

fn ntruprime_keygen_encaps() -> String {
    use purecrypto::ntruprime::{Ntrulpr761DecapsKey, Sntrup761DecapsKey};
    let (_dk, ek) = Sntrup761DecapsKey::generate(&mut TaintRng::new(710));
    let s_pk = hex8(public(&ek.to_bytes()[..]));
    let (_dk, ek) = Ntrulpr761DecapsKey::generate(&mut TaintRng::new(711));
    let l_pk = hex8(public(&ek.to_bytes()[..]));
    let (_dk, ek) = Sntrup761DecapsKey::generate(&mut public_rng(712));
    let (ct, ss) = ek.encapsulate(&mut TaintRng::new(713));
    let s_enc = format!(
        "ct={} ss={}",
        hex8(public(&ct.to_bytes()[..])),
        hex8(public(&ss))
    );
    let (_dk, ek) = Ntrulpr761DecapsKey::generate(&mut public_rng(714));
    let (ct, ss) = ek.encapsulate(&mut TaintRng::new(715));
    let l_enc = format!(
        "ct={} ss={}",
        hex8(public(&ct.to_bytes()[..])),
        hex8(public(&ss))
    );
    format!("sntrup761 pk={s_pk} {s_enc} ntrulpr761 pk={l_pk} {l_enc}")
}

/// NTRU Prime decapsulation. Key import validates the encoding (a public
/// verdict), so the keys are imported public and their secret fields
/// classified in place through `ct::hooks`.
fn ntruprime_decaps() -> String {
    use purecrypto::ntruprime::{
        Ntrulpr761Ciphertext, Ntrulpr761DecapsKey, Sntrup761Ciphertext, Sntrup761DecapsKey,
    };
    let (dk, ek) = Sntrup761DecapsKey::generate(&mut public_rng(716));
    hooks::sntrup761_classify_decaps_key(&dk);
    let (ct, ss) = ek.encapsulate(&mut public_rng(717));
    let s = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        dk.decapsulate(&Sntrup761Ciphertext::from_bytes(c).unwrap())
    });
    let (dk, ek) = Ntrulpr761DecapsKey::generate(&mut public_rng(718));
    hooks::ntrulpr761_classify_decaps_key(&dk);
    let (ct, ss) = ek.encapsulate(&mut public_rng(719));
    let l = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        dk.decapsulate(&Ntrulpr761Ciphertext::from_bytes(c).unwrap())
    });
    format!("sntrup761 {s} ntrulpr761 {l}")
}

/// One FrodoKEM set: key generation from secret `s ‖ seedSE ‖ z`,
/// encapsulation with secret `μ ‖ salt`, and decapsulation with the secret
/// parts of the key (`s`, `Sᵀ`) classified in place — the embedded `pk` and
/// `pkh` are public.
macro_rules! frodo_case {
    ($dk:ident, $ct:ident, $tag:expr) => {{
        use purecrypto::frodokem::{$ct, $dk};
        let (_dk, ek) = $dk::generate(&mut TaintRng::new($tag));
        let pk = hex8(public(&ek.to_bytes()[..]));
        let (dk, ek) = $dk::generate(&mut public_rng($tag + 1));
        let (ct, ss) = ek.encapsulate(&mut TaintRng::new($tag + 2));
        let enc = format!(
            "ct={} ss={}",
            hex8(public(&ct.to_bytes()[..])),
            hex8(public(&ss))
        );
        let sec = $dk::SHARED_SECRET_BYTES;
        let raw = dk.as_bytes();
        classify(&raw[..sec]);
        classify(&raw[sec + $dk::ENCAPS_KEY_BYTES..$dk::DECAPS_KEY_BYTES - sec]);
        let (ct, ss) = ek.encapsulate(&mut public_rng($tag + 3));
        let dec = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
            dk.decapsulate(&$ct::try_from_slice(c).unwrap())
        });
        format!("pk={pk} {enc} {dec}")
    }};
}

fn frodokem640_aes() -> String {
    frodo_case!(FrodoKem640AesDecapsKey, FrodoKem640AesCiphertext, 720)
}

fn frodokem640_shake() -> String {
    frodo_case!(FrodoKem640ShakeDecapsKey, FrodoKem640ShakeCiphertext, 724)
}

/// HQC-1: key generation from a secret seed, encapsulation with secret
/// `m ‖ salt`, and decapsulation with the seed classified (the cached
/// encapsulation key stays public).
fn hqc1() -> String {
    use purecrypto::hqc::{Hqc1Ciphertext, Hqc1DecapsKey};
    let (_dk, ek) = Hqc1DecapsKey::from_seed(&secret_bytes::<32>(730));
    let pk = hex8(public(&ek.to_bytes()[..]));
    let (dk, ek) = Hqc1DecapsKey::from_seed(&fixed_bytes::<32>(731));
    let (ct, ss) = ek.encapsulate(&mut TaintRng::new(732));
    let enc = format!(
        "ct={} ss={}",
        hex8(public(&ct.to_bytes()[..])),
        hex8(public(&ss))
    );
    hooks::hqc1_classify_decaps_key(&dk);
    let (ct, ss) = ek.encapsulate(&mut public_rng(733));
    let dec = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        dk.decapsulate(&Hqc1Ciphertext::from_slice(c).unwrap())
    });
    format!("pk={pk} {enc} {dec}")
}

/// BIKE-L1: key generation from secret seeds (the key sampler's rejection
/// verdicts are declassified in the library, as the specification allows),
/// encapsulation with a secret `m`, and decapsulation — with the decoder —
/// on a key whose `h0`, `h1`, `σ` are classified in place.
fn bike_l1() -> String {
    use purecrypto::bike::{BikeL1Ciphertext, BikeL1DecapsKey};
    let (_dk, ek) = BikeL1DecapsKey::from_seeds(&secret_bytes::<32>(740), &secret_bytes::<32>(741));
    let pk = hex8(public(&ek.to_bytes()[..]));
    let (dk, ek) = BikeL1DecapsKey::from_seeds(&fixed_bytes::<32>(742), &fixed_bytes::<32>(743));
    let (ct, ss) = ek.encapsulate(&mut TaintRng::new(744));
    let enc = format!(
        "ct={} ss={}",
        hex8(public(&ct.to_bytes()[..])),
        hex8(public(&ss))
    );
    hooks::bike_l1_classify_decaps_key(&dk);
    let (ct, ss) = ek.encapsulate(&mut public_rng(745));
    let dec = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        dk.decapsulate(&BikeL1Ciphertext::from_bytes(c.try_into().unwrap()).unwrap())
    });
    format!("pk={pk} {enc} {dec}")
}

/// BIKE v5.1 L1: as [`bike_l1`], but the v5.1 key sampler has no rejection
/// loop, so key generation runs without any declassification.
fn bike_v51_l1() -> String {
    use purecrypto::bike::v51::{BikeL1Ciphertext, BikeL1DecapsKey};
    let (_dk, ek) =
        BikeL1DecapsKey::from_seeds(&secret_bytes::<32>(9130), &secret_bytes::<32>(9131));
    let pk = hex8(public(&ek.to_bytes()[..]));
    let (dk, ek) = BikeL1DecapsKey::from_seeds(&fixed_bytes::<32>(9132), &fixed_bytes::<32>(9133));
    let (ct, ss) = ek.encapsulate(&mut TaintRng::new(9134));
    let enc = format!(
        "ct={} ss={}",
        hex8(public(&ct.to_bytes()[..])),
        hex8(public(&ss))
    );
    hooks::bike_v51_l1_classify_decaps_key(&dk);
    let (ct, ss) = ek.encapsulate(&mut public_rng(9135));
    let dec = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        dk.decapsulate(&BikeL1Ciphertext::from_bytes(c.try_into().unwrap()).unwrap())
    });
    format!("pk={pk} {enc} {dec}")
}

/// Classic McEliece 348864 encapsulation and decapsulation. The key comes
/// from a public seed (key generation is `mceliece348864_keygen`); its
/// secret part `δ ‖ c ‖ g ‖ α ‖ s` is classified in place, all but the
/// pivot word `c` (the constant `2³² − 1` of the non-`f` sets).
fn mceliece348864_kem() -> String {
    use purecrypto::mceliece::{McEliece348864Ciphertext, McEliece348864SecretKey};
    let (sk, pk) = McEliece348864SecretKey::from_seed(&fixed_bytes::<32>(750));
    let (ct, ss) = pk.encapsulate(&mut TaintRng::new(751));
    let enc = format!(
        "ct={} ss={}",
        hex8(public(&ct.to_bytes()[..])),
        hex8(public(&ss))
    );
    let raw = sk.as_bytes();
    classify(&raw[..32]);
    classify(&raw[40..]);
    let (ct, ss) = pk.encapsulate(&mut public_rng(752));
    let dec = kem_decaps_pair(&ct.to_bytes(), &ss, |c| {
        sk.decapsulate(&McEliece348864Ciphertext::from_bytes(c).unwrap())
    });
    format!("{enc} {dec}")
}

/// Classic McEliece 348864 key generation from a secret seed (the
/// rejection verdicts — a non-systematic matrix, a repeated support
/// element, a reducible Goppa polynomial — are declassified in the
/// library: the caller resamples).
fn mceliece348864_keygen() -> String {
    use purecrypto::mceliece::McEliece348864SecretKey;
    let (_sk, pk) = McEliece348864SecretKey::from_seed(&secret_bytes::<32>(753));
    hex8(public(pk.as_bytes()))
}

/// MAYO_1: key expansion from a secret seed, then deterministic and hedged
/// signing with the seed classified.
fn mayo1() -> String {
    use purecrypto::mayo::Mayo1PrivateKey;
    let (_sk, pk) = Mayo1PrivateKey::from_seed(&secret_bytes::<24>(760));
    let kg = hex8(public(pk.to_bytes()));
    let (sk, pk) = Mayo1PrivateKey::from_seed(&fixed_bytes::<24>(761));
    classify(sk.to_bytes());
    let sig = sk.sign_deterministic(b"ct_valgrind message").unwrap();
    declassify(&sig);
    assert!(pk.verify(&sig, b"ct_valgrind message"));
    let sig2 = sk
        .sign(&mut TaintRng::new(762), b"ct_valgrind message")
        .unwrap();
    declassify(&sig2);
    assert!(pk.verify(&sig2, b"ct_valgrind message"));
    format!("pk={kg} sig={} hedged={}", hex8(&sig), hex8(&sig2))
}

/// CROSS-RSDP(G)-128-fast: key generation from a secret seed, and signing
/// with the seed classified and secret root seed and salt.
fn cross_rsdpg128f() -> String {
    use purecrypto::cross::{ParamSet as CrossSet, PrivateKey as CrossKey};
    let set = CrossSet::RsdpG128Fast;
    let seed = secret_bytes::<32>(770);
    let (_sk, pk) = CrossKey::from_seed(set, &seed[..set.private_key_size()]).unwrap();
    let kg = hex8(public(pk.to_bytes()));
    let (sk, pk) = CrossKey::generate(set, &mut public_rng(771));
    classify(sk.to_bytes());
    let sig = sk.sign(&mut TaintRng::new(772), b"ct_valgrind message");
    declassify(&sig);
    assert!(pk.verify(&sig, b"ct_valgrind message"));
    format!("pk={kg} sig={}", hex8(&sig))
}

/// FAEST-128f: key generation on secret randomness (the OWF evaluation
/// under the secret AES key), then deterministic and hedged signing. The
/// private key is `x ‖ k`; the OWF input `x` is part of the public key, the
/// AES key `k` is the secret.
fn faest128f() -> String {
    use purecrypto::faest::{ParamSet as FaestSet, PrivateKey as FaestKey};
    let set = FaestSet::Faest128f;
    let (_sk, pk) = FaestKey::generate(set, &mut TaintRng::new(782));
    let kg = hex8(public(pk.to_bytes()));
    let (sk, pk) = FaestKey::generate(set, &mut public_rng(780));
    classify(&sk.to_bytes()[set.private_key_size() - 16..]);
    let sig = sk.sign_deterministic(b"ct_valgrind message");
    declassify(&sig);
    assert!(pk.verify(b"ct_valgrind message", &sig));
    let sig2 = sk.sign(&mut TaintRng::new(781), b"ct_valgrind message");
    declassify(&sig2);
    assert!(pk.verify(b"ct_valgrind message", &sig2));
    format!("pk={kg} sig={} hedged={}", hex8(&sig), hex8(&sig2))
}

/// GOST R 34.10-2012, 256-bit paramSetA: key import and public-key
/// derivation, signing with a secret nonce, and the VKO point. The Streebog
/// hash `vko_256` applies to that point is table-driven (an accepted
/// residual, see the header), so the check stops at the raw point.
fn gost256() -> String {
    use purecrypto::ec::gost::{
        Gost256PrivateKey, Gost256PublicKey, Gost256Signature, ParamSet256,
    };
    let params = ParamSet256::A;
    // Little-endian `d`, cleared to below the 254-bit subgroup order.
    let mut d = fixed_bytes::<32>(790);
    d[31] &= 0x0f;
    classify(&d);
    let sk = Gost256PrivateKey::from_bytes(params, &d).unwrap();
    let pkb = sk.public_key().to_bytes();
    declassify(&pkb);
    let pk = Gost256PublicKey::from_bytes(params, &pkb).unwrap();
    let sig = sk
        .sign(b"ct_valgrind message", &mut TaintRng::new(791))
        .unwrap();
    let sigb = sig.to_bytes();
    declassify(&sigb);
    let sig = Gost256Signature::from_bytes(&sigb);
    assert!(pk.verify(b"ct_valgrind message", &sig).is_ok());
    let peer = Gost256PrivateKey::generate(params, &mut public_rng(792)).public_key();
    let k = sk.vko_point(&peer, &fixed_bytes::<8>(793)).unwrap();
    declassify(&k[..]);
    format!("pk={} sig={} vko={}", hex8(&pkb), hex8(&sigb), hex8(&k[..]))
}

/// SQIsign: `GF(p²)` arithmetic and the curve ladders on secret scalars,
/// through `ct::hooks` (a focused check of the field and curve layers; the
/// `sqisign_lvl*_full` cases below run whole key generations and
/// signatures).
fn sqisign_lvl1_field_ladders() -> String {
    let out = hooks::sqisign_lvl1_field_and_ladders(&secret_bytes::<178>(795));
    hex8(public(&out[..]))
}

/// SQIsign key generation and signing as a whole, at one level.
///
/// Key generation draws its 48-byte seed from [`TaintRng`]; only the public
/// key is declassified. Signing uses a key generated on public randomness
/// whose secret part (everything after the embedded public key) is then
/// classified, with secret signing randomness from [`TaintRng`]; only the
/// final signature is declassified. The searches' per-trial verdicts are
/// declassified inside the library (the documented residual, see
/// `docs/validation.md`, "Declassification points").
macro_rules! sqisign_full_case {
    ($name:ident, $sk:ident, $pk:ident, $tag:expr) => {
        fn $name() -> String {
            use purecrypto::sqisign::{$pk, $sk};
            let pk_len = $pk::LEN;
            let (_sk, pk) = $sk::generate(&mut TaintRng::new($tag));
            let kg = hex8(public(pk.to_bytes()));
            let (sk, pk) = $sk::generate(&mut public_rng($tag + 1));
            classify(&sk.to_bytes()[pk_len..]);
            let sig = sk
                .sign(&mut TaintRng::new($tag + 2), b"ct_valgrind message")
                .unwrap();
            declassify(&sig);
            assert!(pk.verify(b"ct_valgrind message", &sig));
            format!("pk={kg} sig={}", hex8(&sig))
        }
    };
}

sqisign_full_case!(
    sqisign_lvl1_full,
    SqisignL1PrivateKey,
    SqisignL1PublicKey,
    820
);
sqisign_full_case!(
    sqisign_lvl3_full,
    SqisignL3PrivateKey,
    SqisignL3PublicKey,
    830
);
sqisign_full_case!(
    sqisign_lvl5_full,
    SqisignL5PrivateKey,
    SqisignL5PublicKey,
    840
);

/// SNOVA: key generation from a secret seed (`seed_pk ‖ seed_sk`; the
/// library declassifies `seed_pk`, which is part of the public key), then
/// signing with the whole private key classified (the library declassifies
/// `seed_pk` and the public-key hash) and a secret salt from [`TaintRng`]
/// (published in the signature, declassified by the library).
fn snova_case(set: purecrypto::snova::ParamSet, tag: u64) -> String {
    use purecrypto::snova::PrivateKey as SnovaKey;
    let (_sk, pk) = SnovaKey::from_seed(set, &secret_bytes::<48>(tag));
    let kg = hex8(public(pk.to_bytes()));
    let (sk, pk) = SnovaKey::generate(set, &mut public_rng(tag + 1));
    classify(sk.to_bytes());
    let sig = sk
        .sign(&mut TaintRng::new(tag + 2), b"ct_valgrind message")
        .unwrap();
    declassify(sig.as_bytes());
    assert!(pk.verify(sig.as_bytes(), b"ct_valgrind message"));
    format!("pk={kg} sig={}", hex8(sig.as_bytes()))
}

/// SNOVA_I_S (SHAKE128 expansion, square `l = r = 4` blocks).
fn snova_i_s() -> String {
    snova_case(purecrypto::snova::ParamSet::IS, 800)
}

/// SNOVA_V_B_AES (AES-128-CTR expansion, rectangular `5 × 6` blocks).
fn snova_v_b_aes() -> String {
    snova_case(purecrypto::snova::ParamSet::VBAes, 810)
}

// ---------------------------------------------------------------------------
// Positive control
// ---------------------------------------------------------------------------

/// Deliberately variable-time: a branch and a table index on a secret byte.
/// memcheck must report both; CI fails if it does not.
#[inline(never)]
fn positive_control() -> u32 {
    let secret = secret_bytes::<16>(99);
    let table: [u32; 256] = core::array::from_fn(|i| (i as u32).wrapping_mul(2654435761));
    let mut acc = 0u32;
    // An opaque call on one arm, so LLVM cannot turn the branch into a
    // conditional select (which memcheck, correctly, would not flag).
    if black_box(secret[0]) == 0x42 {
        acc ^= black_box(control_side_effect)(acc);
    }
    acc ^= black_box(table)[black_box(secret[1]) as usize];
    ct::declassify_value(acc)
}

#[inline(never)]
fn control_side_effect(x: u32) -> u32 {
    println!("positive control: secret branch taken");
    x.wrapping_add(1)
}

// ---------------------------------------------------------------------------
// 2026-10 symmetric fast paths
// ---------------------------------------------------------------------------

/// Secret-dependent paths added by the 2026-10 symmetric performance pass
/// that no case above reaches: KBKDF over a cloned keyed CMAC template, the
/// PBKDF2 raw-compression loops for SHA-1 and SHA-512 (SHA-256 is
/// `pbkdf2_sha256`), and UMAC hashing whole 1 KiB chunks straight from the
/// input.
fn symmetric_fast_paths_2026_10() -> String {
    let mut okm = [0u8; 40];
    kbkdf_counter::<purecrypto::kdf::CmacAes128Prf>(
        &secret_bytes::<16>(600),
        b"label",
        b"context",
        &mut okm,
    )
    .expect("kbkdf");
    let mut p1 = [0u8; 24];
    pbkdf2::<purecrypto::hash::Sha1>(&secret_bytes::<20>(601), b"salt", 3, &mut p1);
    let mut p5 = [0u8; 70];
    pbkdf2::<Sha512>(&secret_bytes::<20>(602), b"salt", 3, &mut p5);
    let msg = secret_bytes::<2100>(603);
    let utag = Umac64::compute(&secret_bytes::<16>(604), &msg, &fixed_bytes::<8>(605));
    format!(
        "kbkdf={} pbkdf2-sha1={} pbkdf2-sha512={} umac={}",
        hex8(public(&okm)),
        hex8(public(&p1)),
        hex8(public(&p5)),
        hex8(public(&utag)),
    )
}

/// MQOM key generation (secret witness from a tainted RNG), private-key
/// import (classified witness) and signing (secret master seed; the salt is
/// declassified by the library because it is published). One set per
/// code path: AES-128 / GF(256) / correlated trees, GF(2) / GF(2^16) / one
/// tree, truncated Rijndael-256 / one tree, Rijndael-256 / GF(16) lifted
/// into GF(2^16).
fn mqom_sign() -> String {
    use purecrypto::mqom::{ParamSet as MqomSet, PrivateKey as MqomPrivateKey};
    let mut out = Vec::new();
    for (i, set) in [
        MqomSet::L1Gf16FastCt,
        MqomSet::L1Gf2ShorterOt,
        MqomSet::L3Gf16FastOt,
        MqomSet::L5Gf16ShortCt,
    ]
    .into_iter()
    .enumerate()
    {
        let tag = 3100 + 10 * i as u64;
        let (sk, pk) = MqomPrivateKey::generate(set, &mut TaintRng::new(tag));
        declassify(pk.to_bytes());
        // Re-import: `pk ‖ x` with the witness classified.
        let bytes = sk.to_bytes().to_vec();
        declassify(&bytes);
        classify(&bytes[set.public_key_size()..]);
        let sk = MqomPrivateKey::from_bytes(set, &bytes).expect("own key");
        let sig = sk.sign(&mut TaintRng::new(tag + 1), b"ct_valgrind message");
        declassify(&sig);
        assert!(pk.verify(b"ct_valgrind message", &sig));
        out.push(format!("{}={}", set.name(), hex8(&sig)));
    }
    out.join(" ")
}

// ---------------------------------------------------------------------------
// CSIDH
// ---------------------------------------------------------------------------

/// CSIDH-512: key generation from secret randomness (the rejection sampler's
/// accept bits are declassified in the library), the constant-time group
/// action on the base curve (public key) and on a peer curve (shared
/// secret). The peer is public. The one declassification inside the action
/// is whether a kernel point is infinity, which depends on the random point
/// only. (CSIDH-1024 runs the same generic code; one action takes about 50
/// times longer under memcheck, so it is left out.)
fn csidh512() -> String {
    let sk = Csidh512PrivateKey::generate(&mut TaintRng::new(700));
    let mut pe = [0i8; 74];
    for (i, e) in pe.iter_mut().enumerate() {
        *e = (i % 3) as i8 - 1;
    }
    pe[73] = 0;
    let peer = Csidh512PrivateKey::from_exponents(&pe).expect("in range");
    let peer_pk = peer.public_key();
    let peer_pk = Csidh512PublicKey::from_bytes(public(peer_pk.as_bytes())).expect("valid");
    let pk = sk.public_key();
    let ss = sk.agree(&peer_pk).expect("validated peer");
    format!(
        "pk={} ss={}",
        hex8(public(pk.as_bytes())),
        hex8(public(ss.as_bytes()))
    )
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

type Case = (&'static str, fn() -> String);

const CASES: &[Case] = &[
    ("ct_primitives", ct_primitives),
    ("aes128_block", aes128_block),
    ("aes256_block", aes256_block),
    ("aes192_block", aes192_block),
    ("camellia128_block", camellia128_block),
    ("aria128_block", aria128_block),
    ("sm4_block", sm4_block),
    ("aes128_gcm", aes128_gcm),
    ("aes256_gcm", aes256_gcm),
    ("aes_gcm_fused", aes_gcm_fused),
    ("chacha20_poly1305", chacha20_poly1305),
    ("xchacha20_poly1305", xchacha20_poly1305),
    ("chacha20_streams", chacha20_streams),
    ("salsa20_streams", salsa20_streams),
    ("xsalsa20_poly1305", xsalsa20_poly1305),
    ("aes256_gcm_siv", aes256_gcm_siv),
    ("aes128_ccm", aes128_ccm),
    ("aes128_eax", aes128_eax),
    ("aegis128l", aegis128l),
    ("ascon_aead128", ascon_aead128),
    ("aes_cmac", aes_cmac),
    ("kmac128", kmac128),
    ("siphash24", siphash24),
    ("poly1305", poly1305),
    ("hmac_sha256", hmac_sha256),
    ("hmac_sha512", hmac_sha512),
    ("hmac_sha256_short", hmac_sha256_short),
    ("hmac_sha512_short", hmac_sha512_short),
    ("hmac_drbg_sha256", hmac_drbg_sha256),
    ("hkdf_sha256", hkdf_sha256),
    ("pbkdf2_sha256", pbkdf2_sha256),
    ("argon2i", argon2i),
    ("sha2", sha2),
    ("sha3_shake", sha3_shake),
    ("blake2b_sm3", blake2b_sm3),
    ("blake3", blake3),
    ("hpke_x25519_chacha", hpke_x25519_chacha),
    ("hpke_p256_aes128gcm", hpke_p256_aes128gcm),
    ("bls12381_sign", bls12381_sign),
    ("bn254_g1_mul", bn254_g1_mul),
    ("bn254_g2_mul", bn254_g2_mul),
    ("bn254_gt_pow", bn254_gt_pow),
    ("bn254_hash_to_curve", bn254_hash_to_curve),
    ("bls12377_g1_mul", bls12377_g1_mul),
    ("bls12377_g2_mul", bls12377_g2_mul),
    ("bls12377_gt_pow", bls12377_gt_pow),
    ("bls12377_hash_to_curve", bls12377_hash_to_curve),
    ("bn254_bls_sign", bn254_bls_sign),
    ("bls12377_bls_sign", bls12377_bls_sign),
    ("lms_h5_sign", lms_h5_sign),
    ("x25519", x25519),
    ("x448", x448),
    ("ed25519_sign", ed25519_sign),
    ("ed448_sign", ed448_sign),
    ("p256_ecdsa_sign", p256_ecdsa_sign),
    ("p256_ecdh", p256_ecdh),
    ("p256_keygen", p256_keygen),
    ("secp256k1_ecdsa_sign", secp256k1_ecdsa_sign),
    (
        "secp256k1_ecdsa_sign_recoverable",
        secp256k1_ecdsa_sign_recoverable,
    ),
    ("secp256k1_safegcd_invert", secp256k1_safegcd_invert),
    ("p384_ecdsa_sign", p384_ecdsa_sign),
    ("p384_ecdh", p384_ecdh),
    #[cfg(feature = "legacy-ec")]
    ("sect283k1_ecdh", sect283k1_ecdh),
    #[cfg(feature = "legacy-ec")]
    ("binary_curves", binary_curves),
    #[cfg(feature = "ec-custom")]
    ("ec_custom_curves", ec_custom_curves),
    ("sm2_sign", sm2_sign),
    ("boxed_fixed_curves", boxed_fixed_curves),
    ("ffdh_group14", ffdh_group14),
    ("rsa2048_pss_sign", rsa2048_pss_sign),
    ("rsa2048_oaep_decrypt", rsa2048_oaep_decrypt),
    ("rsa2048_pkcs1v15_implicit", rsa2048_pkcs1v15_implicit),
    ("rsa2048_pkcs1v15_explicit", rsa2048_pkcs1v15_explicit),
    ("rsa2048_pkcs1v15_session", rsa2048_pkcs1v15_session),
    ("rsa2048_keygen", rsa2048_keygen),
    ("rsa2048_fixed_sign", rsa2048_fixed_sign),
    ("mlkem768_keygen", mlkem768_keygen),
    ("mlkem768_encaps", mlkem768_encaps),
    ("mlkem768_decaps", mlkem768_decaps),
    (
        "mlkem768_decaps_implicit_reject",
        mlkem768_decaps_implicit_reject,
    ),
    ("mlkem512_1024", mlkem512_1024),
    ("mldsa44_87_sign", mldsa44_87_sign),
    ("mldsa65_keygen", mldsa65_keygen),
    ("mldsa65_sign_deterministic", mldsa65_sign_deterministic),
    ("mldsa65_sign_hedged", mldsa65_sign_hedged),
    #[cfg(feature = "mldsa-composite")]
    ("composite_mldsa", composite_mldsa),
    ("slhdsa_sha2_128f", slhdsa_sha2_128f),
    ("slhdsa_shake_128f", slhdsa_shake_128f),
    ("slhdsa_sha2_128s", slhdsa_sha2_128s),
    ("falcon512_sign", falcon512_sign),
    ("xmss_sign", xmss_sign),
    ("xmssmt_sign", xmssmt_sign),
    ("hss_l2_sign", hss_l2_sign),
    ("qruov_sign", qruov_sign),
    ("sdith_sign", sdith_sign),
    // Protocols
    ("tls13_key_schedule", tls13_key_schedule),
    ("tls13_finished", tls13_finished),
    ("tls13_record_aes128", tls13_record_aes128),
    ("tls13_record_aes256", tls13_record_aes256),
    ("tls13_record_chacha", tls13_record_chacha),
    ("tls12_prf_finished", tls12_prf_finished),
    ("tls12_records", tls12_records),
    ("dtls12_records", dtls12_records),
    ("dtls13_records", dtls13_records),
    ("dtls12_cid_records", dtls12_cid_records),
    ("dtls13_cid_records", dtls13_cid_records),
    ("quic_packets", quic_packets),
    ("tls13_kex_hybrids", tls13_kex_hybrids),
    // secp256k1 extensions, more curves and RSA variants
    ("bip340_sign", bip340_sign),
    ("zkp_sign_to_contract", zkp_sign_to_contract),
    ("zkp_adaptor", zkp_adaptor),
    ("zkp_pedersen_rangeproof", zkp_pedersen_rangeproof),
    ("zkp_surjection", zkp_surjection),
    ("zkp_whitelist", zkp_whitelist),
    ("ristretto255_mul", ristretto255_mul),
    ("p521_ecdsa_ecdh", p521_ecdsa_ecdh),
    ("brainpoolp256r1_ecdsa_ecdh", brainpoolp256r1_ecdsa_ecdh),
    ("secp256k1_ecdh", secp256k1_ecdh),
    ("dsa2048_sign", dsa2048_sign),
    ("sm2_encrypt_decrypt", sm2_encrypt_decrypt),
    ("rsa2048_three_prime", rsa2048_three_prime),
    ("rsa2048_pss_shake", rsa2048_pss_shake),
    // More symmetric
    ("aes_stream_modes", aes_stream_modes),
    ("aes128_xts", aes128_xts),
    ("aes_key_wrap", aes_key_wrap),
    ("aes_siv", aes_siv),
    ("gmac_umac_vmac", gmac_umac_vmac),
    ("aez", aez),
    ("c2sp_chunked", c2sp_chunked),
    ("legacy_aeads", legacy_aeads),
    ("kbkdf_hmac_drbg", kbkdf_hmac_drbg),
    ("pbes2_gcm", pbes2_gcm),
    ("jose_jwe_decrypt", jose_jwe_decrypt),
    ("jose_jws_sign", jose_jws_sign),
    // 2026-10 symmetric fast paths
    ("symmetric_fast_paths_2026_10", symmetric_fast_paths_2026_10),
    // 2026-11/12 additions
    ("ntru_keygen_encaps", ntru_keygen_encaps),
    ("ntru_decaps", ntru_decaps),
    ("ntruprime_keygen_encaps", ntruprime_keygen_encaps),
    ("ntruprime_decaps", ntruprime_decaps),
    ("frodokem640_aes", frodokem640_aes),
    ("frodokem640_shake", frodokem640_shake),
    ("hqc1", hqc1),
    ("bike_l1", bike_l1),
    ("bike_v51_l1", bike_v51_l1),
    ("mceliece348864_kem", mceliece348864_kem),
    ("mceliece348864_keygen", mceliece348864_keygen),
    ("mayo1", mayo1),
    ("cross_rsdpg128f", cross_rsdpg128f),
    ("faest128f", faest128f),
    ("gost256", gost256),
    ("sqisign_lvl1_field_ladders", sqisign_lvl1_field_ladders),
    ("sqisign_lvl1_full", sqisign_lvl1_full),
    ("uov_is_pkc_skc", uov_is_pkc_skc),
    ("uov_ip_pkc", uov_ip_pkc),
    ("uov_ip_pkc_skc", uov_ip_pkc_skc),
    // CSIDH
    ("csidh512", csidh512),
    ("snova_i_s", snova_i_s),
    ("snova_v_b_aes", snova_v_b_aes),
    ("mqom_sign", mqom_sign),
];

/// Cases that are NOT part of the default run: SQIsign levels III and V,
/// which take about 35 s and 55 s under memcheck on x86_64 (several times
/// that on the 32-bit targets) against about 10 s for level I. CI runs them
/// in a separate step on the 64-bit jobs. One runs only when a command-line
/// filter names it *exactly*, e.g.
///
/// ```text
/// valgrind --tool=memcheck --track-origins=yes --error-limit=no \
///   --expensive-definedness-checks=yes ct_valgrind sqisign_lvl3_full sqisign_lvl5_full
/// ```
///
/// (a substring filter such as `sqisign` selects only the default cases).
const OPT_IN_CASES: &[Case] = &[
    ("sqisign_lvl3_full", sqisign_lvl3_full),
    ("sqisign_lvl5_full", sqisign_lvl5_full),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let on_valgrind = ct::running_on_valgrind();
    println!(
        "ct_valgrind: {} ({})",
        if on_valgrind != 0 {
            "running under Valgrind"
        } else {
            "running natively (client requests are no-ops)"
        },
        std::env::consts::ARCH
    );
    // The code-generation variant under test; CI checks these lines.
    println!(
        "ct_valgrind: cpu dispatch: {}",
        if ct::force_portable() {
            "forced portable"
        } else {
            "detected"
        }
    );
    let tables: Vec<&str> = [
        ("ed25519", cfg!(feature = "ed25519-table")),
        ("p256", cfg!(feature = "p256-table")),
        ("secp256k1", cfg!(feature = "secp256k1-table")),
    ]
    .iter()
    .filter(|(_, on)| *on)
    .map(|(name, _)| *name)
    .collect();
    println!(
        "ct_valgrind: tables: {}",
        if tables.is_empty() {
            "none".to_string()
        } else {
            tables.join(",")
        }
    );
    if std::env::var_os("CT_REQUIRE_VALGRIND").is_some_and(|v| v == "1") && on_valgrind == 0 {
        eprintln!("ct_valgrind: CT_REQUIRE_VALGRIND=1 but not running under Valgrind");
        std::process::exit(2);
    }

    if args.iter().any(|a| a == "--list") {
        for (name, _) in CASES {
            println!("{name}");
        }
        for (name, _) in OPT_IN_CASES {
            println!("{name} (opt-in: name it exactly)");
        }
        return;
    }
    if args.iter().any(|a| a == "--positive-control") {
        let v = positive_control();
        println!("positive control ran (acc={v:08x}); memcheck must have reported it");
        return;
    }

    // `cargo test` passes libtest flags such as `--nocapture`; ignore them.
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let total = Instant::now();
    let mut ran = 0;
    let selected = CASES
        .iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .chain(
            OPT_IN_CASES
                .iter()
                .filter(|(name, _)| filters.iter().any(|f| f.as_str() == *name)),
        );
    for (name, case) in selected {
        // Marks where each case starts in the interleaved memcheck log.
        println!("-- {name}");
        let t = Instant::now();
        let out = case();
        println!(
            "ok {name:<34} {:>9.1} ms  {out}",
            t.elapsed().as_secs_f64() * 1e3
        );
        ran += 1;
    }
    println!(
        "ct_valgrind: {ran} case(s) in {:.1} s",
        total.elapsed().as_secs_f64()
    );
    assert!(ran > 0, "no case matched the filter");
}
