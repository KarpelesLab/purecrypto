//! `purecrypto pkey -in key.pem [-pubout] [-text]` — inspect or convert a key.

use crate::util::{
    Args, die, read_input, warn_if_world_readable_key, write_output, write_output_with_mode,
};
use purecrypto::ec::{
    BoxedEcdsaPrivateKey, CurveId, Ed448PrivateKey, Ed25519PrivateKey, X448PrivateKey,
    X448PublicKey, X25519PrivateKey, X25519PublicKey,
};
use purecrypto::mldsa::composite::CompositePrivateKey;
use purecrypto::mldsa::{MlDsa44PrivateKey, MlDsa65PrivateKey, MlDsa87PrivateKey};
use purecrypto::mlkem::{MlKem512DecapsKey, MlKem768DecapsKey, MlKem1024DecapsKey};
use purecrypto::rsa::BoxedRsaPrivateKey;
use purecrypto::slhdsa;
use purecrypto::x509::AnyPublicKey;
use purecrypto::zeroize::Zeroizing;

// The ML-KEM variants carry up to 3168-byte fixed arrays inline (ML-KEM-1024);
// the enum is short-lived in the CLI so boxing would be ceremony for no real
// benefit.
#[allow(clippy::large_enum_variant)]
enum Key {
    Rsa(BoxedRsaPrivateKey),
    Ec(BoxedEcdsaPrivateKey),
    Ed25519(Ed25519PrivateKey),
    Ed448(Ed448PrivateKey),
    X25519(X25519PrivateKey),
    X448(X448PrivateKey),
    MlDsa44(MlDsa44PrivateKey),
    MlDsa65(MlDsa65PrivateKey),
    MlDsa87(MlDsa87PrivateKey),
    MlKem512(MlKem512DecapsKey),
    MlKem768(MlKem768DecapsKey),
    MlKem1024(MlKem1024DecapsKey),
    SlhDsa(slhdsa::PrivateKey),
    Composite(CompositePrivateKey),
}

fn curve_name(c: CurveId) -> &'static str {
    match c {
        CurveId::P256 => "P-256",
        CurveId::P384 => "P-384",
        CurveId::P521 => "P-521",
        CurveId::Secp256k1 => "secp256k1",
        CurveId::Sm2p256v1 => "sm2p256v1",
        CurveId::BrainpoolP256r1 => "brainpoolP256r1",
        CurveId::BrainpoolP384r1 => "brainpoolP384r1",
        _ => "unknown",
    }
}

/// Tries every supported PKCS#8 private-key flavor.
fn parse_pkcs8(pem: &str) -> Option<Key> {
    // Decode the PEM envelope only once, including for large PQ keys.
    let der = Zeroizing::new(purecrypto::der::pem_decode(pem, "PRIVATE KEY").ok()?);
    // RSA / EC keys in the PKCS#8 envelope (what `openssl genpkey` and
    // `openssl pkey` write by default) — not just the legacy PKCS#1 / SEC1
    // forms `genpkey` here emits.
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs8_der(&der) {
        return Some(Key::Rsa(k));
    }
    if let Ok(k) = BoxedEcdsaPrivateKey::from_pkcs8_der(&der) {
        return Some(Key::Ec(k));
    }
    if let Ok(k) = Ed25519PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::Ed25519(k));
    }
    if let Ok(k) = Ed448PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::Ed448(k));
    }
    if let Ok(k) = X25519PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::X25519(k));
    }
    if let Ok(k) = X448PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::X448(k));
    }
    if let Ok(k) = MlDsa65PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::MlDsa65(k));
    }
    if let Ok(k) = MlDsa44PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::MlDsa44(k));
    }
    if let Ok(k) = MlDsa87PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::MlDsa87(k));
    }
    if let Ok(k) = MlKem768DecapsKey::from_pkcs8_der(&der) {
        return Some(Key::MlKem768(k));
    }
    if let Ok(k) = MlKem512DecapsKey::from_pkcs8_der(&der) {
        return Some(Key::MlKem512(k));
    }
    if let Ok(k) = MlKem1024DecapsKey::from_pkcs8_der(&der) {
        return Some(Key::MlKem1024(k));
    }
    if let Ok(k) = slhdsa::PrivateKey::from_pkcs8_der(&der) {
        return Some(Key::SlhDsa(k));
    }
    if let Ok(k) = CompositePrivateKey::from_pkcs8_der(&der) {
        return Some(Key::Composite(k));
    }
    None
}

/// Accept exactly N binary bytes, or a hexadecimal representation with
/// optional whitespace. Prefer raw bytes even when they happen to be ASCII.
pub(crate) fn raw_key<const N: usize>(bytes: &[u8]) -> Option<Zeroizing<[u8; N]>> {
    if let Ok(key) = bytes.try_into() {
        return Some(Zeroizing::new(key));
    }
    if bytes.iter().filter(|b| !b.is_ascii_whitespace()).count() != N * 2 {
        return None;
    }
    let decoded = Zeroizing::new(crate::util::from_hex(core::str::from_utf8(bytes).ok()?)?);
    Some(Zeroizing::new(decoded.as_slice().try_into().ok()?))
}

fn parse_pem(raw: &[u8]) -> Key {
    let pem = core::str::from_utf8(raw).unwrap_or_else(|_| die("input is not valid UTF-8 PEM"));
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs1_pem(pem) {
        Key::Rsa(k)
    } else if let Ok(k) = BoxedEcdsaPrivateKey::from_sec1_pem(pem) {
        Key::Ec(k)
    } else if let Some(k) = parse_pkcs8(pem) {
        k
    } else {
        die("could not parse key (expected RSA PKCS#1, EC SEC1 or supported PKCS#8 PEM)");
    }
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-in", "-out", "-rawin"],
        &["-pubout", "-text", "-rawout", "-pkcs8"],
        "usage: purecrypto pkey -in FILE [-rawin X25519|X448] [-pubout | -text | -pkcs8] [-rawout] [-out FILE]",
    );
    crate::util::reject_extra_positionals(&args.positionals(), 0);
    let in_path = args.value("-in").or_else(|| args.value("--in"));
    // `-in` is private-key material: warn if the file is group/world-
    // readable, matching the other secret-key readers. Only a real file
    // path is checkable (stdin / `-` has no mode).
    if let Some(p) = in_path
        && p != "-"
    {
        warn_if_world_readable_key(p);
    }
    // Plaintext private key: wiped when it goes out of scope.
    let raw = Zeroizing::new(read_input(in_path));
    let key = match args.value("-rawin").map(str::to_ascii_uppercase).as_deref() {
        Some("X25519") => Key::X25519(X25519PrivateKey::from_bytes(
            *raw_key(&raw)
                .unwrap_or_else(|| die("expected 32-byte X25519 private key (raw or hex)")),
        )),
        Some("X448") => Key::X448(X448PrivateKey::from_bytes(
            *raw_key(&raw).unwrap_or_else(|| die("expected 56-byte X448 private key (raw or hex)")),
        )),
        Some(_) => die("-rawin requires X25519 or X448"),
        None => parse_pem(&raw),
    };

    let dest = args.value("-out");
    if let Some(path) = in_path {
        crate::util::protect_key_file(path.as_ref(), dest);
    }

    if args.flag("-pkcs8") && (args.flag("-rawout") || args.flag("-pubout") || args.flag("-text")) {
        die("-pkcs8 selects private PEM output only");
    }
    if args.flag("-rawout") {
        if args.flag("-text") {
            die("choose either -text or -rawout");
        }
        let public = args.flag("-pubout");
        match &key {
            Key::X25519(k) if public => write_output(dest, &k.public_key()),
            Key::X448(k) if public => write_output(dest, &k.public_key()),
            Key::X25519(k) => write_output_with_mode(dest, &Zeroizing::new(k.to_bytes())[..], true),
            Key::X448(k) => write_output_with_mode(dest, &Zeroizing::new(k.to_bytes())[..], true),
            _ => die("-rawout requires an X25519 or X448 key"),
        }
        return;
    }

    if args.flag("-text") || args.flag("--text") {
        let text = match &key {
            Key::Rsa(k) => format!(
                "RSA private key, {} bits\n",
                k.public_key().modulus().bit_len()
            ),
            Key::Ec(k) => format!("EC private key, curve {}\n", curve_name(k.curve())),
            Key::Ed25519(_) => "Ed25519 private key\n".to_string(),
            Key::X25519(_) => "X25519 private key\n".to_string(),
            Key::X448(_) => "X448 private key\n".to_string(),
            Key::Ed448(_) => "Ed448 private key\n".to_string(),
            Key::MlDsa44(_) => "ML-DSA-44 private key\n".to_string(),
            Key::MlDsa65(_) => "ML-DSA-65 private key\n".to_string(),
            Key::MlDsa87(_) => "ML-DSA-87 private key\n".to_string(),
            Key::MlKem512(_) => "ML-KEM-512 decapsulation key\n".to_string(),
            Key::MlKem768(_) => "ML-KEM-768 decapsulation key\n".to_string(),
            Key::MlKem1024(_) => "ML-KEM-1024 decapsulation key\n".to_string(),
            Key::SlhDsa(_) => "SLH-DSA private key\n".to_string(),
            Key::Composite(k) => {
                let alg = k.algorithm();
                format!(
                    "composite ML-DSA private key, {alg} (RFC 10073): ML-DSA-{} + {}\n",
                    alg.mldsa_level(),
                    match alg.ecdsa_curve() {
                        Some(c) => format!("ECDSA {}", curve_name(c)),
                        None if alg.mldsa_level() == 87 => "Ed448".to_string(),
                        None => "Ed25519".to_string(),
                    }
                )
            }
        };
        write_output(dest, text.as_bytes());
        return;
    }

    if args.flag("-pubout") || args.flag("--pubout") {
        let spki = match &key {
            Key::Rsa(k) => AnyPublicKey::Rsa(k.public_key()).to_spki_pem(),
            Key::Ec(k) => AnyPublicKey::Ecdsa(k.public_key()).to_spki_pem(),
            Key::Ed25519(k) => AnyPublicKey::Ed25519(k.public_key()).to_spki_pem(),
            Key::X25519(k) => {
                AnyPublicKey::X25519(X25519PublicKey::from_bytes(k.public_key())).to_spki_pem()
            }
            Key::X448(k) => {
                AnyPublicKey::X448(X448PublicKey::from_bytes(k.public_key())).to_spki_pem()
            }
            Key::Ed448(k) => AnyPublicKey::Ed448(k.public_key()).to_spki_pem(),
            Key::MlDsa44(k) => k.public_key().to_spki_pem(),
            Key::MlDsa65(k) => k.public_key().to_spki_pem(),
            Key::MlDsa87(k) => k.public_key().to_spki_pem(),
            Key::MlKem512(k) => k.encapsulation_key().to_spki_pem(),
            Key::MlKem768(k) => k.encapsulation_key().to_spki_pem(),
            Key::MlKem1024(k) => k.encapsulation_key().to_spki_pem(),
            Key::SlhDsa(k) => k.public_key().to_spki_pem(),
            Key::Composite(k) => k.public_key().to_spki_pem(),
        };
        write_output(dest, spki.as_bytes());
        return;
    }

    // Preserve the traditional RSA and SEC1 defaults unless the caller
    // requests a PKCS#8 envelope explicitly.
    let pem = Zeroizing::new(match &key {
        Key::Rsa(_) if !args.flag("-pkcs8") => return write_output_with_mode(dest, &raw, true),
        Key::Rsa(k) => k.to_pkcs8_pem(),
        Key::Ec(k) if !args.flag("-pkcs8") => k.to_sec1_pem(),
        Key::Ec(k) => k.to_pkcs8_pem(),
        Key::X25519(k) => k.to_pkcs8_pem(),
        Key::X448(k) => k.to_pkcs8_pem(),
        Key::Ed25519(k) => k.to_pkcs8_pem(),
        Key::Ed448(k) => k.to_pkcs8_pem(),
        Key::MlDsa44(k) => k.to_pkcs8_pem(),
        Key::MlDsa65(k) => k.to_pkcs8_pem(),
        Key::MlDsa87(k) => k.to_pkcs8_pem(),
        Key::MlKem512(k) => k.to_pkcs8_pem(),
        Key::MlKem768(k) => k.to_pkcs8_pem(),
        Key::MlKem1024(k) => k.to_pkcs8_pem(),
        Key::SlhDsa(k) => k.to_pkcs8_pem(),
        Key::Composite(k) => {
            return write_output_with_mode(dest, k.to_pkcs8_pem().as_bytes(), true);
        }
    });
    write_output_with_mode(dest, pem.as_bytes(), true);
}
