//! `purecrypto kex -alg X25519|X448|ECDH-P256|ECDH-P384|ECDH-P521 -key FILE -peer FILE -out FILE`
//! — derive a Diffie-Hellman shared secret.

use crate::pkey::raw_key;
use crate::util::{
    Args, die, read_input, read_secret_file, reject_extra_positionals, write_output_with_mode,
};
use purecrypto::ec::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, CurveId, X448PrivateKey, X25519PrivateKey,
};
use purecrypto::x509::AnyPublicKey;
use purecrypto::zeroize::Zeroizing;

fn peer_spki(bytes: &[u8]) -> AnyPublicKey {
    core::str::from_utf8(bytes)
        .ok()
        .and_then(|s| AnyPublicKey::from_spki_pem(s).ok())
        .unwrap_or_else(|| {
            die("-peer must be a matching SPKI public key PEM or supported raw public key")
        })
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-alg", "-key", "-peer", "-out"],
        &[],
        "usage: purecrypto kex -alg ALG -key FILE -peer FILE -out FILE",
    );
    reject_extra_positionals(&args.positionals(), 0);
    let alg = args
        .value("-alg")
        .or_else(|| args.value("--alg"))
        .unwrap_or_else(|| die("missing -alg X25519|X448|ECDH-P256|ECDH-P384|ECDH-P521"));
    let key_path = args
        .value("-key")
        .or_else(|| args.value("--key"))
        .unwrap_or_else(|| die("missing -key FILE"));
    let peer_path = args
        .value("-peer")
        .or_else(|| args.value("--peer"))
        .unwrap_or_else(|| die("missing -peer FILE"));
    let out_path = args
        .value("-out")
        .or_else(|| args.value("--out"))
        .unwrap_or_else(|| die("missing -out FILE"));

    // `-key` is private-key material: warn if the file is group/world-
    // readable. `-peer` is the counterparty's PUBLIC key — a plain read.
    let key_bytes = Zeroizing::new(read_secret_file(key_path));
    let peer_bytes = read_input(Some(peer_path));

    let alg = alg.to_ascii_uppercase();
    let secret = Zeroizing::new(match alg.as_str() {
        "X25519" => {
            let sk = if let Some(raw) = raw_key(&key_bytes) {
                X25519PrivateKey::from_bytes(*raw)
            } else {
                core::str::from_utf8(&key_bytes)
                    .ok()
                    .and_then(|pem| X25519PrivateKey::from_pkcs8_pem(pem).ok())
                    .unwrap_or_else(|| {
                        die("-key must be X25519 PKCS#8 PEM or a 32-byte scalar (raw or hex)")
                    })
            };
            let peer = match raw_key(&peer_bytes) {
                Some(raw) => *raw,
                None => match peer_spki(&peer_bytes) {
                    AnyPublicKey::X25519(pk) => pk.to_bytes(),
                    _ => die("-peer must be an X25519 public key"),
                },
            };
            Zeroizing::new(
                sk.diffie_hellman(&peer)
                    .unwrap_or_else(|e| die(format!("X25519: {e}"))),
            )
            .to_vec()
        }
        "X448" => {
            let sk = if let Some(raw) = raw_key(&key_bytes) {
                X448PrivateKey::from_bytes(*raw)
            } else {
                core::str::from_utf8(&key_bytes)
                    .ok()
                    .and_then(|pem| X448PrivateKey::from_pkcs8_pem(pem).ok())
                    .unwrap_or_else(|| {
                        die("-key must be X448 PKCS#8 PEM or a 56-byte scalar (raw or hex)")
                    })
            };
            let peer = match raw_key(&peer_bytes) {
                Some(raw) => *raw,
                None => match peer_spki(&peer_bytes) {
                    AnyPublicKey::X448(pk) => pk.to_bytes(),
                    _ => die("-peer must be an X448 public key"),
                },
            };
            Zeroizing::new(
                sk.diffie_hellman(&peer)
                    .unwrap_or_else(|e| die(format!("X448: {e}"))),
            )
            .to_vec()
        }
        a if a.starts_with("ECDH-") => {
            let want_curve = match a {
                "ECDH-P256" => CurveId::P256,
                "ECDH-P384" => CurveId::P384,
                "ECDH-P521" => CurveId::P521,
                "ECDH-SECP256K1" => CurveId::Secp256k1,
                _ => die(format!("unknown -alg: {a}")),
            };
            let key_pem = core::str::from_utf8(&key_bytes)
                .unwrap_or_else(|_| die("-key is not a UTF-8 PEM document"));
            let sk = BoxedEcdhPrivateKey::from_pkcs8_pem(key_pem)
                .or_else(|_| BoxedEcdsaPrivateKey::from_sec1_pem(key_pem).map(Into::into))
                .unwrap_or_else(|_| die("-key must be a SEC1 or PKCS#8 EC private key PEM"));
            if sk.curve() != want_curve {
                die(format!(
                    "-key is on the wrong curve for {a}: got {:?}, want {:?}",
                    sk.curve(),
                    want_curve
                ));
            }
            let peer_pk = match peer_spki(&peer_bytes) {
                AnyPublicKey::Ecdsa(k) if k.curve() == want_curve => k,
                AnyPublicKey::Ecdsa(k) => die(format!(
                    "-peer is on curve {:?}, expected {:?}",
                    k.curve(),
                    want_curve
                )),
                _ => die("-peer must be an ECDSA SPKI on the matching curve"),
            };
            sk.diffie_hellman(&peer_pk)
                .unwrap_or_else(|e| die(format!("ECDH derivation failed: {e}")))
        }
        other => die(format!("unknown -alg: {other}")),
    });
    drop(key_bytes);
    write_output_with_mode(Some(out_path), &secret, true);
}
