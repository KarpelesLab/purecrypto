//! Streaming message authentication and tag verification.

use crate::util::{
    Args, die, parse_hex_flag, parse_usize_flag, read_secret_file, reject_extra_positionals,
    stream_input, to_hex_line, write_output,
};
use purecrypto::cipher::{Aes128, Aes256, AesCmac128, AesCmac256, AesGmac128, AesGmac256};
use purecrypto::ct::ConstantTimeEq;
use purecrypto::dispatch_digest;
use purecrypto::hash::{Blake2bMac, Blake2sMac, HashAlgorithm, Hmac, Kmac128, Kmac256, Mac};
use purecrypto::zeroize::Zeroizing;

const USAGE: &str =
    "usage: purecrypto mac -alg ALG -keyfile FILE [-in FILE] [-verify HEX | -out FILE] [-binary]
       purecrypto mac -list";

fn list() {
    let mut text = String::from("HMAC (hmac- prefix optional)\n");
    for alg in HashAlgorithm::ALL {
        let legacy = if alg.is_legacy() { " (legacy)" } else { "" };
        text.push_str(&format!("  hmac-{}{legacy}\n", alg.name()));
    }
    text.push_str("\nOther MACs\n  cmac gmac (-nonce HEX)\n  kmac128 kmac256 (-len N, -custom HEX)\n  blake2b-mac blake2s-mac (-len N)\n");
    write_output(None, text.as_bytes());
}

fn tag<M: Mac>(mut mac: M, input: Option<&str>, len: usize) -> Vec<u8> {
    stream_input(input, &mut |chunk| mac.update(chunk));
    let mut result = vec![0; len];
    mac.finalize_into(&mut result);
    result
}

fn compute(args: &Args, alg: &str, key: &[u8], input: Option<&str>) -> Vec<u8> {
    let lower = alg.to_ascii_lowercase();
    let alg = lower.as_str();
    if args.value("-nonce").is_some() && !matches!(alg, "gmac" | "aes-gmac") {
        die("-nonce requires GMAC");
    }
    if args.value("-custom").is_some() && !matches!(alg, "kmac128" | "kmac256") {
        die("-custom requires KMAC");
    }
    if args.value("-len").is_some()
        && !matches!(alg, "kmac128" | "kmac256" | "blake2b-mac" | "blake2s-mac")
    {
        die("-len requires KMAC or keyed BLAKE2");
    }
    let length = |default: usize, max: usize| {
        let len = args
            .value("-len")
            .map(|s| parse_usize_flag(s, "-len"))
            .unwrap_or(default);
        if !(purecrypto::hash::MIN_VARIABLE_TAG_LEN..=max).contains(&len) {
            die(format!(
                "{alg} -len must be between {} and {max} bytes",
                purecrypto::hash::MIN_VARIABLE_TAG_LEN
            ));
        }
        len
    };
    match alg {
        "cmac" | "aes-cmac" => match key.len() {
            16 => tag(
                AesCmac128::new(Aes128::new(key.try_into().unwrap())),
                input,
                16,
            ),
            32 => tag(
                AesCmac256::new(Aes256::new(key.try_into().unwrap())),
                input,
                16,
            ),
            _ => die("AES-CMAC key must be 16 bytes (AES-128) or 32 bytes (AES-256)"),
        },
        "gmac" | "aes-gmac" => {
            let nonce = args
                .value("-nonce")
                .map(|s| parse_hex_flag(s, "-nonce"))
                .unwrap_or_else(|| die("GMAC requires -nonce HEX (12 bytes)"));
            let nonce = nonce
                .as_slice()
                .try_into()
                .unwrap_or_else(|_| die("GMAC nonce must be 12 bytes"));
            match key.len() {
                16 => tag(
                    AesGmac128::new(Aes128::new(key.try_into().unwrap()), nonce),
                    input,
                    16,
                ),
                32 => tag(
                    AesGmac256::new(Aes256::new(key.try_into().unwrap()), nonce),
                    input,
                    16,
                ),
                _ => die("GMAC key must be 16 bytes (AES-128) or 32 bytes (AES-256)"),
            }
        }
        "kmac128" | "kmac256" => {
            let custom = args
                .value("-custom")
                .map(|s| parse_hex_flag(s, "-custom"))
                .unwrap_or_default();
            if alg == "kmac128" {
                tag(Kmac128::new(key, &custom), input, length(32, 65536))
            } else {
                tag(Kmac256::new(key, &custom), input, length(64, 65536))
            }
        }
        "blake2b-mac" | "blake2s-mac" => {
            if key.is_empty() {
                die("keyed BLAKE2 requires a non-empty key");
            }
            if alg == "blake2b-mac" {
                let n = length(64, 64);
                let mac = Blake2bMac::try_new(key, n)
                    .unwrap_or_else(|_| die("BLAKE2b key exceeds 64 bytes"));
                tag(mac, input, n)
            } else {
                let n = length(32, 32);
                let mac = Blake2sMac::try_new(key, n)
                    .unwrap_or_else(|_| die("BLAKE2s key exceeds 32 bytes"));
                tag(mac, input, n)
            }
        }
        _ => {
            let name = alg.strip_prefix("hmac-").unwrap_or(alg);
            let hash = HashAlgorithm::from_name(name)
                .unwrap_or_else(|| die(format!("unknown -alg: {alg}")));
            dispatch_digest!(hash, |D| { tag(Hmac::<D>::new(key), input, hash.output_len()) }, _ => die(format!("unknown -alg: {alg}")))
        }
    }
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &[
            "-alg", "-key", "-keyfile", "-nonce", "-in", "-out", "-verify", "-len", "-custom",
        ],
        &["-binary", "-list"],
        USAGE,
    );
    let pos = args.positionals();
    if args.flag("-list") {
        reject_extra_positionals(&pos, 0);
        return list();
    }
    let alg = args
        .value("-alg")
        .unwrap_or_else(|| die("missing -alg (try -alg hmac-sha256)"));
    let in_flag = args.value("-in");
    reject_extra_positionals(&pos, usize::from(in_flag.is_none()));
    let input = in_flag.or_else(|| pos.first().copied());
    let expected = args.value("-verify").map(|s| parse_hex_flag(s, "-verify"));
    if expected.is_some() && (args.flag("-binary") || args.value("-out").is_some()) {
        die("-verify cannot be combined with -binary or -out");
    }
    for path in [input, args.value("-keyfile")].into_iter().flatten() {
        crate::util::protect_key_file(path.as_ref(), args.value("-out"));
    }
    let key = Zeroizing::new(match (args.value("-key"), args.value("-keyfile")) {
        (Some(_), Some(_)) => die("use only one of -key and -keyfile"),
        (Some(hex), None) => {
            eprintln!(
                "purecrypto: warning: -key HEX exposes the key via /proc/<pid>/cmdline; prefer -keyfile FILE (raw bytes)"
            );
            parse_hex_flag(hex, "-key")
        }
        (None, Some(path)) => read_secret_file(path),
        (None, None) => die("missing -key HEX or -keyfile FILE (raw bytes)"),
    });
    let tag = compute(&args, alg, &key, input);
    drop(key);
    // Always use the algorithm's full configured length. A supplied
    // verification tag cannot select a shorter output length.
    if let Some(expected) = expected {
        if !bool::from(tag.as_slice().ct_eq(&expected)) {
            die("MAC verification failed");
        }
        write_output(None, b"OK\n");
    } else if args.flag("-binary") {
        write_output(args.value("-out"), &tag);
    } else {
        write_output(args.value("-out"), to_hex_line(&tag).as_bytes());
    }
}
