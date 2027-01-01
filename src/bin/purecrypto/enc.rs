//! `purecrypto enc` — AEAD encryption / decryption and AES-KW/KWP key wrapping.
//!
//! Key/AAD material can be supplied either as hex on argv (`-key HEX`,
//! `-aad HEX`) or as the raw contents of a file (`-keyfile FILE`,
//! `-aadfile FILE`). The argv forms still work for backwards compatibility
//! but emit a warning to stderr, since they leak to `/proc/<pid>/cmdline`.

use crate::util::{
    Args, die, parse_hex_flag, protect_key_file, read_input, read_secret_file,
    reject_extra_positionals, write_output_with_mode, zero_buf,
};
use purecrypto::ascon::AsconAead128;
use purecrypto::cipher::{
    AeadError, Aegis128L, Aegis256, Aes128, Aes128Ccm, Aes128Ccm8, Aes128Gcm, Aes128Kw, Aes128Kwp,
    Aes256, Aes256Ccm, Aes256Ccm8, Aes256Gcm, Aes256Kw, Aes256Kwp, AesGcmSiv, AesSiv,
    ChaCha20Poly1305, XChaCha20Poly1305,
};
use purecrypto::zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum Algo {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20P1305,
    Aes128Ccm,
    Aes256Ccm,
    Aes128Ccm8,
    Aes256Ccm8,
    Aes128GcmSiv,
    Aes256GcmSiv,
    XChaCha20P1305,
    Aes128Siv,
    Aes256Siv,
    Aegis128L,
    Aegis256,
    AsconAead128,
    Aes128Kw,
    Aes256Kw,
    Aes128Kwp,
    Aes256Kwp,
}

fn parse_alg(name: &str) -> Option<Algo> {
    let up = name.to_ascii_uppercase();
    let n = up.replace('_', "-");
    Some(match n.as_str() {
        "AES-128-GCM" => Algo::Aes128Gcm,
        "AES-256-GCM" => Algo::Aes256Gcm,
        "CHACHA20-POLY1305" => Algo::ChaCha20P1305,
        "AES-128-CCM" => Algo::Aes128Ccm,
        "AES-256-CCM" => Algo::Aes256Ccm,
        "AES-128-CCM8" => Algo::Aes128Ccm8,
        "AES-256-CCM8" => Algo::Aes256Ccm8,
        "AES-128-GCM-SIV" => Algo::Aes128GcmSiv,
        "AES-256-GCM-SIV" => Algo::Aes256GcmSiv,
        "XCHACHA20-POLY1305" => Algo::XChaCha20P1305,
        "AES-128-SIV" => Algo::Aes128Siv,
        "AES-256-SIV" => Algo::Aes256Siv,
        "AEGIS-128L" => Algo::Aegis128L,
        "AEGIS-256" => Algo::Aegis256,
        "ASCON-AEAD128" => Algo::AsconAead128,
        "AES-128-KW" | "AES-KW-128" => Algo::Aes128Kw,
        "AES-256-KW" | "AES-KW-256" => Algo::Aes256Kw,
        "AES-128-KWP" | "AES-KWP-128" => Algo::Aes128Kwp,
        "AES-256-KWP" | "AES-KWP-256" => Algo::Aes256Kwp,
        _ => return None,
    })
}

/// Whether reusing a nonce under `alg` is catastrophic rather than merely
/// bad practice.
///
/// The counter-mode AEADs (GCM, CCM, ChaCha20/XChaCha20-Poly1305, AEGIS,
/// Ascon) derive their keystream from (key, nonce) alone: a repeat XORs two
/// plaintexts together and, for the polynomial MACs, leaks the authentication
/// key outright, so an attacker can forge arbitrary further messages. The
/// SIV constructions (AES-GCM-SIV, AES-SIV) are nonce-misuse resistant by
/// design — a repeat leaks only that the two plaintexts were equal — and are
/// deliberately not warned about.
fn nonce_reuse_is_catastrophic(alg: Algo) -> bool {
    !matches!(
        alg,
        Algo::Aes128GcmSiv | Algo::Aes256GcmSiv | Algo::Aes128Siv | Algo::Aes256Siv
    )
}

fn key_size(alg: Algo) -> usize {
    match alg {
        Algo::Aes128Gcm
        | Algo::Aes128Ccm
        | Algo::Aes128Ccm8
        | Algo::Aes128GcmSiv
        | Algo::Aegis128L
        | Algo::AsconAead128
        | Algo::Aes128Kw
        | Algo::Aes128Kwp => 16,
        Algo::ChaCha20P1305
        | Algo::XChaCha20P1305
        | Algo::Aes256Gcm
        | Algo::Aes256Ccm
        | Algo::Aes256Ccm8
        | Algo::Aes256GcmSiv
        | Algo::Aes128Siv
        | Algo::Aegis256
        | Algo::Aes256Kw
        | Algo::Aes256Kwp => 32,
        // AES-SIV uses a double-length key: 64 bytes selects AES-256-SIV.
        Algo::Aes256Siv => 64,
    }
}

/// Unwraps a fallible AEAD encrypt (AES-GCM / AES-CCM take the nonce as a
/// slice and judge its length themselves), turning a rejected nonce or
/// input length into a clean `die()` rather than a panic.
fn aead_tag<const N: usize>(alg_name: &str, res: Result<[u8; N], AeadError>) -> [u8; N] {
    res.unwrap_or_else(|e| aead_die(alg_name, e))
}

/// The decrypt-side twin of [`aead_tag`]: `true` verified, `false` tag
/// mismatch, and a clean `die()` for a nonce or input length the mode
/// rejects.
fn aead_ok(alg_name: &str, res: Result<(), AeadError>) -> bool {
    match res {
        Ok(()) => true,
        Err(AeadError::TagMismatch) => false,
        Err(e) => aead_die(alg_name, e),
    }
}

/// Dies on an AEAD parameter the mode rejected. The library's error text is
/// mode-neutral; a nonce-length rejection is the one an operator hits by
/// hand, so spell out the accepted range for the mode instead.
fn aead_die(alg_name: &str, e: AeadError) -> ! {
    match e {
        AeadError::InvalidNonceLength if alg_name.contains("CCM") => die(format!(
            "{alg_name}: AES-CCM nonce must be 7..=13 bytes (12 recommended)"
        )),
        AeadError::InvalidNonceLength => die(format!(
            "{alg_name}: nonce must be at least 1 byte (12 recommended)"
        )),
        e => die(format!("{alg_name}: {e}")),
    }
}

/// The RFC 5297 header vector AES-SIV authenticates: the associated data
/// (when there is any) followed by the nonce, each its own S2V component —
/// the layout §3 of the RFC gives for nonce-based use, with the nonce last.
/// With no AAD the vector is the nonce alone, which is what `enc` always
/// produced, so AAD-less ciphertexts stay readable.
///
/// The AAD used to be left out entirely: `-aad` / `-aadfile` were parsed
/// and then dropped, so an AES-SIV ciphertext was not bound to them and
/// decrypted under any `-aad` at all.
fn siv_headers<'a>(aad: &'a [u8], nonce: &'a [u8]) -> Vec<&'a [u8]> {
    if aad.is_empty() {
        vec![nonce]
    } else {
        vec![aad, nonce]
    }
}

fn aead_encrypt(alg: Algo, key: &[u8], nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) {
    let tag = match alg {
        Algo::Aes128Gcm => {
            let k: [u8; 16] = key.try_into().expect("aes-128 key length");
            let res = Aes128Gcm::new(Aes128::new(&k)).try_encrypt(nonce, aad, buf.as_mut_slice());
            aead_tag("AES-128-GCM", res)
        }
        Algo::Aes256Gcm => {
            let k: [u8; 32] = key.try_into().expect("aes-256 key length");
            let res = Aes256Gcm::new(Aes256::new(&k)).try_encrypt(nonce, aad, buf.as_mut_slice());
            aead_tag("AES-256-GCM", res)
        }
        Algo::ChaCha20P1305 => {
            let k: [u8; 32] = key.try_into().expect("chacha20-poly1305 key length");
            let n: [u8; 12] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 12 bytes"));
            ChaCha20Poly1305::new(&k).encrypt(&n, aad, buf.as_mut_slice())
        }
        Algo::Aes128Ccm => {
            let k: [u8; 16] = key.try_into().expect("aes-128 key length");
            let res = Aes128Ccm::new(Aes128::new(&k)).try_encrypt(nonce, aad, buf.as_mut_slice());
            aead_tag("AES-128-CCM", res)
        }
        Algo::Aes256Ccm => {
            let k: [u8; 32] = key.try_into().expect("aes-256 key length");
            let res = Aes256Ccm::new(Aes256::new(&k)).try_encrypt(nonce, aad, buf.as_mut_slice());
            aead_tag("AES-256-CCM", res)
        }
        Algo::Aes128Ccm8 => {
            let k: [u8; 16] = key.try_into().expect("aes-128 key length");
            let res = Aes128Ccm8::new(Aes128::new(&k)).try_encrypt(nonce, aad, buf.as_mut_slice());
            // CCM8 has an 8-byte tag: append it as-is (the decrypt side
            // splits on `tag_len`).
            buf.extend_from_slice(&aead_tag("AES-128-CCM8", res));
            return;
        }
        Algo::Aes256Ccm8 => {
            let k: [u8; 32] = key.try_into().expect("aes-256 key length");
            let res = Aes256Ccm8::new(Aes256::new(&k)).try_encrypt(nonce, aad, buf.as_mut_slice());
            buf.extend_from_slice(&aead_tag("AES-256-CCM8", res));
            return;
        }
        Algo::Aes128GcmSiv | Algo::Aes256GcmSiv => {
            let n: [u8; 12] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 12 bytes for AES-GCM-SIV"));
            // `key_size` already matched the key to the algorithm; `try_new`
            // re-checks so the two tables can never drift into a panic.
            AesGcmSiv::try_new(key)
                .unwrap_or_else(|e| die(format!("AES-GCM-SIV: {e}")))
                .encrypt(&n, aad, buf.as_mut_slice())
        }
        Algo::XChaCha20P1305 => {
            let k: [u8; 32] = key.try_into().expect("xchacha20-poly1305 key length");
            let n: [u8; 24] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 24 bytes for XChaCha20-Poly1305"));
            XChaCha20Poly1305::new(&k).encrypt(&n, aad, buf.as_mut_slice())
        }
        Algo::Aes128Siv | Algo::Aes256Siv => {
            // AES-SIV is deterministic: the AAD and the nonce are supplied
            // as associated-data headers (see `siv_headers`) and the output
            // is `V ‖ ciphertext`.
            let siv = AesSiv::try_new(key).unwrap_or_else(|e| die(format!("AES-SIV: {e}")));
            let out = siv
                .try_seal(&siv_headers(aad, nonce), buf.as_slice())
                .unwrap_or_else(|e| die(format!("AES-SIV: {e}")));
            *buf = out;
            return;
        }
        Algo::Aegis128L => {
            let k: [u8; 16] = key.try_into().expect("aegis-128l key length");
            let n: [u8; 16] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 16 bytes for AEGIS-128L"));
            Aegis128L::new(&k).encrypt(&n, aad, buf.as_mut_slice())
        }
        Algo::Aegis256 => {
            let k: [u8; 32] = key.try_into().expect("aegis-256 key length");
            let n: [u8; 32] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 32 bytes for AEGIS-256"));
            Aegis256::new(&k).encrypt(&n, aad, buf.as_mut_slice())
        }
        Algo::AsconAead128 => {
            let k: [u8; 16] = key.try_into().expect("ascon-aead128 key length");
            let n: [u8; 16] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 16 bytes for ASCON-AEAD128"));
            AsconAead128::new(&k).encrypt(&n, aad, buf.as_mut_slice())
        }
        _ => unreachable!("aead_encrypt only called for AEAD algs"),
    };
    buf.extend_from_slice(&tag);
}

fn aead_decrypt(alg: Algo, key: &[u8], nonce: &[u8], aad: &[u8], ct_and_tag: &[u8]) -> Vec<u8> {
    // AES-SIV's output is `V ‖ ciphertext` (V prepended), with the AAD and the
    // nonce passed as associated-data headers; handle it before the
    // append-tag path.
    if let Algo::Aes128Siv | Algo::Aes256Siv = alg {
        let siv = AesSiv::try_new(key).unwrap_or_else(|e| die(format!("AES-SIV: {e}")));
        return match siv.try_open(&siv_headers(aad, nonce), ct_and_tag) {
            Ok(pt) => pt,
            Err(AeadError::TagMismatch) => die("authentication tag verification failed"),
            Err(e) => die(format!("AES-SIV: {e}")),
        };
    }
    let tag_len = match alg {
        Algo::Aes128Ccm8 | Algo::Aes256Ccm8 => 8,
        _ => 16,
    };
    if ct_and_tag.len() < tag_len {
        die("ciphertext shorter than the authentication tag");
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - tag_len);
    let mut buf = ct.to_vec();
    let ok = match alg {
        Algo::Aes128Gcm => {
            let k: [u8; 16] = key.try_into().expect("aes-128 key length");
            let t: [u8; 16] = tag.try_into().unwrap();
            let res = Aes128Gcm::new(Aes128::new(&k)).try_decrypt(nonce, aad, &mut buf, &t);
            aead_ok("AES-128-GCM", res)
        }
        Algo::Aes256Gcm => {
            let k: [u8; 32] = key.try_into().expect("aes-256 key length");
            let t: [u8; 16] = tag.try_into().unwrap();
            let res = Aes256Gcm::new(Aes256::new(&k)).try_decrypt(nonce, aad, &mut buf, &t);
            aead_ok("AES-256-GCM", res)
        }
        Algo::ChaCha20P1305 => {
            let k: [u8; 32] = key.try_into().expect("chacha20 key length");
            let n: [u8; 12] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 12 bytes"));
            let t: [u8; 16] = tag.try_into().unwrap();
            ChaCha20Poly1305::new(&k)
                .decrypt(&n, aad, &mut buf, &t)
                .is_ok()
        }
        Algo::Aes128Ccm => {
            let k: [u8; 16] = key.try_into().expect("aes-128 key length");
            let t: [u8; 16] = tag.try_into().unwrap();
            let res = Aes128Ccm::new(Aes128::new(&k)).try_decrypt(nonce, aad, &mut buf, &t);
            aead_ok("AES-128-CCM", res)
        }
        Algo::Aes256Ccm => {
            let k: [u8; 32] = key.try_into().expect("aes-256 key length");
            let t: [u8; 16] = tag.try_into().unwrap();
            let res = Aes256Ccm::new(Aes256::new(&k)).try_decrypt(nonce, aad, &mut buf, &t);
            aead_ok("AES-256-CCM", res)
        }
        Algo::Aes128Ccm8 => {
            let k: [u8; 16] = key.try_into().expect("aes-128 key length");
            let t: [u8; 8] = tag.try_into().unwrap();
            let res = Aes128Ccm8::new(Aes128::new(&k)).try_decrypt(nonce, aad, &mut buf, &t);
            aead_ok("AES-128-CCM8", res)
        }
        Algo::Aes256Ccm8 => {
            let k: [u8; 32] = key.try_into().expect("aes-256 key length");
            let t: [u8; 8] = tag.try_into().unwrap();
            let res = Aes256Ccm8::new(Aes256::new(&k)).try_decrypt(nonce, aad, &mut buf, &t);
            aead_ok("AES-256-CCM8", res)
        }
        Algo::Aes128GcmSiv | Algo::Aes256GcmSiv => {
            let n: [u8; 12] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 12 bytes for AES-GCM-SIV"));
            let t: [u8; 16] = tag.try_into().unwrap();
            AesGcmSiv::try_new(key)
                .unwrap_or_else(|e| die(format!("AES-GCM-SIV: {e}")))
                .decrypt(&n, aad, &mut buf, &t)
                .is_ok()
        }
        Algo::XChaCha20P1305 => {
            let k: [u8; 32] = key.try_into().expect("xchacha20 key length");
            let n: [u8; 24] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 24 bytes for XChaCha20-Poly1305"));
            let t: [u8; 16] = tag.try_into().unwrap();
            XChaCha20Poly1305::new(&k)
                .decrypt(&n, aad, &mut buf, &t)
                .is_ok()
        }
        Algo::Aegis128L => {
            let k: [u8; 16] = key.try_into().expect("aegis-128l key length");
            let n: [u8; 16] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 16 bytes for AEGIS-128L"));
            let t: [u8; 16] = tag.try_into().unwrap();
            Aegis128L::new(&k).decrypt(&n, aad, &mut buf, &t).is_ok()
        }
        Algo::Aegis256 => {
            let k: [u8; 32] = key.try_into().expect("aegis-256 key length");
            let n: [u8; 32] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 32 bytes for AEGIS-256"));
            let t: [u8; 16] = tag.try_into().unwrap();
            Aegis256::new(&k).decrypt(&n, aad, &mut buf, &t).is_ok()
        }
        Algo::AsconAead128 => {
            let k: [u8; 16] = key.try_into().expect("ascon-aead128 key length");
            let n: [u8; 16] = nonce
                .try_into()
                .unwrap_or_else(|_| die("nonce must be 16 bytes for ASCON-AEAD128"));
            let t: [u8; 16] = tag.try_into().unwrap();
            AsconAead128::new(&k).decrypt(&n, aad, &mut buf, &t).is_ok()
        }
        _ => unreachable!("aead_decrypt only called for AEAD algs"),
    };
    if !ok {
        die("authentication tag verification failed");
    }
    buf
}

fn kw_wrap(alg: Algo, kek: &[u8], plaintext: &[u8]) -> Vec<u8> {
    match alg {
        Algo::Aes128Kw => {
            let k: [u8; 16] = kek.try_into().expect("aes-128 kek length");
            let mut out = vec![0u8; plaintext.len() + 8];
            Aes128Kw::new(Aes128::new(&k))
                .wrap(plaintext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KW wrap failed: {e}")));
            out
        }
        Algo::Aes256Kw => {
            let k: [u8; 32] = kek.try_into().expect("aes-256 kek length");
            let mut out = vec![0u8; plaintext.len() + 8];
            Aes256Kw::new(Aes256::new(&k))
                .wrap(plaintext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KW wrap failed: {e}")));
            out
        }
        Algo::Aes128Kwp => {
            let k: [u8; 16] = kek.try_into().expect("aes-128 kek length");
            let padded = plaintext.len().div_ceil(8) * 8;
            let mut out = vec![0u8; padded + 8];
            Aes128Kwp::new(Aes128::new(&k))
                .wrap(plaintext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KWP wrap failed: {e}")));
            out
        }
        Algo::Aes256Kwp => {
            let k: [u8; 32] = kek.try_into().expect("aes-256 kek length");
            let padded = plaintext.len().div_ceil(8) * 8;
            let mut out = vec![0u8; padded + 8];
            Aes256Kwp::new(Aes256::new(&k))
                .wrap(plaintext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KWP wrap failed: {e}")));
            out
        }
        _ => unreachable!("kw_wrap only for KW/KWP algs"),
    }
}

fn kw_unwrap(alg: Algo, kek: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    match alg {
        Algo::Aes128Kw => {
            if ciphertext.len() < 24 {
                die("AES-KW ciphertext too short");
            }
            let k: [u8; 16] = kek.try_into().expect("aes-128 kek length");
            let mut out = vec![0u8; ciphertext.len() - 8];
            Aes128Kw::new(Aes128::new(&k))
                .unwrap(ciphertext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KW unwrap failed: {e}")));
            out
        }
        Algo::Aes256Kw => {
            if ciphertext.len() < 24 {
                die("AES-KW ciphertext too short");
            }
            let k: [u8; 32] = kek.try_into().expect("aes-256 kek length");
            let mut out = vec![0u8; ciphertext.len() - 8];
            Aes256Kw::new(Aes256::new(&k))
                .unwrap(ciphertext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KW unwrap failed: {e}")));
            out
        }
        Algo::Aes128Kwp => {
            if ciphertext.len() < 16 {
                die("AES-KWP ciphertext too short");
            }
            let k: [u8; 16] = kek.try_into().expect("aes-128 kek length");
            let mut out = vec![0u8; ciphertext.len() - 8];
            let n = Aes128Kwp::new(Aes128::new(&k))
                .unwrap(ciphertext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KWP unwrap failed: {e}")));
            out.truncate(n);
            out
        }
        Algo::Aes256Kwp => {
            if ciphertext.len() < 16 {
                die("AES-KWP ciphertext too short");
            }
            let k: [u8; 32] = kek.try_into().expect("aes-256 kek length");
            let mut out = vec![0u8; ciphertext.len() - 8];
            let n = Aes256Kwp::new(Aes256::new(&k))
                .unwrap(ciphertext, &mut out)
                .unwrap_or_else(|e| die(format!("AES-KWP unwrap failed: {e}")));
            out.truncate(n);
            out
        }
        _ => unreachable!("kw_unwrap only for KW/KWP algs"),
    }
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &[
            "-alg", "-key", "-keyfile", "-in", "-out", "-nonce", "-iv", "-aad", "-aadfile",
        ],
        &["-d", "-decrypt"],
        "usage: purecrypto enc -alg ALG -keyfile FILE [-nonce HEX] [-d] [-in FILE] [-out FILE]",
    );
    // `enc` takes no positional arguments: the input is `-in` (default
    // stdin). A stray one used to be ignored.
    reject_extra_positionals(&args.positionals(), 0);
    let alg_name = args
        .value("-alg")
        .or_else(|| args.value("--alg"))
        .unwrap_or_else(|| die("missing -alg (e.g. AES-256-GCM, CHACHA20-POLY1305, AES-256-KW)"));
    let alg = parse_alg(alg_name).unwrap_or_else(|| die(format!("unknown -alg: {alg_name}")));

    // The ciphertext must not land on the only copy of the key (or of the
    // AAD) that opens it again.
    let dest = args.value("-out").or_else(|| args.value("--out"));
    for path in [args.value("-keyfile"), args.value("-aadfile")]
        .into_iter()
        .flatten()
    {
        protect_key_file(path.as_ref(), dest);
    }

    // Key: prefer `-keyfile FILE` (raw bytes), fall back to `-key HEX` with a
    // deprecation warning since argv is world-readable via /proc/<pid>/cmdline.
    let mut key = if let Some(hex) = args.value("-key").or_else(|| args.value("--key")) {
        eprintln!(
            "purecrypto: warning: -key HEX exposes the key via /proc/<pid>/cmdline; \
             prefer -keyfile FILE (raw bytes)"
        );
        parse_hex_flag(hex, "-key")
    } else if let Some(path) = args.value("-keyfile").or_else(|| args.value("--keyfile")) {
        read_secret_file(path)
    } else {
        die("missing -key HEX or -keyfile FILE (raw bytes)");
    };
    if key.len() != key_size(alg) {
        zero_buf(&mut key);
        die(format!(
            "wrong key length for {alg_name}: expected {} bytes, got {}",
            key_size(alg),
            key.len()
        ));
    }

    let in_path = args.value("-in").or_else(|| args.value("--in"));
    let input = read_input(in_path);
    let decrypt = args.flag("-d") || args.flag("--decrypt");
    // AAD: same convention as the key — `-aadfile FILE` is preferred over the
    // argv `-aad HEX` form. Associated data is authenticated, not secret, so
    // the file is read like any other input: no permission warning.
    let aad = if let Some(hex) = args.value("-aad").or_else(|| args.value("--aad")) {
        eprintln!(
            "purecrypto: warning: -aad HEX exposes the AAD via /proc/<pid>/cmdline; \
             prefer -aadfile FILE (raw bytes)"
        );
        parse_hex_flag(hex, "-aad")
    } else if let Some(path) = args.value("-aadfile").or_else(|| args.value("--aadfile")) {
        read_input(Some(path))
    } else {
        Vec::new()
    };

    let result = match alg {
        Algo::Aes128Kw | Algo::Aes256Kw | Algo::Aes128Kwp | Algo::Aes256Kwp => {
            // AES key wrap has no associated-data input (RFC 3394 / 5649).
            // Accepting `-aad` and dropping it would leave the caller
            // believing the wrapped key is bound to it.
            if !aad.is_empty() {
                zero_buf(&mut key);
                die(format!(
                    "{alg_name} has no associated data: -aad / -aadfile cannot be used with \
                     AES key wrap"
                ));
            }
            if decrypt {
                // An AES-KW/KWP unwrap recovers KEY MATERIAL: write it like
                // the kem/kex secrets (0600, create_new, refuse a TTY) rather
                // than a world-readable 0644 file, and wipe the buffer.
                let unwrapped = Zeroizing::new(kw_unwrap(alg, &key, &input));
                zero_buf(&mut key);
                write_output_with_mode(dest, &unwrapped, /* private = */ true);
                return;
            }
            kw_wrap(alg, &key, &input)
        }
        _ => {
            let nonce = args
                .value("-nonce")
                .or_else(|| args.value("--iv"))
                .map(|h| parse_hex_flag(h, "-nonce"))
                .unwrap_or_else(|| {
                    zero_buf(&mut key);
                    die("missing -nonce HEX (12 bytes for GCM/ChaCha20-Poly1305)")
                });
            // The fixed-size nonce AEADs reject an empty nonce via
            // `try_into`, and AES-GCM / AES-CCM via their fallible API. The
            // one mode that would accept it is AES-SIV, where `-nonce` is a
            // free-form associated-data header — an empty one turns a
            // nonce-based invocation into a deterministic one, which is
            // never what an `enc` user meant. Refuse it for every mode so
            // the message is uniform.
            if nonce.is_empty() {
                zero_buf(&mut key);
                die("-nonce must not be empty");
            }
            // The nonce comes from the user, so nothing here can stop them
            // reusing one. For the counter-mode AEADs that is not a
            // degradation but a total break: a repeated (key, nonce) under
            // GCM or ChaCha20-Poly1305 XORs two plaintexts under one
            // keystream and leaks the polynomial authentication key, which
            // forges further messages. The misuse-resistant modes (GCM-SIV,
            // AES-SIV) and the nonce-hiding ones are not warned about.
            if !decrypt && nonce_reuse_is_catastrophic(alg) {
                eprintln!(
                    "purecrypto: warning: {alg_name} needs a nonce that is NEVER reused with \
                     the same key — a repeat reveals both plaintexts and the authentication \
                     key. Draw a fresh one per message with `purecrypto rand {}`.",
                    nonce.len()
                );
            }
            if decrypt {
                aead_decrypt(alg, &key, &nonce, &aad, &input)
            } else {
                let mut buf = input;
                aead_encrypt(alg, &key, &nonce, &aad, &mut buf);
                buf
            }
        }
    };

    zero_buf(&mut key);
    // Decrypted plaintext is exactly what the encryption protected: write it
    // like other secrets (0600 + create_new for a file, no raw bytes to a
    // terminal without `-out -`) and wipe the buffer afterwards.
    let result = Zeroizing::new(result);
    write_output_with_mode(dest, &result, /* private = */ decrypt);
}
