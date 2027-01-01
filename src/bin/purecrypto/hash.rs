//! `purecrypto hash <algorithm> [file]` — hash a file or stdin.

use crate::codec::{Expected, OutputFormat};
use crate::util::{
    Args, die, parse_hex_flag, parse_usize_flag, reject_extra_positionals, stream_input,
    write_output,
};
use purecrypto::ascon::{AsconCxof128, AsconHash256, AsconXof128};
use purecrypto::hash::{self, Digest, ExtendableOutput, HashAlgorithm, MultiHasher, XofReader};

const MAX_XOF_BYTES: usize = 1 << 30;
const USAGE: &str =
    "usage: purecrypto hash ALGORITHM [FILE] [-binary | -base64 | -base64url] [-out FILE] [-len BYTES] [-custom HEX]
       purecrypto hash ALGORITHM [FILE] -verify DIGEST [-base64 | -base64url] [-len BYTES] [-custom HEX]
       purecrypto hash ALGORITHM [FILE] -verify-file FILE [-binary | -base64 | -base64url] [-len BYTES] [-custom HEX]
       purecrypto hash ALGORITHM,ALGORITHM,... [FILE] [-base64 | -base64url] [-out FILE]
       purecrypto hash -list";

fn list() {
    let mut text = String::from("Fixed-output digests (bytes)\n");
    for alg in HashAlgorithm::ALL {
        let legacy = if alg.is_legacy() { " (legacy)" } else { "" };
        text.push_str(&format!("  {} {}{legacy}\n", alg.name(), alg.output_len()));
    }
    text.push_str("  ascon-hash256 32\n\nExtendable output (-len BYTES)\n  shake128 shake256 cshake128 cshake256\n  turboshake128 turboshake256 ascon-xof128 ascon-cxof128\n  blake3 (default 32) k12 (default 32) m14 (default 64)\n");
    write_output(None, text.as_bytes());
}

fn multi(args: &Args, format: OutputFormat, names: &str, input: Option<&str>) {
    if args.flag("-binary")
        || ["-verify", "-verify-file", "-custom", "-len"]
            .iter()
            .any(|flag| args.value(flag).is_some())
    {
        die("multiple digests require fixed lengths and text output without verification");
    }
    let mut algs = Vec::new();
    for name in names.split(',') {
        let alg = HashAlgorithm::from_name(name).unwrap_or_else(|| {
            die(format!(
                "unknown fixed digest: {}",
                crate::util::terminal_safe(name)
            ))
        });
        if algs.contains(&alg) {
            die(format!("duplicate digest: {}", alg.name()));
        }
        algs.push(alg);
    }
    let mut hashes = MultiHasher::new(&algs);
    stream_input(input, &mut |chunk| hashes.update(chunk));
    let mut text = String::new();
    for (alg, digest) in algs.iter().zip(hashes.finalize()) {
        text.push_str(&format!(
            "{}  {}\n",
            alg.name(),
            format.text(digest.as_slice())
        ));
    }
    write_output(args.value("-out"), text.as_bytes());
}

fn verify(matches: bool) {
    if !matches {
        die("digest mismatch");
    }
    write_output(None, b"OK\n");
}

/// Absorb the entire input before opening the destination.
fn xof(
    args: &Args,
    format: OutputFormat,
    alg: &str,
    input: Option<&str>,
    expected: Option<Expected>,
) {
    let default = match alg {
        "blake3" | "k12" => Some(32),
        "m14" => Some(64),
        _ => None,
    };
    let len = args
        .value("-len")
        .map(|s| parse_usize_flag(s, "-len"))
        .or(default)
        .unwrap_or_else(|| die(format!("{alg} requires -len N (output bytes)")));
    if len > MAX_XOF_BYTES {
        die(format!("-len {len} exceeds the {MAX_XOF_BYTES}-byte cap"));
    }
    if expected.is_some() && len == 0
        || matches!(&expected, Some(Expected::Value(bytes)) if bytes.len() != len)
    {
        die("verification requires a nonempty digest matching the requested length");
    }
    let custom = args
        .value("-custom")
        .map(|s| {
            if !matches!(
                alg,
                "cshake128" | "cshake256" | "k12" | "m14" | "ascon-cxof128"
            ) {
                die(format!("{alg} does not support -custom"));
            }
            parse_hex_flag(s, "-custom")
        })
        .unwrap_or_default();
    // The customizable XOFs have distinct constructors but share the
    // incremental update and XofReader interfaces.
    macro_rules! absorb {
        ($state:expr) => {{
            let mut state = $state;
            stream_input(input, &mut |chunk| state.update(chunk));
            let mut reader = state.finalize_xof();
            emit_xof(args, format, &mut reader, len, expected);
        }};
    }
    match alg {
        "shake128" => absorb!(hash::Shake128::new()),
        "shake256" => absorb!(hash::Shake256::new()),
        "cshake128" => absorb!(hash::CShake128::new(b"", &custom)),
        "cshake256" => absorb!(hash::CShake256::new(b"", &custom)),
        "turboshake128" => absorb!(hash::TurboShake128::new(0x1f)),
        "turboshake256" => absorb!(hash::TurboShake256::new(0x1f)),
        "k12" => absorb!(hash::KangarooTwelve::new(&custom)),
        "m14" => absorb!(hash::MarsupilamiFourteen::new(&custom)),
        "blake3" => absorb!(hash::Blake3::new()),
        "ascon-xof128" => absorb!(AsconXof128::new()),
        "ascon-cxof128" => {
            if custom.len() > AsconCxof128::MAX_CUSTOMIZATION_LEN {
                die(format!(
                    "ascon-cxof128 customization string must be at most {} bytes",
                    AsconCxof128::MAX_CUSTOMIZATION_LEN
                ));
            }
            absorb!(AsconCxof128::new(&custom));
        }
        _ => die(format!("unknown hash algorithm: {alg}")),
    }
}

fn emit_xof(
    args: &Args,
    format: OutputFormat,
    reader: &mut dyn XofReader,
    len: usize,
    expected: Option<Expected>,
) {
    if let Some(expected) = expected {
        return verify(expected.matches_generated(len, |chunk| reader.read(chunk)));
    }
    format.generate(args.value("-out"), false, len, |buf| reader.read(buf));
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-out", "-len", "-custom", "-verify", "-verify-file"],
        &["-binary", "-base64", "-base64url", "-list"],
        USAGE,
    );
    let pos = args.positionals();
    let format = OutputFormat::from_args(&args);
    let expected = format.expected(&args);
    if args.flag("-list") {
        reject_extra_positionals(&pos, 0);
        return list();
    }
    let Some(&alg) = pos.first() else { die(USAGE) };
    reject_extra_positionals(&pos, 2);
    let input = pos.get(1).copied();
    if let Some(path) = input {
        crate::util::protect_key_file(path.as_ref(), args.value("-out"));
    }
    if alg.contains(',') {
        return multi(&args, format, alg, input);
    }
    let name = alg.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "ascon-xof128"
            | "ascon-cxof128"
            | "shake128"
            | "shake256"
            | "cshake128"
            | "cshake256"
            | "turboshake128"
            | "turboshake256"
            | "k12"
            | "m14"
            | "blake3"
    ) {
        return xof(&args, format, &name, input, expected);
    }
    if args.value("-len").is_some() || args.value("-custom").is_some() {
        die("-len and -custom require an extendable-output algorithm (see hash -list)");
    }
    let out = if let Some(alg) = HashAlgorithm::from_name(alg) {
        let mut h = alg.hasher();
        stream_input(input, &mut |chunk| h.update(chunk));
        h.finalize().as_slice().to_vec()
    } else if name == "ascon-hash256" {
        let mut h = AsconHash256::new();
        stream_input(input, &mut |chunk| h.update(chunk));
        h.finalize().to_vec()
    } else {
        die(format!("unknown hash algorithm: {alg}"));
    };
    if let Some(expected) = expected {
        return verify(expected.matches(&out));
    }
    format.write(args.value("-out"), false, &out);
}
