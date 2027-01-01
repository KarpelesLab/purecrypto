//! Streaming checksums in GNU untagged and BSD tagged formats.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use crate::util::{
    Args, STREAM_BUFFER, claim_stdin, die, hex_pair, protect_key_file, reject_extra_positionals,
    stream_with_buffer, terminal_safe, write_output,
};
use purecrypto::der::Base64;
use purecrypto::hash::{HashAlgorithm, HashOutput};

const USAGE: &str =
    "usage: purecrypto sum ALGORITHM [FILE ...] [-binary | -tag] [-base64] [-zero] [-out FILE]
       purecrypto sum ALGORITHM -check [MANIFEST] [-quiet | -status] [-ignore-missing] [-zero]
       Use - for stdin. Relative paths resolve from the working directory.";
const MAX_RECORD: usize = 1024 * 1024;

fn digest(alg: HashAlgorithm, file: &str, buf: &mut [u8]) -> io::Result<HashOutput> {
    let mut hasher = alg.hasher();
    stream_with_buffer(file, buf, &mut |chunk| hasher.update(chunk))?;
    Ok(hasher.finalize())
}

// GNU cksum and b2sum distinguish the non-default BLAKE2b widths.
fn label(alg: HashAlgorithm) -> String {
    match alg {
        HashAlgorithm::Blake2b512 => "BLAKE2b".into(),
        HashAlgorithm::Blake2b256 | HashAlgorithm::Blake2b384 => {
            format!("BLAKE2b-{}", alg.output_len() * 8)
        }
        _ => alg.name().to_ascii_uppercase(),
    }
}

#[derive(Clone, Copy)]
enum Format<'a> {
    Tagged(&'a str),
    Untagged { binary: bool },
}

// A backslash before the record signals escaped characters in the
// filename. Unmarked paths (including Windows paths) are literal.
fn record(sum: HashOutput, file: &str, format: Format<'_>, base64: bool, zero: bool) -> String {
    let digest = if base64 {
        Base64::Standard.encode(sum.as_slice())
    } else {
        crate::util::to_hex(sum.as_slice())
    };
    let mut path = Cow::Borrowed(file);
    let mut prefix = "";
    if !zero && file.contains(['\\', '\n', '\r']) {
        path = Cow::Owned(
            file.replace('\\', "\\\\")
                .replace('\n', "\\n")
                .replace('\r', "\\r"),
        );
        prefix = "\\";
    }
    let end = if zero { '\0' } else { '\n' };
    match format {
        Format::Tagged(name) => format!("{prefix}{name} ({path}) = {digest}{end}"),
        Format::Untagged { binary } => {
            let marker = if binary { '*' } else { ' ' };
            format!("{prefix}{digest} {marker}{path}{end}")
        }
    }
}

fn parse<'a>(line: &'a str, label: &str, zero: bool, expected: &mut [u8]) -> Option<Cow<'a, str>> {
    let escaped = !zero && line.starts_with('\\');
    let line = if escaped { &line[1..] } else { line };
    let (first, rest) = line.split_once(' ')?;
    let (digest, path) = if first.eq_ignore_ascii_case(label) {
        // A path may itself contain parentheses or even the delimiter.
        let (path, digest) = rest.strip_prefix('(')?.rsplit_once(") = ")?;
        (digest, path)
    } else {
        (first, rest.strip_prefix([' ', '*'])?)
    };
    if digest.len() == expected.len() * 2 {
        for (&[a, b], dst) in digest.as_bytes().as_chunks::<2>().0.iter().zip(expected) {
            *dst = hex_pair(a, b)?;
        }
    } else if digest.len() == Base64::Standard.encoded_len(expected.len())? {
        let len = expected.len();
        if Base64::Standard
            .decode_into(digest.as_bytes(), expected)
            .ok()?
            .len()
            != len
        {
            return None;
        }
    } else {
        return None;
    }
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    if !escaped {
        return Some(Cow::Borrowed(path));
    }
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars();
    while let Some(ch) = chars.next() {
        out.push(if ch == '\\' {
            match chars.next()? {
                '\\' => '\\',
                'r' => '\r',
                'n' => '\n',
                _ => return None,
            }
        } else {
            ch
        });
    }
    Some(Cow::Owned(out))
}

#[derive(Clone, Copy, PartialEq)]
enum Report {
    All,
    Failures,
    Status,
}

fn check(
    alg: HashAlgorithm,
    mut input: impl BufRead,
    report: Report,
    zero: bool,
    ignore_missing: bool,
) {
    let label = label(alg);
    let mut expected = [0; HashAlgorithm::MAX_OUTPUT_LEN];
    let expected = &mut expected[..alg.output_len()];
    let delim = if zero { 0 } else { b'\n' };
    let mut buf = vec![0; STREAM_BUFFER];
    let mut line = Vec::new();
    let mut checked = 0u64;
    let mut failed = 0u64;
    for number in 1u64.. {
        line.clear();
        let n = input
            .by_ref()
            .take(MAX_RECORD as u64 + 1)
            .read_until(delim, &mut line)
            .unwrap_or_else(|e| die(format!("cannot read checksum file: {e}")));
        if n == 0 {
            break;
        }
        if n > MAX_RECORD {
            die(format!(
                "checksum record {number} exceeds {MAX_RECORD} bytes"
            ));
        }
        if line.last() == Some(&delim) {
            line.pop();
            if !zero && line.last() == Some(&b'\r') {
                line.pop();
            }
        }
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let Some(file) = std::str::from_utf8(&line)
            .ok()
            .and_then(|s| parse(s, &label, zero, expected))
        else {
            die(format!(
                "malformed checksum record {number} for {}",
                alg.name()
            ));
        };
        let status = match digest(alg, &file, &mut buf) {
            Ok(sum) if sum.as_slice() == expected => "OK",
            Ok(_) => "FAILED",
            Err(e) if ignore_missing && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                eprintln!("purecrypto: cannot read {}: {e}", terminal_safe(&file));
                "FAILED open or read"
            }
        };
        checked += 1;
        if status != "OK" {
            failed += 1;
        }
        if report == Report::All || (report == Report::Failures && status != "OK") {
            let name = terminal_safe(&file);
            write_output(None, format!("{name}: {status}\n").as_bytes());
        }
    }
    if report == Report::Status && (failed > 0 || checked == 0) {
        std::process::exit(1);
    }
    if checked == 0 {
        die("no checksums found for available files");
    }
    if failed > 0 {
        die(format!("{failed} of {checked} checksums failed"));
    }
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-out"],
        &[
            "-binary",
            "-b",
            "-check",
            "-c",
            "-quiet",
            "-zero",
            "-z",
            "-status",
            "-ignore-missing",
            "-tag",
            "-base64",
        ],
        USAGE,
    );
    let pos = args.positionals();
    let Some((&name, files)) = pos.split_first() else {
        die(USAGE)
    };
    let alg = HashAlgorithm::from_name(name)
        .unwrap_or_else(|| die(format!("unknown fixed digest: {}", terminal_safe(name))));
    let zero = args.flag("-zero") || args.flag("-z");
    let binary = args.flag("-binary") || args.flag("-b");
    let quiet = args.flag("-quiet");
    let status = args.flag("-status");
    let ignore_missing = args.flag("-ignore-missing");
    let tag = args.flag("-tag");
    let base64 = args.flag("-base64");
    let out = args.value("-out");
    if args.flag("-check") || args.flag("-c") {
        reject_extra_positionals(files, 1);
        if binary || tag || base64 || out.is_some() {
            die("-binary, -tag, -base64 and -out are for checksum generation only");
        }
        let report = match (quiet, status) {
            (true, true) => die("choose either -quiet or -status"),
            (true, false) => Report::Failures,
            (false, true) => Report::Status,
            _ => Report::All,
        };
        return match files.first().copied() {
            None | Some("-") => {
                claim_stdin();
                check(alg, io::stdin().lock(), report, zero, ignore_missing)
            }
            Some(path) => {
                let input = File::open(path)
                    .unwrap_or_else(|e| die(format!("cannot open {}: {e}", terminal_safe(path))));
                check(alg, BufReader::new(input), report, zero, ignore_missing)
            }
        };
    }
    if quiet || status || ignore_missing {
        die("-quiet, -status and -ignore-missing require -check");
    }
    let label = label(alg);
    let format = match (tag, binary) {
        (true, true) => die("choose either -binary or -tag"),
        (true, false) => Format::Tagged(&label),
        (false, binary) => Format::Untagged { binary },
    };
    let files = if files.is_empty() { &["-"][..] } else { files };
    let mut buf = vec![0; STREAM_BUFFER];
    // Stage just the records (bounded by argv), so that a missing input
    // cannot leave a seemingly complete checksum file behind.
    let mut records = String::new();
    for &file in files {
        protect_key_file(Path::new(file), out);
        let sum = digest(alg, file, &mut buf)
            .unwrap_or_else(|e| die(format!("cannot read {}: {e}", terminal_safe(file))));
        records.push_str(&record(sum, file, format, base64, zero));
    }
    write_output(out, records.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_every_fixed_digest() {
        for &alg in HashAlgorithm::ALL {
            let sum = alg.digest(b"abc");
            let label = label(alg);
            for format in [
                Format::Tagged(&label),
                Format::Untagged { binary: true },
                Format::Untagged { binary: false },
            ] {
                for zero in [false, true] {
                    for base64 in [false, true] {
                        for file in ["file", " (a) = ) = x ", "x\n\r\\y", "*name", "éα"] {
                            let line = record(sum, file, format, base64, zero);
                            assert!(line.ends_with(if zero { '\0' } else { '\n' }));
                            let mut expected = vec![0u8; alg.output_len()];
                            let name = parse(&line[..line.len() - 1], &label, zero, &mut expected);
                            assert_eq!(name.as_deref(), Some(file), "{line:?}");
                            assert_eq!(expected, sum.as_slice());
                        }
                    }
                }
            }
        }
    }
}
