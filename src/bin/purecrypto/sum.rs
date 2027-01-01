//! Streaming checksums in the GNU untagged format.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use crate::util::{
    Args, STREAM_BUFFER, claim_stdin, die, from_hex, protect_key_file, reject_extra_positionals,
    stream_with_buffer, terminal_safe, write_output,
};
use purecrypto::hash::{HashAlgorithm, HashOutput};

const USAGE: &str = "usage: purecrypto sum ALGORITHM [FILE ...] [-binary] [-zero] [-out FILE]
       purecrypto sum ALGORITHM -check [MANIFEST] [-quiet] [-zero]
       Use - for stdin. Relative paths resolve from the working directory.";
const MAX_RECORD: usize = 1024 * 1024;

fn digest(alg: HashAlgorithm, file: &str, buf: &mut [u8]) -> io::Result<HashOutput> {
    let mut hasher = alg.hasher();
    stream_with_buffer(file, buf, &mut |chunk| hasher.update(chunk))?;
    Ok(hasher.finalize())
}

// A backslash before the checksum signals escaped characters in the
// filename. Unmarked paths (including Windows paths) are literal.
fn record(sum: HashOutput, file: &str, binary: bool, zero: bool) -> String {
    let marker = if binary { '*' } else { ' ' };
    if zero {
        format!("{sum} {marker}{file}\0")
    } else if file.contains(['\\', '\n', '\r']) {
        let path = file
            .replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('\r', "\\r");
        format!("\\{sum} {marker}{path}\n")
    } else {
        format!("{sum} {marker}{file}\n")
    }
}

fn parse(line: &str, alg: HashAlgorithm, zero: bool) -> Option<(Vec<u8>, String)> {
    let escaped = !zero && line.starts_with('\\');
    let line = if escaped { &line[1..] } else { line };
    let (hex, rest) = line.split_at_checked(alg.output_len() * 2)?;
    let expected = from_hex(hex)?;
    if expected.len() != alg.output_len() {
        return None;
    }
    let path = rest
        .strip_prefix("  ")
        .or_else(|| rest.strip_prefix(" *"))?;
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    if !escaped {
        return Some((expected, path.into()));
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
    Some((expected, out))
}

fn check(alg: HashAlgorithm, mut input: impl BufRead, quiet: bool, zero: bool) {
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
        let Some((expected, file)) = std::str::from_utf8(&line)
            .ok()
            .and_then(|s| parse(s, alg, zero))
        else {
            die(format!(
                "malformed checksum record {number} for {}",
                alg.name()
            ));
        };
        let name = terminal_safe(&file);
        let status = match digest(alg, &file, &mut buf) {
            Ok(sum) if sum.as_slice() == expected => "OK",
            Ok(_) => "FAILED",
            Err(e) => {
                eprintln!("purecrypto: cannot read {name}: {e}");
                "FAILED open or read"
            }
        };
        checked += 1;
        if status != "OK" {
            failed += 1;
        }
        if !quiet || status != "OK" {
            write_output(None, format!("{name}: {status}\n").as_bytes());
        }
    }
    if checked == 0 {
        die("no checksums found");
    }
    if failed > 0 {
        die(format!("{failed} of {checked} checksums failed"));
    }
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-out"],
        &["-binary", "-b", "-check", "-c", "-quiet", "-zero", "-z"],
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
    let out = args.value("-out");
    if args.flag("-check") || args.flag("-c") {
        reject_extra_positionals(files, 1);
        if binary || out.is_some() {
            die("-binary and -out are for checksum generation only");
        }
        return match files.first().copied() {
            None | Some("-") => {
                claim_stdin();
                check(alg, io::stdin().lock(), quiet, zero)
            }
            Some(path) => {
                let input = File::open(path)
                    .unwrap_or_else(|e| die(format!("cannot open {}: {e}", terminal_safe(path))));
                check(alg, BufReader::new(input), quiet, zero)
            }
        };
    }
    if quiet {
        die("-quiet requires -check");
    }
    let files = if files.is_empty() { &["-"][..] } else { files };
    let mut buf = vec![0; STREAM_BUFFER];
    // Stage just the records (bounded by argv), so that a missing input
    // cannot leave a seemingly complete checksum file behind.
    let mut records = String::new();
    for &file in files {
        protect_key_file(Path::new(file), out);
        let sum = digest(alg, file, &mut buf)
            .unwrap_or_else(|e| die(format!("cannot read {}: {e}", terminal_safe(file))));
        records.push_str(&record(sum, file, binary, zero));
    }
    write_output(out, records.as_bytes());
}
