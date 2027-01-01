//! Bounded-memory Base64, Base64url and hexadecimal file conversion.

use std::io::{self, BufWriter, Read, Write};

use crate::util::{
    Args, claim_stdin, create_private_file, die, reject_extra_positionals, terminal_safe,
};
use purecrypto::der::Base64;
use purecrypto::zeroize::Zeroizing;

const CHUNK: usize = 48 * 1024;
const BASE64_HELP: &str = "\
usage: purecrypto base64 [-e | -d] [-url] [-A] [-in FILE | FILE] [-out FILE]

Standard Base64 wraps at 64 columns. -A produces a single line without a
line ending. -url uses unpadded Base64url and implies -A. -d decodes.
Use - for stdin/stdout. -out FILE requires a new file.";

const HEX_HELP: &str = "\
usage: purecrypto hex [-e | -d] [-upper] [-A] [-in FILE | FILE] [-out FILE]

Hexadecimal output is lowercase unless -upper is set. -A omits the
trailing newline. -d decodes. Use - for stdin/stdout. -out FILE requires
a new file.";

#[derive(Clone, Copy)]
enum Codec {
    Base64(Base64),
    Hex { upper: bool },
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Codec {
    fn buffer_len(self, input_len: usize) -> usize {
        let n = input_len.min(CHUNK);
        match self {
            Codec::Hex { .. } => 2 * n,
            Codec::Base64(mode) => mode.encoded_len(n).expect("bounded by CHUNK"),
        }
    }

    fn encode<'a>(&self, data: &[u8], out: &'a mut [u8]) -> io::Result<&'a [u8]> {
        match self {
            Codec::Base64(mode) => mode
                .encode_into(data, out)
                .map(str::as_bytes)
                .map_err(io::Error::other),
            Codec::Hex { upper } => {
                let out = &mut out[..2 * data.len()];
                crate::util::encode_hex(data, out, *upper);
                Ok(out)
            }
        }
    }

    fn decode<'a>(&self, data: &[u8], out: &'a mut [u8]) -> io::Result<&'a [u8]> {
        match self {
            Codec::Base64(mode) => mode
                .decode_into(data, out)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Codec::Hex { .. } => {
                let (pairs, tail) = data.as_chunks::<2>();
                if !tail.is_empty() {
                    return Err(invalid("odd number of hexadecimal digits"));
                }
                for (&[a, b], dest) in pairs.iter().zip(out.iter_mut()) {
                    *dest = crate::util::hex_pair(a, b)
                        .ok_or_else(|| invalid("invalid hexadecimal digit"))?;
                }
                Ok(&out[..pairs.len()])
            }
        }
    }
}

/// Output framing for digests, MACs, derived keys and random bytes. A
/// text result is always one line, even for an empty or very long XOF.
#[derive(Clone, Copy)]
pub(crate) struct OutputFormat(Option<Codec>);

impl OutputFormat {
    pub(crate) fn from_args(args: &Args) -> Self {
        Self(
            match (
                args.flag("-binary"),
                args.flag("-base64"),
                args.flag("-base64url"),
            ) {
                (false, false, false) => Some(Codec::Hex { upper: false }),
                (true, false, false) => None,
                (false, true, false) => Some(Codec::Base64(Base64::Standard)),
                (false, false, true) => Some(Codec::Base64(Base64::UrlSafe)),
                _ => die("choose only one of -binary, -base64 and -base64url"),
            },
        )
    }

    pub(crate) fn expected(self, args: &Args) -> Option<Vec<u8>> {
        let text = args.value("-verify")?;
        if args.values("-verify").len() > 1 {
            die("specify -verify only once");
        }
        if args.flag("-list") || args.value("-out").is_some() || self.0.is_none() {
            die("-verify cannot be combined with -binary, -list or -out");
        }
        Some(match self.0 {
            Some(Codec::Base64(mode)) => mode
                .decode(text.as_bytes())
                .unwrap_or_else(|e| die(format!("invalid -verify value: {e}"))),
            _ => crate::util::parse_hex_flag(text, "-verify"),
        })
    }

    pub(crate) fn text(self, bytes: &[u8]) -> String {
        match self.0 {
            Some(Codec::Base64(mode)) => mode.encode(bytes),
            Some(Codec::Hex { .. }) => crate::util::to_hex(bytes),
            None => die("multiple digests require text output"),
        }
    }

    // All file encodings of key material require a fresh private file.
    // Preserve interactive text output but refuse raw secrets on a TTY.
    fn private(self, dest: Option<&str>, secret: bool) -> bool {
        secret && (self.0.is_none() || dest.is_some_and(|p| p != "-"))
    }

    pub(crate) fn write(self, dest: Option<&str>, secret: bool, bytes: &[u8]) {
        crate::util::with_output(dest, self.private(dest, secret), |w| {
            let Some(codec) = self.0 else {
                return w.write_all(bytes);
            };
            let mut out = Zeroizing::new(vec![0; codec.buffer_len(bytes.len())]);
            for part in bytes.chunks(CHUNK) {
                w.write_all(codec.encode(part, &mut out)?)?;
            }
            w.write_all(b"\n")
        });
    }

    pub(crate) fn generate(
        self,
        dest: Option<&str>,
        secret: bool,
        len: usize,
        mut fill: impl FnMut(&mut [u8]),
    ) {
        crate::util::with_output(dest, self.private(dest, secret), |w| {
            // CHUNK is divisible by three so only the last part can be padded.
            let mut buf = Zeroizing::new(vec![0; len.min(CHUNK)]);
            let mut out = Zeroizing::new(vec![0; self.0.map_or(0, |c| c.buffer_len(len))]);
            let mut left = len;
            while left != 0 {
                let n = left.min(buf.len());
                let part = &mut buf[..n];
                fill(part);
                match self.0 {
                    Some(codec) => w.write_all(codec.encode(part, &mut out)?)?,
                    None => w.write_all(part)?,
                }
                left -= n;
            }
            if self.0.is_some() {
                w.write_all(b"\n")?;
            }
            Ok(())
        });
    }
}

// The caller can supply any reader, including a pipe returning a byte
// at a time. Only the final input quantum may be padded or incomplete.
fn convert(
    input: &mut dyn Read,
    output: &mut dyn Write,
    codec: Codec,
    decode: bool,
    single_line: bool,
) -> io::Result<()> {
    let group = match (codec, decode) {
        (Codec::Base64(_), true) => 4,
        (Codec::Base64(_), false) => 3,
        (Codec::Hex { .. }, true) => 2,
        (Codec::Hex { .. }, false) => 1,
    };
    let mut buf = Zeroizing::new(vec![0; CHUNK]);
    let mut out = Zeroizing::new(vec![
        0;
        if decode {
            CHUNK
        } else {
            codec.buffer_len(CHUNK)
        }
    ]);
    let mut writer = BufWriter::with_capacity(CHUNK, output);
    let mut used = 0;
    let mut padded = false;
    let mut column = 0;
    loop {
        let n = match input.read(&mut buf[used..]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if decode {
            let start = used;
            for i in start..start + n {
                let b = buf[i];
                if !b.is_ascii_whitespace() {
                    buf[used] = b;
                    used += 1;
                }
            }
            if padded && used != 0 {
                return Err(invalid("data after Base64 padding"));
            }
        } else {
            used += n;
        }

        let full = if n == 0 { used } else { used / group * group };
        if full > 0 {
            let data = &buf[..full];
            if decode {
                let bytes = codec.decode(data, &mut out)?;
                padded = data.ends_with(b"=");
                if padded && used != full {
                    return Err(invalid("data after Base64 padding"));
                }
                writer.write_all(bytes)?;
            } else {
                let mut text = codec.encode(data, &mut out)?;
                if single_line || matches!(codec, Codec::Hex { .. }) {
                    writer.write_all(text)?;
                } else {
                    while !text.is_empty() {
                        let count = text.len().min(64 - column);
                        writer.write_all(&text[..count])?;
                        text = &text[count..];
                        column += count;
                        if column == 64 {
                            writer.write_all(b"\n")?;
                            column = 0;
                        }
                    }
                }
            }
            buf.copy_within(full..used, 0);
            used -= full;
        }
        if n == 0 {
            break;
        }
    }
    if !decode && !single_line && (column != 0 || matches!(codec, Codec::Hex { .. })) {
        writer.write_all(b"\n")?;
    }
    writer.flush()
}

pub(crate) fn run(args: Args, command: &str) {
    let (help, option) = if command == "hex" {
        (HEX_HELP, "-upper")
    } else {
        (BASE64_HELP, "-url")
    };
    let args = args.declare(&["-in", "-out"], &["-d", "-e", "-A", option], help);
    let paths = args.positionals();
    reject_extra_positionals(&paths, 1);
    if args.values("-in").len() + paths.len() > 1 || args.values("-out").len() > 1 {
        die("supply one input and one output at most");
    }
    let decode = args.flag("-d");
    if decode && args.flag("-e") {
        die("choose either -e or -d");
    }
    let codec = if command == "hex" {
        if decode && args.flag("-upper") {
            die("-upper only applies when encoding");
        }
        Codec::Hex {
            upper: args.flag("-upper"),
        }
    } else if args.flag("-url") {
        Codec::Base64(Base64::UrlSafe)
    } else {
        Codec::Base64(Base64::Standard)
    };
    let single_line = args.flag("-A") || matches!(codec, Codec::Base64(Base64::UrlSafe));
    let source = args
        .value("-in")
        .or_else(|| paths.first().copied())
        .unwrap_or("-");
    let mut input: Box<dyn Read> = if source == "-" {
        claim_stdin();
        Box::new(io::stdin().lock())
    } else {
        Box::new(
            std::fs::File::open(source)
                .unwrap_or_else(|e| die(format!("cannot read {}: {e}", terminal_safe(source)))),
        )
    };

    // A late syntax error must not leave a partial destination on disk.
    let mut run = |w: &mut dyn Write| convert(&mut input, w, codec, decode, single_line);
    if let Some(dest) = args.value("-out").filter(|p| *p != "-") {
        let mut file = create_private_file(dest);
        if let Err(e) = run(&mut file) {
            drop(file);
            if let Err(remove) = std::fs::remove_file(dest) {
                die(format!(
                    "{command}: {e}. Could not remove incomplete {}: {remove}",
                    terminal_safe(dest)
                ));
            }
            die(format!("{command}: {e}"));
        }
    } else {
        run(&mut io::stdout().lock()).unwrap_or_else(|e| die(format!("{command}: {e}")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_errors_are_reported() {
        struct Blocked;
        impl Write for Blocked {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        let mut input = b"abc".as_slice();
        let error = convert(
            &mut input,
            &mut Blocked,
            Codec::Base64(Base64::Standard),
            false,
            false,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn byte_at_a_time_and_interrupted_reads() {
        struct Slow<'a>(&'a [u8], bool);
        impl Read for Slow<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.1 = !self.1;
                if self.1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.0.read(&mut out[..1])
            }
        }
        let data: Vec<_> = (0..255u8).collect();
        let mode = Codec::Base64(Base64::Standard);
        let mut text = Vec::new();
        convert(&mut Slow(&data, false), &mut text, mode, false, false).unwrap();
        assert_eq!(
            text,
            Base64::Standard
                .encode(&data)
                .as_bytes()
                .chunks(64)
                .flat_map(|line| line.iter().copied().chain(std::iter::once(b'\n')))
                .collect::<Vec<_>>()
        );
        let mut raw = Vec::new();
        convert(&mut Slow(&text, false), &mut raw, mode, true, false).unwrap();
        assert_eq!(raw, data);
        assert!(
            convert(
                &mut Slow(b"Zg== \n Zg==", false),
                &mut raw,
                mode,
                true,
                false
            )
            .is_err()
        );
    }
}
