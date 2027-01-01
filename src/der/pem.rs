//! Base64 and PEM encoding (RFC 4648 / RFC 7468).

use super::{Base64, Error};
use alloc::string::String;
use alloc::vec::Vec;

/// Base64-encodes `data` (standard alphabet, with `=` padding).
pub fn base64_encode(data: &[u8]) -> String {
    Base64::Standard.encode(data)
}

/// Base64-decodes `s`, treating ASCII whitespace as transparent and `=` only
/// as trailing padding (RFC 4648 §3.2). Enforces:
///   * the total non-whitespace character count is a multiple of 4 (canonical
///     padded form),
///   * `=` characters appear only at the end of the stream, in a count of
///     0, 1, or 2,
///   * the dropped low bits of the final non-padding group are all zero
///     (no spurious bits riding inside a padded final group).
///
/// These checks make the decoder strict-DER-friendly: an encoder that
/// emits a slightly different but technically valid Base64 form (e.g. no
/// padding) is rejected, so two parsers reading the same PEM document
/// agree on byte boundaries.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, Error> {
    let data = s.as_bytes().trim_ascii();
    if !data.iter().any(u8::is_ascii_whitespace) {
        return Base64::Standard.decode(data).map_err(|_| Error::Pem);
    }

    // Most PEM files contain complete quartets on each line. Decode
    // straight into the final output. If a quartet spans whitespace,
    // gather just that quartet on the stack.
    let mut out = alloc::vec![0; data.len() / 4 * 3];
    let mut used = 0;
    let mut carry = [0; 4];
    let mut n = 0;
    let mut padded = false;
    for mut run in data
        .split(u8::is_ascii_whitespace)
        .filter(|r| !r.is_empty())
    {
        if padded {
            return Err(Error::Pem);
        }
        if n > 0 {
            let take = run.len().min(4 - n);
            carry[n..n + take].copy_from_slice(&run[..take]);
            n += take;
            if n < 4 {
                continue;
            }
            let size = Base64::Standard
                .decode_into(&carry, &mut out[used..])
                .map_err(|_| Error::Pem)?
                .len();
            used += size;
            padded = size < 3;
            run = &run[take..];
            if padded && !run.is_empty() {
                return Err(Error::Pem);
            }
            n = 0;
        }
        if !run.is_empty() {
            let (full, rest) = run.split_at(run.len() / 4 * 4);
            let size = Base64::Standard
                .decode_into(full, &mut out[used..])
                .map_err(|_| Error::Pem)?
                .len();
            used += size;
            padded = size < full.len() / 4 * 3;
            if padded && !rest.is_empty() {
                return Err(Error::Pem);
            }
            n = rest.len();
            carry[..n].copy_from_slice(rest);
        }
    }
    if n != 0 {
        return Err(Error::Pem);
    }
    out.truncate(used);
    Ok(out)
}

/// Wraps DER `der` bytes in a PEM document with the given `label`, e.g.
/// `pem_encode("PRIVATE KEY", &der)`.
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    // Encode each 48 bytes straight into a 64-column line of the
    // final PEM. No intermediate Base64 string, even for large keys.
    let body = Base64::Standard
        .encoded_len(der.len())
        .expect("encoded length overflows usize");
    let mut out = Vec::with_capacity(body + body.div_ceil(64) + label.len() * 2 + 32);
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    for chunk in der.chunks(48) {
        let start = out.len();
        out.resize(start + chunk.len().div_ceil(3) * 4, 0);
        Base64::Standard.encode_bytes(chunk, &mut out[start..]);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    String::from_utf8(out).expect("label and Base64 are UTF-8")
}

/// Decodes a PEM document, verifying the `expected_label`, and returns the
/// inner DER bytes. Rejects documents containing more than one `BEGIN
/// <expected_label>` marker (so CA bundles with multiple entries of the same
/// label can't silently be truncated to the first) and validates the trailer
/// matches the leader.
pub fn pem_decode(pem: &str, expected_label: &str) -> Result<Vec<u8>, Error> {
    let begin = {
        let mut s = String::from("-----BEGIN ");
        s.push_str(expected_label);
        s.push_str("-----");
        s
    };
    let end = {
        let mut s = String::from("-----END ");
        s.push_str(expected_label);
        s.push_str("-----");
        s
    };

    let start = pem.find(&begin).ok_or(Error::Pem)? + begin.len();
    // Reject a second BEGIN of the same label — otherwise multi-block bundles
    // are silently truncated to the first entry.
    if pem[start..].contains(&begin) {
        return Err(Error::Pem);
    }
    let stop = pem[start..].find(&end).ok_or(Error::Pem)? + start;
    base64_decode(&pem[start..stop])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        for (input, expected) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(input), expected);
            assert_eq!(base64_decode(expected).unwrap(), input);
        }
    }

    #[test]
    fn base64_rejects_invalid() {
        assert_eq!(base64_decode("****"), Err(Error::Pem));
    }

    #[test]
    fn folded_base64_is_strict_across_line_breaks() {
        for n in 0..=128 {
            let input = (0..n).map(|i| i as u8).collect::<Vec<_>>();
            let raw = base64_encode(&input);
            for width in [1, 2, 3, 4, 5, 63, 64, 65, 76] {
                let folded = raw
                    .as_bytes()
                    .chunks(width)
                    .map(|line| core::str::from_utf8(line).unwrap())
                    .collect::<Vec<_>>()
                    .join(" \t\r\n");
                assert_eq!(
                    base64_decode(&folded).unwrap(),
                    input,
                    "n={n} width={width}"
                );
            }
            let pem = pem_encode("TEST", &input);
            assert_eq!(pem_decode(&pem, "TEST").unwrap(), input);
            let body = pem
                .lines()
                .skip(1)
                .take_while(|line| !line.starts_with('-'))
                .collect::<String>();
            assert_eq!(body, raw);
        }
        for bad in [
            "Zg== Zg==",
            "Zg= =A",
            "Zg== Z",
            "Zg == Z",
            "Z g=",
            "Z h= =",
            "Z m9=",
            "A A=A",
            "A= == ",
            "a b!d",
        ] {
            assert_eq!(base64_decode(bad), Err(Error::Pem), "{bad:?}");
        }
    }

    #[test]
    fn pem_roundtrip() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x2a]; // SEQUENCE { INTEGER 42 }
        let pem = pem_encode("TEST KEY", &der);
        assert!(pem.starts_with("-----BEGIN TEST KEY-----\n"));
        assert!(pem.trim_end().ends_with("-----END TEST KEY-----"));
        assert_eq!(pem_decode(&pem, "TEST KEY").unwrap(), der);
        // Wrong label is rejected.
        assert_eq!(pem_decode(&pem, "OTHER").unwrap_err(), Error::Pem);
    }

    #[test]
    fn pem_line_wrapping() {
        // 120 bytes -> 160 base64 chars -> wrapped into 64-char lines.
        let der = [0xabu8; 120];
        let pem = pem_encode("DATA", &der);
        for line in pem.lines() {
            assert!(line.len() <= 64, "line too long: {}", line.len());
        }
        assert_eq!(pem_decode(&pem, "DATA").unwrap(), der);
    }
}
