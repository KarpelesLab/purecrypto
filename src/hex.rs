//! Hexadecimal encoding and decoding for byte strings.
//!
//! The slice functions need neither `std` nor an allocator. With `alloc`
//! enabled, `encode`, `encode_upper` and `decode` return owned results.
//! Decoding accepts mixed case. Separators, whitespace and a leading
//! `0x` are errors. These conversion helpers do not guarantee constant time.
//!
//! ```
//! use purecrypto::hex;
//!
//! let mut text = [0; 8];
//! let mut data = [0; 4];
//! let encoded = hex::encode_into(&[0, 1, 254, 255], &mut text).unwrap();
//! assert_eq!(encoded, "0001feff");
//! assert_eq!(hex::decode_into(b"0001FeFF", &mut data).unwrap(), &[0, 1, 254, 255]);
//! ```

/// A hexadecimal conversion error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexError {
    /// The input contains a partial byte.
    OddLength,
    /// A byte is outside `0-9`, `a-f` or `A-F`.
    InvalidDigit,
    /// The output slice is too short.
    OutputTooSmall,
}

impl core::fmt::Display for HexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::OddLength => "odd number of hexadecimal digits",
            Self::InvalidDigit => "invalid hexadecimal digit",
            Self::OutputTooSmall => "hexadecimal output buffer too small",
        })
    }
}

impl core::error::Error for HexError {}

fn encode_bytes(input: &[u8], out: &mut [u8], upper: bool) {
    let a = if upper { b'A' } else { b'a' };
    let digit = |n: u8| if n < 10 { b'0' + n } else { a + (n - 10) };
    for (&b, pair) in input.iter().zip(out.as_chunks_mut::<2>().0) {
        *pair = [digit(b >> 4), digit(b & 15)];
    }
}

fn encode_case<'a>(input: &[u8], output: &'a mut [u8], upper: bool) -> Result<&'a str, HexError> {
    let n = input.len().checked_mul(2).ok_or(HexError::OutputTooSmall)?;
    let out = output.get_mut(..n).ok_or(HexError::OutputTooSmall)?;
    encode_bytes(input, out, upper);
    Ok(core::str::from_utf8(out).expect("hex digits are ASCII"))
}

/// Write two lowercase digits per input byte and return the written
/// prefix. If the buffer is too small it is left unchanged.
pub fn encode_into<'a>(input: &[u8], output: &'a mut [u8]) -> Result<&'a str, HexError> {
    encode_case(input, output, false)
}

/// Like [`encode_into`], using uppercase digits.
pub fn encode_upper_into<'a>(input: &[u8], output: &'a mut [u8]) -> Result<&'a str, HexError> {
    encode_case(input, output, true)
}

/// Decode a pair of ASCII digits per output byte and return the written
/// prefix. Discard partial output on [`HexError::InvalidDigit`].
pub fn decode_into<'a>(input: &[u8], output: &'a mut [u8]) -> Result<&'a [u8], HexError> {
    let (pairs, tail) = input.as_chunks::<2>();
    if !tail.is_empty() {
        return Err(HexError::OddLength);
    }
    let out = output
        .get_mut(..pairs.len())
        .ok_or(HexError::OutputTooSmall)?;
    // Map invalid digits to a value with the high bit set. Accumulate
    // errors across the buffer so the compiler can vectorize the loop.
    let digit = |c: u8| {
        let n = c.wrapping_sub(b'0');
        let letter = (c | 0x20).wrapping_sub(b'a');
        if n < 10 {
            n
        } else if letter < 6 {
            letter + 10
        } else {
            0x80
        }
    };
    let mut invalid = 0;
    for (&[a, b], dest) in pairs.iter().zip(out.iter_mut()) {
        let hi = digit(a);
        let lo = digit(b);
        invalid |= hi | lo;
        *dest = (hi << 4) | lo;
    }
    if invalid & 0x80 != 0 {
        return Err(HexError::InvalidDigit);
    }
    Ok(out)
}

#[cfg(feature = "alloc")]
fn owned(input: &[u8], upper: bool) -> alloc::string::String {
    let mut out = alloc::vec![0; 2 * input.len()];
    encode_bytes(input, &mut out, upper);
    alloc::string::String::from_utf8(out).expect("hex digits are ASCII")
}

/// Encode bytes as a lowercase hexadecimal string.
#[cfg(feature = "alloc")]
pub fn encode(input: impl AsRef<[u8]>) -> alloc::string::String {
    owned(input.as_ref(), false)
}

/// Encode bytes as an uppercase hexadecimal string.
#[cfg(feature = "alloc")]
pub fn encode_upper(input: impl AsRef<[u8]>) -> alloc::string::String {
    owned(input.as_ref(), true)
}

/// Decode a string or byte slice containing pairs of ASCII hex digits.
#[cfg(feature = "alloc")]
pub fn decode(input: impl AsRef<[u8]>) -> Result<alloc::vec::Vec<u8>, HexError> {
    let input = input.as_ref();
    let mut bytes = alloc::vec![0; input.len() / 2];
    decode_into(input, &mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_bytes_and_all_digit_pairs() {
        let input = core::array::from_fn::<_, 256, _>(|i| i as u8);
        let mut text = [0; 512];
        let mut data = [0; 256];
        for encode in [encode_into, encode_upper_into] {
            let encoded = encode(&input, &mut text).unwrap();
            assert_eq!(decode_into(encoded.as_bytes(), &mut data).unwrap(), input);
        }
        for n in 0..=u16::MAX {
            let pair = n.to_be_bytes();
            let digit = |c: u8| (c as char).to_digit(16);
            let reference = digit(pair[0])
                .zip(digit(pair[1]))
                .map(|(a, b)| (a * 16 + b) as u8);
            assert_eq!(decode_into(&pair, &mut data).ok().map(|b| b[0]), reference);
        }
    }

    #[test]
    fn lengths_and_boundaries() {
        let mut out = [0xcc; 5];
        assert_eq!(encode_into(&[], &mut out), Ok(""));
        assert_eq!(decode_into(b"", &mut out).unwrap(), &[]);
        assert_eq!(
            encode_into(&[0; 3], &mut out),
            Err(HexError::OutputTooSmall)
        );
        assert_eq!(
            decode_into(b"0123456789ab", &mut out),
            Err(HexError::OutputTooSmall)
        );
        assert_eq!(decode_into(b"123", &mut out), Err(HexError::OddLength));
        assert_eq!(out, [0xcc; 5]);
        assert_eq!(encode_into(&[0x0e, 0xaf], &mut out), Ok("0eaf"));
        assert_eq!(encode_upper_into(&[0x0e, 0xaf], &mut out), Ok("0EAF"));
        assert_eq!(decode_into(b"0eAF", &mut out).unwrap(), &[14, 175]);
        assert_eq!(out, [14, 175, b'A', b'F', 0xcc]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn owned_conversions() {
        assert_eq!(encode([0, 0xff]), "00ff");
        assert_eq!(encode_upper([0, 0xff]), "00FF");
        assert_eq!(decode("00Ff").unwrap(), [0, 255]);
        assert_eq!(decode("0x01"), Err(HexError::InvalidDigit));
        assert_eq!(decode("01  "), Err(HexError::InvalidDigit));
    }
}
