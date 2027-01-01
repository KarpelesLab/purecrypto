//! Allocation-free Base64 for DER and JOSE.

/// RFC 4648 encodings supported by the toolkit.
///
/// Both modes require canonical trailing bits and reject whitespace.
/// The PEM reader handles line breaks separately.
///
/// ```
/// use purecrypto::der::Base64;
///
/// let mut text = [0; 4];
/// let mut data = [0; 2];
/// let encoded = Base64::Standard.encode_into(&[251, 255], &mut text).unwrap();
/// assert_eq!(encoded, "+/8=");
/// assert_eq!(Base64::Standard.decode_into(encoded.as_bytes(), &mut data).unwrap(), &[251, 255]);
/// assert_eq!(Base64::UrlSafe.encode_into(&data, &mut text).unwrap(), "-_8");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base64 {
    /// Standard alphabet with `+`, `/` and required `=` padding (RFC 4648 §4).
    Standard,
    /// URL-safe alphabet with `-` and `_`, without padding (RFC 7515 Appendix C).
    UrlSafe,
}

/// A Base64 encoding or decoding error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base64Error {
    /// The input has invalid characters, length, padding or trailing bits.
    InvalidEncoding,
    /// The result cannot fit in the destination.
    OutputTooSmall,
}

impl core::fmt::Display for Base64Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidEncoding => "invalid Base64 encoding",
            Self::OutputTooSmall => "Base64 output buffer too small",
        })
    }
}

impl core::error::Error for Base64Error {}

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

impl Base64 {
    /// Exact encoded length, or `None` on arithmetic overflow.
    pub const fn encoded_len(self, len: usize) -> Option<usize> {
        let Some(full) = (len / 3).checked_mul(4) else {
            return None;
        };
        full.checked_add(match (self, len % 3) {
            (_, 0) => 0,
            (Self::Standard, _) => 4,
            (Self::UrlSafe, rem) => rem + 1,
        })
    }

    /// Encodes into the beginning of `output` and returns the written text.
    /// Leaves the destination untouched if it is too small.
    pub fn encode_into<'a>(
        self,
        data: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a str, Base64Error> {
        let n = self
            .encoded_len(data.len())
            .ok_or(Base64Error::OutputTooSmall)?;
        let out = output.get_mut(..n).ok_or(Base64Error::OutputTooSmall)?;
        self.encode_bytes(data, out);
        Ok(core::str::from_utf8(out).expect("Base64 is ASCII"))
    }

    // The caller provides exactly encoded_len(data.len()) bytes.
    pub(super) fn encode_bytes(self, data: &[u8], out: &mut [u8]) {
        let alphabet = match self {
            Self::Standard => STANDARD,
            Self::UrlSafe => URL_SAFE,
        };
        let encode = |[a, b, c]: [u8; 3]| {
            [
                alphabet[(a >> 2) as usize],
                alphabet[(((a & 3) << 4) | (b >> 4)) as usize],
                alphabet[(((b & 15) << 2) | (c >> 6)) as usize],
                alphabet[(c & 63) as usize],
            ]
        };
        let (full, tail) = data.as_chunks::<3>();
        let (body, end) = out.split_at_mut(4 * full.len());
        for (&chunk, dest) in full.iter().zip(body.as_chunks_mut::<4>().0) {
            *dest = encode(chunk);
        }
        if !tail.is_empty() {
            let mut bytes = [0; 3];
            bytes[..tail.len()].copy_from_slice(tail);
            let digits = tail.len() + 1;
            end[..digits].copy_from_slice(&encode(bytes)[..digits]);
            end[digits..].fill(b'=');
        }
    }

    fn unpadded(self, input: &[u8]) -> Result<&[u8], Base64Error> {
        let data = match self {
            Self::Standard if !input.len().is_multiple_of(4) => {
                return Err(Base64Error::InvalidEncoding);
            }
            Self::Standard => input
                .strip_suffix(b"==")
                .or_else(|| input.strip_suffix(b"="))
                .unwrap_or(input),
            Self::UrlSafe => input,
        };
        if data.len() % 4 == 1 {
            return Err(Base64Error::InvalidEncoding);
        }
        Ok(data)
    }

    /// Decodes into the beginning of `output`. A buffer of
    /// `input.len().div_ceil(4) * 3` bytes always suffices. An exact fit is
    /// accepted too. On error, discard the buffer contents, which may
    /// include a partially decoded prefix.
    pub fn decode_into<'a>(
        self,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Base64Error> {
        let data = self.unpadded(input)?;
        let n = decoded_size(data);
        let out = output.get_mut(..n).ok_or(Base64Error::OutputTooSmall)?;
        self.decode_bytes(data, out)?;
        Ok(out)
    }

    fn decode_bytes(self, data: &[u8], out: &mut [u8]) -> Result<(), Base64Error> {
        let (full, tail) = data.as_chunks::<4>();
        let (body, end) = out.split_at_mut(full.len() * 3);
        let (plus, slash) = match self {
            Self::Standard => (b'+', b'/'),
            Self::UrlSafe => (b'-', b'_'),
        };
        let digit = |ch: u8| match ch {
            b'A'..=b'Z' => Ok(ch - b'A'),
            b'a'..=b'z' => Ok(ch - b'a' + 26),
            b'0'..=b'9' => Ok(ch - b'0' + 52),
            x if x == plus => Ok(62),
            x if x == slash => Ok(63),
            _ => Err(Base64Error::InvalidEncoding),
        };
        for (&[a, b, c, d], dest) in full.iter().zip(body.as_chunks_mut::<3>().0) {
            let (a, b, c, d) = (digit(a)?, digit(b)?, digit(c)?, digit(d)?);
            *dest = [(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d];
        }
        if !tail.is_empty() {
            let (a, b) = (digit(tail[0])?, digit(tail[1])?);
            end[0] = (a << 2) | (b >> 4);
            if tail.len() == 3 {
                let c = digit(tail[2])?;
                if c & 3 != 0 {
                    return Err(Base64Error::InvalidEncoding);
                }
                end[1] = (b << 4) | (c >> 2);
            } else if b & 15 != 0 {
                return Err(Base64Error::InvalidEncoding);
            }
        }
        Ok(())
    }

    /// Encodes into a new string with a single allocation.
    #[cfg(feature = "alloc")]
    pub fn encode(self, data: &[u8]) -> alloc::string::String {
        let mut bytes =
            alloc::vec![0; self.encoded_len(data.len()).expect("encoded length overflows usize")];
        self.encode_bytes(data, &mut bytes);
        alloc::string::String::from_utf8(bytes).expect("Base64 is ASCII")
    }

    /// Strictly decodes into a new byte vector.
    #[cfg(feature = "alloc")]
    pub fn decode(self, input: &[u8]) -> Result<alloc::vec::Vec<u8>, Base64Error> {
        let data = self.unpadded(input)?;
        let mut out = alloc::vec![0; decoded_size(data)];
        self.decode_bytes(data, &mut out)?;
        Ok(out)
    }
}

// Input length has already been checked and excludes any padding.
fn decoded_size(data: &[u8]) -> usize {
    (data.len() / 4) * 3 + (data.len() % 4).saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_lengths_and_buffer_boundaries() {
        let data: [u8; 512] = core::array::from_fn(|i| i as u8);
        for mode in [Base64::Standard, Base64::UrlSafe] {
            assert!(mode.encoded_len(usize::MAX).is_none());
            for n in 0..=data.len() {
                let mut text = [0xff; 686];
                let len = mode.encoded_len(n).unwrap();
                if len != 0 {
                    assert_eq!(
                        mode.encode_into(&data[..n], &mut text[..len - 1]),
                        Err(Base64Error::OutputTooSmall)
                    );
                    assert!(text.iter().all(|&b| b == 0xff));
                }
                let encoded = mode.encode_into(&data[..n], &mut text).unwrap();
                assert_eq!(encoded.len(), len);
                let mut bytes = [0xaa; 513];
                if n != 0 {
                    assert_eq!(
                        mode.decode_into(encoded.as_bytes(), &mut bytes[..n - 1]),
                        Err(Base64Error::OutputTooSmall)
                    );
                }
                assert_eq!(
                    mode.decode_into(encoded.as_bytes(), &mut bytes[..n])
                        .unwrap(),
                    &data[..n]
                );
                assert_eq!(bytes[n], 0xaa);
                assert_eq!(text[len], 0xff);
            }
        }
    }

    #[test]
    fn modes_are_strict_and_distinct() {
        let mut buf = [0; 8];
        assert_eq!(
            Base64::Standard.encode_into(&[251, 255], &mut buf).unwrap(),
            "+/8="
        );
        assert_eq!(
            Base64::UrlSafe.encode_into(&[251, 255], &mut buf).unwrap(),
            "-_8"
        );
        for s in [
            "A", " A  ", "AAAA ", "A===", "====", "A=A=", "AA=A", "AA==AA==", "AAB=", "AB==",
            "-_8=", "Zm8", "Zm9v====",
        ] {
            assert_eq!(
                Base64::Standard.decode_into(s.as_bytes(), &mut buf),
                Err(Base64Error::InvalidEncoding),
                "{s}"
            );
        }
        for s in ["A", "12345", "+/8", "-_8=", "AA==", "AA\n", "AB", "AAB"] {
            assert_eq!(
                Base64::UrlSafe.decode_into(s.as_bytes(), &mut buf),
                Err(Base64Error::InvalidEncoding),
                "{s}"
            );
        }
    }
}
