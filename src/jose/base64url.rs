//! base64url without padding (RFC 7515 Appendix C, RFC 4648 §5).
//!
//! The decoder is strict: it rejects `=` padding, any character outside the
//! URL-safe alphabet, an encoding whose length is `1 mod 4` (no such
//! encoding exists) and non-zero trailing bits in the last character (the
//! encoding of a byte string is unique, so `AB` — whose second character
//! carries four bits that no byte uses — is not the encoding of anything).
//! JWS/JWE inputs feed straight into a MAC or signature check, so every
//! lenient decoding is a second, equally-signed spelling of the same message.

use super::Error;
use alloc::string::String;
use alloc::vec::Vec;

/// Encodes `data` as base64url without padding.
pub fn encode(data: &[u8]) -> String {
    crate::der::Base64::UrlSafe.encode(data)
}

/// Strictly decodes unpadded base64url (see the module docs for what is
/// rejected). The empty string decodes to the empty byte string.
pub fn decode(s: &str) -> Result<Vec<u8>, Error> {
    crate::der::Base64::UrlSafe
        .decode(s.as_bytes())
        .map_err(|_| Error::Base64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7515_appendix_c() {
        let v = [3u8, 236, 255, 224, 193];
        assert_eq!(encode(&v), "A-z_4ME");
        assert_eq!(decode("A-z_4ME").unwrap(), v);
        assert_eq!(encode(b""), "");
        assert_eq!(decode("").unwrap(), b"");
        assert_eq!(encode(b"f"), "Zg");
        assert_eq!(encode(b"fo"), "Zm8");
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(decode("Zm9v").unwrap(), b"foo");
    }

    #[test]
    fn strictness() {
        assert!(decode("Zg==").is_err(), "padding");
        assert!(decode("Zg=").is_err());
        assert!(decode("Z").is_err(), "length 1 mod 4");
        assert!(decode("Zm+v").is_err(), "standard alphabet");
        assert!(decode("Zm/v").is_err());
        assert!(decode("Zm9v ").is_err(), "whitespace");
        assert!(decode("AB").is_err(), "non-zero trailing bits");
        assert!(decode("AA").is_ok());
        assert!(decode("AAB").is_err());
        assert!(decode("AAA").is_ok());
        assert!(decode("?Zm9v").is_err());
    }

    #[test]
    fn round_trip() {
        for len in 0..70usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data);
        }
    }
}
