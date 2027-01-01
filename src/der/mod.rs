//! Minimal ASN.1 DER (Distinguished Encoding Rules) reader and writer.
//!
//! Covers the subset needed for cryptographic key and certificate encoding:
//! `INTEGER`, `BIT STRING`, `OCTET STRING`, `NULL`, `OBJECT IDENTIFIER`, and
//! `SEQUENCE`. The [`Reader`] borrows its input and is `no_std`/allocation
//! free. [`Base64`] works with caller buffers. DER and PEM writers require
//! the `alloc` feature.

mod base64;
pub use base64::{Base64, Base64Error};

#[cfg(feature = "alloc")]
mod oid;
#[cfg(feature = "alloc")]
mod pem;
#[cfg(feature = "alloc")]
mod writer;

#[cfg(feature = "alloc")]
pub use oid::{encode_oid_arcs, oid_tlv, oid_to_string, parse_oid};
#[cfg(feature = "alloc")]
pub use pem::{base64_decode, base64_encode, pem_decode, pem_encode};
#[cfg(feature = "alloc")]
pub use writer::{
    encode_bit_string, encode_boolean, encode_context, encode_integer, encode_null,
    encode_octet_string, encode_oid, encode_sequence, encode_string, encode_tlv,
};

/// DER tag bytes for the supported types.
pub mod tag {
    /// `BOOLEAN`.
    pub const BOOLEAN: u8 = 0x01;
    /// `INTEGER`.
    pub const INTEGER: u8 = 0x02;
    /// `BIT STRING`.
    pub const BIT_STRING: u8 = 0x03;
    /// `OCTET STRING`.
    pub const OCTET_STRING: u8 = 0x04;
    /// `NULL`.
    pub const NULL: u8 = 0x05;
    /// `OBJECT IDENTIFIER`.
    pub const OID: u8 = 0x06;
    /// `UTF8String`.
    pub const UTF8_STRING: u8 = 0x0c;
    /// `PrintableString`.
    pub const PRINTABLE_STRING: u8 = 0x13;
    /// `IA5String`.
    pub const IA5_STRING: u8 = 0x16;
    /// `UTCTime`.
    pub const UTC_TIME: u8 = 0x17;
    /// `GeneralizedTime`.
    pub const GENERALIZED_TIME: u8 = 0x18;
    /// `SEQUENCE` (constructed).
    pub const SEQUENCE: u8 = 0x30;
    /// `SET` (constructed).
    pub const SET: u8 = 0x31;

    /// Constructed context-specific tag `[n]`.
    pub const fn context(n: u8) -> u8 {
        0xA0 | n
    }
}

/// An error encountered while decoding DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Ran out of input before a structure was complete.
    Truncated,
    /// A tag did not match what was expected.
    UnexpectedTag {
        /// The tag the parser required.
        expected: u8,
        /// The tag actually found.
        found: u8,
    },
    /// A length was non-minimal, indefinite, or too large.
    InvalidLength,
    /// A value was structurally invalid (e.g. a malformed `NULL` or
    /// unsupported `BIT STRING` padding).
    Malformed,
    /// Unconsumed bytes remained after parsing.
    TrailingData,
    /// A PEM document or its Base64 body was malformed (e.g. missing
    /// `-----BEGIN/END-----` markers, label mismatch, or invalid Base64).
    Pem,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Truncated => f.write_str("unexpected end of DER input"),
            Error::UnexpectedTag { expected, found } => {
                write!(
                    f,
                    "unexpected DER tag {found:#04x} (expected {expected:#04x})"
                )
            }
            Error::InvalidLength => f.write_str("invalid DER length encoding"),
            Error::Malformed => f.write_str("malformed DER value"),
            Error::TrailingData => f.write_str("trailing data after DER value"),
            Error::Pem => f.write_str("malformed PEM document"),
        }
    }
}

impl core::error::Error for Error {}

/// A cursor that reads DER values from a borrowed byte slice.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Creates a reader over `data`.
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    /// Returns true if all input has been consumed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.data.len() < n {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    fn read_u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// Reads a DER length (definite form only, minimally encoded).
    fn read_length(&mut self) -> Result<usize, Error> {
        let first = self.read_u8()?;
        if first < 0x80 {
            return Ok(first as usize);
        }
        let count = (first & 0x7f) as usize;
        // 0x80 is the (forbidden) indefinite form; cap multi-byte lengths at
        // what usize can hold.
        if count == 0 || count > core::mem::size_of::<usize>() {
            return Err(Error::InvalidLength);
        }
        // X.690 §8.1.3.5 / DER §10.1: the long form must use the minimum number
        // of length octets, so the first length octet MUST NOT be 0x00 (e.g.
        // `0x82 0x00 0xFF` is non-canonical — `0x81 0xFF` is the only valid
        // encoding of 255). Reject the leading-zero padding outright.
        let first_len_octet = self.read_u8()?;
        if first_len_octet == 0x00 {
            return Err(Error::InvalidLength);
        }
        let mut len = first_len_octet as usize;
        for _ in 1..count {
            len = (len << 8) | self.read_u8()? as usize;
        }
        // Must have used the short form if it fit.
        if len < 0x80 {
            return Err(Error::InvalidLength);
        }
        Ok(len)
    }

    /// Reads one identifier octet.
    ///
    /// X.690 §8.1.2.4: an identifier octet whose low five bits are all set
    /// (`tag & 0x1f == 0x1f`) introduces the *high-tag-number* form, where the
    /// tag number continues in one or more further octets. This reader models a
    /// tag as a single byte, so it would consume the first continuation octet
    /// as the LENGTH and assign a different element boundary than a conformant
    /// parser would — and `read_element` hands those boundaries straight to
    /// signature verification. No ASN.1 structure this crate supports uses a
    /// tag number ≥ 31, so the form is rejected outright.
    fn read_tag(&mut self) -> Result<u8, Error> {
        let tag = self.read_u8()?;
        if tag & 0x1f == 0x1f {
            return Err(Error::Malformed);
        }
        Ok(tag)
    }

    /// Reads a tag-length-value with the given `expected_tag`, returning the
    /// value bytes.
    pub fn read_tlv(&mut self, expected_tag: u8) -> Result<&'a [u8], Error> {
        let tag = self.read_tag()?;
        if tag != expected_tag {
            return Err(Error::UnexpectedTag {
                expected: expected_tag,
                found: tag,
            });
        }
        let len = self.read_length()?;
        self.take(len)
    }

    /// Reads a `SEQUENCE`, returning a sub-reader over its contents.
    pub fn read_sequence(&mut self) -> Result<Reader<'a>, Error> {
        Ok(Reader::new(self.read_tlv(tag::SEQUENCE)?))
    }

    /// Reads an `INTEGER`, returning its raw (big-endian, possibly
    /// `0x00`-prefixed) content bytes.
    pub fn read_integer_bytes(&mut self) -> Result<&'a [u8], Error> {
        self.read_tlv(tag::INTEGER)
    }

    /// Reads an `INTEGER`, enforcing the DER canonical-encoding rules from
    /// X.690 §8.3:
    ///   * length ≥ 1 (empty INTEGER is invalid),
    ///   * no unnecessary leading 0x00 (`02 02 00 7f` ⇒ rejected in favour of
    ///     `02 01 7f`),
    ///   * no unnecessary leading 0xff (catches negative encodings that
    ///     should have used a shorter representation),
    ///   * the value must be non-negative (high bit of the first byte
    ///     must be clear, unless a leading 0x00 was needed to keep it
    ///     non-negative).
    ///
    /// This is the form to use for any unsigned INTEGER on the wire — ECDSA
    /// `r`/`s`, RSA `n`/`e`/`d`, serial numbers, etc. — where strict-DER
    /// matters for signature non-malleability and cross-implementation
    /// equality.
    pub fn read_unsigned_integer_bytes(&mut self) -> Result<&'a [u8], Error> {
        let body = self.read_tlv(tag::INTEGER)?;
        if body.is_empty() {
            return Err(Error::Malformed);
        }
        // Strict-DER canonical encoding: rejects non-minimal encodings and
        // negative two's-complement values.
        match body {
            [0x00] => Ok(body), // value zero (canonical)
            [0x00, second, ..] => {
                // Leading 0x00 only allowed if the next byte's high bit is set
                // (otherwise the leading 0x00 is unnecessary).
                if second & 0x80 == 0 {
                    return Err(Error::Malformed);
                }
                Ok(body)
            }
            [first, ..] => {
                // No leading 0x00. The high bit must be clear (i.e., positive
                // representation); a set high bit would mean a negative value
                // that should have been prefixed with 0x00.
                if first & 0x80 != 0 {
                    return Err(Error::Malformed);
                }
                Ok(body)
            }
            [] => Err(Error::Malformed), // unreachable: caught by the is_empty check above
        }
    }

    /// Reads an `OCTET STRING`.
    pub fn read_octet_string(&mut self) -> Result<&'a [u8], Error> {
        self.read_tlv(tag::OCTET_STRING)
    }

    /// Reads an `OBJECT IDENTIFIER`, returning its encoded body.
    pub fn read_oid(&mut self) -> Result<&'a [u8], Error> {
        self.read_tlv(tag::OID)
    }

    /// Reads a `NULL`.
    pub fn read_null(&mut self) -> Result<(), Error> {
        if self.read_tlv(tag::NULL)?.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    /// Reads a `BIT STRING`, returning its bits. Only the common case of zero
    /// unused bits is supported.
    pub fn read_bit_string(&mut self) -> Result<&'a [u8], Error> {
        match self.read_tlv(tag::BIT_STRING)?.split_first() {
            Some((0, rest)) => Ok(rest),
            _ => Err(Error::Malformed),
        }
    }

    /// Reads a `BOOLEAN`.
    pub fn read_boolean(&mut self) -> Result<bool, Error> {
        match self.read_tlv(tag::BOOLEAN)? {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            _ => Err(Error::Malformed),
        }
    }

    /// Returns the tag of the next value without consuming it, or `None` at end
    /// of input. Useful for optional / `DEFAULT` fields.
    ///
    /// This is the raw identifier octet; the high-tag-number form
    /// (`tag & 0x1f == 0x1f`, X.690 §8.1.2.4) is not decoded here — it simply
    /// will not match any tag this crate looks for, and the subsequent read
    /// rejects it.
    #[inline]
    pub fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// Reads a tag-length-value of any tag, returning `(tag, value)`.
    pub fn read_any(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let tag = self.read_tag()?;
        let len = self.read_length()?;
        Ok((tag, self.take(len)?))
    }

    /// Reads one complete element, returning its **entire** encoding including
    /// tag and length bytes (useful when a signature is computed over the raw
    /// DER of a nested structure).
    pub fn read_element(&mut self) -> Result<&'a [u8], Error> {
        let start = self.data;
        let _tag = self.read_tag()?;
        let len = self.read_length()?;
        let header = start.len() - self.data.len();
        self.take(len)?;
        Ok(&start[..header + len])
    }

    /// Succeeds only if all input has been consumed.
    pub fn finish(self) -> Result<(), Error> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }
}

/// Finishes the body of a PKCS#8 `OneAsymmetricKey` (RFC 5958 §2) after its
/// `privateKey` OCTET STRING: skips the OPTIONAL `[0]` attributes and the
/// OPTIONAL `[1]` publicKey (primitive or constructed spelling), in that
/// order, then rejects anything else. Used by the post-quantum PKCS#8
/// parsers, which previously ignored arbitrary trailing elements.
#[allow(dead_code)]
pub(crate) fn finish_one_asymmetric_key_tail(mut seq: Reader<'_>) -> Result<(), Error> {
    if seq.peek_tag() == Some(tag::context(0)) {
        seq.read_any()?;
    }
    if matches!(seq.peek_tag(), Some(0x81)) || seq.peek_tag() == Some(tag::context(1)) {
        seq.read_any()?;
    }
    seq.finish()
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn roundtrip_sequence_of_integers() {
        let seq =
            encode_sequence(&[encode_integer(&[1]), encode_integer(&[0x01, 0x00, 0x01])].concat());
        // SEQUENCE { INTEGER 1, INTEGER 65537 }
        assert_eq!(
            seq,
            vec![0x30, 0x08, 0x02, 0x01, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01]
        );

        let mut r = Reader::new(&seq);
        let mut inner = r.read_sequence().unwrap();
        assert_eq!(inner.read_integer_bytes().unwrap(), &[0x01]);
        assert_eq!(inner.read_integer_bytes().unwrap(), &[0x01, 0x00, 0x01]);
        inner.finish().unwrap();
        r.finish().unwrap();
    }

    #[test]
    fn integer_high_bit_gets_zero_prefix() {
        // 0x80 has its top bit set, so DER prepends 0x00 to keep it positive.
        assert_eq!(encode_integer(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        // Leading zeros are stripped.
        assert_eq!(encode_integer(&[0x00, 0x00, 0x2a]), vec![0x02, 0x01, 0x2a]);
    }

    #[test]
    fn long_form_length() {
        let content = vec![0xabu8; 200];
        let tlv = encode_octet_string(&content);
        // 200 = 0xC8 needs long form: 0x81 0xC8.
        assert_eq!(&tlv[..2], &[0x04, 0x81]);
        assert_eq!(tlv[2], 200);
        let mut r = Reader::new(&tlv);
        assert_eq!(r.read_octet_string().unwrap(), &content[..]);
    }

    #[test]
    fn rejects_non_minimal_long_form_length() {
        // X.690 §8.1.3.5 / DER §10.1: a long-form length whose leading length
        // octet is 0x00 is non-canonical. `0x04 0x82 0x00 0xFF` encodes length
        // 255 in two octets when `0x81 0xFF` is the only valid form — reject it.
        assert_eq!(
            Reader::new(&[0x04, 0x82, 0x00, 0xFF]).read_octet_string(),
            Err(Error::InvalidLength)
        );
        // The canonical `0x81 0xFF` form for the same length is accepted.
        let content = vec![0xabu8; 255];
        let mut tlv = vec![0x04, 0x81, 0xFF];
        tlv.extend_from_slice(&content);
        assert_eq!(Reader::new(&tlv).read_octet_string().unwrap(), &content[..]);
        // A long form encoding a value that fits in short form is still
        // rejected (existing rule, unchanged): `0x81 0x7F`.
        assert_eq!(
            Reader::new(&[0x04, 0x81, 0x7F]).read_octet_string(),
            Err(Error::InvalidLength)
        );
    }

    /// X.690 §8.1.3 / §10.1: the only length forms DER permits are the short
    /// form and a minimal definite long form. Everything else — the
    /// indefinite marker `0x80`, the reserved `0xFF`, more length octets than
    /// `usize` can hold, and a length that overruns the enclosing element —
    /// must be an error, never a panic or a silent re-slice.
    #[test]
    fn rejects_indefinite_reserved_and_oversized_lengths() {
        // Indefinite form (BER only).
        assert_eq!(
            Reader::new(&[0x30, 0x80, 0x00, 0x00])
                .read_sequence()
                .map(|_| ()),
            Err(Error::InvalidLength)
        );
        // 0xFF is reserved for future extension.
        assert_eq!(
            Reader::new(&[0x04, 0xff, 0x00]).read_octet_string(),
            Err(Error::InvalidLength)
        );
        // Nine length octets never fit a usize.
        assert_eq!(
            Reader::new(&[0x04, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9]).read_octet_string(),
            Err(Error::InvalidLength)
        );
        // Four length octets encoding 2^32 − 1: representable (on every
        // target), but far past the end of the input — no overflow, just
        // truncation.
        assert_eq!(
            Reader::new(&[0x04, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]).read_octet_string(),
            Err(Error::Truncated)
        );
        // Eight length octets of 0xFF: either too wide for the target's
        // usize (32-bit) or a length beyond the buffer (64-bit); both are
        // errors and neither wraps.
        let huge = [0x04, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            Reader::new(&huge).read_octet_string(),
            Err(Error::InvalidLength) | Err(Error::Truncated)
        ));
        // An inner element may not extend past its enclosing SEQUENCE: the
        // OCTET STRING claims 5 octets, the SEQUENCE only holds 3.
        let mut inner = Reader::new(&[0x30, 0x03, 0x04, 0x05, 0x00, 0x00, 0x00])
            .read_sequence()
            .unwrap();
        assert_eq!(inner.read_octet_string(), Err(Error::Truncated));
    }

    /// X.690 §8.3 (INTEGER), §8.2 / §11.1 (BOOLEAN), §8.8 (NULL), §8.6 (BIT
    /// STRING) canonical-form rules on the strict readers.
    #[test]
    fn rejects_non_canonical_primitive_values() {
        // INTEGER: empty, negative, and non-minimal leading zero all fail the
        // unsigned reader; a needed leading zero and plain zero pass.
        for bad in [
            &[0x02u8, 0x00][..],
            &[0x02, 0x01, 0x80],
            &[0x02, 0x02, 0x00, 0x7f],
        ] {
            assert_eq!(
                Reader::new(bad).read_unsigned_integer_bytes(),
                Err(Error::Malformed),
                "{bad:02x?}"
            );
        }
        assert_eq!(
            Reader::new(&[0x02, 0x02, 0x00, 0x80])
                .read_unsigned_integer_bytes()
                .unwrap(),
            &[0x00, 0x80]
        );
        assert_eq!(
            Reader::new(&[0x02, 0x01, 0x00])
                .read_unsigned_integer_bytes()
                .unwrap(),
            &[0x00]
        );
        // BOOLEAN: DER TRUE is exactly 0xFF; any other non-zero octet, or a
        // multi-octet body, is rejected.
        assert_eq!(Reader::new(&[0x01, 0x01, 0xff]).read_boolean(), Ok(true));
        assert_eq!(Reader::new(&[0x01, 0x01, 0x00]).read_boolean(), Ok(false));
        for bad in [
            &[0x01u8, 0x01, 0x01][..],
            &[0x01, 0x02, 0x00, 0x00],
            &[0x01, 0x00],
        ] {
            assert_eq!(
                Reader::new(bad).read_boolean(),
                Err(Error::Malformed),
                "{bad:02x?}"
            );
        }
        // NULL carries no content.
        assert_eq!(
            Reader::new(&[0x05, 0x01, 0x00]).read_null(),
            Err(Error::Malformed)
        );
        // BIT STRING: the unused-bits octet is mandatory, and this reader only
        // accepts zero unused bits (all key / signature uses).
        assert_eq!(
            Reader::new(&[0x03, 0x00]).read_bit_string(),
            Err(Error::Malformed)
        );
        assert_eq!(
            Reader::new(&[0x03, 0x02, 0x01, 0xfe]).read_bit_string(),
            Err(Error::Malformed)
        );
    }

    /// `parse_oid` must refuse a sub-identifier that does not fit `u64`
    /// rather than wrapping, and still accept `u64::MAX` itself.
    #[test]
    fn oid_arc_overflow_is_rejected() {
        // 2^64 in base-128 is `2` followed by nine zero groups: 10 octets.
        let two_pow_64 = [
            0x2a, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ];
        assert_eq!(parse_oid(&two_pow_64), Err(Error::Malformed));
        // 2^64 − 1 is `1` followed by nine all-ones groups: exactly u64::MAX.
        let max = [
            0x2a, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ];
        assert_eq!(parse_oid(&max).unwrap(), vec![1, 2, u64::MAX]);
        assert_eq!(encode_oid_arcs(&[1, 2, u64::MAX]), max);
    }

    #[test]
    fn rejects_malformed() {
        // Truncated: claims 5 bytes but only 2 follow.
        assert_eq!(
            Reader::new(&[0x04, 0x05, 0x01, 0x02]).read_octet_string(),
            Err(Error::Truncated)
        );
        // Wrong tag.
        assert_eq!(
            Reader::new(&[0x02, 0x01, 0x01]).read_octet_string(),
            Err(Error::UnexpectedTag {
                expected: tag::OCTET_STRING,
                found: tag::INTEGER
            })
        );
        // Trailing data.
        let mut r = Reader::new(&[0x02, 0x01, 0x01, 0xff]);
        r.read_integer_bytes().unwrap();
        assert_eq!(r.finish(), Err(Error::TrailingData));
    }

    #[test]
    fn bit_string_and_null() {
        let bs = encode_bit_string(&[0xde, 0xad]);
        assert_eq!(bs, vec![0x03, 0x03, 0x00, 0xde, 0xad]);
        assert_eq!(Reader::new(&bs).read_bit_string().unwrap(), &[0xde, 0xad]);

        let n = encode_null();
        assert_eq!(n, vec![0x05, 0x00]);
        Reader::new(&n).read_null().unwrap();
    }

    /// X.690 §8.1.2.4: an identifier octet with the low five bits all set
    /// introduces the high-tag-number form, where the tag number continues in
    /// further octets. This reader models a tag as one byte, so accepting the
    /// form would make it read the first continuation octet as the LENGTH and
    /// carve a *different* element than a conformant parser — and
    /// `read_element` is what scopes the bytes a signature covers. Reject it.
    #[test]
    fn rejects_high_tag_number_form() {
        // `[0x3f, 0x81, 0x00, ...]`: conformant readers see tag number 128 with
        // length 4; this reader would see length 0x81 -> 0x00 (long form).
        // Either way, the two disagree, so it must not be parsed at all.
        let ambiguous: &[u8] = &[0x3f, 0x81, 0x00, 0x02, 0x01, 0x01, 0xff];
        assert_eq!(Reader::new(ambiguous).read_any(), Err(Error::Malformed));
        assert_eq!(Reader::new(ambiguous).read_element(), Err(Error::Malformed));
        assert_eq!(
            Reader::new(ambiguous).read_tlv(tag::SEQUENCE),
            Err(Error::Malformed)
        );

        // Every class/constructedness combination of the form is rejected.
        for tag in [0x1fu8, 0x3f, 0x5f, 0x7f, 0x9f, 0xbf, 0xdf, 0xff] {
            let buf = [tag, 0x01, 0x00, 0x00];
            assert_eq!(
                Reader::new(&buf).read_any(),
                Err(Error::Malformed),
                "tag {tag:#04x}"
            );
        }

        // A high-tag element nested inside a SEQUENCE is rejected too, rather
        // than silently mis-slicing the members.
        let seq = encode_sequence(&[0x3f, 0x81, 0x00, 0x02, 0x01, 0x01]);
        let mut r = Reader::new(&seq).read_sequence().unwrap();
        assert_eq!(r.read_element(), Err(Error::Malformed));

        // Low-tag-number tags are unaffected.
        let ok = encode_integer(&[0x2a]);
        assert_eq!(
            Reader::new(&ok).read_any().unwrap(),
            (tag::INTEGER, &[0x2a][..])
        );
        assert_eq!(Reader::new(&ok).read_element().unwrap(), &ok[..]);
    }
}
