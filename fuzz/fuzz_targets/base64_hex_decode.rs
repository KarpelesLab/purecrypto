//! Fuzz the public text codecs: `der::Base64` (both alphabets) and `hex`,
//! each through the allocating `decode` and the caller-buffer
//! `decode_into`.
//!
//! Both Base64 alphabets are decoded strictly (no whitespace, exact
//! padding, zero trailing bits), so there is exactly one encoding per
//! value. That gives the oracles:
//!
//! * accepted Base64 re-encodes to the input, accepted hex to the input in
//!   lower case;
//! * `decode` and `decode_into` agree, an exact-fit buffer suffices and one
//!   byte less is `OutputTooSmall`;
//! * the input taken as binary survives an encode / decode round trip.

#![no_main]
use libfuzzer_sys::fuzz_target;
use purecrypto::der::{Base64, Base64Error};
use purecrypto::hex::{self, HexError};

fn base64(codec: Base64, data: &[u8]) {
    // Always large enough, by the documented bound.
    let mut buf = vec![0u8; data.len().div_ceil(4) * 3];
    let into = codec.decode_into(data, &mut buf).map(<[u8]>::to_vec);
    let owned = codec.decode(data);
    assert_eq!(into, owned);
    if let Ok(bytes) = owned {
        assert_eq!(codec.encode(&bytes).as_bytes(), data);
        let mut exact = vec![0u8; bytes.len()];
        assert_eq!(codec.decode_into(data, &mut exact), Ok(&bytes[..]));
        if let Some(short) = bytes.len().checked_sub(1) {
            assert_eq!(
                codec.decode_into(data, &mut exact[..short]),
                Err(Base64Error::OutputTooSmall)
            );
        }
    }

    let text = codec.encode(data);
    assert_eq!(Some(text.len()), codec.encoded_len(data.len()));
    assert_eq!(codec.decode(text.as_bytes()).as_deref(), Ok(data));
}

fn hexadecimal(data: &[u8]) {
    let mut buf = vec![0u8; data.len() / 2];
    let into = hex::decode_into(data, &mut buf).map(<[u8]>::to_vec);
    let owned = hex::decode(data);
    assert_eq!(into, owned);
    if let Ok(bytes) = owned {
        assert_eq!(
            hex::encode(&bytes).as_bytes(),
            data.to_ascii_lowercase(),
            "accepted hex must re-encode to itself"
        );
        if let Some(short) = bytes.len().checked_sub(1) {
            assert_eq!(
                hex::decode_into(data, &mut buf[..short]),
                Err(HexError::OutputTooSmall)
            );
        }
    }

    assert_eq!(hex::decode(hex::encode(data)).as_deref(), Ok(data));
    assert_eq!(hex::decode(hex::encode_upper(data)).as_deref(), Ok(data));
}

fuzz_target!(|data: &[u8]| {
    base64(Base64::Standard, data);
    base64(Base64::UrlSafe, data);
    hexadecimal(data);
});
