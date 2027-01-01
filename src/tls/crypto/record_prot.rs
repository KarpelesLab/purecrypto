//! Record-protection dispatch for the TLS 1.x state machines.
//!
//! The TLS 1.2 server/client connections protect post-handshake records with
//! an AEAD ([`RecordCrypter12`]). The opt-in legacy path (`tls-legacy`,
//! TLS 1.0/1.1) instead uses a MAC-then-encrypt CBC crypter
//! ([`CbcRecordCrypter`]). Both present the same "encrypt a fragment / decrypt
//! a fragment given the 5-byte record header" shape, so the connections hold a
//! single [`RecordProtection`] and let it dispatch on the negotiated cipher.
//!
//! For the AEAD arm the protocol version is irrelevant (the nonce/AAD encode
//! the sequence number, not the record version); for the CBC arm the version
//! is part of the MAC input and the record-framing version, so the connection
//! threads its negotiated version through [`RecordProtection::encrypt_into`]
//! and the decrypt path recovers it from the record header.

use super::aead12::RecordCrypter12;
#[cfg(feature = "tls-legacy")]
use super::cbc_rec::CbcRecordCrypter;
use crate::tls::{ContentType, Error, ProtocolVersion};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Post-handshake record protection for a single direction.
///
/// Both arms are boxed to keep the enum pointer-sized: the AEAD and CBC crypter
/// states differ greatly in size, and an unboxed two-variant enum would carry
/// the larger footprint everywhere (and trip `clippy::large_enum_variant`).
pub(crate) enum RecordProtection {
    /// TLS 1.2 AEAD (AES-GCM / ChaCha20-Poly1305).
    Aead(Box<RecordCrypter12>),
    /// Legacy TLS 1.0/1.1 CBC MAC-then-encrypt (opt-in).
    #[cfg(feature = "tls-legacy")]
    Cbc(Box<CbcRecordCrypter>),
}

impl RecordProtection {
    /// Decrypts one record fragment given its 5-byte `record_header`. Returns
    /// the record's content type and the recovered plaintext. The CBC arm
    /// recovers the content type and version it needs for MAC verification from
    /// the header.
    // The in-place path below covers the AEAD arm; this stays for the CBC arm.
    #[cfg_attr(not(feature = "tls-legacy"), allow(dead_code))]
    pub(crate) fn decrypt(
        &mut self,
        record_header: &[u8; 5],
        fragment: &[u8],
    ) -> Result<(ContentType, Vec<u8>), Error> {
        match self {
            RecordProtection::Aead(c) => c.decrypt(record_header, fragment),
            #[cfg(feature = "tls-legacy")]
            RecordProtection::Cbc(c) => {
                let ct = ContentType::from_u8(record_header[0]);
                let version = ProtocolVersion::from_u16(u16::from_be_bytes([
                    record_header[1],
                    record_header[2],
                ]));
                let plain = c.decrypt(ct, version, fragment)?;
                // RFC 5246 §6.2.1: the plaintext fragment MUST NOT exceed
                // 2^14. The record layer admits CBC ciphertexts up to
                // 2^14 + 2048 (§6.2.3) so oversized *padding* is accepted;
                // this keeps oversized *content* out, as the AEAD arm does.
                // Checked after the MAC verified, so the length is public.
                if plain.len() > (1 << 14) {
                    return Err(Error::RecordOverflow);
                }
                Ok((ct, plain))
            }
        }
    }

    /// Encrypts `payload` (already at most one plaintext fragment) as a
    /// complete record appended to `out`. `version` is the negotiated
    /// protocol version: the record-header version for both arms and the
    /// CBC MAC's version field. The AEAD arm encrypts the payload in place
    /// inside `out` (one copy); the CBC arm keeps its own encrypt and is
    /// framed as before.
    pub(crate) fn encrypt_into(
        &mut self,
        ct: ContentType,
        version: ProtocolVersion,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        match self {
            RecordProtection::Aead(c) => c.encrypt_into(ct, version, payload, out),
            #[cfg(feature = "tls-legacy")]
            RecordProtection::Cbc(c) => {
                crate::tls::codec::write_record(out, ct, version, &c.encrypt(ct, version, payload))
            }
        }
    }

    /// [`Self::decrypt`] without the copy: the plaintext is left in
    /// `fragment[r]` for the returned range `r`. The AEAD arm decrypts in
    /// place; the CBC arm keeps its Lucky13-equalised decrypt untouched
    /// and moves the (shorter: IV, MAC and padding removed) plaintext to
    /// the front of `fragment`.
    pub(crate) fn decrypt_in_place(
        &mut self,
        record_header: &[u8; 5],
        fragment: &mut [u8],
    ) -> Result<(ContentType, core::ops::Range<usize>), Error> {
        match self {
            RecordProtection::Aead(c) => c.decrypt_in_place(record_header, fragment),
            #[cfg(feature = "tls-legacy")]
            RecordProtection::Cbc(_) => {
                let (ct, plain) = self.decrypt(record_header, fragment)?;
                let plain = crate::zeroize::Zeroizing::new(plain);
                fragment[..plain.len()].copy_from_slice(&plain);
                Ok((ct, 0..plain.len()))
            }
        }
    }

    /// Largest ciphertext fragment a record protected under this scheme may
    /// legally carry: RFC 5246 §6.2.3 allows `2^14 + 2048` for block ciphers
    /// (IV + MAC + up to 256 bytes of padding on a full 2^14 fragment), while
    /// AEAD records stay under the `2^14 + 256` TLS 1.3 / AEAD bound.
    pub(crate) fn max_fragment_len(&self) -> usize {
        match self {
            RecordProtection::Aead(_) => crate::tls::codec::MAX_FRAGMENT,
            #[cfg(feature = "tls-legacy")]
            RecordProtection::Cbc(_) => crate::tls::codec::MAX_FRAGMENT_BLOCK,
        }
    }

    /// Test hook: the record fragment alone, where a CBC record is padded to the
    /// maximum RFC 5246 §6.2.3.2 allows (up to 256 bytes) instead of the
    /// minimum, to exercise the peer's record-size bound. AEAD records have
    /// no padding and are emitted unchanged.
    #[cfg(all(test, feature = "tls-legacy"))]
    pub(crate) fn encrypt_max_padding(
        &mut self,
        ct: ContentType,
        version: ProtocolVersion,
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match self {
            RecordProtection::Aead(c) => c.encrypt(ct, payload),
            #[cfg(feature = "tls-legacy")]
            RecordProtection::Cbc(c) => Ok(c.encrypt_max_padding(ct, version, payload)),
        }
    }
}

impl RecordProtection {
    /// The AEAD arm's record sequence counter (the next record's `seq_num`),
    /// or `None` for the legacy CBC arm, whose per-record state (the TLS 1.0
    /// chained IV) cannot be captured by a counter alone.
    pub(crate) fn aead_seq(&self) -> Option<u64> {
        match self {
            RecordProtection::Aead(c) => Some(c.seq()),
            #[cfg(feature = "tls-legacy")]
            RecordProtection::Cbc(_) => None,
        }
    }
}

impl From<RecordCrypter12> for RecordProtection {
    fn from(c: RecordCrypter12) -> Self {
        RecordProtection::Aead(Box::new(c))
    }
}

#[cfg(feature = "tls-legacy")]
impl From<CbcRecordCrypter> for RecordProtection {
    fn from(c: CbcRecordCrypter) -> Self {
        RecordProtection::Cbc(Box::new(c))
    }
}
