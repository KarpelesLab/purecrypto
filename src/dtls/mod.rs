//! DTLS (Datagram TLS) — RFC 6347 (DTLS 1.2) and RFC 9147 (DTLS 1.3).
//!
//! Both protocols ride the same record / reassembly / replay / cookie chassis
//! defined in this module. Client and server state machines for each version
//! arrive in subsequent commits.
//!
//! The TLS handshake messages (ServerHello, Certificate, …) are reused from
//! [`crate::tls`]; this module is exclusively the datagram-shaped transport
//! that wraps them: 13-byte record headers, an explicit per-record epoch, a
//! 48-bit sequence number, anti-replay sliding window, and the
//! HelloVerifyRequest cookie that gates server resource allocation.
//!
//! # Wire format notes
//!
//! - **ClientHello shape.** Both DTLS versions carry a mandatory
//!   `opaque legacy_cookie<0..2^8-1>` between `legacy_session_id` and
//!   `cipher_suites` (RFC 6347 §4.2.1, RFC 9147 §5.3); a TLS-shaped
//!   ClientHello is not a valid DTLS ClientHello and is silently dropped.
//!   DTLS 1.2 echoes the HelloVerifyRequest cookie in that field; DTLS 1.3
//!   leaves it empty and carries the HelloRetryRequest cookie in the
//!   `cookie` extension (RFC 9147 §5.1).
//! - **Version codepoints.** The DTLS 1.3 ClientHello carries
//!   `legacy_version = 0xfefd` (DTLS 1.2) and offers `0xfefc` (DTLS 1.3)
//!   in `supported_versions`; the ServerHello / HelloRetryRequest carry
//!   `legacy_version = 0xfefd` and select `0xfefc`. Plaintext (epoch 0)
//!   records carry `0xfefd` in the record header as well (RFC 9147 §4.1).
//!   DTLS 1.2 negotiates `0xfefd` in `legacy_version` alone.
//! - **Post-handshake messages (DTLS 1.3).** `KeyUpdate` is supported in
//!   both directions (RFC 9147 §8): the sender keeps writing under the old
//!   epoch until the peer ACKs the `KeyUpdate`, the receiver keeps the
//!   previous read epoch for a bounded window, and the number of inbound
//!   updates is capped. `NewSessionTicket` (RFC 8446 §4.6.1) is accepted,
//!   acknowledged and — on the client — stored for PSK resumption (RFC
//!   8446 §2.2); the server issues one after the handshake as its own
//!   post-handshake flight (retransmitted until ACKed, RFC 9147 §5.8.4).
//!   Resumption may skip the cookie exchange for the address the ticket
//!   was issued to (RFC 9147 §5.1), if the hello is not recognisably a
//!   replay (fresh ticket age, RFC 8446 §8.2, and a binder new to the
//!   replay window): the only path that carries 0-RTT early
//!   data (epoch 1, RFC 9147 §6.1; no `EndOfEarlyData`, §5.6). DTLS 1.2 has
//!   no post-handshake handshake messages (anything after `Finished` is
//!   fatal); it resumes by RFC 5077 session ticket, the `NewSessionTicket`
//!   travelling in its §3.3 slot before the server's `ChangeCipherSpec`, and
//!   the resumed handshake is the abbreviated one of RFC 6347 §4.2.4
//!   (figure 2), whose final flight is the client's. Tickets are
//!   single-protocol: each DTLS version seals its own under a distinct AAD,
//!   so neither opens the other's nor a TLS one.
//! - **Connection IDs (RFC 9146, RFC 9147 §9).** Negotiated through the
//!   `connection_id` extension when [`crate::tls::Config::connection_id`]
//!   is set; each side then sends every protected record under the CID
//!   the peer chose (DTLS 1.2: the `tls12_cid` record and its own MAC
//!   input; DTLS 1.3: the unified header's C bit). DTLS 1.3 adds the
//!   `NewConnectionId` / `RequestConnectionId` post-handshake messages.
//!   The engines are sans-I/O and never see addresses: [`peek_connection_id`]
//!   routes an incoming datagram to its connection, and
//!   `datagram_allows_peer_address_update` reports the RFC 9146 §6
//!   record-layer conditions for following the peer to a new address.
//!   See `src/dtls/cid.rs` for the bounds and the security reasoning.
//! - **Path MTU.** Outbound handshake messages are fragmented so that no
//!   record exceeds the configured `max_record_size` (default 1200 bytes,
//!   RFC 9147 §4.4); each fragment is its own record and datagram, and
//!   DTLS 1.3 ACK records are sized to the same ceiling. DTLS 1.2 uses a
//!   fixed 1100-byte fragment (one record each). A record that would
//!   overflow the 16-bit length field is a hard `RecordOverflow` error.
//!   Application data is not fragmented: one record per `send`, capped at
//!   2^14 bytes.

use crate::tls::codec::{ExtensionType, RawExtension, ReadCursor, put_u16, with_len_u8};
use crate::tls::{Error, ProtocolVersion};
use crate::x509::Time;
use alloc::vec::Vec;

/// `supported_versions` for a DTLS 1.3 ClientHello: a `u8`-length list
/// holding only DTLS 1.3 (`0xfefc`, RFC 9147 §5.3).
pub(crate) fn client_supported_versions_dtls13() -> RawExtension {
    let mut body = Vec::new();
    with_len_u8(&mut body, |b| {
        put_u16(b, ProtocolVersion::DTLSv1_3.as_u16())
    });
    (ExtensionType::SUPPORTED_VERSIONS, body)
}

/// `supported_versions` for a DTLS 1.3 ServerHello / HelloRetryRequest:
/// the bare selected version `0xfefc` (RFC 9147 §5.3).
pub(crate) fn server_supported_versions_dtls13() -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, ProtocolVersion::DTLSv1_3.as_u16());
    (ExtensionType::SUPPORTED_VERSIONS, body)
}

/// Parses a ClientHello `supported_versions` list, returning whether DTLS
/// 1.3 (`0xfefc`) is offered. The TLS codepoint `0x0304` does NOT count: a
/// DTLS server must only select DTLS versions (RFC 9147 §5.3).
pub(crate) fn client_offers_dtls13(body: &[u8]) -> Result<bool, Error> {
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u8()?;
    outer.expect_empty()?;
    if list.is_empty() || list.len() % 2 != 0 {
        return Err(Error::Decode);
    }
    let mut c = ReadCursor::new(list);
    let mut found = false;
    while !c.is_empty() {
        if c.u16()? == ProtocolVersion::DTLSv1_3.as_u16() {
            found = true;
        }
    }
    Ok(found)
}

/// Checks that `extensions` and another `reserve` bytes fit the
/// `Extension extensions<0..2^16-1>` block of a ClientHello, whose encoder
/// asserts on a length that overflows its prefix. What is in there is
/// bounded one by one, but a long ALPN list next to a ticket and the key
/// shares may still not fit: `HandshakeFailure`, as from the TLS engines.
pub(crate) fn check_hello_extensions(
    extensions: &[RawExtension],
    reserve: usize,
) -> Result<(), Error> {
    let total: usize = extensions.iter().map(|(_, body)| 4 + body.len()).sum();
    if total + reserve > usize::from(u16::MAX) {
        return Err(Error::HandshakeFailure);
    }
    Ok(())
}

/// The system clock, when available; `None` for `no_std`, and under `std`
/// while it reads before 1970.
///
/// The DTLS client state machines fall back to this when
/// `verification_time` is unset (see [`verification_now`]), so that
/// certificate validity periods and CRL freshness are actually checked in
/// the default configuration.
#[cfg(feature = "std")]
pub(crate) fn system_now() -> Option<Time> {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| Time::from_unix(d.as_secs()))
}

/// The system clock, when available; `None` for `no_std`.
#[cfg(not(feature = "std"))]
pub(crate) fn system_now() -> Option<Time> {
    None
}

/// The time a server's chain is verified at: the configured
/// `verification_time`, else what `clock` (the callers pass
/// [`system_now`]) reads.
///
/// With neither, chain verification would silently skip the validity-period
/// and CRL-freshness checks although the caller asked for verification, so
/// it is refused (`BadCertificate`): on `no_std` the caller either pins a
/// time or opts out of verification explicitly, and a host whose clock is
/// that wrong cannot tell an expired certificate from a valid one.
pub(crate) fn verification_now(
    configured: Option<&Time>,
    clock: impl FnOnce() -> Option<Time>,
) -> Result<Time, Error> {
    configured
        .cloned()
        .or_else(clock)
        .ok_or(Error::BadCertificate)
}

/// Parses a peer's ECDHE public value as an **uncompressed** SEC1 point on
/// `curve`. `BoxedEcdsaPublicKey::from_sec1` also decodes the compressed
/// forms (`0x02`/`0x03`), which the protocol does not allow: RFC 8422
/// §5.4.1 (DTLS 1.2) deprecates every point format but `uncompressed` (the only one we
/// advertise in `ec_point_formats`), and RFC 8446 §4.2.8.2 (what DTLS 1.3
/// follows) defines `UncompressedPointRepresentation` only. Pin the form and
/// the length first (`illegal_parameter`); an off-curve point is a decode
/// error, as before.
pub(crate) fn peer_uncompressed_point(
    curve: crate::ec::CurveId,
    bytes: &[u8],
) -> Result<crate::ec::BoxedEcdsaPublicKey, Error> {
    if bytes.len() != 1 + 2 * curve.field_len() || bytes[0] != 0x04 {
        return Err(Error::IllegalParameter);
    }
    crate::ec::BoxedEcdsaPublicKey::from_sec1(curve, bytes).map_err(|_| Error::Decode)
}

pub(crate) mod ack;
pub(crate) mod cid;
pub mod client12;
pub mod client13;
pub(crate) mod cookie;
pub(crate) mod epoch13;
pub(crate) mod reassembly;
pub(crate) mod record;
pub(crate) mod record13;
pub(crate) mod reliability;
pub(crate) mod reliability13;
pub(crate) mod replay;
pub mod server12;
pub mod server13;
pub(crate) mod ticket;

pub use cid::{MAX_LOCAL_CID_LEN, peek_connection_id};
pub(crate) use client12::ClientConfig12Internal;
pub use client12::DtlsClientConnection12;
pub(crate) use client13::ClientConfig13Internal;
pub use client13::DtlsClientConnection13;
pub use server12::DtlsServerConnection12;
pub(crate) use server12::ServerConfig12Internal;
pub use server13::DtlsServerConnection13;
pub(crate) use server13::ServerConfig13Internal;

/// Server-side ALPN selection (RFC 7301 §3.2), shared by the DTLS 1.2 and
/// 1.3 servers and mirroring the TLS servers: when the client offered ALPN
/// and this server has preferences, pick the first of *our* protocols the
/// client listed; no overlap is `no_application_protocol`. A server without
/// preferences ignores the offer (the client then proceeds without ALPN),
/// and a client that offered nothing negotiates nothing.
pub(crate) fn select_alpn(
    ours: &[alloc::vec::Vec<u8>],
    extensions: &[crate::tls::codec::RawExtension],
) -> Result<Option<alloc::vec::Vec<u8>>, crate::tls::Error> {
    use crate::tls::codec::{ExtensionType, extension as ext};
    let Some(body) = ext::find(extensions, ExtensionType::ALPN) else {
        return Ok(None);
    };
    let offered = ext::parse_alpn(body)?;
    if ours.is_empty() {
        return Ok(None);
    }
    ours.iter()
        .find(|p| offered.iter().any(|o| o == *p))
        .cloned()
        .map(Some)
        .ok_or(crate::tls::Error::NoApplicationProtocol)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cid;
#[cfg(test)]
mod tests_deferred;
#[cfg(test)]
mod tests_final_flight;
#[cfg(test)]
mod tests_mtls;
