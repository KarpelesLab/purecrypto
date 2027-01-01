//! RFC 9000 §8.1.2 — server-side stateless Retry token.
//!
//! The server mints a token that proves the client received a Retry packet
//! at the IP address it claims to be using. The token is sized so that the
//! server need not keep any per-token state: the token's HMAC tag
//! authenticates the binding `(client_addr, ODCID, Retry SCID, QUIC
//! version, timestamp)` under a server-secret HMAC key. When the client
//! retransmits its Initial with the token, the server re-derives the tag
//! and constant-time-compares.
//!
//! ## Wire format
//!
//! ```text
//!   client_addr_bytes  (18 bytes)  -- IPv4-mapped IPv6 address (16) + port (2 BE)
//!   odcid_len          (1 byte)    -- 0..=20
//!   odcid_bytes        (odcid_len) -- original Destination CID
//!   scid_len           (1 byte)    -- 0..=20
//!   scid_bytes         (scid_len)  -- the SCID of the Retry packet we sent
//!   version_be         (4 bytes)   -- the QUIC version the Retry was sent in
//!   timestamp_be       (8 bytes)   -- u64 seconds of the server's clock (big-endian)
//!   tag                (16 bytes)  -- HMAC-SHA256( retry_secret, body )[..16]
//! ```
//!
//! The address, the ODCID, the Retry SCID and the version are all inputs to
//! the HMAC; recomputation on validate uses the *received*
//! `client_addr_bytes` (the same the server observed on the second Initial)
//! and the rest from the token body. Binding the Retry SCID is what lets
//! the server trust the DCID of the retried Initial: that CID becomes the
//! server's own SCID and its `retry_source_connection_id`, so without the
//! binding a client (or anyone who captured the token) could hand the
//! server a connection ID of its choosing. Binding the version is RFC 9369
//! §4.1: a Retry is sent in the version of the Initial it answers and "the
//! client MUST NOT use a different version in the subsequent Initial packet
//! that contains the Retry token"; the server "MAY encode the QUIC version
//! in its Retry token to validate that the client did not switch versions,
//! and drop the packet if it switched". This one does, so a token is only
//! ever redeemed in the version it was issued for (the RFC 9369 §5 rule
//! that tokens are specific to a version).
//!
//! ## Lifetime
//!
//! Tokens older than [`MAX_TOKEN_AGE_SECS`] (30 seconds) are
//! rejected even if the HMAC is valid. The server threads its clock reading
//! `now_secs` through both [`mint`] and [`validate`] (see *Clock
//! requirement* below). A 30-second window is short
//! enough that an attacker who somehow exfiltrates a token cannot replay
//! it indefinitely, yet long enough that a slow legitimate client doesn't
//! get bounced — a Retry token is redeemed by the very next flight, one
//! round trip later, so it has no reason to outlive the handshake it belongs
//! to. (A NEW_TOKEN token, which a client stores for a *future* connection,
//! would need a longer life; this engine issues none.)
//!
//! ## Clock requirement
//!
//! The comparison of the token's timestamp with `now_secs` is the *only*
//! freshness rule, so it is worth exactly as much as the clock behind it.
//! `now_secs` must be **absolute** and must **advance**: seconds since the
//! UNIX epoch, read anew for every datagram.
//!
//! * A process-relative clock ("seconds since start") runs through the same
//!   values again after every restart, and in every sibling process sharing
//!   the `retry_secret`. A token minted at uptime `t` is then valid again
//!   whenever such a clock passes `[t, t + 30]`, and its cleartext timestamp
//!   says when that is.
//! * A clock set once and never updated keeps `now_secs - timestamp` at
//!   zero, so tokens never expire.
//!
//! Neither can be detected here. [`QuicServer`](crate::quic::QuicServer)
//! therefore reads the system clock itself unless the host supplies one.
//!
//! `now_secs == 0` is the engine's "no clock configured" sentinel (the
//! connection's counter defaults to 0 until
//! [`set_now_secs`](crate::quic::QuicConnection::set_now_secs) is called).
//! A server without a clock cannot time-bound tokens — a token minted at
//! `ts = 0` and validated against a forever-`0` clock would never expire.
//! [`validate`] therefore rejects `now_secs == 0` outright, and the
//! retry-emission path in `connection.rs` checks the clock *before*
//! minting, so no token is ever issued that the server could not later
//! validate (which would livelock a legitimate client in a Retry loop).
//! With the clock unset, Retry-based address validation is simply
//! unavailable and the server falls back to the RFC 9000 §8.1 3×
//! anti-amplification limit.
//!
//! Token *validation* thus fails closed, but the Retry *policy* does not:
//! a server with `require_retry` set and no clock accepts Initials without
//! a Retry, exactly as if the option were off.
//!
//! ## Replay within the token lifetime
//!
//! The token is *stateless by design* (RFC 9000 §8.1.2): the server keeps
//! no spent-token set, so the same token validates repeatedly until it
//! ages out. What an attacker gains from this is narrow:
//!
//! * The token binds the full client 4-tuple endpoint — 16 bytes of
//!   (IPv4-mapped) IPv6 address **and** the 2-byte UDP port — so a replay
//!   only validates from the exact `ip:port` the original Initial came
//!   from. An off-path attacker who captured the token must also spoof
//!   that source address *and* be able to complete a handshake whose
//!   return traffic it cannot see.
//! * Re-validating only marks the address as validated (lifting the 3×
//!   AMP cap) and pins the ODCID; the subsequent handshake still has to
//!   echo the token's ODCID in the server transport parameters
//!   (RFC 9000 §7.3), which the engine verifies downstream. A replayed
//!   token therefore buys at most the AMP-cap exemption for a peer that
//!   already proved ownership of that exact address within the last
//!   [`MAX_TOKEN_AGE_SECS`] — which is precisely what address validation
//!   is meant to establish.
//!
//! Single-use tracking would contradict the stateless design; the bounded
//! 30-second window plus full-address binding is the accepted trade-off
//! (the window is the same order as the handshake the token belongs to).
//!
//! ## Constant-time HMAC comparison
//!
//! [`Hmac::verify`](crate::hash::Hmac::verify) uses
//! `Choice::from(ConstantTimeEq::ct_eq)` over the 16-byte tag, which
//! matches the entire byte string in constant time regardless of which
//! byte differs (RFC 9000 §21.1 forbids variable-time MAC comparison —
//! a timing oracle that leaks the first-differing byte would let an
//! attacker forge a token in 256 × 16 = 4096 queries).

use alloc::vec::Vec;

use crate::ct::ConstantTimeEq;
use crate::hash::HmacSha256;
use crate::tls::Error;

/// Maximum age of an accepted retry token, in seconds. RFC 9000 §8.1.2
/// recommends "a short period of time" without naming a concrete value.
/// A Retry token is redeemed one round trip after it is minted, so 30
/// seconds is ample even for a very slow path, and it bounds how long a
/// captured token stays replayable from the address it was bound to.
/// (Tokens a client stores for a *later* connection — RFC 9000 §8.1.3
/// NEW_TOKEN — would need a longer window and a separate constant; this
/// engine issues none.)
pub(crate) const MAX_TOKEN_AGE_SECS: u64 = 30;

/// Length of the canonical client-address encoding: 16 bytes of IPv6
/// address (IPv4 addresses are encoded as IPv4-mapped IPv6 per RFC 4291
/// §2.5.5.2) plus 2 bytes of UDP port in network byte order.
pub(crate) const CLIENT_ADDR_BYTES: usize = 18;

/// Truncated HMAC tag length used in the token.
const TAG_LEN: usize = 16;

/// Mints a retry token binding `(client_addr_bytes, odcid, retry_scid,
/// version, now_secs)` under `retry_secret`. Length of the returned `Vec`
/// is `18 + 1 + odcid.len() + 1 + retry_scid.len() + 4 + 8 + 16`.
///
/// `retry_scid` is the Source Connection ID of the Retry packet this token
/// travels in — the value the client must use as the DCID of its retried
/// Initial, and which the server then adopts as its own SCID. Binding it
/// here is what makes that adoption safe (see [`validate`]). `version` is
/// the wire version of the Retry packet (RFC 9369 §4.1: the version of the
/// Initial it answers); the retried Initial must arrive in the same one.
///
/// `now_secs` must be nonzero — 0 is the "no clock configured" sentinel,
/// and [`validate`] rejects it unconditionally, so a token minted at 0
/// could never be redeemed. Callers (see `maybe_emit_retry` in
/// `connection.rs`) check the clock before minting.
pub(crate) fn mint(
    retry_secret: &[u8; 32],
    client_addr_bytes: &[u8; CLIENT_ADDR_BYTES],
    odcid: &[u8],
    retry_scid: &[u8],
    version: u32,
    now_secs: u64,
) -> Vec<u8> {
    debug_assert!(odcid.len() <= 20, "QUIC v1 CID length must be ≤ 20 bytes");
    debug_assert!(
        retry_scid.len() <= 20,
        "QUIC v1 CID length must be ≤ 20 bytes"
    );
    debug_assert!(
        now_secs != 0,
        "retry tokens must not be minted without a clock (now_secs == 0)"
    );
    let mut out = Vec::with_capacity(
        CLIENT_ADDR_BYTES + 1 + odcid.len() + 1 + retry_scid.len() + 4 + 8 + TAG_LEN,
    );
    out.extend_from_slice(client_addr_bytes);
    out.push(odcid.len() as u8);
    out.extend_from_slice(odcid);
    out.push(retry_scid.len() as u8);
    out.extend_from_slice(retry_scid);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&now_secs.to_be_bytes());
    // Body (everything we just wrote) is the HMAC input.
    let body_len = out.len();
    let tag = HmacSha256::mac(retry_secret, &out[..body_len]);
    out.extend_from_slice(&tag[..TAG_LEN]);
    out
}

/// Validates a retry token. Returns the bound `(ODCID, Retry SCID, version)`
/// on success; the caller MUST check that the retried Initial's DCID equals
/// the returned Retry SCID before adopting it, and that the Initial's
/// Version field equals the returned version (RFC 9369 §4.1).
///
/// Failure modes:
/// * `now_secs == 0` (no clock configured — token age cannot be bounded,
///   fail closed) → [`Error::Decode`].
/// * Malformed wire syntax → [`Error::Decode`].
/// * Client address mismatch (the address bytes in the token don't equal
///   `client_addr_bytes`) → [`Error::Decode`].
/// * HMAC mismatch → [`Error::Decode`] (constant-time compare).
/// * Timestamp in the future, or `now_secs - ts > MAX_TOKEN_AGE_SECS` →
///   [`Error::Decode`].
pub(crate) fn validate(
    retry_secret: &[u8; 32],
    client_addr_bytes: &[u8; CLIENT_ADDR_BYTES],
    token: &[u8],
    now_secs: u64,
) -> Result<(Vec<u8>, Vec<u8>, u32), Error> {
    // Fail-closed clock check: with `now_secs == 0` (the "clock never
    // configured" default) the age comparison below degenerates — every
    // token minted at ts = 0 would stay valid forever. No token is ever
    // minted without a clock (see `maybe_emit_retry`), so anything
    // presented to a clock-less server is stale or forged; reject.
    if now_secs == 0 {
        return Err(Error::Decode);
    }

    // Minimum: 18 addr + 1 odcid_len + 0 odcid + 1 scid_len + 0 scid
    //          + 4 version + 8 ts + 16 tag = 48.
    if token.len() < CLIENT_ADDR_BYTES + 2 + 4 + 8 + TAG_LEN {
        return Err(Error::Decode);
    }

    // The address field is part of the HMAC input AND must equal the
    // observed peer address. We test both to give a clean failure mode in
    // both cases — but the equality check itself is non-secret (the
    // attacker can already see their own address), so a fast `==`
    // suffices.
    let addr_in_token = &token[..CLIENT_ADDR_BYTES];
    if addr_in_token != client_addr_bytes.as_slice() {
        return Err(Error::Decode);
    }

    let odcid_len = token[CLIENT_ADDR_BYTES] as usize;
    if odcid_len > 20 {
        return Err(Error::Decode);
    }
    let odcid_start = CLIENT_ADDR_BYTES + 1;
    let odcid_end = odcid_start + odcid_len;
    if token.len() <= odcid_end {
        return Err(Error::Decode);
    }
    let scid_len = token[odcid_end] as usize;
    if scid_len > 20 {
        return Err(Error::Decode);
    }
    let scid_start = odcid_end + 1;
    let scid_end = scid_start + scid_len;
    let version_start = scid_end;
    let ts_start = version_start + 4;
    let ts_end = ts_start + 8;
    let tag_start = ts_end;
    let tag_end = tag_start + TAG_LEN;
    if token.len() != tag_end {
        // Strict length check: extraneous bytes are rejected (mirrors RFC
        // 9000 §16's "MUST decode as the shortest encoding" mindset).
        return Err(Error::Decode);
    }

    // Constant-time HMAC verify over the entire body. We re-MAC the body
    // ourselves (the slice `token[..tag_start]`) and verify; `Hmac::verify`
    // returns a `Choice` that we coerce to bool only after the compare.
    let body = &token[..tag_start];
    let computed = HmacSha256::mac(retry_secret, body);
    let provided = &token[tag_start..tag_end];
    // `ConstantTimeEq::ct_eq` on a fixed-length slice — same primitive
    // `Hmac::verify` uses, but applied to the truncated tag rather than
    // the full 32-byte SHA-256 output.
    let ok = computed[..TAG_LEN].ct_eq(provided);
    if !bool::from(ok) {
        return Err(Error::Decode);
    }

    // Timestamp range check (after the MAC succeeded — otherwise we leak a
    // timing oracle: "MAC failed" should look identical to "MAC succeeded
    // but timestamp out of range").
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&token[ts_start..ts_end]);
    let ts = u64::from_be_bytes(ts_bytes);
    // Reject tokens minted "in the future" (clock skew → adversary).
    if ts > now_secs {
        return Err(Error::Decode);
    }
    if now_secs - ts > MAX_TOKEN_AGE_SECS {
        return Err(Error::Decode);
    }

    let mut version_bytes = [0u8; 4];
    version_bytes.copy_from_slice(&token[version_start..ts_start]);
    Ok((
        token[odcid_start..odcid_end].to_vec(),
        token[scid_start..scid_end].to_vec(),
        u32::from_be_bytes(version_bytes),
    ))
}

/// Canonicalises a [`std::net::SocketAddr`] to the 18-byte form expected by
/// [`mint`] / [`validate`]. IPv4 addresses are encoded as IPv4-mapped IPv6
/// (`::ffff:a.b.c.d`) so that the same client reaching the server over a
/// dual-stack socket via either v4 or v6 produces the same token bytes.
#[cfg(feature = "std")]
pub(crate) fn encode_addr(addr: &std::net::SocketAddr) -> [u8; CLIENT_ADDR_BYTES] {
    let mut out = [0u8; CLIENT_ADDR_BYTES];
    let ip6 = match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        std::net::IpAddr::V6(v6) => v6,
    };
    out[..16].copy_from_slice(&ip6.octets());
    out[16..18].copy_from_slice(&addr.port().to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// The wire versions the tests mint tokens for.
    const V1: u32 = crate::quic::version::QuicVersion::V1.wire();
    const V2: u32 = crate::quic::version::QuicVersion::V2.wire();

    fn fixed_secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        s
    }

    #[test]
    fn retry_token_roundtrip() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            4433,
        ));
        let odcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let now = 1000u64;
        let scid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let tok = mint(&secret, &addr, &odcid, &scid, V1, now);
        let got = validate(&secret, &addr, &tok, now).expect("validate ok");
        assert_eq!(got, (odcid.to_vec(), scid.to_vec(), V1));
    }

    /// L-8 — the Retry SCID is bound into the token: a token minted for one
    /// Retry SCID must come back with exactly that CID, so the server can
    /// refuse a retried Initial addressed to any other.
    #[test]
    fn retry_token_binds_the_retry_scid() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
            443,
        ));
        let odcid = [0x11u8; 8];
        let scid = [0x22u8; 8];
        let tok = mint(&secret, &addr, &odcid, &scid, V1, 1000);
        let (got_odcid, got_scid, got_version) =
            validate(&secret, &addr, &tok, 1000).expect("validate ok");
        assert_eq!(got_odcid, odcid);
        assert_eq!(got_scid, scid);
        assert_eq!(got_version, V1);
        // Tampering with the bound SCID invalidates the tag.
        let mut bad = tok.clone();
        let scid_off = CLIENT_ADDR_BYTES + 1 + odcid.len() + 1;
        bad[scid_off] ^= 1;
        assert!(validate(&secret, &addr, &bad, 1000).is_err());
    }

    #[test]
    fn retry_token_rejects_wrong_addr() {
        let secret = fixed_secret();
        let addr1 = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            4433,
        ));
        let addr2 = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            4433,
        ));
        let odcid = [0xaa; 8];
        let tok = mint(&secret, &addr1, &odcid, &[0x09; 8], V1, 1000);
        let err = validate(&secret, &addr2, &tok, 1000);
        assert!(err.is_err());
    }

    /// The token binds the UDP port, not just the IP: a token minted for
    /// `ip:4433` must not validate for the same IP on a different port
    /// (limits replay to the exact observed 4-tuple endpoint).
    #[test]
    fn retry_token_rejects_wrong_port() {
        let secret = fixed_secret();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let addr1 = encode_addr(&SocketAddr::new(ip, 4433));
        let addr2 = encode_addr(&SocketAddr::new(ip, 4434));
        let odcid = [0xbb; 8];
        let tok = mint(&secret, &addr1, &odcid, &[0x09; 8], V1, 1000);
        assert!(validate(&secret, &addr2, &tok, 1000).is_err());
        // Sanity: the original port still validates.
        assert!(validate(&secret, &addr1, &tok, 1000).is_ok());
    }

    /// Fail-closed: a validator whose clock was never configured
    /// (`now_secs == 0`) rejects every token, even a perfectly well-formed
    /// one — otherwise tokens would never age out.
    #[test]
    fn retry_token_rejects_clock_unset_validator() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            4433,
        ));
        let tok = mint(&secret, &addr, &[0xcc; 8], &[0x09; 8], V1, 1000);
        // Same token is valid with a real clock...
        assert!(validate(&secret, &addr, &tok, 1000).is_ok());
        // ...but a clock-less server must reject it.
        assert!(validate(&secret, &addr, &tok, 0).is_err());
    }

    #[test]
    fn retry_token_rejects_wrong_secret() {
        let secret_a = fixed_secret();
        let mut secret_b = fixed_secret();
        secret_b[0] ^= 1;
        let addr = encode_addr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
        let tok = mint(&secret_a, &addr, &[1, 2, 3, 4], &[0x09; 8], V1, 100);
        let err = validate(&secret_b, &addr, &tok, 100);
        assert!(err.is_err());
    }

    #[test]
    fn retry_token_rejects_expired() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
        let odcid = [0xab; 8];
        let tok = mint(&secret, &addr, &odcid, &[0x09; 8], V1, 100);
        // 100 + MAX_TOKEN_AGE_SECS → still good
        assert!(validate(&secret, &addr, &tok, 100 + MAX_TOKEN_AGE_SECS).is_ok());
        // one second past the window → expired
        assert!(validate(&secret, &addr, &tok, 101 + MAX_TOKEN_AGE_SECS).is_err());
    }

    #[test]
    fn retry_token_rejects_future_timestamp() {
        // Defensive: if the token claims to be minted in the future
        // (clock skew or attacker manipulation), reject.
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
        let tok = mint(&secret, &addr, &[0xcd; 4], &[0x09; 8], V1, 500);
        let err = validate(&secret, &addr, &tok, 100);
        assert!(err.is_err());
    }

    #[test]
    fn retry_token_rejects_tampered_hmac() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
            7777,
        ));
        let odcid = [0xde, 0xad, 0xbe, 0xef];
        let mut tok = mint(&secret, &addr, &odcid, &[0x09; 8], V1, 1234);
        // Flip a byte inside the tag.
        let last = tok.len() - 1;
        tok[last] ^= 1;
        assert!(validate(&secret, &addr, &tok, 1234).is_err());
    }

    #[test]
    fn retry_token_rejects_tampered_body_bytes() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
            7777,
        ));
        let odcid = [0xde, 0xad, 0xbe, 0xef];
        let mut tok = mint(&secret, &addr, &odcid, &[0x09; 8], V1, 1234);
        // Flip a byte in the ODCID bytes.
        let body_offset = CLIENT_ADDR_BYTES + 1; // first ODCID byte
        tok[body_offset] ^= 1;
        assert!(validate(&secret, &addr, &tok, 1234).is_err());
    }

    #[test]
    fn retry_token_rejects_short_token() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
        // Any sub-48-byte input is structurally invalid. (Nonzero clock so
        // the length check, not the clock check, is what rejects.)
        assert!(validate(&secret, &addr, &[], 100).is_err());
        assert!(validate(&secret, &addr, &[0u8; 47], 100).is_err());
    }

    /// RFC 9369 §4.1 / §5 — the token carries the version of the Retry it
    /// came with, authenticated: the caller learns it back, and a token
    /// rewritten for the other version fails the tag.
    #[test]
    fn retry_token_binds_the_version() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
        let tok = mint(&secret, &addr, &[0x11; 8], &[0x09; 8], V2, 100);
        let (_, _, version) = validate(&secret, &addr, &tok, 100).expect("validate ok");
        assert_eq!(version, V2);
        // The version field sits right after the two CIDs; patching it to
        // v1 changes the HMAC input.
        let mut bad = tok.clone();
        let off = CLIENT_ADDR_BYTES + 1 + 8 + 1 + 8;
        bad[off..off + 4].copy_from_slice(&V1.to_be_bytes());
        assert!(validate(&secret, &addr, &bad, 100).is_err());
    }

    #[test]
    fn retry_token_rejects_extra_trailing_bytes() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
        let mut tok = mint(&secret, &addr, &[0u8; 8], &[0x09; 8], V1, 100);
        tok.push(0); // append garbage
        assert!(validate(&secret, &addr, &tok, 100).is_err());
    }

    #[test]
    fn encode_addr_ipv4_mapped_matches_ipv6() {
        // IPv4 127.0.0.1 → ::ffff:127.0.0.1. The same v6 literal should
        // encode identically (apart from port).
        let a = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            4242,
        ));
        let v6 = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
        let b = encode_addr(&SocketAddr::new(IpAddr::V6(v6), 4242));
        assert_eq!(a, b);
    }

    /// RFC 9000 §21.1: MAC comparison MUST be constant time. We can't
    /// directly observe timing here, but we can assert that the verify
    /// path uses [`ConstantTimeEq`] / [`HmacSha256::mac`] + `ct_eq` (a
    /// code-level invariant — flipping each byte still rejects, and the
    /// test passes uniformly regardless of which byte differs).
    #[test]
    fn retry_token_constant_time_compare() {
        let secret = fixed_secret();
        let addr = encode_addr(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            1234,
        ));
        let tok = mint(&secret, &addr, &[1, 2, 3, 4], &[0x09; 8], V1, 1000);
        // Flip each byte in the tag region; every single-bit corruption
        // must be rejected. (Earlier-byte vs later-byte rejection takes
        // the same code path — constant-time `ct_eq` accumulates a
        // bitwise OR across the whole slice.)
        let tag_start = tok.len() - TAG_LEN;
        for i in tag_start..tok.len() {
            let mut bad = tok.clone();
            bad[i] ^= 1;
            assert!(
                validate(&secret, &addr, &bad, 1000).is_err(),
                "tag corruption at byte {i} accepted"
            );
        }
    }
}
