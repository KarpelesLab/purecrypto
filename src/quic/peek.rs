//! Non-destructive QUIC **Initial** inspection — read the SNI / ALPN out of the
//! ClientHello *before* building a connection.
//!
//! The HTTP/3 analog of [`crate::tls::peek_client_hello`]. A QUIC server that
//! picks its certificate per connection (SNI virtual hosting, on-demand ACME,
//! TLS-ALPN-01) needs the ClientHello's SNI before the handshake — but in QUIC
//! the ClientHello rides inside the AEAD-protected Initial packet. The Initial
//! keys are derived deterministically from the client's Destination Connection
//! ID via a fixed public salt (RFC 9001 §5.2), so anyone — including this peek —
//! can decrypt an Initial; no secret material is involved.
//!
//! [`peek_initial_sni`] derives those keys from the datagram's DCID, removes
//! header protection, AEAD-opens the payload, reassembles the CRYPTO stream, and
//! parses the ClientHello — **without owning a [`QuicConnection`](super::QuicConnection)**
//! and without mutating the caller's buffer. It reuses the same ClientHello
//! parsing as the TCP peek (`crate::tls::peek`).

use alloc::vec::Vec;

use crate::tls::{ClientHelloInfo, Error};

use super::connection::MIN_INITIAL_DATAGRAM;
use super::crypto::{
    AeadAlg, DirKeys, PnReplayWindow, aead_open, derive_dir_keys, derive_initial_secrets,
};
use super::crypto_buf::CryptoBuf;
use super::frame::Frame;
use super::pkt::{LongHeader, LongType, remove_header_protection};
use super::pn::decode_packet_number;
use super::version::QuicVersion;

/// Returns the Destination Connection ID of the first packet in `datagram`,
/// or `None` when the datagram is too short to hold one.
///
/// Reads only the version-independent invariants of RFC 8999 §5, so it works
/// for any QUIC version (including ones this crate does not speak) and never
/// touches keys:
///
/// * **Long header** (first bit set) — the DCID is length-prefixed (RFC 8999
///   §5.1): byte 5 holds its length and the bytes follow. `short_cid_len` is
///   ignored. RFC 8999 lets a long-header CID be up to 255 bytes, and this
///   returns whatever length the packet states (QUIC v1 and v2 cap it at 20;
///   RFC 9000 §17.2).
/// * **Short header** — the DCID carries no length on the wire (RFC 8999
///   §5.2, RFC 9000 §17.3): it is the `short_cid_len` bytes after the first
///   byte, the fixed length the endpoint chose for the CIDs it issues. For a
///   [`QuicServer`](crate::quic::QuicServer) that is
///   [`QuicServer::local_cid_len`](crate::quic::QuicServer::local_cid_len) —
///   the [`ConnectionIdGenerator::cid_len`](crate::quic::ConnectionIdGenerator::cid_len)
///   of its generator, or 8. `short_cid_len` above 20 yields `None`.
///
/// This is the routing primitive for several processes sharing one UDP
/// socket (QUIC-LB style, see [`ConnectionIdGenerator`](crate::quic::ConnectionIdGenerator)):
/// the process reading the socket looks at the DCID a server-issued CID
/// encodes and forwards the datagram to its owner. A client's very first
/// Initial is addressed to a DCID the *client* picked at random, so it
/// carries no routing information; route it to whichever process accepts
/// new connections. Nothing here is authenticated — an attacker can put any
/// bytes in the DCID.
pub fn peek_destination_cid(datagram: &[u8], short_cid_len: usize) -> Option<&[u8]> {
    let first = *datagram.first()?;
    if first & 0x80 != 0 {
        // RFC 8999 §5.1: first byte, 32-bit version, DCID length, DCID.
        let len = usize::from(*datagram.get(5)?);
        datagram.get(6..6 + len)
    } else {
        if short_cid_len > 20 {
            return None;
        }
        datagram.get(1..1 + short_cid_len)
    }
}

/// Inspects the first QUIC **Initial** packet in `datagram` and extracts the
/// ClientHello's SNI + offered ALPN, **without consuming or mutating `datagram`**.
///
/// - `Ok(Some(info))` — the Initial decrypted and a complete ClientHello was
///   recovered; `info` carries its SNI and ALPN.
/// - `Ok(None)` — the datagram is too short to hold the whole packet, or is
///   under the 1200 bytes RFC 9000 §14.1 requires and will be discarded, or the
///   ClientHello's CRYPTO stream isn't complete in this datagram. A client's
///   first Initial is padded to ≥1200 bytes and a ClientHello with classical
///   key shares fits in one datagram — but one carrying an X25519MLKEM768
///   share (1216 bytes; this crate's own client offers it, as do current
///   browsers) needs two, and the ALPN extension lands in the second. Keep
///   the datagram and hand it, with the next one from the same client, to
///   [`peek_initial_sni_datagrams`].
/// - `Err(_)` — not a QUIC v1 or v2 Initial long-header packet
///   ([`Error::UnsupportedVersion`] for any other version), or the AEAD tag failed
///   (wrong DCID / tampered / not actually an Initial we can read), or the frames
///   were malformed.
///
/// Initial AEAD is always AES-128-GCM with SHA-256 keys (RFC 9001 §5.2). The
/// packet number is decoded against a baseline of 0 — correct for a client's
/// first Initials (the cert-selection use case); a retransmitted Initial
/// carrying a large packet number is out of scope for this stateless peek.
///
/// # The result is advisory
///
/// Anyone can produce an Initial the peek can read, and the connection reads
/// the client's packets for itself afterwards. The peek applies the
/// connection's rules for which packets count — one Destination Connection ID
/// and version, each packet number once, nothing from an undersized datagram —
/// so that both reassemble the same ClientHello from the same datagrams. It
/// cannot vouch for datagrams it was not given: one the connection receives
/// first, or one lost in between, can still make the two differ. Use the
/// result to pick a certificate or a config. Before relying on it for a policy
/// decision (say, a virtual host that demands a client certificate), compare
/// it with what the finished handshake reports:
/// [`QuicConnection::peer_server_name`](super::QuicConnection::peer_server_name)
/// and [`QuicConnection::alpn_protocol`](super::QuicConnection::alpn_protocol).
///
/// This decrypts attacker-controlled bytes with publicly-derivable keys, exactly
/// like the TCP [`peek_client_hello`](crate::tls::peek_client_hello); it touches
/// no secret material, never panics on malformed input, and bounds CRYPTO
/// reassembly (64 KiB / 32 fragments) against a pre-handshake flood.
pub fn peek_initial_sni(datagram: &[u8]) -> Result<Option<ClientHelloInfo>, Error> {
    peek_initial_sni_datagrams(&[datagram])
}

/// [`peek_initial_sni`] over the Initial packets of several datagrams from the
/// same client, in the order they arrived — for a ClientHello that did not
/// fit the first one (see there). Each datagram is checked like the single
/// one: it must start with a readable QUIC v1 or v2 Initial, and the CRYPTO
/// stream is reassembled across all of them. Returns
/// `Ok(None)` while the ClientHello is still incomplete.
///
/// All of a client's first Initials share its chosen DCID and version, so the
/// first one's apply to the whole call: an Initial that names another is not
/// part of the same connection attempt and fails with [`Error::Decode`]. A
/// packet number seen before (a duplicated datagram, or two packets claiming
/// the same number) is ignored after its first use, as the connection does.
pub fn peek_initial_sni_datagrams(datagrams: &[&[u8]]) -> Result<Option<ClientHelloInfo>, Error> {
    // The ClientHello's CRYPTO stream can be split across several Initial
    // packets — coalesced into one datagram (ngtcp2/curl do this) or spread
    // over two (a post-quantum key share) — so walk every Initial of every
    // datagram, exactly like the engine's `feed_datagram`, feeding all CRYPTO
    // into one reassembly buffer. The CryptoBuf caps (64 KiB / 32 fragments)
    // bound a pre-handshake flood.
    let mut crypto = CryptoBuf::new();
    let mut handshake: Vec<u8> = Vec::new();
    // A client's first Initials share its chosen DCID and version, so the
    // keys are derived once, from the first one.
    let mut keys: Option<(QuicVersion, Vec<u8>, DirKeys)> = None;
    // The engine drops an Initial whose packet number it has already
    // accepted, so its CRYPTO must not count here either.
    let mut seen = PnReplayWindow::new();

    for datagram in datagrams {
        if let Some(info) =
            peek_datagram_crypto(datagram, &mut keys, &mut seen, &mut crypto, &mut handshake)?
        {
            return Ok(Some(info));
        }
    }
    // Walked every packet; the ClientHello isn't complete in these datagrams
    // (the rest is in a later one).
    Ok(None)
}

/// Walks the coalesced Initial packets of one datagram, feeding their CRYPTO
/// frames into the shared reassembly state, and reports the ClientHello as
/// soon as it is complete.
///
/// Which packets count is decided as in the server's packet loop
/// (`QuicConnection::feed_datagram`): a packet the engine drops but this reads,
/// or the other way round, lets a client show one ClientHello here and
/// complete the handshake with another. The one difference is that an Initial
/// that does not open is an error here, not a packet to step over.
fn peek_datagram_crypto(
    datagram: &[u8],
    keys: &mut Option<(QuicVersion, Vec<u8>, DirKeys)>,
    seen: &mut PnReplayWindow,
    crypto: &mut CryptoBuf,
    handshake: &mut Vec<u8>,
) -> Result<Option<ClientHelloInfo>, Error> {
    let mut off = 0usize;

    while off < datagram.len() {
        let rest = &datagram[off..];
        // A region that no longer parses as a long header ends the walk — e.g.
        // trailing 0x00 datagram padding, or a short header, after the last
        // coalesced packet. Only the very first packet must be a real Initial.
        let hdr = match LongHeader::parse(rest) {
            Ok(h) => h,
            Err(_) if off > 0 => break,
            Err(e) => return Err(e),
        };
        // Only the versions this stack speaks have an Initial salt here
        // (RFC 9001 §5.2 / RFC 9369 §3.3.1; also catches Version
        // Negotiation, version == 0).
        let Some(version) = QuicVersion::from_wire(hdr.version) else {
            if off == 0 {
                return Err(Error::UnsupportedVersion);
            }
            break;
        };
        // 0-RTT / Handshake / Retry don't carry the ClientHello, and their
        // keys aren't derivable here. A Retry cannot be coalesced (RFC 9000
        // §12.2) and ends the walk; the others are stepped over below, since
        // the engine reads the Initials behind them.
        if hdr.typ != LongType::Initial && off == 0 {
            return Err(Error::Decode);
        }
        if hdr.typ == LongType::Retry {
            break;
        }

        // RFC 9000 §17.2: `length` covers PN + payload + tag.
        let pkt_total = usize::try_from(hdr.length)
            .ok()
            .and_then(|len| hdr.payload_off.checked_add(len))
            .ok_or(Error::Decode)?;
        if rest.len() < pkt_total {
            // The (first) packet isn't fully buffered — ask for more.
            if off == 0 {
                return Ok(None);
            }
            break;
        }
        // RFC 9000 §14.1: the engine discards an Initial in a datagram this
        // small, whatever it says.
        if datagram.len() < MIN_INITIAL_DATAGRAM {
            return Ok(None);
        }
        if hdr.typ != LongType::Initial {
            // The engine gives up on the datagram at a packet of another
            // version or one too short to sample (RFC 9001 §5.4.2).
            if keys.as_ref().is_some_and(|(v, ..)| *v != version)
                || pkt_total < hdr.pn_offset.saturating_add(20)
            {
                break;
            }
            off += pkt_total;
            continue;
        }

        // RFC 9001 §5.2: derive the client's Initial read keys from the DCID
        // (and the version's salt and labels). The engine is keyed by the
        // first Initial alone, so one that names another DCID or version
        // belongs to a different connection attempt.
        let (v, dcid, keys) = keys.get_or_insert_with(|| {
            let (client_secret, _server_secret) = derive_initial_secrets(version, hdr.dcid);
            (
                version,
                hdr.dcid.to_vec(),
                derive_dir_keys(version, AeadAlg::Aes128Gcm, &client_secret),
            )
        });
        if *v != version || dcid != hdr.dcid {
            return Err(Error::Decode);
        }

        // Owned copy of this packet — header protection and AEAD mutate it, and
        // we must not touch the caller's `datagram`.
        let mut pkt = rest[..pkt_total].to_vec();

        // Remove header protection (RFC 9001 §5.4): sample 16 bytes at pn_offset+4.
        let sample_start = hdr.pn_offset.checked_add(4).ok_or(Error::Decode)?;
        let sample_end = sample_start.checked_add(16).ok_or(Error::Decode)?;
        if sample_end > pkt.len() {
            return Err(Error::Decode);
        }
        let sample: [u8; 16] = pkt[sample_start..sample_end]
            .try_into()
            .expect("16-byte sample slice");
        let mask = keys.hp.mask(&sample)?;
        let pn_len = remove_header_protection(&mut pkt, hdr.pn_offset, &mask, true)?;

        // Recover the (truncated) packet number; decode against the largest
        // seen so far like the engine, or a 0 baseline for the first — a
        // client's first-flight Initials use small PNs.
        let mut truncated_pn = 0u64;
        for i in 0..pn_len as usize {
            truncated_pn = (truncated_pn << 8) | pkt[hdr.pn_offset + i] as u64;
        }
        let pn = decode_packet_number(
            seen.largest().unwrap_or(0),
            truncated_pn,
            (pn_len as u32) * 8,
        );

        // AEAD: AAD = unprotected header [0 .. pn_offset+pn_len]; ciphertext+tag
        // is the rest, tag = last 16 bytes (RFC 9001 §5.3).
        let aad_end = hdr.pn_offset + pn_len as usize;
        let aad = pkt[..aad_end].to_vec();
        let ct_with_tag = &mut pkt[aad_end..];
        if ct_with_tag.len() < 16 {
            return Err(Error::Decode);
        }
        let tag_start = ct_with_tag.len() - 16;
        let tag: [u8; 16] = ct_with_tag[tag_start..]
            .try_into()
            .expect("16-byte tag slice");
        let payload = &mut ct_with_tag[..tag_start];
        // Tag failure (wrong DCID / tampered / unreadable) surfaces as an error.
        aead_open(keys, pn, &aad, payload, &tag)?;

        // RFC 9000 §12.3: each packet number counts once. Checked after the
        // tag, like the engine: only then is the number authentic.
        if !seen.is_fresh(pn) {
            off += pkt_total;
            continue;
        }
        seen.record(pn);

        // Reassemble CRYPTO from this packet's frames (raw TLS handshake bytes,
        // no record framing). PADDING / PING / ACK are irrelevant.
        let mut p = 0usize;
        while p < payload.len() {
            let (frame, n) = Frame::decode(&payload[p..])?;
            if n == 0 {
                break; // defensive: Frame::decode always consumes ≥1
            }
            p += n;
            if let Frame::Crypto { offset, data } = frame {
                let fresh = crypto.on_crypto(offset, data)?;
                handshake.extend_from_slice(&fresh);
            }
        }

        // A complete ClientHello yet? (Shared with the TCP peek.)
        if let Some(info) = crate::tls::peek::client_hello_info_from_handshake(handshake)? {
            return Ok(Some(info));
        }

        off += pkt_total;
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::{QuicConfig, QuicConnection};

    /// Build a real client first flight via the QUIC client engine: the
    /// Initial datagrams carrying the ClientHello, in send order.
    fn client_initial_datagrams(server_name: &str, alpn: &[&[u8]]) -> Vec<Vec<u8>> {
        let tls = crate::tls::Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .tls_only()
            .server_name(server_name)
            .verify_certificates(false)
            .alpn(alpn.iter().map(|p| p.to_vec()).collect())
            .build();
        let cfg = QuicConfig {
            tls,
            ..QuicConfig::default()
        };
        let mut client = QuicConnection::client(cfg, server_name).expect("client");
        let mut flight = Vec::new();
        loop {
            let dg = client.pop_datagram();
            if dg.is_empty() {
                break;
            }
            flight.push(dg);
        }
        assert!(!flight.is_empty(), "expected an Initial datagram");
        flight
    }

    /// The first datagram of the flight (enough for every test that only
    /// needs a readable Initial).
    fn client_initial_datagram(server_name: &str, alpn: &[&[u8]]) -> Vec<u8> {
        client_initial_datagrams(server_name, alpn).swap_remove(0)
    }

    /// The crate's own client offers an X25519MLKEM768 share, so its
    /// ClientHello spans two Initial datagrams: the first alone is
    /// incomplete (`Ok(None)`), the pair yields the SNI + ALPN, and neither
    /// datagram is mutated.
    #[test]
    fn peeks_sni_and_alpn_from_real_initial() {
        let flight = client_initial_datagrams("h3.example", &[b"h3"]);
        assert_eq!(
            flight.len(),
            2,
            "a hybrid-share ClientHello spans two Initials"
        );
        let before = flight.clone();
        assert!(
            peek_initial_sni(&flight[0]).expect("ok").is_none(),
            "the ClientHello is incomplete in the first datagram"
        );
        let refs: Vec<&[u8]> = flight.iter().map(Vec::as_slice).collect();
        let info = peek_initial_sni_datagrams(&refs)
            .expect("ok")
            .expect("complete CH");
        assert_eq!(info.server_name.as_deref(), Some("h3.example"));
        assert_eq!(info.alpn_protocols, alloc::vec![b"h3".to_vec()]);
        assert_eq!(flight, before, "peek must not mutate the datagrams");
    }

    #[test]
    fn unknown_version_is_rejected() {
        let mut dg = client_initial_datagram("x.example", &[b"h3"]);
        // Flip the version field (bytes 1..5) to a value this stack does not
        // speak (the RFC 9369 §9 provisional draft code point).
        dg[1] = 0x70;
        dg[2] = 0x9a;
        dg[3] = 0x50;
        dg[4] = 0xc4;
        assert!(matches!(
            peek_initial_sni(&dg),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// A v2 first flight (RFC 9369) is read with the v2 salt and labels; a
    /// v1 flight relabelled as v2 fails its AEAD tag rather than being read
    /// under the wrong keys.
    #[test]
    fn peeks_a_v2_initial() {
        let tls = crate::tls::Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .tls_only()
            .server_name("v2.example")
            .verify_certificates(false)
            .alpn(alloc::vec![b"h3".to_vec()])
            .build();
        let cfg = QuicConfig {
            tls,
            original_version: Some(QuicVersion::V2),
            ..QuicConfig::default()
        };
        let mut client = QuicConnection::client(cfg, "v2.example").expect("client");
        let mut flight = Vec::new();
        loop {
            let dg = client.pop_datagram();
            if dg.is_empty() {
                break;
            }
            flight.push(dg);
        }
        assert_eq!(&flight[0][1..5], &QuicVersion::V2.wire().to_be_bytes());
        let refs: Vec<&[u8]> = flight.iter().map(Vec::as_slice).collect();
        let info = peek_initial_sni_datagrams(&refs)
            .expect("ok")
            .expect("complete CH");
        assert_eq!(info.server_name.as_deref(), Some("v2.example"));

        let mut relabelled = client_initial_datagram("x.example", &[b"h3"]);
        relabelled[1..5].copy_from_slice(&QuicVersion::V2.wire().to_be_bytes());
        assert!(peek_initial_sni(&relabelled).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails_aead_no_panic() {
        let mut dg = client_initial_datagram("x.example", &[b"h3"]);
        // Flip a byte near the end (inside the AEAD-protected payload/tag).
        let n = dg.len();
        dg[n - 1] ^= 0xff;
        assert!(peek_initial_sni(&dg).is_err());
    }

    #[test]
    fn short_header_packet_is_rejected() {
        // A short-header (0x40) packet is not an Initial long header.
        let buf = alloc::vec![0x40u8, 0x00, 0x01, 0x02, 0x03];
        assert!(peek_initial_sni(&buf).is_err());
    }

    #[test]
    fn truncated_datagram_does_not_panic() {
        let dg = client_initial_datagram("x.example", &[b"h3"]);
        for n in 0..dg.len() {
            // Every prefix must return cleanly (Ok(None) / Err), never panic.
            let _ = peek_initial_sni(&dg[..n]);
        }
    }

    /// Seal a hand-built Initial payload into a wire packet using v1 Initial
    /// keys derived from `dcid` — lets us drive arbitrary frame layouts.
    fn seal_initial(dcid: &[u8], pn: u64, plaintext: &mut [u8]) -> Vec<u8> {
        use super::super::crypto::aead_seal;
        use super::super::pkt::{apply_header_protection, build_long_header};
        let (cs, _ss) = derive_initial_secrets(QuicVersion::V1, dcid);
        let keys = derive_dir_keys(QuicVersion::V1, AeadAlg::Aes128Gcm, &cs);
        let pn_len: u8 = 1;
        let payload_len_field = pn_len as u64 + plaintext.len() as u64 + 16;
        let (hdr, pn_offset) = build_long_header(
            LongType::Initial,
            QuicVersion::V1,
            dcid,
            &[],
            &[],
            pn,
            pn_len,
            payload_len_field,
        );
        let tag = aead_seal(&keys, pn, &hdr, plaintext); // encrypts in place
        let mut pkt = hdr;
        pkt.extend_from_slice(plaintext);
        pkt.extend_from_slice(&tag);
        let sample: [u8; 16] = pkt[pn_offset + 4..pn_offset + 4 + 16].try_into().unwrap();
        let mask = keys.hp.mask(&sample).unwrap();
        apply_header_protection(&mut pkt, pn_offset, pn_len, &mask, true);
        pkt
    }

    /// An Initial carrying one CRYPTO frame.
    fn crypto_initial(dcid: &[u8], pn: u64, offset: usize, data: &[u8]) -> Vec<u8> {
        let mut pt = Vec::new();
        Frame::Crypto {
            offset: offset as u64,
            data,
        }
        .encode(&mut pt);
        seal_initial(dcid, pn, &mut pt)
    }

    /// Coalesces `packets` into one datagram of at least 1200 bytes (RFC
    /// 9000 §14.1), filled up with the zeros that end a packet walk.
    fn datagram(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut dg = packets.concat();
        dg.resize(dg.len().max(MIN_INITIAL_DATAGRAM), 0);
        dg
    }

    fn sample_client_hello(sni: &str) -> Vec<u8> {
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{CipherSuite, ClientHello};
        ClientHello {
            legacy_version: 0x0303,
            random: [7u8; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite(0x1301)],
            extensions: alloc::vec![
                ext::server_name(sni),
                ext::alpn_protocols(&[b"h3".as_slice()]),
            ],
        }
        .encode()
    }

    /// curl/ngtcp2 layout: PADDING frames BEFORE the CRYPTO frame. The peek must
    /// skip them and still recover the ClientHello.
    #[test]
    fn padding_before_crypto_is_handled() {
        use super::super::frame::Frame;
        let ch = sample_client_hello("curl.example");
        let dcid = [0x11u8; 8];
        let mut pt = Vec::new();
        pt.extend(core::iter::repeat_n(0u8, 30)); // leading PADDING
        Frame::Crypto {
            offset: 0,
            data: &ch,
        }
        .encode(&mut pt);
        let dg = datagram(&[seal_initial(&dcid, 0, &mut pt)]);
        let info = peek_initial_sni(&dg).expect("ok").expect("complete CH");
        assert_eq!(info.server_name.as_deref(), Some("curl.example"));
        assert_eq!(info.alpn_protocols, alloc::vec![b"h3".to_vec()]);
    }

    /// The ClientHello split across TWO coalesced Initial packets in a single
    /// datagram (ngtcp2/curl emit this). The peek must process every coalesced
    /// Initial, not just the first.
    #[test]
    fn coalesced_initials_reassemble_split_ch() {
        let ch = sample_client_hello("coalesce.example");
        let dcid = [0x33u8; 8];
        let mid = ch.len() / 2;
        let dg = datagram(&[
            crypto_initial(&dcid, 0, 0, &ch[..mid]),
            crypto_initial(&dcid, 1, mid, &ch[mid..]),
        ]);
        let info = peek_initial_sni(&dg)
            .expect("ok")
            .expect("complete CH across coalesced Initials");
        assert_eq!(info.server_name.as_deref(), Some("coalesce.example"));
    }

    /// ClientHello split across several CRYPTO frames (some out of order),
    /// interleaved with PADDING — another shape real clients emit.
    #[test]
    fn split_and_reordered_crypto_is_reassembled() {
        use super::super::frame::Frame;
        let ch = sample_client_hello("split.example");
        let dcid = [0x22u8; 8];
        let mid = ch.len() / 2;
        let mut pt = Vec::new();
        // Second half first (offset = mid), then PADDING, then first half.
        Frame::Crypto {
            offset: mid as u64,
            data: &ch[mid..],
        }
        .encode(&mut pt);
        pt.extend(core::iter::repeat_n(0u8, 10));
        Frame::Crypto {
            offset: 0,
            data: &ch[..mid],
        }
        .encode(&mut pt);
        let dg = datagram(&[seal_initial(&dcid, 0, &mut pt)]);
        let info = peek_initial_sni(&dg).expect("ok").expect("complete CH");
        assert_eq!(info.server_name.as_deref(), Some("split.example"));
    }

    /// Two ClientHellos that differ only in an SNI of the same length,
    /// split in front of it: `(shared prefix, rest of a, rest of b)`.
    fn two_endings() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let a = sample_client_hello("a.example");
        let b = sample_client_hello("b.example");
        assert_eq!(a.len(), b.len());
        let cut = a.iter().zip(&b).position(|(x, y)| x != y).unwrap();
        (a[..cut].to_vec(), a[cut..].to_vec(), b[cut..].to_vec())
    }

    fn sni(r: Result<Option<ClientHelloInfo>, Error>) -> Option<alloc::string::String> {
        r.expect("readable").and_then(|info| info.server_name)
    }

    /// The engine drops an Initial whose packet number it has seen (RFC 9000
    /// §12.3). The peek used to read it, so a client could complete the
    /// ClientHello once for the peek, in a repeated packet number, and once
    /// more, with another SNI, for the connection.
    #[test]
    fn repeated_packet_numbers_do_not_contribute() {
        let dcid = [0x44u8; 8];
        let (head, rest_a, rest_b) = two_endings();
        let p_head = crypto_initial(&dcid, 0, 0, &head);
        let p_repeat = crypto_initial(&dcid, 0, head.len(), &rest_a);
        let p_next = crypto_initial(&dcid, 1, head.len(), &rest_b);

        // Coalesced in one datagram, or spread over two.
        let one = datagram(&[p_head.clone(), p_repeat.clone()]);
        assert_eq!(sni(peek_initial_sni(&one)), None);
        let (d1, d2) = (datagram(&[p_head]), datagram(&[p_repeat]));
        assert_eq!(sni(peek_initial_sni_datagrams(&[&d1, &d2])), None);
        // What the connection goes on to process is what the peek reports.
        let d3 = datagram(&[p_next]);
        let flights: [&[&[u8]]; 3] = [&[&one, &d3], &[&d1, &d2, &d3], &[&d1, &d1, &d3]];
        for flight in flights {
            assert_eq!(
                sni(peek_initial_sni_datagrams(flight)).as_deref(),
                Some("b.example")
            );
        }
    }

    /// Truncated packet numbers are decoded against the largest one seen
    /// (RFC 9000 §17.1), so after packet 240 the byte 10 means 266. A packet
    /// sealed as number 10 does not open for the engine, nor for the peek.
    #[test]
    fn packet_numbers_are_decoded_like_the_engine_does() {
        let dcid = [0x45u8; 8];
        let (head, rest_a, rest_b) = two_endings();
        let first = datagram(&[crypto_initial(&dcid, 120, 0, &head)]);
        let second = datagram(&[crypto_initial(&dcid, 240, 0, &head)]);
        let low = datagram(&[crypto_initial(&dcid, 10, head.len(), &rest_a)]);
        assert!(peek_initial_sni_datagrams(&[&first, &second, &low]).is_err());
        let wrapped = datagram(&[crypto_initial(&dcid, 266, head.len(), &rest_b)]);
        assert_eq!(
            sni(peek_initial_sni_datagrams(&[&first, &second, &wrapped])).as_deref(),
            Some("b.example")
        );
    }

    /// The engine's Initial keys come from the first Initial's DCID and
    /// version; one that names others is not part of the same attempt. The
    /// peek used to re-key itself for it and mix the two CRYPTO streams.
    #[test]
    fn mixed_dcids_and_versions_are_rejected() {
        let (head, rest_a, _) = two_endings();
        let p_head = crypto_initial(&[0x46; 8], 0, 0, &head);
        let p_other = crypto_initial(&[0x47; 8], 1, head.len(), &rest_a);
        let one = datagram(&[p_head.clone(), p_other.clone()]);
        assert!(matches!(peek_initial_sni(&one), Err(Error::Decode)));
        let (d1, d2) = (datagram(&[p_head]), datagram(&[p_other]));
        assert!(matches!(
            peek_initial_sni_datagrams(&[&d1, &d2]),
            Err(Error::Decode)
        ));

        let v1 = client_initial_datagram("x.example", &[b"h3"]);
        let mut v2 = v1.clone();
        v2[1..5].copy_from_slice(&QuicVersion::V2.wire().to_be_bytes());
        // The v2 type bits for Initial differ (RFC 9369 §3.2).
        v2[0] = (v2[0] & !0x30) | 0x10;
        assert!(matches!(
            peek_initial_sni_datagrams(&[&v1, &v2]),
            Err(Error::Decode)
        ));
    }

    /// RFC 9000 §14.1 — the engine discards an Initial in a datagram under
    /// 1200 bytes, so its contents say nothing about the connection.
    #[test]
    fn undersized_datagrams_do_not_contribute() {
        let dcid = [0x48u8; 8];
        let (head, rest_a, rest_b) = two_endings();
        let d1 = datagram(&[crypto_initial(&dcid, 0, 0, &head)]);
        let small = crypto_initial(&dcid, 1, head.len(), &rest_a);
        assert!(small.len() < MIN_INITIAL_DATAGRAM);
        assert_eq!(sni(peek_initial_sni_datagrams(&[&d1, &small])), None);
        let d3 = datagram(&[crypto_initial(&dcid, 2, head.len(), &rest_b)]);
        assert_eq!(
            sni(peek_initial_sni_datagrams(&[&d1, &small, &d3])).as_deref(),
            Some("b.example")
        );
    }

    /// The engine steps over a coalesced 0-RTT or Handshake packet it cannot
    /// read and processes the Initial behind it. The peek used to stop
    /// there, and to take the missing bytes from a later packet instead.
    #[test]
    fn initials_behind_other_packets_are_read() {
        use super::super::pkt::build_long_header;
        let dcid = [0x49u8; 8];
        let (head, rest_a, rest_b) = two_endings();
        // A 0-RTT packet of `len` bytes behind its header.
        let zero_rtt = |len: usize| {
            let (typ, v1) = (LongType::ZeroRtt, QuicVersion::V1);
            let (mut pkt, _) = build_long_header(typ, v1, &dcid, &[], &[], 0, 1, len as u64);
            pkt.extend(core::iter::repeat_n(0x5a, len - 1));
            pkt
        };
        let flight = |between: Vec<u8>| {
            let d1 = datagram(&[
                crypto_initial(&dcid, 0, 0, &head),
                between,
                crypto_initial(&dcid, 1, head.len(), &rest_b),
            ]);
            let d2 = datagram(&[crypto_initial(&dcid, 2, head.len(), &rest_a)]);
            sni(peek_initial_sni_datagrams(&[&d1, &d2]))
        };
        assert_eq!(flight(zero_rtt(40)).as_deref(), Some("b.example"));
        // One too short for the header-protection sample makes the engine
        // drop the rest of the datagram, so there the later packet counts.
        assert_eq!(flight(zero_rtt(8)).as_deref(), Some("a.example"));
    }

    /// QUIC-2 regression: an Initial whose Length field has its high 32 bits
    /// set must never be treated as a complete packet. `hdr.length as usize`
    /// on a 32-bit target would truncate `(1 << 32) + 40` to `40` and run the
    /// AEAD over a mis-framed slice.
    #[test]
    fn oversized_packet_length_never_yields_a_client_hello() {
        let dcid = [0x11u8; 8];
        let mut dg = alloc::vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x08];
        dg.extend_from_slice(&dcid);
        dg.extend_from_slice(&[0x00, 0x00]); // scid_len = 0, token_len = 0
        // Length = (1 << 32) + 40, followed by exactly 40 bytes.
        dg.extend_from_slice(&[0xC0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x28]);
        dg.extend_from_slice(&[0u8; 40]);
        // Either "incomplete" (64-bit: the declared length exceeds the
        // buffer) or a decode error (32-bit: the length does not fit a
        // usize) — never a parsed ClientHello, and never a panic.
        assert!(!matches!(peek_initial_sni(&dg), Ok(Some(_))));
    }

    /// RFC 8999 §5.1 — a long header carries its own DCID length, so the
    /// short-header length is ignored; works for a real client Initial and
    /// for a version this crate does not speak.
    #[test]
    fn destination_cid_of_long_headers() {
        let dg = client_initial_datagram("example.com", &[b"h3"]);
        let len = usize::from(dg[5]);
        assert_eq!(len, 8, "the client's random DCID");
        for short_len in [0, 8, 20, 99] {
            assert_eq!(peek_destination_cid(&dg, short_len), Some(&dg[6..6 + len]));
        }
        // Unknown version, 3-byte DCID, nothing after it.
        let pkt = [0xC0, 0x1a, 0x2a, 0x3a, 0x4a, 3, 0xAA, 0xBB, 0xCC];
        assert_eq!(peek_destination_cid(&pkt, 8), Some(&[0xAA, 0xBB, 0xCC][..]));
        // Zero-length DCID.
        assert_eq!(
            peek_destination_cid(&[0xC0, 0, 0, 0, 1, 0], 8),
            Some(&[][..])
        );
        // Truncated: no length byte, or fewer DCID bytes than announced.
        assert_eq!(peek_destination_cid(&pkt[..5], 8), None);
        assert_eq!(peek_destination_cid(&pkt[..8], 8), None);
        assert_eq!(peek_destination_cid(&[], 8), None);
    }

    /// RFC 8999 §5.2 / RFC 9000 §17.3 — a short header's DCID is the fixed
    /// endpoint-chosen length after the first byte.
    #[test]
    fn destination_cid_of_short_headers() {
        let mut pkt = alloc::vec![0x40u8];
        pkt.extend_from_slice(&[0xA5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        pkt.extend_from_slice(&[0u8; 30]);
        assert_eq!(peek_destination_cid(&pkt, 12), Some(&pkt[1..13]));
        assert_eq!(peek_destination_cid(&pkt, 1), Some(&[0xA5][..]));
        assert_eq!(peek_destination_cid(&pkt, 0), Some(&[][..]));
        // Longer than RFC 9000 allows, or than the datagram holds.
        assert_eq!(peek_destination_cid(&pkt, 21), None);
        assert_eq!(peek_destination_cid(&pkt[..5], 8), None);
    }
}
