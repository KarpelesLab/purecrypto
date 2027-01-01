//! Established-state export / import (`Connection::export_established` /
//! `Connection::import_established`): a server connection is snapshotted
//! mid-session, the original is dropped, and a connection rebuilt from the
//! blob carries on with the unmodified peer — for every TLS 1.2 and 1.3
//! suite, across KeyUpdates, renegotiation and mTLS — plus the refusals:
//! non-quiescent connections and corrupted / unknown-version blobs.
//!
//! The harness draws entropy from `rng::OsRng`, so the module needs `std`.

use alloc::vec;
use alloc::vec::Vec;

use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
use crate::hash::Sha256;
use crate::rng::HmacDrbg;
use crate::tls::{
    ClientAuth, Config, ConfigBuilder, Connection, Error, ProtocolVersion, RootCertStore,
    SigningKey,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

const HOST: &str = "handover.example";
const V12: ProtocolVersion = ProtocolVersion::TLSv1_2;
const V13: ProtocolVersion = ProtocolVersion::TLSv1_3;

const TLS13_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// The ECDHE-ECDSA AEAD suites (the test identity is a P-256 key).
const TLS12_SUITES: [u16; 3] = [0xC02B, 0xC02C, 0xCCA9];

fn key(seed: &[u8]) -> BoxedEcdsaPrivateKey {
    let mut rng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
    BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng)
}

fn leaf(key: &BoxedEcdsaPrivateKey) -> Vec<u8> {
    Certificate::self_signed_general(
        &CertSigner::Ecdsa(key),
        &DistinguishedName::common_name(HOST),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &[HOST],
    )
    .unwrap()
    .to_der()
    .to_vec()
}

fn roots_of(der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(der.to_vec()).unwrap();
    roots
}

/// A server spanning TLS 1.2–1.3 (the default shape, so `Connection::server`
/// builds the deferred auto engine) and the client trust anchor for it.
fn server() -> (ConfigBuilder, Vec<u8>) {
    let k = key(b"handover-server");
    let der = leaf(&k);
    let b = Config::builder()
        .os_rng()
        .versions(V12, V13)
        .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .identity(vec![der.clone()], SigningKey::Ecdsa(k));
    (b, der)
}

fn client(version: ProtocolVersion, suite: u16, trust: &[u8]) -> ConfigBuilder {
    Config::builder()
        .os_rng()
        .versions(version, version)
        .cipher_suites(&[suite])
        .alpn(vec![b"h2".to_vec()])
        .server_name(HOST)
        .roots(roots_of(trust))
        .verification_time(Time::utc(2030, 6, 1, 0, 0, 0))
}

/// Moves bytes both ways until neither side has any.
fn pump(c: &mut Connection, s: &mut Connection) {
    for _ in 0..64 {
        let a = c.pop().unwrap();
        if !a.is_empty() {
            s.feed(&a).unwrap();
        }
        let b = s.pop().unwrap();
        if !b.is_empty() {
            c.feed(&b).unwrap();
        }
        if a.is_empty() && b.is_empty() {
            return;
        }
    }
    panic!("pump did not settle");
}

fn connect(client_cfg: &Config, server_cfg: &Config) -> (Connection, Connection) {
    let mut c = Connection::client(client_cfg).unwrap();
    let mut s = Connection::server(server_cfg).unwrap();
    let _ = c.handshake();
    pump(&mut c, &mut s);
    assert!(c.is_handshake_complete() && s.is_handshake_complete());
    (c, s)
}

/// Sends `data` from `from` to `to` and returns what `to` received.
fn echo(from: &mut Connection, to: &mut Connection, data: &[u8]) -> Vec<u8> {
    from.send(data).unwrap();
    pump(from, to);
    to.recv().unwrap()
}

fn exporter(c: &Connection) -> [u8; 32] {
    let mut out = [0u8; 32];
    c.tls_exporter(b"EXPORTER-handover-test", b"ctx", &mut out)
        .unwrap();
    out
}

/// Exports `s`, drops it, and imports the blob — what the new process does.
fn hand_over(s: Connection, cfg: &Config) -> Connection {
    let blob = s.export_established().unwrap();
    drop(s);
    Connection::import_established(blob.as_bytes(), cfg).unwrap()
}

/// The blob's fields as `(tag, value)`, per the format in the `handover`
/// module docs.
fn fields(blob: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = &blob[10..];
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
        out.push((rest[0], rest[5..5 + len].to_vec()));
        rest = &rest[5 + len..];
    }
    out
}

/// `blob` with field `tag` set to `value` (added, in order, if absent).
fn with_field(blob: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
    let mut all = fields(blob);
    all.retain(|(t, _)| *t != tag);
    let at = all.partition_point(|(t, _)| *t < tag);
    all.insert(at, (tag, value.to_vec()));
    let mut out = blob[..10].to_vec();
    for (t, v) in all {
        out.push(t);
        out.extend_from_slice(&u32::try_from(v.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&v);
    }
    out
}

/// The accessors an application routes on survive the handover.
fn assert_same_session(before: &Connection, after: &Connection) {
    assert_eq!(after.negotiated_version(), before.negotiated_version());
    assert_eq!(
        after.negotiated_cipher_suite(),
        before.negotiated_cipher_suite()
    );
    assert_eq!(after.alpn_selected(), Some(&b"h2"[..]));
    assert_eq!(after.alpn_selected(), before.alpn_selected());
    assert_eq!(after.peer_server_name(), Some(HOST));
    assert_eq!(after.negotiated_group(), before.negotiated_group());
    assert_eq!(after.peer_certificates(), before.peer_certificates());
    assert_eq!(after.resumed(), before.resumed());
    assert_eq!(
        after.record_size_limit_negotiated(),
        before.record_size_limit_negotiated()
    );
    assert_eq!(after.peer_key_updates(), before.peer_key_updates());
    assert_eq!(after.sent_key_updates(), before.sent_key_updates());
    assert_eq!(after.renegotiation_count(), before.renegotiation_count());
    assert!(after.is_handshake_complete());
    assert!(!after.received_close_notify());
    assert_eq!(exporter(after), exporter(before));
}

/// Every suite, both versions: data before, export mid-session, data after
/// in both directions, then a clean close — the client never notices.
#[test]
fn round_trip_every_suite() {
    let (sb, der) = server();
    let server_cfg = sb.build();
    for (version, suites) in [(V13, &TLS13_SUITES), (V12, &TLS12_SUITES)] {
        for &suite in suites {
            let client_cfg = client(version, suite, &der).build();
            let (mut c, mut s) = connect(&client_cfg, &server_cfg);
            assert_eq!(s.negotiated_cipher_suite(), Some(suite));
            // Several records each way so the sequence numbers are non-zero
            // and unequal.
            for i in 0..3u8 {
                assert_eq!(echo(&mut c, &mut s, &[i; 100]), [i; 100]);
            }
            assert_eq!(echo(&mut s, &mut c, b"before"), b"before");

            let reference = Connection::import_established(
                s.export_established().unwrap().as_bytes(),
                &server_cfg,
            )
            .unwrap();
            assert_same_session(&s, &reference);
            drop(reference);
            let mut s = hand_over(s, &server_cfg);

            assert_eq!(
                echo(&mut c, &mut s, b"after, to server"),
                b"after, to server"
            );
            assert_eq!(
                echo(&mut s, &mut c, b"after, to client"),
                b"after, to client"
            );
            for i in 0..3u8 {
                assert_eq!(echo(&mut s, &mut c, &[i; 2000]), [i; 2000]);
                assert_eq!(echo(&mut c, &mut s, &[i; 2000]), [i; 2000]);
            }
            assert_eq!(exporter(&s), exporter(&c));

            // The imported connection can be handed over again.
            let mut s = hand_over(s, &server_cfg);
            assert_eq!(echo(&mut c, &mut s, b"third process"), b"third process");

            s.close().unwrap();
            pump(&mut c, &mut s);
            assert!(c.received_close_notify());
            c.close().unwrap();
            pump(&mut c, &mut s);
            assert!(s.received_close_notify());
        }
    }
}

/// TLS 1.3: KeyUpdates in both directions before the export are carried
/// (current-generation secrets, not `*_traffic_secret_0`), and both sides
/// can keep rotating afterwards.
#[test]
fn tls13_key_updates_before_and_after_handover() {
    let (sb, der) = server();
    let server_cfg = sb.build();
    for &suite in &TLS13_SUITES {
        let client_cfg = client(V13, suite, &der).build();
        let (mut c, mut s) = connect(&client_cfg, &server_cfg);

        // Client-initiated (requesting a reply), then server-initiated.
        c.request_key_update().unwrap();
        assert_eq!(echo(&mut c, &mut s, b"rekeyed c"), b"rekeyed c");
        assert_eq!(echo(&mut s, &mut c, b"reply"), b"reply");
        s.request_key_update().unwrap();
        assert_eq!(echo(&mut s, &mut c, b"rekeyed s"), b"rekeyed s");
        assert_eq!(echo(&mut c, &mut s, b"reply"), b"reply");
        assert_eq!((s.peer_key_updates(), s.sent_key_updates()), (2, 2));

        let mut s = hand_over(s, &server_cfg);
        assert_eq!((s.peer_key_updates(), s.sent_key_updates()), (2, 2));
        assert_eq!(echo(&mut c, &mut s, b"post-import"), b"post-import");

        c.request_key_update().unwrap();
        assert_eq!(echo(&mut c, &mut s, b"again c"), b"again c");
        assert_eq!(echo(&mut s, &mut c, b"again reply"), b"again reply");
        s.request_key_update().unwrap();
        assert_eq!(echo(&mut s, &mut c, b"again s"), b"again s");
        assert_eq!(echo(&mut c, &mut s, b"again reply"), b"again reply");
        assert_eq!((s.peer_key_updates(), s.sent_key_updates()), (4, 4));
        assert_eq!(exporter(&s), exporter(&c));
    }
}

/// TLS 1.3: a requested KeyUpdate the server has not yet answered is a
/// pending obligation — the export waits for it to be discharged.
#[test]
fn tls13_pending_key_update_reply_blocks_export() {
    let (sb, der) = server();
    let server_cfg = sb.build();
    let client_cfg = client(V13, 0x1301, &der).build();
    let (mut c, mut s) = connect(&client_cfg, &server_cfg);
    c.request_key_update().unwrap();
    s.feed(&c.pop().unwrap()).unwrap();
    // The reply is either queued (not yet popped) or still owed.
    assert_eq!(
        s.export_established().unwrap_err(),
        Error::InappropriateState
    );
    s.send(b"discharges the reply").unwrap();
    c.feed(&s.pop().unwrap()).unwrap();
    assert_eq!(c.recv().unwrap(), b"discharges the reply");
    let mut s = hand_over(s, &server_cfg);
    assert_eq!(echo(&mut c, &mut s, b"fine"), b"fine");
}

/// TLS 1.2: the RFC 5746 binding is carried, so a renegotiation —
/// initiated by either side — completes after the handover.
#[test]
fn tls12_renegotiation_after_handover() {
    let (sb, der) = server();
    let server_cfg = sb.allow_renegotiation(true).build();
    let client_cfg = client(V12, 0xC02B, &der).allow_renegotiation(true).build();
    let (mut c, mut s) = connect(&client_cfg, &server_cfg);
    assert_eq!(echo(&mut c, &mut s, b"one"), b"one");

    let mut s = hand_over(s, &server_cfg);
    c.renegotiate().unwrap();
    pump(&mut c, &mut s);
    assert_eq!((c.renegotiation_count(), s.renegotiation_count()), (1, 1));
    assert_eq!(exporter(&c), exporter(&s));
    assert_eq!(echo(&mut s, &mut c, b"two"), b"two");

    // The count is carried; a server-initiated one works too.
    let mut s = hand_over(s, &server_cfg);
    assert_eq!(s.renegotiation_count(), 1);
    s.renegotiate().unwrap();
    pump(&mut c, &mut s);
    assert_eq!((c.renegotiation_count(), s.renegotiation_count()), (2, 2));
    assert_eq!(echo(&mut c, &mut s, b"three"), b"three");
}

/// mTLS: the client's certificate chain is carried for both versions.
#[test]
fn client_certificate_is_carried() {
    let ck = key(b"handover-client");
    let cder = leaf(&ck);
    let (sb, der) = server();
    let server_cfg = sb
        .client_auth(ClientAuth::new(roots_of(&cder), true))
        .verification_time(Time::utc(2030, 6, 1, 0, 0, 0))
        .build();
    for (version, suite) in [(V13, 0x1301), (V12, 0xC02B)] {
        let client_cfg = client(version, suite, &der)
            .identity(
                vec![cder.clone()],
                SigningKey::Ecdsa(key(b"handover-client")),
            )
            .build();
        let (mut c, s) = connect(&client_cfg, &server_cfg);
        let scheme = s.peer_signature_scheme();
        assert!(scheme.is_some());
        let mut s = hand_over(s, &server_cfg);
        assert_eq!(s.peer_certificates(), core::slice::from_ref(&cder));
        assert_eq!(s.peer_signature_scheme(), scheme);
        assert_eq!(echo(&mut c, &mut s, b"authenticated"), b"authenticated");
    }
}

/// RFC 8449: the record size limits in force are carried — the imported
/// server still fragments to the client's limit.
#[test]
fn record_size_limit_is_carried() {
    let (sb, der) = server();
    let server_cfg = sb.record_size_limit(1024).build();
    for (version, suite) in [(V13, 0x1301), (V12, 0xC02B)] {
        let client_cfg = client(version, suite, &der).record_size_limit(512).build();
        let (mut c, s) = connect(&client_cfg, &server_cfg);
        // The accessor reports TLS 1.3 only; the limit binds both versions.
        assert_eq!(s.record_size_limit_negotiated(), version == V13);
        let mut s = hand_over(s, &server_cfg);
        assert_eq!(s.record_size_limit_negotiated(), version == V13);
        let big = vec![0x42u8; 5000];
        s.send(&big).unwrap();
        let wire = s.pop().unwrap();
        // Walk the records: none may exceed the client's limit (plus the
        // AEAD expansion: tag, and for TLS 1.3 the content-type byte; TLS 1.2
        // GCM adds its 8-byte explicit nonce).
        let mut off = 0;
        let mut records = 0;
        while off < wire.len() {
            let len = usize::from(u16::from_be_bytes([wire[off + 3], wire[off + 4]]));
            assert!(len <= 512 + 16 + 8, "record of {len} bytes");
            off += 5 + len;
            records += 1;
        }
        assert!(records >= 10);
        c.feed(&wire).unwrap();
        assert_eq!(c.recv().unwrap(), big);
        assert_eq!(echo(&mut c, &mut s, &[7u8; 400]), [7u8; 400]);
    }
}

/// Export refuses anything but a quiescent, established server.
#[test]
fn export_requires_quiescence() {
    let (sb, der) = server();
    let server_cfg = sb.build();
    for (version, suite) in [(V13, 0x1301), (V12, 0xC02B)] {
        let client_cfg = client(version, suite, &der).build();
        let refused = |s: &Connection| {
            assert_eq!(
                s.export_established().unwrap_err(),
                Error::InappropriateState
            );
        };

        // Mid-handshake (and a client is never exportable).
        let mut c = Connection::client(&client_cfg).unwrap();
        let mut s = Connection::server(&server_cfg).unwrap();
        refused(&s);
        let _ = c.handshake();
        s.feed(&c.pop().unwrap()).unwrap();
        refused(&s);
        refused(&c);
        pump(&mut c, &mut s);
        refused(&c);
        s.export_established().unwrap();

        // Outbound bytes not yet popped.
        s.send(b"queued").unwrap();
        refused(&s);
        c.feed(&s.pop().unwrap()).unwrap();
        assert_eq!(c.recv().unwrap(), b"queued");
        s.export_established().unwrap();

        // A partial inbound record.
        c.send(b"split across feeds").unwrap();
        let rec = c.pop().unwrap();
        s.feed(&rec[..7]).unwrap();
        refused(&s);
        s.feed(&rec[7..]).unwrap();
        // Received plaintext not yet taken.
        refused(&s);
        assert_eq!(s.recv().unwrap(), b"split across feeds");
        s.export_established().unwrap();

        // close_notify received.
        let (mut c2, mut s2) = connect(&client_cfg, &server_cfg);
        c2.close().unwrap();
        s2.feed(&c2.pop().unwrap()).unwrap();
        refused(&s2);

        // close_notify sent (and popped).
        let (_c3, mut s3) = connect(&client_cfg, &server_cfg);
        s3.close().unwrap();
        let _ = s3.pop().unwrap();
        refused(&s3);
    }
}

/// TLS 1.2: a renegotiation in flight (or merely solicited) blocks export.
#[test]
fn tls12_renegotiation_in_flight_blocks_export() {
    let (sb, der) = server();
    let server_cfg = sb.allow_renegotiation(true).build();
    let client_cfg = client(V12, 0xC02B, &der).allow_renegotiation(true).build();
    let (mut c, mut s) = connect(&client_cfg, &server_cfg);
    s.renegotiate().unwrap();
    let hello_request = s.pop().unwrap();
    assert_eq!(
        s.export_established().unwrap_err(),
        Error::InappropriateState,
        "HelloRequest outstanding"
    );
    c.feed(&hello_request).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(s.renegotiation_count(), 1);
    let mut s = hand_over(s, &server_cfg);
    assert_eq!(echo(&mut c, &mut s, b"done"), b"done");
}

/// Import refuses an unknown format version distinctly, and anything
/// malformed as a decode error — never a panic, never a half-built
/// connection.
#[test]
fn import_rejects_bad_blobs() {
    let (sb, der) = server();
    let server_cfg = sb.build();
    for (version, suite) in [(V13, 0x1302), (V12, 0xC02C)] {
        let client_cfg = client(version, suite, &der).build();
        let (_c, s) = connect(&client_cfg, &server_cfg);
        let blob = s.export_established().unwrap();
        let good = blob.as_bytes().to_vec();
        Connection::import_established(&good, &server_cfg).unwrap();

        let import = |b: &[u8]| Connection::import_established(b, &server_cfg).err();

        // Unknown (future) format version.
        let mut v = good.clone();
        v[9] = v[9].wrapping_add(1);
        assert_eq!(import(&v), Some(Error::UnsupportedExportFormat));
        let mut v = good.clone();
        v[8] = 0xff;
        assert_eq!(import(&v), Some(Error::UnsupportedExportFormat));

        // Not an exported state at all.
        assert_eq!(import(b""), Some(Error::Decode));
        assert_eq!(import(b"garbage garbage garbage"), Some(Error::Decode));
        let mut v = good.clone();
        v[0] ^= 1;
        assert_eq!(import(&v), Some(Error::Decode));

        // Every truncation fails cleanly.
        for n in 0..good.len() {
            assert!(import(&good[..n]).is_some(), "truncated to {n} accepted");
        }
        // Trailing garbage.
        let mut v = good.clone();
        v.push(0);
        assert_eq!(import(&v), Some(Error::Decode));
        // An unknown field.
        let mut v = good.clone();
        v.extend_from_slice(&[0xf0, 0, 0, 0, 0]);
        assert_eq!(import(&v), Some(Error::Decode));
        // A duplicated field (the suite, tag 3), out of order.
        let mut v = good.clone();
        v.extend_from_slice(&[3, 0, 0, 0, 2, 0x13, 0x01]);
        assert_eq!(import(&v), Some(Error::Decode));

        // Flipping any single byte past the header never panics; most flips
        // are refused, and one that is accepted (e.g. inside a secret)
        // yields a connection that fails the peer's MAC check rather than
        // misbehaving when it is used.
        for i in 10..good.len() {
            let mut v = good.clone();
            v[i] ^= 0x80;
            if let Ok(mut s) = Connection::import_established(&v, &server_cfg) {
                let _ = s.send(b"still a connection");
                let _ = s.feed(&[0x17, 3, 3, 0, 32]);
                let _ = s.feed(&[0x5a; 32]);
                let _ = s.close();
                let _ = s.pop();
            }
        }
    }
}

/// TLSAPI-3: values of the right shape that no handshake can have negotiated
/// are refused on import instead of reaching the record layer. A TLS 1.2 peer
/// record limit of 0 used to be accepted, and the first `send` panicked.
#[test]
fn import_rejects_out_of_range_values() {
    const SERVER_NAME: u8 = 8;
    const ALPN: u8 = 7;
    const READ_SEQ: u8 = 4;
    const WRITE_SEQ: u8 = 5;
    const PEER_LIMIT: u8 = 12;
    const INBOUND_LIMIT: u8 = 13;
    const CERT_TYPES: u8 = 14;
    const MAX: u64 = u64::MAX;

    let (sb, der) = server();
    let server_cfg = sb.record_size_limit(1024).build();
    // (version, suite, read cap, write cap): the last sequence number the
    // record layer can reach in each direction.
    for (version, suite, read_cap, write_cap) in [
        (V13, 0x1301, MAX - 1, 1 << 23),
        (V12, 0xC02B, 23_726_566, 23_726_566),
        (V12, 0xCCA9, MAX - 1, MAX - 1),
    ] {
        let client_cfg = client(version, suite, &der).record_size_limit(512).build();
        let (_c, s) = connect(&client_cfg, &server_cfg);
        let blob = s.export_established().unwrap();
        let import = |tag: u8, value: &[u8]| {
            let v = with_field(blob.as_bytes(), tag, value);
            Connection::import_established(&v, &server_cfg)
        };
        let accepted = |tag: u8, value: &[u8]| {
            let mut s = import(tag, value).unwrap_or_else(|e| {
                panic!("{suite:#06x}: field {tag} = {value:02x?} refused: {e}")
            });
            s.send(&[7; 2000]).unwrap();
            s.close().unwrap();
            assert!(!s.pop().unwrap().is_empty());
        };
        let refused = |tag: u8, value: &[u8]| {
            assert_eq!(
                import(tag, value).err(),
                Some(Error::Decode),
                "{suite:#06x}: field {tag}, {} bytes",
                value.len()
            );
        };

        for tag in [PEER_LIMIT, INBOUND_LIMIT] {
            for limit in [64u16, 512, 16384, 16385] {
                accepted(tag, &limit.to_be_bytes());
            }
            for limit in [0u16, 1, 63, 16386, u16::MAX] {
                refused(tag, &limit.to_be_bytes());
            }
        }
        for (tag, cap) in [(READ_SEQ, read_cap), (WRITE_SEQ, write_cap)] {
            // At the cap nothing more can be protected, but a healthy
            // exporter may have stopped there.
            assert!(import(tag, &cap.to_be_bytes()).is_ok(), "field {tag}");
            refused(tag, &(cap + 1).to_be_bytes());
            refused(tag, &MAX.to_be_bytes());
        }

        accepted(SERVER_NAME, b"other.example");
        refused(SERVER_NAME, b"\xff.example");
        refused(SERVER_NAME, &vec![b'a'; 65533]);
        refused(SERVER_NAME, &vec![b'a'; 70_000]);

        accepted(ALPN, b"h");
        accepted(ALPN, &[b'x'; 255]);
        refused(ALPN, b"");
        refused(ALPN, &[b'x'; 256]);

        accepted(CERT_TYPES, &[0, 2]);
        accepted(CERT_TYPES, &[2, 0]);
        refused(CERT_TYPES, &[1, 0]);
        refused(CERT_TYPES, &[0, 3]);
        refused(CERT_TYPES, &[0]);
        refused(CERT_TYPES, &[0, 0, 0]);
    }
}

/// A client offering TLS 1.2 and 1.3 states the TLS 1.3 maximum (2¹⁴ + 1) as
/// its `record_size_limit`, and a TLS 1.2 server records it as is: the import
/// range check must not refuse such a session.
#[test]
fn maximum_record_size_limit_is_carried() {
    let (sb, der) = server();
    let server_cfg = sb.record_size_limit(16385).build();
    for (version, suite) in [(V13, 0x1301), (V12, 0xC02B)] {
        let client_cfg = client(version, suite, &der)
            .record_size_limit(16385)
            .build();
        let (mut c, s) = connect(&client_cfg, &server_cfg);
        let blob = s.export_established().unwrap();
        for tag in [12, 13] {
            assert!(
                fields(blob.as_bytes()).contains(&(tag, 16385u16.to_be_bytes().to_vec())),
                "field {tag} does not carry the limit"
            );
        }
        let mut s = hand_over(s, &server_cfg);
        let big = vec![0x42u8; 40_000];
        assert_eq!(echo(&mut s, &mut c, &big), big);
        assert_eq!(echo(&mut c, &mut s, &big), big);
    }
}

/// TLSAPI-5: the resumption master secret stays behind — with it the blob's
/// holder could resume as the client, and no importer has a use for it — but
/// blobs from exporters that did carry it (tag 35) still import.
#[test]
fn tls13_resumption_secret_is_not_exported_but_still_accepted() {
    const RESUMPTION_SECRET: u8 = 35;
    let (sb, der) = server();
    // A server that issued a session ticket, i.e. had a use for the secret.
    let server_cfg = sb.ticket_key([0x5a; 32]).build();
    let client_cfg = client(V13, 0x1302, &der).build();
    let (mut c, s) = connect(&client_cfg, &server_cfg);
    assert!(c.take_session().is_some(), "no ticket was issued");
    let blob = s.export_established().unwrap();
    assert!(
        fields(blob.as_bytes())
            .iter()
            .all(|(tag, _)| *tag != RESUMPTION_SECRET)
    );

    let old = with_field(blob.as_bytes(), RESUMPTION_SECRET, &[0x11; 48]);
    drop(s);
    let mut s = Connection::import_established(&old, &server_cfg).unwrap();
    assert_eq!(
        echo(&mut c, &mut s, b"from an older exporter"),
        b"from an older exporter"
    );
    // Ignored, not passed on.
    let again = s.export_established().unwrap();
    assert!(
        fields(again.as_bytes())
            .iter()
            .all(|(tag, _)| *tag != RESUMPTION_SECRET)
    );
    // Still a field of the format: its length must match the suite.
    let bad = with_field(blob.as_bytes(), RESUMPTION_SECRET, &[0x11; 32]);
    assert_eq!(
        Connection::import_established(&bad, &server_cfg).err(),
        Some(Error::Decode)
    );
}

/// The blob is redacted in `Debug` and its version byte is where the
/// format docs say.
#[test]
fn exported_state_debug_is_redacted() {
    let (sb, der) = server();
    let server_cfg = sb.build();
    let client_cfg = client(V13, 0x1301, &der).build();
    let (_c, s) = connect(&client_cfg, &server_cfg);
    let blob = s.export_established().unwrap();
    let dbg = alloc::format!("{blob:?}");
    assert!(dbg.starts_with("ExportedState([REDACTED;"), "{dbg}");
    assert!(dbg.len() < 64);
    assert_eq!(&blob.as_bytes()[..8], b"PCTLSEST");
    assert_eq!(&blob.as_bytes()[8..10], &[0, 1]);
    assert_eq!(blob.len(), blob.as_bytes().len());
    assert!(!blob.is_empty());
}
