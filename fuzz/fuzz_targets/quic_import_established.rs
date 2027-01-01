//! Fuzz `QuicConnection::import_established` (and `QuicServer::
//! import_connection` on top of it), which rebuild a live server QUIC
//! connection from the blob another process exported.
//!
//! The import promises an error for anything malformed or corrupted, and
//! the blob carries far more than keys: packet-number space, connection-ID
//! pools, transport parameters, per-stream offsets, flow-control and
//! congestion counters, timers. Most only matter once the connection runs,
//! so this target drives what it imported.
//!
//! The blob ends in a SHA-256 over everything before it, which no mutation
//! survives. The harness therefore fuzzes the part under the digest and
//! appends a correct one. Input layout: `flags, body...`.
//!
//! * `flags & 3 == 1`: the body is the serialized state behind a valid
//!   magic and version; `== 3`: the body is the whole blob, digest included.
//! * otherwise the body starts with an edit list applied to a genuine
//!   export with open streams in both directions: patch bytes, overwrite
//!   eight with a boundary value, insert or delete a few.
//! * `flags & 4` hosts the connection in a `QuicServer` instead of driving
//!   it directly.
//!
//! The rest is a script of operations. The datagrams of the peer it can
//! feed are genuine, captured from the real client after the export, so
//! they authenticate while the edits leave the read keys alone.
//!
//! Asserted beyond "no panic": an unedited blob imports and delivers the
//! client's stream data, and whatever an imported connection exports can be
//! imported again.
//!
//! QUIC draws its entropy from the OS, so the keys and connection IDs of
//! the genuine session differ between runs; its layout does not, so an edit
//! hits the same field when an input is replayed.

#![no_main]
use libfuzzer_sys::fuzz_target;
use purecrypto::ec::Ed25519PrivateKey;
use purecrypto::hash::{Digest, Sha256};
use purecrypto::quic::{
    EcnCodepoint, QuicConfig, QuicConnection, QuicServer, StreamId, TransportParameters,
};
use purecrypto::tls::{Config, ProtocolVersion, RootCertStore, SigningKey};
use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const HOST: &str = "fuzz.example";
/// Magic and format version.
const HEADER_LEN: usize = 6;
const DIGEST_LEN: usize = 32;
const MAX_INPUT: usize = 4096;
const MAX_OPS: usize = 32;
/// Counter values around the edges the transport arithmetic cares about:
/// varint / packet-number limits, signed and unsigned wrap-around.
const BOUNDARIES: &[u64] = &[
    0,
    1,
    u32::MAX as u64,
    (1 << 62) - 1,
    1 << 62,
    i64::MAX as u64,
    u64::MAX - 1,
    u64::MAX,
];

fn client_addr(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 7], port))
}

fn server_key() -> Ed25519PrivateKey {
    Ed25519PrivateKey::from_bytes([0x42; 32])
}

fn server_cert() -> &'static Vec<u8> {
    static CERT: OnceLock<Vec<u8>> = OnceLock::new();
    CERT.get_or_init(|| {
        Certificate::self_signed_general(
            &CertSigner::Ed25519(&server_key()),
            &DistinguishedName::common_name(HOST),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2099, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &[HOST],
        )
        .unwrap()
        .into_der()
    })
}

fn quic_config(tls: Config) -> QuicConfig {
    let mut params = TransportParameters::default();
    params.max_idle_timeout_ms = Some(30_000);
    params.max_udp_payload_size = Some(1500);
    params.initial_max_data = Some(1 << 16);
    params.initial_max_stream_data_bidi_local = Some(1 << 14);
    params.initial_max_stream_data_bidi_remote = Some(1 << 14);
    params.initial_max_stream_data_uni = Some(1 << 14);
    params.initial_max_streams_bidi = Some(8);
    params.initial_max_streams_uni = Some(8);
    params.active_connection_id_limit = Some(4);
    params.max_datagram_frame_size = Some(1200);
    let mut cfg = QuicConfig::default();
    cfg.tls = tls;
    cfg.transport_params = params;
    cfg
}

fn server_config() -> QuicConfig {
    quic_config(
        Config::builder()
            .tls_only()
            .identity(
                vec![server_cert().clone()],
                SigningKey::Ed25519(server_key()),
            )
            .alpn(vec![b"fuzz".to_vec()])
            .build(),
    )
}

/// A genuine exported connection, and what its client sent afterwards.
struct Session {
    blob: Vec<u8>,
    datagrams: Vec<Vec<u8>>,
}

/// Runs both ends on a simulated clock until nothing is left to send and no
/// delayed ACK is owed.
fn settle(c: &mut QuicConnection, s: &mut QuicConnection, now: &mut Duration) {
    for _ in 0..32 {
        let mut moved = false;
        loop {
            let dg = c.pop_datagram_at(*now);
            if dg.is_empty() {
                break;
            }
            moved = true;
            s.feed_datagram_from_at(*now, client_addr(4433), &dg)
                .unwrap();
        }
        loop {
            let dg = s.pop_datagram_at(*now);
            if dg.is_empty() {
                break;
            }
            moved = true;
            c.feed_datagram_at(*now, &dg).unwrap();
        }
        if !moved && c.is_handshake_complete() && s.is_handshake_complete() {
            return;
        }
        // Past max_ack_delay (25 ms), so the delayed ACKs go out next round.
        *now += Duration::from_millis(30);
        c.on_timeout(*now);
        s.on_timeout(*now);
    }
    panic!("the genuine session did not settle");
}

fn read_all(conn: &mut QuicConnection) -> Vec<u8> {
    let ids: Vec<StreamId> = conn.readable_streams().take(16).collect();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    for id in ids {
        for _ in 0..8 {
            match conn.read(id, &mut buf) {
                Ok((n, _)) if n != 0 => out.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
    }
    out
}

fn session() -> &'static Session {
    static SESSION: OnceLock<Session> = OnceLock::new();
    SESSION.get_or_init(|| {
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert().clone()).unwrap();
        let client_tls = Config::builder()
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .roots(roots)
            .server_name(HOST)
            .alpn(vec![b"fuzz".to_vec()])
            .verification_time(Time::utc(2030, 6, 1, 0, 0, 0))
            .build();
        let mut c = QuicConnection::client(quic_config(client_tls), HOST).unwrap();
        let mut s = QuicConnection::server(server_config()).unwrap();
        let mut now = Duration::ZERO;
        settle(&mut c, &mut s, &mut now);

        // One stream of each kind, kept open, with data both ways.
        let c_bidi = c.open_bidi().unwrap();
        let c_uni = c.open_uni().unwrap();
        let s_uni = s.open_uni().unwrap();
        c.write(c_bidi, b"request").unwrap();
        c.write(c_uni, b"control").unwrap();
        s.write(s_uni, b"control").unwrap();
        settle(&mut c, &mut s, &mut now);
        read_all(&mut s);
        read_all(&mut c);
        s.write(c_bidi, b"response").unwrap();
        settle(&mut c, &mut s, &mut now);
        read_all(&mut c);
        // A finished request leaves a retired stream behind.
        let done = c.open_bidi().unwrap();
        c.write(done, b"x").unwrap();
        c.finish(done).unwrap();
        settle(&mut c, &mut s, &mut now);
        read_all(&mut s);
        s.finish(done).unwrap();
        settle(&mut c, &mut s, &mut now);
        read_all(&mut c);
        settle(&mut c, &mut s, &mut now);
        let blob = s.export_established().expect("quiescent session");
        let blob = blob.as_bytes().to_vec();

        // The client carries on, unaware of the handover.
        let mut datagrams = Vec::new();
        let mut capture = |c: &mut QuicConnection| {
            for _ in 0..4 {
                let dg = c.pop_datagram_at(now);
                if dg.is_empty() {
                    break;
                }
                datagrams.push(dg);
            }
        };
        c.write(c_bidi, b"after").unwrap();
        capture(&mut c);
        let more = c.open_bidi().unwrap();
        c.write(more, &[0x61; 2000]).unwrap();
        let _ = c.send_datagram(b"datagram");
        capture(&mut c);
        let _ = c.reset(c_uni, 7);
        let _ = c.stop_sending(s_uni, 7);
        let _ = c.switch_connection_id();
        capture(&mut c);
        let _ = c.initiate_key_update();
        let _ = c.write(c_bidi, b"rekeyed");
        capture(&mut c);
        let _ = c.close(0, b"bye");
        capture(&mut c);
        Session { blob, datagrams }
    })
}

/// Splits `n` bytes (or as many as remain) off the front of `data`.
fn take<'a>(data: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = data.split_at(n.min(data.len()));
    *data = tail;
    head
}

fn take_u8(data: &mut &[u8]) -> u8 {
    take(data, 1).first().copied().unwrap_or(0)
}

/// Applies up to four edits from the front of `script` to the serialized
/// state (header and digest excluded).
fn edit(state: &mut Vec<u8>, script: &mut &[u8]) {
    for _ in 0..take_u8(script) % 5 {
        let op = take_u8(script);
        let at = usize::from(u16::from_be_bytes([take_u8(script), take_u8(script)]));
        let at = at % state.len().max(1);
        match op % 4 {
            0 => {
                let n = usize::from(take_u8(script) % 16) + 1;
                for (b, x) in state[at..].iter_mut().zip(take(script, n)) {
                    *b ^= x;
                }
            }
            1 => {
                let value = BOUNDARIES[usize::from(take_u8(script)) % BOUNDARIES.len()];
                for (b, v) in state[at..].iter_mut().zip(value.to_be_bytes()) {
                    *b = v;
                }
            }
            2 => {
                let n = usize::from(take_u8(script) % 32);
                let insert = take(script, n).to_vec();
                state.splice(at..at, insert);
            }
            _ => {
                let n = usize::from(take_u8(script) % 32).min(state.len() - at);
                state.drain(at..at + n);
            }
        }
    }
}

/// `header || state || SHA-256`.
fn seal(header: &[u8], state: &[u8]) -> Vec<u8> {
    let mut blob = [header, state].concat();
    let digest = Sha256::digest(&blob);
    blob.extend_from_slice(digest.as_ref());
    blob
}

fn pop_some(conn: &mut QuicConnection, now: Duration) {
    for _ in 0..8 {
        if conn.pop_datagram_at(now).is_empty() {
            break;
        }
    }
}

fn reexport(conn: &QuicConnection) {
    if let Ok(blob) = conn.export_established() {
        QuicConnection::import_established(blob.as_bytes(), &server_config(), Instant::now())
            .expect("own export is importable");
    }
}

fn drive(conn: &mut QuicConnection, datagrams: &[Vec<u8>], mut script: &[u8]) {
    let mut now = Duration::from_millis(1);
    let mut datagrams = datagrams.iter();
    let mut ids: Vec<StreamId> = conn.writable_streams().take(8).collect();
    for _ in 0..MAX_OPS {
        if script.is_empty() || conn.is_closed() {
            break;
        }
        let op = take_u8(&mut script);
        // The high bit moves the peer to another address (a migration).
        let from = client_addr(if op & 0x80 == 0 { 4433 } else { 4434 });
        match (op & 0x7f) % 13 {
            0..=2 => {
                if let Some(dg) = datagrams.next() {
                    let _ = conn.feed_datagram_from_at(now, from, dg);
                }
            }
            3 => {
                let n = usize::from(take_u8(&mut script));
                let _ = conn.feed_datagram_from_at(now, from, take(&mut script, n));
            }
            4 => {
                if let Some(at) = conn.next_timeout() {
                    now = now.max(at);
                }
                conn.on_timeout(now);
            }
            5 => {
                read_all(conn);
            }
            6 => {
                if let Ok(id) = conn.open_bidi() {
                    ids.push(id);
                }
                if let Ok(id) = conn.open_uni() {
                    ids.push(id);
                }
            }
            7 => {
                let n = usize::from(take_u8(&mut script)) * 16;
                for id in &ids {
                    let _ = conn.send_capacity(*id);
                    let _ = conn.write(*id, &vec![0x62; n]);
                }
            }
            8 => {
                let pick = usize::from(take_u8(&mut script));
                if let Some(id) = ids.get(pick % ids.len().max(1)) {
                    let _ = match pick % 3 {
                        0 => conn.finish(*id),
                        1 => conn.reset(*id, 1),
                        _ => conn.stop_sending(*id, 1),
                    };
                }
            }
            9 => {
                let _ = conn.send_datagram(b"unreliable");
                while conn.recv_datagram().is_some() {}
            }
            10 => {
                let _ = conn.initiate_key_update();
                let _ = conn.send_path_challenge();
            }
            11 => {
                let _ = conn.rotate_local_cids();
                let _ = conn.switch_connection_id();
            }
            _ => reexport(conn),
        }
        pop_some(conn, now);
    }
    // Every imported connection sends, arms its timers and closes at least
    // once: that is where a bad counter shows.
    for id in &ids {
        let _ = conn.write(*id, b"reply");
    }
    pop_some(conn, now);
    for _ in 0..2 {
        if let Some(at) = conn.next_timeout() {
            now = now.max(at);
            conn.on_timeout(now);
            pop_some(conn, now);
        }
    }
    let _ = conn.close(0, b"done");
    pop_some(conn, now);
}

/// Hosts the blob in a router and delivers the client's datagrams to it.
fn host(blob: &[u8], datagrams: &[Vec<u8>]) {
    let mut server = QuicServer::new(|| Ok(server_config())).unwrap();
    if server.import_connection(blob).is_err() {
        return;
    }
    assert!(
        server.import_connection(blob).is_err(),
        "the same connection was imported twice"
    );
    for dg in datagrams {
        let _ = server.recv(client_addr(4433), EcnCodepoint::NotEct, dg);
        for (_, conn) in server.connections_mut() {
            read_all(conn);
        }
        for _ in 0..8 {
            if server.poll_transmit().is_none() {
                break;
            }
        }
    }
    server.on_timeout();
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let Some((&flags, mut body)) = data.split_first() else {
        return;
    };
    let session = session();
    let (header, state) = session.blob.split_at(HEADER_LEN);
    let blob = match flags & 3 {
        1 => seal(header, body),
        3 => body.to_vec(),
        _ => {
            let mut state = state[..state.len() - DIGEST_LEN].to_vec();
            edit(&mut state, &mut body);
            seal(header, &state)
        }
    };
    if flags & 4 != 0 {
        host(&blob, &session.datagrams);
        return;
    }
    let genuine = blob == session.blob;
    let import = || QuicConnection::import_established(&blob, &server_config(), Instant::now());
    let Ok(conn) = import() else {
        assert!(!genuine, "own exported state was rejected");
        return;
    };
    // An exported connection is done for: drive a second import.
    reexport(&conn);
    let mut conn = import().expect("the same blob imports again");
    if genuine {
        conn.feed_datagram_from_at(
            Duration::from_millis(1),
            client_addr(4433),
            &session.datagrams[0],
        )
        .expect("genuine datagram");
        assert_eq!(read_all(&mut conn), b"after");
        drive(&mut conn, &session.datagrams[1..], body);
    } else {
        drive(&mut conn, &session.datagrams, body);
    }
});
