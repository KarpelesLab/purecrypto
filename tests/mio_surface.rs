//! Integration tests for the `mio` TLS surface (`purecrypto::tls::mio`).
//!
//! Built only when the `mio` feature is on; `cargo test --all-features`
//! exercises them on every CI OS.
#![cfg(feature = "mio")]

use std::io::{self, Read, Write};
use std::sync::Arc;

use mio::event::Source;
use mio::net::TcpStream;
use mio::{Events, Interest, Poll, Token};
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::hash::Sha256;
use purecrypto::rng::{HmacDrbg, OsRng};
use purecrypto::tls::mio::drive_handshake;
#[cfg(unix)]
use purecrypto::tls::mio::drive_handshake_deadline;
use purecrypto::tls::{Config, Connection, RootCertStore, SigningKey};
use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

const SOCK: Token = Token(0);
const SIGNER: Token = Token(1);

fn server_identity(seed: &[u8], cn: &str) -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    let mut kg = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut kg);
    let name = DistinguishedName::common_name(cn);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &[cn],
    )
    .unwrap();
    (key, cert.to_der().to_vec())
}

fn client_config(leaf: Vec<u8>, sni: &str) -> Config {
    let mut roots = RootCertStore::new();
    roots.add_der(leaf).unwrap();
    Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .roots(roots)
        .server_name(sni)
        .build()
}

/// The final TLS flight, application data and a clean shutdown can all be
/// waiting in the socket when the reactor first reports readability.
#[cfg(unix)]
#[test]
fn final_flight_followed_by_eof() {
    let (key, leaf) = server_identity(b"mio-final", "mio.example");
    let cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf.clone()], SigningKey::Ecdsa(key))
        .build();
    let mut client = Connection::client(&client_config(leaf, "mio.example")).unwrap();
    let mut server = Connection::server(&cfg).unwrap();
    server.feed(&client.pop().unwrap()).unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    assert!(!server.is_handshake_complete());
    client.send(b"last message").unwrap();
    client.close().unwrap();

    let (mut sender, mut sock) = mio::net::UnixStream::pair().unwrap();
    sender.write_all(&client.pop().unwrap()).unwrap();
    sender.shutdown(std::net::Shutdown::Write).unwrap();
    let mut poll = Poll::new().unwrap();
    drive_handshake(&mut server, &mut sock, &mut poll, SOCK, SIGNER).unwrap();
    assert!(server.is_handshake_complete());
    assert_eq!(server.recv().unwrap(), b"last message");
    assert!(server.received_close_notify());

    let mut fresh = Connection::server(&cfg).unwrap();
    let err = drive_handshake(&mut fresh, &mut sock, &mut poll, SOCK, SIGNER).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

/// TLSAPI-7: a peer that connects and then says nothing (or stops half-way
/// through its ClientHello) must not hold the thread past the deadline. Over
/// a socket pair, so nothing here depends on the timing of a connect.
#[cfg(unix)]
#[test]
fn silent_peer_times_out() {
    use std::time::{Duration, Instant};

    let (key, leaf) = server_identity(b"mio-silent", "mio.example");
    let cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf.clone()], SigningKey::Ecdsa(key))
        .build();
    let hello = Connection::client(&client_config(leaf, "mio.example"))
        .unwrap()
        .pop()
        .unwrap();
    for prefix in [0, 3, hello.len() / 2] {
        let mut server = Connection::server(&cfg).unwrap();
        let (mut peer, mut sock) = mio::net::UnixStream::pair().unwrap();
        peer.write_all(&hello[..prefix]).unwrap();
        let mut poll = Poll::new().unwrap();
        let limit = Duration::from_millis(100);
        let start = Instant::now();
        let err = drive_handshake_deadline(
            &mut server,
            &mut sock,
            &mut poll,
            SOCK,
            SIGNER,
            start + limit,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= limit);
        // The socket was deregistered, as on every other outcome.
        poll.registry()
            .register(&mut sock, SOCK, Interest::READABLE)
            .unwrap();
        drop(peer);
    }
}

/// A deadline that leaves enough time changes nothing, and one that already
/// passed fails even though the peer's bytes are waiting.
#[cfg(unix)]
#[test]
fn handshake_within_the_deadline() {
    use std::time::{Duration, Instant};

    let (key, leaf) = server_identity(b"mio-deadline", "mio.example");
    let cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf.clone()], SigningKey::Ecdsa(key))
        .build();
    let client_cfg = client_config(leaf, "mio.example");
    for late in [false, true] {
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&cfg).unwrap();
        server.feed(&client.pop().unwrap()).unwrap();
        client.feed(&server.pop().unwrap()).unwrap();
        let (mut peer, mut sock) = mio::net::UnixStream::pair().unwrap();
        peer.write_all(&client.pop().unwrap()).unwrap();
        let mut poll = Poll::new().unwrap();
        let now = Instant::now();
        let deadline = if late {
            now
        } else {
            now + Duration::from_secs(60)
        };
        let res =
            drive_handshake_deadline(&mut server, &mut sock, &mut poll, SOCK, SIGNER, deadline);
        if late {
            assert_eq!(res.unwrap_err().kind(), io::ErrorKind::TimedOut);
        } else {
            res.unwrap();
        }
        assert_eq!(server.is_handshake_complete(), !late);
    }
}

/// Encrypt+send one application message over a non-blocking mio socket.
fn pump_write<S: Source + Write>(
    conn: &mut Connection,
    sock: &mut S,
    poll: &mut Poll,
    events: &mut Events,
    data: &[u8],
) -> io::Result<()> {
    conn.send(data).unwrap();
    let out = conn.pop().unwrap();
    let mut off = 0;
    while off < out.len() {
        match sock.write(&out[off..]) {
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => poll.poll(events, None)?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Receive+decrypt one application message over a non-blocking mio socket.
fn pump_read<S: Source + Read>(
    conn: &mut Connection,
    sock: &mut S,
    poll: &mut Poll,
    events: &mut Events,
) -> io::Result<Vec<u8>> {
    loop {
        let pt = conn.recv().unwrap();
        if !pt.is_empty() {
            return Ok(pt);
        }
        let mut buf = [0u8; 4096];
        match sock.read(&mut buf) {
            Ok(0) => return Ok(Vec::new()),
            Ok(n) => {
                let mut fed = 0;
                while fed < n {
                    fed += conn.feed(&buf[fed..n]).unwrap();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => poll.poll(events, None)?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// A full handshake driven by `drive_handshake` on both ends over a mio
/// `Poll`, then one app message each way.
#[test]
fn mio_drive_round_trip() {
    let (key, leaf) = server_identity(b"mio-rt", "mio.example");
    let server_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf.clone()], SigningKey::Ecdsa(key))
        .build();

    // Blocking std accept on a background thread → hand the stream to mio.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (std_sock, _) = listener.accept().unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let mut sock = TcpStream::from_std(std_sock);
        let mut conn = Connection::server(&server_cfg).unwrap();
        let mut poll = Poll::new().unwrap();
        let mut events = Events::with_capacity(8);
        drive_handshake(&mut conn, &mut sock, &mut poll, SOCK, SIGNER).unwrap();
        assert!(conn.is_handshake_complete());
        poll.registry()
            .register(&mut sock, SOCK, Interest::READABLE | Interest::WRITABLE)
            .unwrap();
        let msg = pump_read(&mut conn, &mut sock, &mut poll, &mut events).unwrap();
        assert_eq!(msg, b"ping");
        pump_write(&mut conn, &mut sock, &mut poll, &mut events, b"pong").unwrap();
    });

    let client_cfg = client_config(leaf, "mio.example");
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = Connection::client(&client_cfg).unwrap();
    let mut poll = Poll::new().unwrap();
    let mut events = Events::with_capacity(8);
    drive_handshake(&mut conn, &mut sock, &mut poll, SOCK, SIGNER).unwrap();
    assert!(conn.is_handshake_complete());
    poll.registry()
        .register(&mut sock, SOCK, Interest::READABLE | Interest::WRITABLE)
        .unwrap();
    pump_write(&mut conn, &mut sock, &mut poll, &mut events, b"ping").unwrap();
    let msg = pump_read(&mut conn, &mut sock, &mut poll, &mut events).unwrap();
    assert_eq!(msg, b"pong");

    server.join().unwrap();
}

/// The device-signer path under mio: the server identity is an external
/// `PrivateKey` whose `SignOp` pends on a fd, so `drive_handshake` registers a
/// `SignerSource` and waits on it via the `Poll`.
#[cfg(unix)]
#[test]
fn mio_drive_device_signer() {
    use purecrypto::tls::{PrivateKey, Readiness, SignOp, SignProgress};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    const ECDSA_SECP256R1_SHA256: u16 = 0x0403;

    struct DeviceKey {
        key: BoxedEcdsaPrivateKey,
    }
    impl PrivateKey for DeviceKey {
        fn schemes(&self) -> Vec<u16> {
            vec![ECDSA_SECP256R1_SHA256]
        }
        fn start_sign(
            &self,
            _scheme: u16,
            message: &[u8],
        ) -> Result<Box<dyn SignOp>, purecrypto::tls::Error> {
            let (near, far) = UnixStream::pair().unwrap();
            near.set_nonblocking(true).unwrap();
            let key = self.key.clone();
            let msg = message.to_vec();
            std::thread::spawn(move || {
                let mut far = far;
                std::thread::sleep(std::time::Duration::from_millis(5));
                let sig = key.sign::<Sha256>(&msg).unwrap().to_der(CurveId::P256);
                let len = u16::try_from(sig.len()).unwrap();
                let _ = far.write_all(&len.to_be_bytes());
                let _ = far.write_all(&sig);
            });
            Ok(Box::new(DeviceOp {
                near,
                buf: Vec::new(),
            }))
        }
    }
    struct DeviceOp {
        near: UnixStream,
        buf: Vec<u8>,
    }
    impl SignOp for DeviceOp {
        fn resume(&mut self) -> Result<SignProgress, purecrypto::tls::Error> {
            let mut chunk = [0u8; 256];
            loop {
                match self.near.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(purecrypto::tls::Error::HandshakeFailure),
                }
            }
            if self.buf.len() < 2 {
                return Ok(SignProgress::Pending);
            }
            let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
            if self.buf.len() < 2 + len {
                return Ok(SignProgress::Pending);
            }
            Ok(SignProgress::Done(self.buf[2..2 + len].to_vec()))
        }
        fn readiness(&self) -> Option<Readiness> {
            // SAFETY: `near` is owned by this op and stays open until the op
            // is dropped, after the handshake step that polls the token.
            #[allow(unsafe_code)]
            Some(unsafe { Readiness::from_raw_fd(self.near.as_raw_fd()) })
        }
    }

    let (key, leaf) = server_identity(b"mio-device", "device.example");
    let server_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .private_key(vec![leaf.clone()], Arc::new(DeviceKey { key }))
        .build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (std_sock, _) = listener.accept().unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let mut sock = TcpStream::from_std(std_sock);
        let mut conn = Connection::server(&server_cfg).unwrap();
        let mut poll = Poll::new().unwrap();
        drive_handshake(&mut conn, &mut sock, &mut poll, SOCK, SIGNER).unwrap();
        assert!(conn.is_handshake_complete());
    });

    let client_cfg = client_config(leaf, "device.example");
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = Connection::client(&client_cfg).unwrap();
    let mut poll = Poll::new().unwrap();
    drive_handshake(&mut conn, &mut sock, &mut poll, SOCK, SIGNER).unwrap();
    assert!(conn.is_handshake_complete());

    server.join().unwrap();
}

/// A handshake that fails on one end must deliver its fatal alert to the
/// other end before `drive_handshake` returns the error: the client here
/// trusts nothing, so it fails on certificate verification and queues a
/// fatal alert. The server's `drive_handshake` must observe that alert
/// (`Error::AlertReceived`) rather than a bare EOF — pre-fix, the client
/// returned the error without ever writing the alert.
#[test]
fn mio_drive_handshake_failure_delivers_alert_to_peer() {
    let (key, leaf) = server_identity(b"mio-alert", "mio.example");
    let server_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf], SigningKey::Ecdsa(key))
        .build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (std_sock, _) = listener.accept().unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let mut sock = TcpStream::from_std(std_sock);
        let mut conn = Connection::server(&server_cfg).unwrap();
        let mut poll = Poll::new().unwrap();
        drive_handshake(&mut conn, &mut sock, &mut poll, SOCK, SIGNER)
            .expect_err("the client's rejection must fail the server handshake")
    });

    // An empty trust store: the server's self-signed leaf is unknown.
    let client_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .roots(RootCertStore::new())
        .server_name("mio.example")
        .build();
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = Connection::client(&client_cfg).unwrap();
    let mut poll = Poll::new().unwrap();
    let client_err = drive_handshake(&mut conn, &mut sock, &mut poll, SOCK, SIGNER)
        .expect_err("an untrusted server must fail the client handshake");
    assert_eq!(client_err.kind(), io::ErrorKind::Other);

    // Hang up so a server that never got the alert sees EOF instead of
    // waiting on this socket forever.
    drop(sock);
    let server_err = server.join().unwrap();
    let tls_err = server_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<purecrypto::tls::Error>())
        .unwrap_or_else(|| panic!("server saw a transport error, not the alert: {server_err}"));
    assert!(
        matches!(tls_err, purecrypto::tls::Error::AlertReceived(_)),
        "server must receive the client's fatal alert, got {tls_err:?}"
    );
}
