//! Integration tests for the `tokio` TLS surface (`purecrypto::tls::tokio`).
//!
//! Built only when the `tokio` feature is on; `cargo test --all-features`
//! exercises them on every CI OS.
#![cfg(feature = "tokio")]

use std::sync::Arc;

use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::hash::Sha256;
use purecrypto::rng::{HmacDrbg, OsRng};
use purecrypto::tls::tokio::TlsStream;
use purecrypto::tls::{Config, Connection, RootCertStore, SigningKey};
use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A seeded self-signed ECDSA P-256 leaf + its key; the leaf doubles as the
/// client's trust anchor (directly trusted, like `examples/tls_loopback.rs`).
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

/// A full TLS 1.3 handshake + app-data round-trip, both ends wrapped in the
/// async `TlsStream`, over a real loopback `TcpStream`.
#[tokio::test]
async fn tls_stream_round_trip() {
    let (key, leaf) = server_identity(b"tokio-rt", "tokio.example");
    let server_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf.clone()], SigningKey::Ecdsa(key))
        .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let conn = Connection::server(&server_cfg).unwrap();
        let mut tls = TlsStream::handshake(conn, sock).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.flush().await.unwrap();
    });

    let client_cfg = client_config(leaf, "tokio.example");
    let sock = TcpStream::connect(addr).await.unwrap();
    let conn = Connection::client(&client_cfg).unwrap();
    let mut tls = TlsStream::handshake(conn, sock).await.unwrap();
    tls.write_all(b"ping").await.unwrap();
    tls.flush().await.unwrap();
    let mut buf = [0u8; 16];
    let n = tls.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"pong");

    server.await.unwrap();
}

/// Use only the public stream API, with a small pipe to force partial writes.
#[tokio::test]
async fn tls_stream_buffered_lines_alpn_and_key_updates() {
    use purecrypto::tls::{Error, ProtocolVersion};
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let (key, leaf) = server_identity(b"tokio-lines", "tokio.example");
        let protocols = vec![b"line-test".to_vec()];
        let server = Config::builder()
            .versions(version, version)
            .rng(Arc::new(OsRng))
            .alpn(protocols.clone())
            .identity(vec![leaf.clone()], SigningKey::Ecdsa(key))
            .build();
        let mut roots = RootCertStore::new();
        roots.add_der(leaf).unwrap();
        let client = Config::builder()
            .versions(version, version)
            .rng(Arc::new(OsRng))
            .roots(roots)
            .server_name("tokio.example")
            .alpn(protocols)
            .build();
        let (a, b) = tokio::io::duplex(2048);
        let serve = async {
            let mut tls = TlsStream::handshake(Connection::server(&server).unwrap(), a)
                .await
                .unwrap();
            assert_eq!(tls.alpn_selected(), Some(b"line-test".as_slice()));
            let mut line = String::new();
            tls.read_line(&mut line).await.unwrap();
            assert_eq!(line, "request\n");
            if version == ProtocolVersion::TLSv1_3 {
                assert_eq!(tls.connection().peer_key_updates(), 1);
            }
            tls.write_all(b"response\n").await.unwrap();
            tls.shutdown().await.unwrap();
        };
        let request = async {
            let mut tls = TlsStream::handshake(Connection::client(&client).unwrap(), b)
                .await
                .unwrap();
            assert_eq!(tls.alpn_selected(), Some(b"line-test".as_slice()));
            if version == ProtocolVersion::TLSv1_3 {
                tls.request_key_update().unwrap();
                tls.flush().await.unwrap();
            } else {
                assert_eq!(tls.request_key_update(), Err(Error::InappropriateState));
            }
            tls.write_all(b"request\n").await.unwrap();
            tls.flush().await.unwrap();
            let mut response = String::new();
            tls.read_to_string(&mut response).await.unwrap();
            assert_eq!(response, "response\n");
            if version == ProtocolVersion::TLSv1_3 {
                assert_eq!(tls.connection().peer_key_updates(), 1);
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(serve, request);
        })
        .await
        .expect("buffered TLS exchange timed out");
    }
}

/// TLSAPI-10: 0-RTT data the server accepted is kept apart from the ordinary
/// stream, and reachable through it.
#[tokio::test]
async fn tls_stream_early_data() {
    let (key, leaf) = server_identity(b"tokio-0rtt", "tokio.example");
    let server_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf.clone()], SigningKey::Ecdsa(key))
        .ticket_key([7; 32])
        .max_early_data(4096)
        .build();
    let client_cfg = |session| {
        let mut roots = RootCertStore::new();
        roots.add_der(leaf.clone()).unwrap();
        let b = Config::builder()
            .tls_only()
            .rng(Arc::new(OsRng))
            .roots(roots)
            .server_name("tokio.example");
        match session {
            Some(s) => b.resumption_session(s),
            None => b,
        }
        .build()
    };

    // A first connection, for the session ticket.
    let mut client = Connection::client(&client_cfg(None)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    server.feed(&client.pop().unwrap()).unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    server.feed(&client.pop().unwrap()).unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    let session = client.take_session().expect("the server issued a ticket");

    let mut client = Connection::client(&client_cfg(Some(session))).unwrap();
    client.write_early_data(b"early").unwrap();
    let server = Connection::server(&server_cfg).unwrap();
    let (a, b) = tokio::io::duplex(16 * 1024);
    let (client, server) = tokio::join!(
        TlsStream::handshake(client, a),
        TlsStream::handshake(server, b)
    );
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert!(server.connection().early_data_accepted());
    assert_eq!(server.take_early_data().unwrap(), b"early");
    assert!(server.take_early_data().unwrap().is_empty());
    assert!(client.take_early_data().unwrap().is_empty());

    client.write_all(b"late").await.unwrap();
    client.flush().await.unwrap();
    let mut buf = [0u8; 16];
    let n = server.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"late");
}

/// The device-signer path: the server identity is an external `PrivateKey`
/// whose `SignOp` pends on a fd, so the async handshake must await it through
/// `AsyncFd`. The "device" is a thread on the far end of a `UnixStream`.
#[cfg(unix)]
#[tokio::test]
async fn tls_stream_device_signer() {
    use purecrypto::tls::{PrivateKey, Readiness, SignOp, SignProgress};
    use std::io::{Read, Write};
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
            // The "HSM": sign after a beat, write u16-len-prefixed DER back.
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
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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

    let (key, leaf) = server_identity(b"tokio-device", "device.example");
    let server_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .private_key(vec![leaf.clone()], Arc::new(DeviceKey { key }))
        .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let conn = Connection::server(&server_cfg).unwrap();
        let mut tls = TlsStream::handshake(conn, sock).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap();
        tls.write_all(&buf[..n]).await.unwrap();
        tls.flush().await.unwrap();
    });

    let client_cfg = client_config(leaf, "device.example");
    let sock = TcpStream::connect(addr).await.unwrap();
    let conn = Connection::client(&client_cfg).unwrap();
    let mut tls = TlsStream::handshake(conn, sock).await.unwrap();
    tls.write_all(b"echo").await.unwrap();
    tls.flush().await.unwrap();
    let mut buf = [0u8; 16];
    let n = tls.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"echo");

    server.await.unwrap();
}

/// A handshake that fails on one end must deliver its fatal alert to the
/// other end before the error surfaces: the client here trusts nothing, so
/// its `handshake` fails on certificate verification and queues a fatal
/// alert. The server's `handshake` must observe that alert
/// (`Error::AlertReceived`) rather than a bare EOF — pre-fix, the client
/// returned the error without ever writing the alert.
#[tokio::test]
async fn handshake_failure_delivers_alert_to_peer() {
    let (key, leaf) = server_identity(b"tokio-alert", "tokio.example");
    let server_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .identity(vec![leaf], SigningKey::Ecdsa(key))
        .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let conn = Connection::server(&server_cfg).unwrap();
        let Err(e) = TlsStream::handshake(conn, sock).await else {
            panic!("the client's rejection must fail the server handshake");
        };
        e
    });

    // An empty trust store: the server's self-signed leaf is unknown.
    let client_cfg = Config::builder()
        .tls_only()
        .rng(Arc::new(OsRng))
        .roots(RootCertStore::new())
        .server_name("tokio.example")
        .build();
    let sock = TcpStream::connect(addr).await.unwrap();
    let conn = Connection::client(&client_cfg).unwrap();
    let Err(client_err) = TlsStream::handshake(conn, sock).await else {
        panic!("an untrusted server must fail the client handshake");
    };
    assert_eq!(client_err.kind(), std::io::ErrorKind::Other);

    let server_err = server.await.unwrap();
    let tls_err = server_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<purecrypto::tls::Error>())
        .unwrap_or_else(|| panic!("server saw a transport error, not the alert: {server_err}"));
    assert!(
        matches!(tls_err, purecrypto::tls::Error::AlertReceived(_)),
        "server must receive the client's fatal alert, got {tls_err:?}"
    );
}
