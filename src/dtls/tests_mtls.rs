//! Client certificates (mutual authentication) over DTLS 1.3 (RFC 9147
//! over the RFC 8446 handshake) and DTLS 1.2 (RFC 6347 over RFC 5246).
//!
//! The happy paths, with the cookie exchange on, and the checks the servers
//! must make: a `CertificateVerify` is required once a chain was presented,
//! its scheme must be one the `CertificateRequest` offered, an empty
//! `Certificate` is refused when the policy requires one and admitted
//! otherwise, an untrusted or expired chain is refused. The DTLS 1.3
//! client's final flight is multi-message and, at a small MTU, fragmented:
//! its ACK-driven retransmission and the close-behind-unacknowledged-flight
//! rule are checked with a fragment lost.
//!
//! Every server-side check is exercised through the wire where the
//! protocol allows it; a client message a conforming client never sends (a
//! Finished in place of the CertificateVerify) is handed to the state
//! machine directly through `dispatch_handshake_for_test`.

use crate::dtls::{
    ClientConfig12Internal as PcClientConfig12, ClientConfig13Internal as PcClientConfig13,
    DtlsClientConnection12, DtlsClientConnection13, DtlsServerConnection12, DtlsServerConnection13,
    ServerConfig12Internal as PcServerConfig12, ServerConfig13Internal as PcServerConfig13,
};
use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
use crate::hash::Sha256;
use crate::rng::HmacDrbg;
use crate::tls::Error;
use crate::tls::codec::{SignatureScheme, hs_type};
use crate::tls::conn::ClientCertConfig;
use crate::tls::pki::RootCertStore;
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use alloc::sync::Arc;
use alloc::vec::Vec;

type Server13 = DtlsServerConnection13<HmacDrbg<Sha256>>;
type Server12 = DtlsServerConnection12<HmacDrbg<Sha256>>;

/// The clock every verification runs at.
fn now() -> Time {
    Time::utc(2026, 6, 1, 0, 0, 0)
}

/// An ECDSA P-256 self-signed certificate (a CA, so it can be its own
/// trust anchor) + key, valid over `validity`.
fn identity(seed: &[u8], cn: &str, validity: Validity) -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    let mut rng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let name = DistinguishedName::common_name(cn);
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        true,
        &[cn],
    )
    .unwrap();
    (key, cert.to_der().to_vec())
}

fn valid() -> Validity {
    Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    )
}

fn expired() -> Validity {
    Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
}

fn server_identity() -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    identity(b"mtls-server-key", "dtls.example", valid())
}

fn client_identity() -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    identity(b"mtls-client-key", "client.example", valid())
}

fn roots(cert: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_vec()).unwrap();
    roots
}

/// What a case configures on each side.
struct Setup {
    /// The client presents this identity (chain + key); `None` for an
    /// anonymous client.
    client_cert: Option<(Vec<u8>, BoxedEcdsaPrivateKey)>,
    /// The server's policy: `Some((anchor, required))` requests a
    /// certificate and verifies it against `anchor`; `None` requests none.
    client_auth: Option<(Vec<u8>, bool)>,
    /// The cookie exchange (HelloVerifyRequest / HelloRetryRequest) on.
    cookie: bool,
    /// The client's record ceiling (DTLS 1.3 only).
    client_mtu: usize,
}

impl Setup {
    fn mutual(required: bool) -> Self {
        let (ckey, ccert) = client_identity();
        Self {
            client_cert: Some((ccert.clone(), ckey)),
            client_auth: Some((ccert, required)),
            cookie: true,
            client_mtu: 1200,
        }
    }

    fn anonymous(required: bool) -> Self {
        let (_, ccert) = client_identity();
        Self {
            client_cert: None,
            client_auth: Some((ccert, required)),
            cookie: true,
            client_mtu: 1200,
        }
    }

    fn pair13(&self) -> (DtlsClientConnection13, Server13) {
        let (skey, scert) = server_identity();
        let mut ccfg =
            PcClientConfig13::new(roots(&scert), "dtls.example").with_verification_time(now());
        if let Some((chain, key)) = &self.client_cert {
            ccfg = ccfg.with_client_cert(ClientCertConfig::with_ecdsa(
                alloc::vec![chain.clone()],
                key.clone(),
            ));
        }
        ccfg.max_record_size = self.client_mtu;
        let mut crng = HmacDrbg::<Sha256>::new(b"mtls13-client", b"nonce", &[]);
        let client = DtlsClientConnection13::new(ccfg, b"peer".to_vec(), &mut crng);
        let mut scfg = PcServerConfig13::with_ecdsa(alloc::vec![scert], skey);
        if let Some((anchor, required)) = &self.client_auth {
            scfg = scfg.with_client_auth(roots(anchor), *required);
        }
        scfg.verification_time = Some(now());
        scfg = if self.cookie {
            scfg.with_cookie_secret([7u8; 32])
        } else {
            scfg.with_no_cookie()
        };
        let srng = HmacDrbg::<Sha256>::new(b"mtls13-server", b"nonce", &[]);
        let server = DtlsServerConnection13::new(Arc::new(scfg), b"peer".to_vec(), srng);
        (client, server)
    }

    fn pair12(&self) -> (DtlsClientConnection12, Server12) {
        let (skey, scert) = server_identity();
        let mut ccfg =
            PcClientConfig12::new(roots(&scert), "dtls.example").with_verification_time(now());
        if let Some((chain, key)) = &self.client_cert {
            ccfg = ccfg.with_client_cert(ClientCertConfig::with_ecdsa(
                alloc::vec![chain.clone()],
                key.clone(),
            ));
        }
        let mut crng = HmacDrbg::<Sha256>::new(b"mtls12-client", b"nonce", &[]);
        let client = DtlsClientConnection12::new(ccfg, b"peer".to_vec(), &mut crng);
        let mut scfg = PcServerConfig12::with_ecdsa(alloc::vec![scert], skey);
        if let Some((anchor, required)) = &self.client_auth {
            scfg = scfg.with_client_auth(roots(anchor), *required);
        }
        scfg.verification_time = Some(now());
        scfg = if self.cookie {
            scfg.with_cookie_secret([7u8; 32])
        } else {
            scfg.require_cookie_exchange(false)
        };
        let srng = HmacDrbg::<Sha256>::new(b"mtls12-server", b"nonce", &[]);
        let server = DtlsServerConnection12::new(Arc::new(scfg), b"peer".to_vec(), srng);
        (client, server)
    }
}

/// Pumps datagrams both ways until both sides are done or a side fails;
/// the first error is returned.
fn pump13(client: &mut DtlsClientConnection13, server: &mut Server13) -> Result<(), Error> {
    for _ in 0..32 {
        let c_out = client.pop_outbound_datagrams();
        for dg in &c_out {
            server.feed_datagram(dg)?;
        }
        let s_out = server.pop_outbound_datagrams();
        for dg in &s_out {
            client.feed_datagram(dg)?;
        }
        if c_out.is_empty() && s_out.is_empty() {
            break;
        }
    }
    Ok(())
}

fn pump12(client: &mut DtlsClientConnection12, server: &mut Server12) -> Result<(), Error> {
    for _ in 0..32 {
        let c_out = client.pop_outbound_datagrams();
        for dg in &c_out {
            server.feed_datagram(dg)?;
        }
        let s_out = server.pop_outbound_datagrams();
        for dg in &s_out {
            client.feed_datagram(dg)?;
        }
        if c_out.is_empty() && s_out.is_empty() {
            break;
        }
    }
    Ok(())
}

/// Runs the DTLS 1.3 handshake until the client has processed the server's
/// flight and queued its final flight, which is returned without being
/// delivered: `[Certificate fragments…, CertificateVerify, Finished]` for
/// a client with an identity (the flight answers the server's, so it
/// carries no ACK — RFC 9147 §7.1). The engine coalesces the flight into
/// as few datagrams as fit (§4.3); the tests here lose and deliver single
/// records, so each is returned in a datagram of its own.
fn client_final_flight_13(
    client: &mut DtlsClientConnection13,
    server: &mut Server13,
) -> Vec<Vec<u8>> {
    // The cookie exchange: CH1, HRR, CH2, then the server flight.
    for _ in 0..2 {
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
    }
    assert!(client.is_handshake_complete());
    assert!(!server.is_handshake_complete());
    client
        .pop_outbound_datagrams()
        .iter()
        .flat_map(|dg| crate::dtls::record13::split_records(dg, 0))
        .collect()
}

/// Runs the DTLS 1.2 handshake until the client has queued its final
/// flight, returned undelivered: `[Certificate, ClientKeyExchange,
/// CertificateVerify, ChangeCipherSpec, Finished]` with an identity.
fn client_final_flight_12(
    client: &mut DtlsClientConnection12,
    server: &mut Server12,
) -> Vec<Vec<u8>> {
    // CH1, HelloVerifyRequest, CH2, then the server flight.
    for _ in 0..2 {
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
    }
    assert!(!client.is_handshake_complete());
    assert!(!server.is_handshake_complete());
    client.pop_outbound_datagrams()
}

/// A `CertificateVerify` body: `scheme ‖ opaque signature<0..2^16-1>`.
fn cert_verify_body(scheme: u16, signature: &[u8]) -> Vec<u8> {
    let mut body = scheme.to_be_bytes().to_vec();
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(signature);
    body
}

// ------------------------------------------------------------- DTLS 1.3

/// The client presents its certificate, the server verifies it, both
/// report the peer's chain and application data flows — through the
/// stateless cookie exchange, as on the wire.
#[test]
fn mutual_authentication_13() {
    for required in [true, false] {
        let setup = Setup::mutual(required);
        let (mut client, mut server) = setup.pair13();
        pump13(&mut client, &mut server).unwrap();
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        let (_, ccert) = client_identity();
        let (_, scert) = server_identity();
        assert_eq!(server.peer_certificates(), &[ccert]);
        assert_eq!(client.peer_certificates(), &[scert]);
        client.send(b"ping").unwrap();
        pump13(&mut client, &mut server).unwrap();
        assert_eq!(server.take_received(), b"ping");
        server.send(b"pong").unwrap();
        pump13(&mut client, &mut server).unwrap();
        assert_eq!(client.take_received(), b"pong");
    }
}

/// RFC 8446 §4.4.2.4: an empty `Certificate` is `certificate_required`
/// when the policy requires one. The record was authenticated, so the
/// fault is fatal on the server.
#[test]
fn empty_certificate_is_refused_when_required_13() {
    let (mut client, mut server) = Setup::anonymous(true).pair13();
    assert_eq!(
        pump13(&mut client, &mut server),
        Err(Error::CertificateRequired)
    );
    assert!(!server.is_handshake_complete());
    assert!(server.peer_certificates().is_empty());
}

/// RFC 8446 §4.4.2: with the certificate optional, an empty `Certificate`
/// is followed directly by the Finished and the client is admitted
/// anonymously.
#[test]
fn empty_certificate_is_admitted_when_optional_13() {
    let (mut client, mut server) = Setup::anonymous(false).pair13();
    pump13(&mut client, &mut server).unwrap();
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert!(server.peer_certificates().is_empty());
}

/// RFC 8446 §4.4.3: a client that presented a chain MUST send a
/// `CertificateVerify`; a Finished in its place is out of order, whatever
/// the policy — never a mere `decrypt_error` on the Finished itself.
#[test]
fn certificate_verify_is_required_after_a_chain_13() {
    for required in [true, false] {
        let (mut client, mut server) = Setup::mutual(required).pair13();
        let flight = client_final_flight_13(&mut client, &mut server);
        // The Certificate alone.
        server.feed_datagram(&flight[0]).unwrap();
        assert_eq!(
            server.dispatch_handshake_for_test(hs_type::FINISHED, &[0u8; 32]),
            Err(Error::UnexpectedMessage)
        );
        assert!(!server.is_handshake_complete());
    }
}

/// RFC 8446 §4.4.3: the `CertificateVerify` scheme "MUST be one offered in
/// the server's CertificateRequest", and `rsa_pkcs1_*` never is; a bad
/// signature under an offered scheme is refused as well.
#[test]
fn certificate_verify_scheme_and_signature_are_checked_13() {
    let (mut client, mut server) = Setup::mutual(true).pair13();
    let flight = client_final_flight_13(&mut client, &mut server);
    server.feed_datagram(&flight[0]).unwrap();
    // rsa_pkcs1_sha256: chain signatures only in TLS 1.3.
    assert_eq!(
        server.dispatch_handshake_for_test(
            hs_type::CERTIFICATE_VERIFY,
            &cert_verify_body(SignatureScheme::RSA_PKCS1_SHA256.0, &[0u8; 64])
        ),
        Err(Error::IllegalParameter)
    );
    // A code point nobody offered.
    assert_eq!(
        server.dispatch_handshake_for_test(
            hs_type::CERTIFICATE_VERIFY,
            &cert_verify_body(0xfe00, &[0u8; 64])
        ),
        Err(Error::IllegalParameter)
    );
    // The right scheme, a garbage signature.
    let r = server.dispatch_handshake_for_test(
        hs_type::CERTIFICATE_VERIFY,
        &cert_verify_body(SignatureScheme::ECDSA_SECP256R1_SHA256.0, &[0x30u8; 70]),
    );
    assert!(
        matches!(r, Err(Error::BadCertificate) | Err(Error::Decode)),
        "{r:?}"
    );
    assert!(!server.is_handshake_complete());
    // The genuine CertificateVerify still verifies — nothing above was
    // committed to the transcript.
    server.feed_datagram(&flight[1]).unwrap();
    server.feed_datagram(&flight[2]).unwrap();
    assert!(server.is_handshake_complete());
}

/// A chain the policy's roots do not anchor, or one outside its validity
/// period at the server's clock, is `bad_certificate` (RFC 8446 §4.4.2.4).
#[test]
fn untrusted_or_expired_client_chain_is_refused_13() {
    // Untrusted: the policy anchors another certificate.
    let (_, other) = identity(b"mtls-other-key", "other.example", valid());
    let mut setup = Setup::mutual(true);
    setup.client_auth = Some((other, true));
    let (mut client, mut server) = setup.pair13();
    assert_eq!(pump13(&mut client, &mut server), Err(Error::UnknownIssuer));

    // Expired: the client's own certificate, but its validity is over.
    let (ckey, ccert) = identity(b"mtls-expired-key", "client.example", expired());
    let setup = Setup {
        client_cert: Some((ccert.clone(), ckey)),
        client_auth: Some((ccert, true)),
        cookie: true,
        client_mtu: 1200,
    };
    let (mut client, mut server) = setup.pair13();
    assert_eq!(
        pump13(&mut client, &mut server),
        Err(Error::CertificateExpired)
    );
    assert!(server.peer_certificates().is_empty());
}

/// The records of one drain, each in a datagram of its own.
fn records_13(datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
    datagrams
        .iter()
        .flat_map(|dg| crate::dtls::record13::split_records(dg, 0))
        .collect()
}

/// A cookie-less mutual handshake stopped ahead of the server's flight,
/// returned undelivered: `[ServerHello (two fragments: a hybrid key
/// share), EncryptedExtensions, CertificateRequest, Certificate,
/// CertificateVerify, Finished]`.
fn server_flight_13() -> (DtlsClientConnection13, Server13, Vec<Vec<u8>>) {
    let mut setup = Setup::mutual(true);
    setup.cookie = false;
    let (mut client, mut server) = setup.pair13();
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    let flight = records_13(&server.pop_outbound_datagrams());
    assert_eq!(flight.len(), 7);
    (client, server, flight)
}

/// Neither engine names its peer before the peer has proven who it is: a
/// chain is public, so a `Certificate` that merely validates says nothing
/// until the `CertificateVerify` behind it has verified.
#[test]
fn peer_certificates_wait_for_the_proof_of_possession_13() {
    let (mut client, mut server, flight) = server_flight_13();
    for (i, dg) in flight.iter().enumerate() {
        client.feed_datagram(dg).unwrap();
        assert_eq!(client.peer_certificates().len(), usize::from(i >= 5), "{i}");
    }
    // Certificate, CertificateVerify, Finished.
    let flight = records_13(&client.pop_outbound_datagrams());
    assert_eq!(flight.len(), 3);
    for (i, dg) in flight.iter().enumerate() {
        server.feed_datagram(dg).unwrap();
        assert_eq!(server.peer_certificates().len(), usize::from(i >= 1), "{i}");
    }
    pump13(&mut client, &mut server).unwrap();
    assert!(client.is_handshake_complete() && server.is_handshake_complete());

    // An established connection keeps the identity once it is over.
    client.send_close_notify().unwrap();
    server.send_close_notify().unwrap();
    pump13(&mut client, &mut server).unwrap();
    assert!(client.received_close_notify() && server.received_close_notify());
    assert!(client.is_closed_for_test() && server.is_closed_for_test());
    assert_eq!(client.peer_certificates(), &[server_identity().1]);
    assert_eq!(server.peer_certificates(), &[client_identity().1]);
}

/// A handshake that failed never said who the peer is, even if it got as far
/// as the proof of possession: not when the peer's Finished is wrong, not
/// when the peer gave up with an alert, and not when it fell silent.
#[test]
fn failed_handshake_reports_no_peer_13() {
    use crate::tls::ContentType;

    // Each engine with the peer's CertificateVerify verified and its
    // Finished outstanding.
    let client_awaiting_finished = || {
        let (mut client, server, flight) = server_flight_13();
        for dg in &flight[..6] {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.peer_certificates().len(), 1);
        (client, server)
    };
    let server_awaiting_finished = || {
        let (mut client, mut server, flight) = server_flight_13();
        for dg in &flight {
            client.feed_datagram(dg).unwrap();
        }
        for dg in &records_13(&client.pop_outbound_datagrams())[..2] {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.peer_certificates().len(), 1);
        (client, server)
    };

    // A Finished that does not verify, under the right keys.
    let (mut client, mut server) = client_awaiting_finished();
    server.set_out_msg_seq_for_test(5); // the Finished's own
    server.send_handshake_untracked_for_test(hs_type::FINISHED, &[0u8; 32]);
    let forged = server.pop_outbound_datagrams();
    assert_eq!(
        client.feed_datagram(&forged[0]),
        Err(Error::HandshakeFailure)
    );
    assert!(client.peer_certificates().is_empty());
    let (mut client, mut server) = server_awaiting_finished();
    client.set_out_msg_seq_for_test(3); // the Finished's own
    client.send_handshake_under_retired_keys_for_test(hs_type::FINISHED, &[0u8; 32]);
    let forged = client.pop_outbound_datagrams();
    assert_eq!(
        server.feed_datagram(&forged[0]),
        Err(Error::HandshakeFailure)
    );
    assert!(server.peer_certificates().is_empty());

    // An alert instead of the Finished.
    let (mut client, mut server) = client_awaiting_finished();
    server.send_alert_record_for_test(2, 40);
    let alert = server.pop_outbound_datagrams();
    assert!(client.feed_datagram(&alert[0]).is_err());
    assert!(client.peer_certificates().is_empty());
    let (mut client, mut server) = server_awaiting_finished();
    client.send_under_retired_keys_for_test(ContentType::Alert, &[2, 40]);
    let alert = client.pop_outbound_datagrams();
    assert!(server.feed_datagram(&alert[0]).is_err());
    assert!(server.peer_certificates().is_empty());

    // Nothing at all.
    let (mut client, _) = client_awaiting_finished();
    while let Some(t) = client.next_timeout() {
        client.on_timeout(t);
    }
    assert!(client.is_closed_for_test());
    assert!(client.peer_certificates().is_empty());
    let (_, mut server) = server_awaiting_finished();
    while let Some(t) = server.next_timeout() {
        server.on_timeout(t);
    }
    assert!(server.is_closed_for_test());
    assert!(server.peer_certificates().is_empty());
}

/// At a small MTU the client's Certificate spans several records, so its
/// final flight is many records long. With one fragment lost, the server
/// acknowledges what it received once its ACK timer fires (RFC 9147
/// §7.1), the client retransmits only the missing record (§7.2) and the
/// handshake completes with the chain verified.
#[test]
fn lost_certificate_fragment_is_the_only_retransmission_13() {
    let mut setup = Setup::mutual(true);
    setup.client_mtu = 256;
    let (mut client, mut server) = setup.pair13();
    let flight = client_final_flight_13(&mut client, &mut server);
    // Certificate fragments, CertificateVerify and Finished: the
    // certificate alone is several records.
    assert!(flight.len() >= 4, "{} records", flight.len());
    for (i, dg) in flight.iter().enumerate() {
        if i == 1 {
            continue; // the second Certificate fragment is lost
        }
        server.feed_datagram(dg).unwrap();
    }
    assert!(!server.is_handshake_complete());
    // The flight stops arriving: the server's ACK timer fires and it ACKs
    // every record it got; the client is left with the one it lost.
    assert!(server.pop_outbound_datagrams().is_empty());
    let ack_timer = server.next_timeout().expect("ACK timer armed");
    server.on_timeout(ack_timer);
    let acks = server.pop_outbound_datagrams();
    assert_eq!(acks.len(), 1, "one ACK record");
    for dg in &acks {
        client.feed_datagram(dg).unwrap();
    }
    assert!(client.handshake_flight_pending());
    let t = client
        .next_timeout()
        .expect("the lost fragment is in flight");
    client.on_timeout(t);
    let resent = client.pop_outbound_datagrams();
    assert_eq!(resent.len(), 1, "only the lost record is retransmitted");
    server.feed_datagram(&resent[0]).unwrap();
    assert!(server.is_handshake_complete());
    let (_, ccert) = client_identity();
    assert_eq!(server.peer_certificates(), &[ccert]);
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    assert!(!client.handshake_flight_pending());
}

/// An acknowledged fragment is not sent again (RFC 9147 §7.2), so the
/// server keeps it for as long as the handshake lives: a Certificate whose
/// missing fragment is lost over and over still completes. Dropping the
/// partial after two fires of the server's own timer without news, as it
/// used to, left the client's flight unfinishable.
#[test]
fn acknowledged_fragments_outlive_a_stalled_flight_13() {
    let mut setup = Setup::mutual(true);
    setup.client_mtu = 256;
    let (mut client, mut server) = setup.pair13();
    let flight = client_final_flight_13(&mut client, &mut server);
    for (i, dg) in flight.iter().enumerate() {
        if i != 1 {
            server.feed_datagram(dg).unwrap();
        }
    }
    // The ACK for the rest gets through.
    server.on_timeout(server.next_timeout().expect("ACK timer armed"));
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    // Both sides' timers fire; whatever they send is lost, four times.
    let mut resent = Vec::new();
    for _ in 0..4 {
        client.on_timeout(client.next_timeout().expect("fragment in flight"));
        resent = client.pop_outbound_datagrams();
        assert_eq!(resent.len(), 1, "only the lost record is retransmitted");
        server.on_timeout(server.next_timeout().expect("handshake deadline"));
        server.pop_outbound_datagrams();
    }
    server.feed_datagram(&resent[0]).unwrap();
    assert!(server.is_handshake_complete());
}

/// Regression (handshake without a deadline): a client that completed the
/// cookie exchange and the key agreement, acknowledged the server's flight
/// and went silent used to leave the server waiting forever, its timer
/// cancelled by the ACK and a partial Certificate still buffered. An ACK
/// now only ends the retransmissions. (The client here is one that waits
/// for an external signer, which is what makes it acknowledge the flight
/// instead of answering it.)
#[test]
fn abandoned_handshake_expires_after_the_flight_is_acknowledged_13() {
    use core::time::Duration;
    let (skey, scert) = server_identity();
    let (_, ccert) = client_identity();
    let mut ccfg = PcClientConfig13::new(roots(&scert), "dtls.example")
        .with_verification_time(now())
        .with_client_cert(ClientCertConfig::with_external(
            alloc::vec![ccert.clone()],
            alloc::vec![SignatureScheme::ECDSA_SECP256R1_SHA256.0],
        ));
    ccfg.max_record_size = 256;
    let mut crng = HmacDrbg::<Sha256>::new(b"mtls13-abandon-c", b"nonce", &[]);
    let mut client = DtlsClientConnection13::new(ccfg, b"peer".to_vec(), &mut crng);
    let mut scfg = PcServerConfig13::with_ecdsa(alloc::vec![scert], skey)
        .with_client_auth(roots(&ccert), true)
        .with_cookie_secret([7u8; 32]);
    scfg.verification_time = Some(now());
    let srng = HmacDrbg::<Sha256>::new(b"mtls13-abandon-s", b"nonce", &[]);
    let mut server = DtlsServerConnection13::new(Arc::new(scfg), b"peer".to_vec(), srng);
    for _ in 0..2 {
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
    }
    assert!(client.pending_signature().is_some());
    // The start of the client's Certificate, then its ACKs, then nothing.
    let certificate = client.pop_outbound_datagrams();
    assert!(certificate.len() > 1);
    server.feed_datagram(&certificate[0]).unwrap();
    client.on_timeout(client.next_timeout().expect("ACK timer armed"));
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    assert!(!server.handshake_flight_pending(), "flight acknowledged");
    assert!(server.reassembler_buffered_bytes_for_test() > 0);
    server.on_timeout(server.next_timeout().expect("ACK timer armed"));
    assert_eq!(server.pop_outbound_datagrams().len(), 1, "our ACK");

    let mut last = Duration::ZERO;
    while let Some(t) = server.next_timeout() {
        last = t;
        server.on_timeout(t);
        assert!(server.pop_outbound_datagrams().is_empty());
    }
    assert!(last <= Duration::from_secs(130), "{last:?}");
    assert!(server.is_closed_for_test());
    assert_eq!(server.reassembler_buffered_bytes_for_test(), 0);
}

/// The whole final flight lost, the application writing and closing right
/// away: the close_notify is held behind the (retransmitted) flight until
/// the server acknowledges it, and the server — still in its handshake
/// meanwhile — completes it with the chain verified before it sees the
/// close (the mTLS version of the final-flight rule).
#[test]
fn close_behind_the_unacknowledged_final_flight_13() {
    let mut setup = Setup::mutual(true);
    setup.client_mtu = 256;
    let (mut client, mut server) = setup.pair13();
    let lost = client_final_flight_13(&mut client, &mut server);
    assert!(lost.len() >= 4);
    client.send(b"bye").unwrap();
    client.send_close_notify().unwrap();
    // Application data goes out, the alert does not.
    let now = client.pop_outbound_datagrams();
    assert_eq!(now.len(), 1);
    for dg in &now {
        // A server still in its handshake buffers or drops early data.
        let _ = server.feed_datagram(dg);
    }
    assert!(client.handshake_flight_pending());
    // The retransmitted flight (every record) arrives.
    let t = client.next_timeout().unwrap();
    client.on_timeout(t);
    let resent: Vec<Vec<u8>> = client
        .pop_outbound_datagrams()
        .iter()
        .flat_map(|dg| crate::dtls::record13::split_records(dg, 0))
        .collect();
    assert_eq!(resent.len(), lost.len(), "every record of the flight");
    for dg in &resent {
        server.feed_datagram(dg).unwrap();
    }
    assert!(server.is_handshake_complete());
    let (_, ccert) = client_identity();
    assert_eq!(server.peer_certificates(), &[ccert]);
    // Its ACK releases the flight and, with it, the held close_notify.
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    assert!(!client.handshake_flight_pending());
    let alert = client.pop_outbound_datagrams();
    assert_eq!(alert.len(), 1);
    server.feed_datagram(&alert[0]).unwrap();
    assert!(server.received_close_notify());
}

// ------------------------------------------------------------- DTLS 1.2

/// The client presents its certificate, the server verifies it (the
/// CertificateVerify is over the DTLS-shaped transcript, RFC 6347 §4.2.6),
/// both report the peer's chain and application data flows — through the
/// HelloVerifyRequest exchange.
#[test]
fn mutual_authentication_12() {
    for required in [true, false] {
        let (mut client, mut server) = Setup::mutual(required).pair12();
        pump12(&mut client, &mut server).unwrap();
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        let (_, ccert) = client_identity();
        let (_, scert) = server_identity();
        assert_eq!(server.peer_certificates(), &[ccert]);
        assert_eq!(client.peer_certificates(), &[scert]);
        client.send(b"ping").unwrap();
        pump12(&mut client, &mut server).unwrap();
        assert_eq!(server.take_received(), b"ping");
        server.send(b"pong").unwrap();
        pump12(&mut client, &mut server).unwrap();
        assert_eq!(client.take_received(), b"pong");
    }
}

/// An empty `Certificate` under a required policy: the message arrives in
/// plaintext (spoofable), so the refusal is a silent drop rather than a
/// fatal error — a forged empty Certificate must not be a one-datagram
/// kill — and the handshake never completes. The genuine fault is
/// `certificate_required` at the state machine.
#[test]
fn empty_certificate_is_refused_when_required_12() {
    let (mut client, mut server) = Setup::anonymous(true).pair12();
    pump12(&mut client, &mut server).unwrap();
    assert!(!server.is_handshake_complete());
    assert!(!client.is_handshake_complete());

    let (mut client, mut server) = Setup::anonymous(true).pair12();
    let _flight = client_final_flight_12(&mut client, &mut server);
    // The empty Certificate body: an empty `certificate_list<0..2^24-1>`.
    assert_eq!(
        server.dispatch_handshake_for_test(hs_type::CERTIFICATE, &[0, 0, 0]),
        Err(Error::CertificateRequired)
    );
}

/// With the certificate optional, an empty `Certificate` is admitted and
/// the client stays anonymous (RFC 5246 §7.4.6).
#[test]
fn empty_certificate_is_admitted_when_optional_12() {
    let (mut client, mut server) = Setup::anonymous(false).pair12();
    pump12(&mut client, &mut server).unwrap();
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert!(server.peer_certificates().is_empty());
}

/// RFC 5246 §7.4.8: a chain must be followed by a `CertificateVerify`
/// after the ClientKeyExchange; a Finished without one is out of order,
/// under either policy.
#[test]
fn certificate_verify_is_required_after_a_chain_12() {
    for required in [true, false] {
        let (mut client, mut server) = Setup::mutual(required).pair12();
        let flight = client_final_flight_12(&mut client, &mut server);
        assert_eq!(flight.len(), 5);
        // Certificate, ClientKeyExchange, ChangeCipherSpec — no
        // CertificateVerify.
        server.feed_datagram(&flight[0]).unwrap();
        server.feed_datagram(&flight[1]).unwrap();
        server.feed_datagram(&flight[3]).unwrap();
        assert_eq!(
            server.dispatch_handshake_for_test(hs_type::FINISHED, &[0u8; 12]),
            Err(Error::UnexpectedMessage)
        );
        assert!(!server.is_handshake_complete());
        assert!(server.peer_certificates().is_empty());
    }
}

/// RFC 5246 §7.4.8: the scheme "MUST be one of those present in the
/// supported_signature_algorithms field of the CertificateRequest"; a bad
/// signature under a listed scheme is `decrypt_error`. Neither is committed:
/// the genuine CertificateVerify still completes the handshake.
#[test]
fn certificate_verify_scheme_and_signature_are_checked_12() {
    let (mut client, mut server) = Setup::mutual(true).pair12();
    let flight = client_final_flight_12(&mut client, &mut server);
    server.feed_datagram(&flight[0]).unwrap();
    server.feed_datagram(&flight[1]).unwrap();
    // The RFC 8734 Brainpool code points are TLS 1.3 only: never listed.
    assert_eq!(
        server.dispatch_handshake_for_test(
            hs_type::CERTIFICATE_VERIFY,
            &cert_verify_body(
                SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256.0,
                &[0u8; 64]
            )
        ),
        Err(Error::IllegalParameter)
    );
    assert_eq!(
        server.dispatch_handshake_for_test(
            hs_type::CERTIFICATE_VERIFY,
            &cert_verify_body(0xfe00, &[0u8; 64])
        ),
        Err(Error::IllegalParameter)
    );
    let r = server.dispatch_handshake_for_test(
        hs_type::CERTIFICATE_VERIFY,
        &cert_verify_body(SignatureScheme::ECDSA_SECP256R1_SHA256.0, &[0x30u8; 70]),
    );
    assert!(
        matches!(r, Err(Error::DecryptError) | Err(Error::Decode)),
        "{r:?}"
    );
    for dg in &flight[2..] {
        server.feed_datagram(dg).unwrap();
    }
    assert!(server.is_handshake_complete());
    let (_, ccert) = client_identity();
    assert_eq!(server.peer_certificates(), &[ccert]);
}

/// RFC 5246 §7.3: with a CertificateRequest out, the client's Certificate
/// is the first message of its flight — a ClientKeyExchange ahead of it,
/// a second Certificate, or one after the key exchange is out of order.
#[test]
fn client_flight_order_is_enforced_12() {
    let (mut client, mut server) = Setup::mutual(true).pair12();
    let flight = client_final_flight_12(&mut client, &mut server);
    let (_, ccert) = client_identity();
    let mut cert_body = Vec::new();
    let entry_len = ccert.len() as u32;
    let list_len = entry_len + 3;
    cert_body.extend_from_slice(&list_len.to_be_bytes()[1..]);
    cert_body.extend_from_slice(&entry_len.to_be_bytes()[1..]);
    cert_body.extend_from_slice(&ccert);
    // ClientKeyExchange before the Certificate.
    assert_eq!(
        server.dispatch_handshake_for_test(hs_type::CLIENT_KEY_EXCHANGE, &[0u8; 33]),
        Err(Error::UnexpectedMessage)
    );
    server.feed_datagram(&flight[0]).unwrap();
    // A second Certificate.
    assert_eq!(
        server.dispatch_handshake_for_test(hs_type::CERTIFICATE, &cert_body),
        Err(Error::UnexpectedMessage)
    );
    server.feed_datagram(&flight[1]).unwrap();
    // A Certificate after the key exchange.
    assert_eq!(
        server.dispatch_handshake_for_test(hs_type::CERTIFICATE, &cert_body),
        Err(Error::UnexpectedMessage)
    );
    for dg in &flight[2..] {
        server.feed_datagram(dg).unwrap();
    }
    assert!(server.is_handshake_complete());
}

/// After the client's flight is in, both sides finish and the client's
/// identity was authenticated; a late plaintext handshake record at the
/// server is then ignored (epoch 0 is closed for good).
fn assert_mutual_handshake_done_12(client: &mut DtlsClientConnection12, server: &mut Server12) {
    assert!(server.is_handshake_complete());
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    assert!(client.is_handshake_complete());
    let (_, ccert) = client_identity();
    assert_eq!(server.peer_certificates(), &[ccert]);
    let mut late = alloc::vec![22u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0x7f, 0, 12];
    late.extend_from_slice(&[hs_type::CERTIFICATE_VERIFY, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0]);
    server.feed_datagram(&late).unwrap();
    client.send(b"ping").unwrap();
    pump12(client, server).unwrap();
    assert_eq!(server.take_received(), b"ping");
}

/// Regression: the client's CCS (plaintext, epoch 0) delivered ahead of
/// its CertificateVerify. The CCS used to retire epoch 0 on the spot, so
/// the CertificateVerify — and every retransmission of it — was dropped
/// while the Finished sat in the reassembler forever. Epoch-0 handshake
/// records must stay readable until the client's Finished has verified.
#[test]
fn ccs_reordered_before_certificate_verify_12() {
    let (mut client, mut server) = Setup::mutual(true).pair12();
    let flight = client_final_flight_12(&mut client, &mut server);
    assert_eq!(flight.len(), 5);
    // Certificate, ClientKeyExchange, CCS, CertificateVerify, Finished.
    for i in [0usize, 1, 3, 2, 4] {
        server.feed_datagram(&flight[i]).unwrap();
    }
    assert_mutual_handshake_done_12(&mut client, &mut server);
}

/// Regression: a forged plaintext CCS from an off-path spoofer lands
/// between the ClientKeyExchange (which creates the pending read keys, so
/// the forgery is honoured) and the CertificateVerify. The genuine CCS is
/// then a duplicate — harmless, as long as the CertificateVerify is still
/// read at epoch 0.
#[test]
fn spoofed_ccs_between_key_exchange_and_certificate_verify_12() {
    let (mut client, mut server) = Setup::mutual(true).pair12();
    let flight = client_final_flight_12(&mut client, &mut server);
    assert_eq!(flight.len(), 5);
    server.feed_datagram(&flight[0]).unwrap();
    server.feed_datagram(&flight[1]).unwrap();
    let spoofed_ccs = [20u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0x7f, 0, 1, 1];
    server.feed_datagram(&spoofed_ccs).unwrap();
    for dg in &flight[2..] {
        server.feed_datagram(dg).unwrap();
    }
    assert_mutual_handshake_done_12(&mut client, &mut server);
}

/// DTLS-A1: epoch-0 handshake records stay readable after the client's CCS
/// (see above), but a Finished is only ever valid under the new epoch's
/// keys. A *plaintext* Finished carrying the correct `verify_data` — as if
/// an attacker had learned it — must be dropped silently, not complete the
/// handshake; the genuine encrypted Finished then does.
#[test]
fn plaintext_finished_after_ccs_is_ignored_12() {
    let (mut client, mut server) = Setup::mutual(true).pair12();
    let flight = client_final_flight_12(&mut client, &mut server);
    assert_eq!(flight.len(), 5);
    // Certificate, ClientKeyExchange, CCS, CertificateVerify.
    for dg in &flight[..4] {
        server.feed_datagram(dg).unwrap();
    }
    let forged = server.plaintext_client_finished_for_test();
    server.feed_datagram(&forged).unwrap();
    assert!(
        !server.is_handshake_complete(),
        "a plaintext Finished must not complete the handshake"
    );
    server.feed_datagram(&flight[4]).unwrap();
    assert_mutual_handshake_done_12(&mut client, &mut server);
}

/// A server that requested no certificate refuses an unsolicited one, and
/// a client that was not asked sends none.
#[test]
fn unsolicited_certificate_is_refused_12() {
    let mut setup = Setup::mutual(true);
    setup.client_auth = None;
    let (mut client, mut server) = setup.pair12();
    let flight = client_final_flight_12(&mut client, &mut server);
    // ClientKeyExchange, ChangeCipherSpec, Finished: no Certificate.
    assert_eq!(flight.len(), 3);
    assert_eq!(
        server.dispatch_handshake_for_test(hs_type::CERTIFICATE, &[0, 0, 0]),
        Err(Error::UnexpectedMessage)
    );
    for dg in &flight {
        server.feed_datagram(dg).unwrap();
    }
    assert!(server.is_handshake_complete());
    assert!(server.peer_certificates().is_empty());
}

/// An untrusted or expired client chain is refused: silently on the wire
/// (plaintext), `bad_certificate` at the state machine.
#[test]
fn untrusted_or_expired_client_chain_is_refused_12() {
    let (ckey, ccert) = identity(b"mtls-expired-key", "client.example", expired());
    let setup = Setup {
        client_cert: Some((ccert.clone(), ckey)),
        client_auth: Some((ccert, true)),
        cookie: false,
        client_mtu: 1200,
    };
    let (mut client, mut server) = setup.pair12();
    pump12(&mut client, &mut server).unwrap();
    assert!(!server.is_handshake_complete());
    assert!(server.peer_certificates().is_empty());
}

/// Neither engine names its peer before the peer has proven who it is. A
/// chain is public, so a `Certificate` that merely validates says nothing:
/// it takes the signature behind it, the server's ServerKeyExchange or the
/// client's CertificateVerify.
#[test]
fn peer_certificates_wait_for_the_proof_of_possession_12() {
    let mut setup = Setup::mutual(true);
    setup.cookie = false;
    let (mut client, mut server) = setup.pair12();
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    // ServerHello, Certificate, ServerKeyExchange, CertificateRequest,
    // ServerHelloDone.
    let flight = server.pop_outbound_datagrams();
    assert_eq!(flight.len(), 5);
    for (i, dg) in flight.iter().enumerate() {
        client.feed_datagram(dg).unwrap();
        assert_eq!(client.peer_certificates().len(), usize::from(i >= 2), "{i}");
    }
    // Certificate, ClientKeyExchange, CertificateVerify, CCS, Finished.
    let flight = client.pop_outbound_datagrams();
    assert_eq!(flight.len(), 5);
    for (i, dg) in flight.iter().enumerate() {
        server.feed_datagram(dg).unwrap();
        assert_eq!(server.peer_certificates().len(), usize::from(i >= 2), "{i}");
    }
    assert_mutual_handshake_done_12(&mut client, &mut server);
    // An established connection keeps the identity once it is over.
    client.send_close_notify().unwrap();
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    assert!(server.received_close_notify());
    assert_eq!(server.peer_certificates(), &[client_identity().1]);
}

/// A handshake that failed never said who the peer is, even if it got as far
/// as the proof of possession: not when the peer's Finished is wrong, not
/// when the peer gave up with an alert, and not when it fell silent.
#[test]
fn failed_handshake_reports_no_peer_12() {
    use crate::dtls::reassembly::write_message;
    use crate::tls::ContentType;

    fn give_up(mut next: impl FnMut() -> bool) {
        for _ in 0..64 {
            if !next() {
                return;
            }
        }
        panic!("the handshake never gave up");
    }

    // The server has verified the CertificateVerify and waits for the
    // Finished.
    let server_awaiting_finished = || {
        let mut setup = Setup::mutual(true);
        setup.cookie = false;
        let (mut client, mut server) = setup.pair12();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        let flight = client.pop_outbound_datagrams();
        assert_eq!(flight.len(), 5);
        for dg in &flight[..4] {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.peer_certificates().len(), 1);
        (client, server)
    };

    // A Finished that does not verify, under the right keys.
    let (mut client, mut server) = server_awaiting_finished();
    let mut finished = Vec::new();
    write_message(&mut finished, hs_type::FINISHED, 4, &[0u8; 12], 0);
    client.send_record_for_test(ContentType::Handshake, &finished);
    assert_eq!(
        server.feed_datagram(&client.pop_outbound_datagrams()[0]),
        Err(Error::HandshakeFailure)
    );
    assert!(server.peer_certificates().is_empty());

    // An alert instead of the Finished.
    let (mut client, mut server) = server_awaiting_finished();
    client.send_alert_record_for_test(2, 40);
    assert!(
        server
            .feed_datagram(&client.pop_outbound_datagrams()[0])
            .is_err()
    );
    assert!(server.peer_certificates().is_empty());

    // Nothing at all. Neither engine hears from the other again.
    let (mut client, mut server) = server_awaiting_finished();
    assert_eq!(client.peer_certificates().len(), 1);
    give_up(|| match server.next_timeout() {
        Some(t) => {
            server.on_timeout(t);
            true
        }
        None => false,
    });
    assert!(server.peer_certificates().is_empty());
    give_up(|| match client.next_timeout() {
        Some(t) => {
            client.on_timeout(t);
            true
        }
        None => false,
    });
    assert!(client.peer_certificates().is_empty());

    // The server's Finished covers its (plaintext) NewSessionTicket; with
    // that one altered on the way, it does not verify.
    let (skey, scert) = server_identity();
    let mut scfg = PcServerConfig12::with_ecdsa(alloc::vec![scert.clone()], skey)
        .with_ticket_key([0x3c; 32])
        .require_cookie_exchange(false);
    scfg.verification_time = Some(now());
    let srng = HmacDrbg::<Sha256>::new(b"failed-12-s", b"nonce", &[]);
    let mut server = DtlsServerConnection12::new(Arc::new(scfg), b"peer".to_vec(), srng);
    let (mut client, _) = Setup::anonymous(false).pair12();
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    assert_eq!(client.peer_certificates(), &[scert]);
    let mut flight = server.pop_outbound_datagrams();
    assert_eq!(flight.len(), 3, "NewSessionTicket, CCS, Finished");
    assert_eq!(flight[0][13], hs_type::NEW_SESSION_TICKET);
    *flight[0].last_mut().unwrap() ^= 1;
    client.feed_datagram(&flight[0]).unwrap();
    client.feed_datagram(&flight[1]).unwrap();
    assert_eq!(
        client.feed_datagram(&flight[2]),
        Err(Error::HandshakeFailure)
    );
    assert!(client.peer_certificates().is_empty());
}

/// Session resumption at an mTLS listener: the ticket carries the client
/// identity the issuing handshake verified, the resumed handshake (which
/// authenticates no client of its own) restores it into
/// `peer_certificates()`, and the ticket-sealing key is bound to the
/// listener's client-auth policy, so a ticket minted where no certificate
/// was demanded never stands in for one at a listener that demands it.
mod resumption {
    use super::*;
    use crate::tls::conn::{StoredSession, StoredSession12};

    const TICKET_KEY: [u8; 32] = [0x3c; 32];

    /// The server policy of a case: `None` requests no certificate.
    type Policy = Option<(Vec<u8>, bool)>;

    fn server13(policy: &Policy, seed: &[u8]) -> Server13 {
        let (skey, scert) = server_identity();
        let mut scfg = PcServerConfig13::with_ecdsa(alloc::vec![scert], skey)
            .with_ticket_key(TICKET_KEY)
            .with_no_cookie();
        if let Some((anchor, required)) = policy {
            scfg = scfg.with_client_auth(roots(anchor), *required);
        }
        scfg.verification_time = Some(now());
        let srng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        DtlsServerConnection13::new(Arc::new(scfg), b"peer".to_vec(), srng)
    }

    fn client13(with_identity: bool, session: Option<StoredSession>) -> DtlsClientConnection13 {
        let (_, scert) = server_identity();
        let mut ccfg =
            PcClientConfig13::new(roots(&scert), "dtls.example").with_verification_time(now());
        if with_identity {
            let (ckey, ccert) = client_identity();
            ccfg = ccfg.with_client_cert(ClientCertConfig::with_ecdsa(alloc::vec![ccert], ckey));
        }
        ccfg.session = session;
        let mut crng = HmacDrbg::<Sha256>::new(b"mtls13-resume-c", b"nonce", &[]);
        DtlsClientConnection13::new(ccfg, b"peer".to_vec(), &mut crng)
    }

    /// A full DTLS 1.3 handshake at `policy`, returning the session the
    /// server's post-handshake NewSessionTicket built.
    fn session13(policy: &Policy, with_identity: bool) -> StoredSession {
        let mut c = client13(with_identity, None);
        let mut s = server13(policy, b"mtls13-resume-s1");
        pump13(&mut c, &mut s).unwrap();
        assert!(c.is_handshake_complete() && s.is_handshake_complete());
        c.take_session().expect("a ticket")
    }

    #[test]
    fn resumed_dtls13_connection_carries_the_client_identity() {
        let (_, ccert) = client_identity();
        let policy: Policy = Some((ccert.clone(), true));
        let session = session13(&policy, true);
        let mut c = client13(true, Some(session));
        let mut s = server13(&policy, b"mtls13-resume-s2");
        pump13(&mut c, &mut s).unwrap();
        assert!(c.is_handshake_complete() && s.is_handshake_complete());
        assert!(c.psk_accepted() && s.psk_used(), "resumed");
        assert_eq!(s.peer_certificates(), &[ccert.clone()][..]);
        // The resumed connection's own ticket carries the identity on: a
        // second resumption restores it again.
        let again = c
            .take_session()
            .expect("a ticket on the resumed connection");
        let mut c = client13(true, Some(again));
        let mut s = server13(&policy, b"mtls13-resume-s3");
        pump13(&mut c, &mut s).unwrap();
        assert!(s.psk_used());
        assert_eq!(s.peer_certificates(), &[ccert][..]);
    }

    /// A resuming ClientHello, early data included, is replayable by anyone
    /// who saw it. The server answers a copy, and reads its 0-RTT data, but
    /// must not report the identity the ticket recorded before the client's
    /// Finished.
    #[test]
    fn replayed_dtls13_resumption_does_not_name_the_client() {
        let (_, ccert) = client_identity();
        let policy: Policy = Some((ccert.clone(), true));
        // 0-RTT needs a live ticket clock.
        let server = |seed: &[u8]| {
            let (skey, scert) = server_identity();
            let mut scfg = PcServerConfig13::with_ecdsa(alloc::vec![scert], skey)
                .with_ticket_key(TICKET_KEY)
                .with_max_early_data(4096)
                .with_client_auth(roots(&ccert), true)
                .with_no_cookie();
            scfg.verification_time = Some(now());
            let srng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
            let mut s = DtlsServerConnection13::new(Arc::new(scfg), b"peer".to_vec(), srng);
            s.set_ticket_clock_for_test(now().to_unix_checked().unwrap());
            s
        };
        let mut c = client13(true, None);
        let mut s = server(b"mtls13-replay-s1");
        pump13(&mut c, &mut s).unwrap();
        let mut c = client13(true, Some(c.take_session().expect("a ticket")));
        c.write_early_data(b"replayable").unwrap();
        let hello = c.pop_outbound_datagrams();

        let mut s = server(b"mtls13-replay-s2");
        for dg in &hello {
            s.feed_datagram(dg).unwrap();
        }
        assert!(s.psk_used() && s.early_data_accepted());
        assert!(s.peer_certificates().is_empty());
        assert_eq!(s.take_early_data(), b"replayable");
        assert!(s.peer_certificates().is_empty());

        // The genuine client is another matter.
        pump13(&mut c, &mut s).unwrap();
        assert!(s.is_handshake_complete() && s.psk_used());
        assert_eq!(s.peer_certificates(), core::slice::from_ref(&ccert));

        // The sender of a copy has nothing to answer with, and the
        // handshake is given up.
        let mut s = server13(&policy, b"mtls13-replay-s3");
        for dg in &hello {
            s.feed_datagram(dg).unwrap();
        }
        assert!(s.psk_used());
        while let Some(t) = s.next_timeout() {
            s.on_timeout(t);
            assert!(s.peer_certificates().is_empty());
        }
        assert!(s.is_closed_for_test());
        assert!(s.peer_certificates().is_empty());
    }

    #[test]
    fn dtls13_ticket_from_a_listener_without_client_auth_does_not_resume_at_one_with_it() {
        let (_, ccert) = client_identity();
        let session = session13(&None, true);
        let policy: Policy = Some((ccert.clone(), true));
        let mut c = client13(true, Some(session));
        let mut s = server13(&policy, b"mtls13-resume-s4");
        pump13(&mut c, &mut s).unwrap();
        assert!(s.is_handshake_complete());
        assert!(!s.psk_used(), "the ticket must not open here");
        // The full handshake authenticated the client itself.
        assert_eq!(s.peer_certificates(), &[ccert][..]);
    }

    fn server12(policy: &Policy, seed: &[u8]) -> Server12 {
        let (skey, scert) = server_identity();
        let mut scfg = PcServerConfig12::with_ecdsa(alloc::vec![scert], skey)
            .with_ticket_key(TICKET_KEY)
            .require_cookie_exchange(false);
        if let Some((anchor, required)) = policy {
            scfg = scfg.with_client_auth(roots(anchor), *required);
        }
        scfg.verification_time = Some(now());
        let srng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        DtlsServerConnection12::new(Arc::new(scfg), b"peer".to_vec(), srng)
    }

    fn client12(with_identity: bool, session: Option<StoredSession12>) -> DtlsClientConnection12 {
        let (_, scert) = server_identity();
        let mut ccfg =
            PcClientConfig12::new(roots(&scert), "dtls.example").with_verification_time(now());
        if with_identity {
            let (ckey, ccert) = client_identity();
            ccfg = ccfg.with_client_cert(ClientCertConfig::with_ecdsa(alloc::vec![ccert], ckey));
        }
        ccfg.session = session;
        let mut crng = HmacDrbg::<Sha256>::new(b"mtls12-resume-c", b"nonce", &[]);
        DtlsClientConnection12::new(ccfg, b"peer".to_vec(), &mut crng)
    }

    fn session12(policy: &Policy, with_identity: bool) -> StoredSession12 {
        let mut c = client12(with_identity, None);
        let mut s = server12(policy, b"mtls12-resume-s1");
        pump12(&mut c, &mut s).unwrap();
        assert!(c.is_handshake_complete() && s.is_handshake_complete());
        c.take_session().expect("a ticket")
    }

    #[test]
    fn resumed_dtls12_connection_carries_the_client_identity() {
        let (_, ccert) = client_identity();
        let policy: Policy = Some((ccert.clone(), true));
        let session = session12(&policy, true);
        let mut c = client12(true, Some(session));
        let mut s = server12(&policy, b"mtls12-resume-s2");
        pump12(&mut c, &mut s).unwrap();
        assert!(c.is_handshake_complete() && s.is_handshake_complete());
        assert!(c.did_resume() && s.did_resume(), "abbreviated handshake");
        assert_eq!(s.peer_certificates(), &[ccert][..]);
    }

    /// A pinned verification time does not freeze ticket expiry where there
    /// is a system clock: a ticket issued and presented under the same
    /// pinned time still dies of old age. The client leaf it records is
    /// judged at the pinned time, as in a full handshake: this one expired
    /// in 2021 by the system clock.
    #[cfg(feature = "std")]
    #[test]
    fn dtls12_ticket_expires_under_a_pinned_verification_time() {
        const LIFETIME: u32 = 3600;
        let pinned = Time::utc(2020, 6, 1, 0, 0, 0);
        let (skey, scert) = identity(b"mtls-pinned-server", "dtls.example", expired());
        let (ckey, ccert) = identity(b"mtls-pinned-client", "client.example", expired());
        let pair = |session: Option<StoredSession12>| {
            let mut ccfg = PcClientConfig12::new(roots(&scert), "dtls.example")
                .with_verification_time(pinned.clone())
                .with_client_cert(ClientCertConfig::with_ecdsa(
                    alloc::vec![ccert.clone()],
                    ckey.clone(),
                ));
            ccfg.session = session;
            let mut crng = HmacDrbg::<Sha256>::new(b"mtls12-pinned-c", b"nonce", &[]);
            let client = DtlsClientConnection12::new(ccfg, b"peer".to_vec(), &mut crng);
            let mut scfg = PcServerConfig12::with_ecdsa(alloc::vec![scert.clone()], skey.clone())
                .with_ticket_key(TICKET_KEY)
                .require_cookie_exchange(false)
                .with_client_auth(roots(&ccert), true)
                .with_verification_time(pinned.clone());
            scfg.ticket_lifetime = LIFETIME;
            let srng = HmacDrbg::<Sha256>::new(b"mtls12-pinned-s", b"nonce", &[]);
            let server = DtlsServerConnection12::new(Arc::new(scfg), b"peer".to_vec(), srng);
            (client, server)
        };

        // Issued by the system clock.
        let issued = crate::dtls::system_now()
            .unwrap()
            .to_unix_checked()
            .unwrap();
        let (mut c, mut s) = pair(None);
        pump12(&mut c, &mut s).unwrap();
        assert!(s.is_handshake_complete());
        let session = c.take_session().expect("a ticket");

        // (The margins allow for the test itself taking a while.)
        for (age, resumes) in [
            (0, true),
            (u64::from(LIFETIME) / 2, true),
            (2 * u64::from(LIFETIME), false),
        ] {
            let (mut c, mut s) = pair(Some(session.clone()));
            s.set_ticket_clock_for_test(issued + age);
            pump12(&mut c, &mut s).unwrap();
            assert!(s.is_handshake_complete());
            assert_eq!(s.did_resume(), resumes, "{age} s old");
            assert_eq!(c.did_resume(), resumes, "{age} s old");
            assert_eq!(s.peer_certificates(), core::slice::from_ref(&ccert));
        }
        // And by the engine's own clock.
        let (mut c, mut s) = pair(Some(session));
        pump12(&mut c, &mut s).unwrap();
        assert!(s.did_resume());
    }

    /// Whatever the ticket clock, a ticket is refused past its lifetime, and
    /// when it seems to come from the future.
    #[test]
    fn dtls12_ticket_expiry_is_enforced() {
        let policy: Policy = None;
        let issued = now().to_unix_checked().unwrap();
        let mut c = client12(false, None);
        let mut s = server12(&policy, b"mtls12-expiry-s1");
        s.set_ticket_clock_for_test(issued);
        pump12(&mut c, &mut s).unwrap();
        let session = c.take_session().expect("a ticket");
        // 7200 s is the default lifetime.
        for (at, resumes) in [
            (issued, true),
            (issued + 7200, true),
            (issued + 7201, false),
            (issued - 3600, false),
        ] {
            let mut c = client12(false, Some(session.clone()));
            let mut s = server12(&policy, b"mtls12-expiry-s2");
            s.set_ticket_clock_for_test(at);
            pump12(&mut c, &mut s).unwrap();
            assert!(s.is_handshake_complete());
            assert_eq!(s.did_resume(), resumes, "at {at}");
        }
    }

    /// A ticket is as public as a chain: anyone who saw the ClientHello that
    /// resumes with it can send a copy. The server answers that copy with
    /// its own Finished, and must not report the recorded identity, or a
    /// resumption at all, before the client's Finished. Nor does the client
    /// take the server's echo of its session ID for a resumption.
    #[test]
    fn replayed_dtls12_resumption_does_not_name_the_client() {
        let (_, ccert) = client_identity();
        let policy: Policy = Some((ccert.clone(), true));
        let session = session12(&policy, true);
        let mut c = client12(true, Some(session));
        let mut s = server12(&policy, b"mtls12-resume-replay");
        let hello = c.pop_outbound_datagrams();
        for dg in &hello {
            s.feed_datagram(dg).unwrap();
        }
        let flight = s.pop_outbound_datagrams();
        assert_eq!(flight.len(), 3, "SH, CCS, Finished: the ticket opened");
        assert!(!s.did_resume());
        assert!(s.peer_certificates().is_empty());

        // The genuine client is another matter.
        c.feed_datagram(&flight[0]).unwrap();
        assert!(!c.did_resume(), "only the ServerHello so far");
        for dg in &flight[1..] {
            c.feed_datagram(dg).unwrap();
        }
        assert!(c.is_handshake_complete() && c.did_resume());
        for dg in &c.pop_outbound_datagrams() {
            s.feed_datagram(dg).unwrap();
        }
        assert!(s.is_handshake_complete() && s.did_resume());
        assert_eq!(s.peer_certificates(), &[ccert][..]);

        // The sender of a copy has nothing to answer with, and the
        // handshake is given up.
        let mut s = server12(&policy, b"mtls12-resume-replay-2");
        for dg in &hello {
            s.feed_datagram(dg).unwrap();
        }
        while let Some(t) = s.next_timeout() {
            s.on_timeout(t);
            assert!(!s.did_resume());
            assert!(s.peer_certificates().is_empty());
        }
        assert!(s.is_closed_for_test());
    }

    #[test]
    fn dtls12_ticket_from_a_listener_without_client_auth_does_not_resume_at_one_with_it() {
        let (_, ccert) = client_identity();
        let session = session12(&None, true);
        let policy: Policy = Some((ccert.clone(), true));
        let mut c = client12(true, Some(session));
        let mut s = server12(&policy, b"mtls12-resume-s3");
        pump12(&mut c, &mut s).unwrap();
        assert!(s.is_handshake_complete());
        assert!(
            !s.did_resume() && !c.did_resume(),
            "the ticket must not open here"
        );
        assert_eq!(s.peer_certificates(), &[ccert][..]);
    }

    /// An anonymous client's session at an optional-auth listener resumes
    /// as anonymous (no identity is invented), and never at a listener that
    /// requires a certificate.
    #[test]
    fn anonymous_sessions_stay_anonymous() {
        let (_, ccert) = client_identity();
        let optional: Policy = Some((ccert.clone(), false));
        let session = session12(&optional, false);
        let mut c = client12(false, Some(session.clone()));
        let mut s = server12(&optional, b"mtls12-resume-s4");
        pump12(&mut c, &mut s).unwrap();
        assert!(s.did_resume());
        assert!(s.peer_certificates().is_empty());

        let required: Policy = Some((ccert, true));
        let mut c = client12(false, Some(session));
        let mut s = server12(&required, b"mtls12-resume-s5");
        let _ = pump12(&mut c, &mut s);
        assert!(!s.did_resume());
        assert!(!s.is_handshake_complete(), "an anonymous client is refused");

        let session = session13(&optional, false);
        let mut c = client13(false, Some(session));
        let mut s = server13(&optional, b"mtls13-resume-s5");
        pump13(&mut c, &mut s).unwrap();
        assert!(s.psk_used());
        assert!(s.peer_certificates().is_empty());
    }
}
