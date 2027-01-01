//! End-to-end loopback tests for the DTLS 1.2 and 1.3 client / server pairs.
//!
//! Tests cover:
//! 1. Loopback handshake (no cookie) — sanity of the protocol path.
//! 2. HelloVerifyRequest cookie: first CH gets HVR, second CH succeeds.
//! 3. Reordered records: server's flight delivered out of order.
//! 4. Replay rejection: post-handshake replayed record is silently dropped.
//! 5. Application data exchange after handshake completion.

use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
use crate::hash::Sha256;
use crate::rng::HmacDrbg;
use crate::tls::pki::RootCertStore;
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{
    ClientConfig12Internal as PcClientConfig12, DtlsClientConnection12, DtlsServerConnection12,
    ServerConfig12Internal as PcServerConfig12,
};

/// Build an ECDSA P-256 server config + the cert DER suitable for the
/// client's trust store.
fn make_server() -> (PcServerConfig12, Vec<u8>) {
    let mut rng = HmacDrbg::<Sha256>::new(b"dtls12-test-key", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let name = DistinguishedName::common_name("dtls.example");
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
        &["dtls.example"],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    (
        PcServerConfig12::with_ecdsa(alloc::vec![der.clone()], key),
        der,
    )
}

fn make_client(server_cert: &[u8]) -> DtlsClientConnection12 {
    make_client_named(server_cert, "dtls.example")
}

/// Like `make_client` but lets the test pick the SNI / hostname that the
/// client will require the server certificate to match.
fn make_client_named(server_cert: &[u8], server_name: &str) -> DtlsClientConnection12 {
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert.to_vec()).unwrap();
    let cfg = PcClientConfig12::new(roots, server_name)
        .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
    let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-client", b"nonce", &[]);
    DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng)
}

/// Pump until both sides report `is_handshake_complete()` or we hit the
/// iteration cap. Returns whether both succeeded.
fn pump_handshake<R: crate::rng::RngCore>(
    client: &mut DtlsClientConnection12,
    server: &mut DtlsServerConnection12<R>,
) -> bool {
    for _ in 0..32 {
        let c_out = client.pop_outbound_datagrams();
        for dg in &c_out {
            server.feed_datagram(dg).unwrap();
        }
        let s_out = server.pop_outbound_datagrams();
        for dg in &s_out {
            client.feed_datagram(dg).unwrap();
        }
        if c_out.is_empty() && s_out.is_empty() {
            break;
        }
    }
    client.is_handshake_complete() && server.is_handshake_complete()
}

#[test]
fn loopback_no_cookie() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));
}

#[test]
fn loopback_with_cookie() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg
        .with_cookie_secret([0xa5; 32])
        .require_cookie_exchange(true);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-cookie", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));
}

/// Regression (DTLS-cookie fail-closed): a server that requires the cookie
/// exchange but was never given a `cookie_secret` MUST reject the first
/// ClientHello and emit NO server flight, rather than silently degrading to
/// the no-cookie path and serving an unverified, spoofable source.
#[test]
fn require_cookie_without_secret_fails_closed_12() {
    let (server_cfg, cert) = make_server();
    // `with_ecdsa` already defaults require_cookie_exchange = true; do NOT
    // call with_cookie_secret, so cookie_secret stays None.
    let server_cfg = server_cfg.require_cookie_exchange(true);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-failclosed", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    let c1 = client.pop_outbound_datagrams();
    assert!(!c1.is_empty(), "client should emit CH1");
    let mut saw_err = false;
    for dg in &c1 {
        if server.feed_datagram(dg).is_err() {
            saw_err = true;
        }
    }
    assert!(
        saw_err,
        "cookie-required server with no secret must error on CH1"
    );
    // And it must NOT have produced any server flight.
    assert!(
        server.pop_outbound_datagrams().is_empty(),
        "no server flight may be emitted to an unverified source"
    );
}

/// Server-authentication: the DTLS 1.2 client MUST reject a certificate whose
/// SAN/CN does not cover the requested `server_name`, even when the chain is
/// otherwise trusted. Without the hostname check a MITM presenting any cert
/// chaining to a trusted CA (e.g. a legit cert for `attacker.example`) would be
/// accepted for any target host.
#[test]
fn rejects_certificate_with_mismatched_hostname_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    // Trust the server's (self-signed) cert as a root, but ask the client to
    // connect to a DIFFERENT name than the cert is issued for ("dtls.example").
    let mut client = make_client_named(&cert, "wrong.example");
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-badname", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    // CH → server.
    let c1 = client.pop_outbound_datagrams();
    for dg in &c1 {
        server.feed_datagram(dg).unwrap();
    }
    // Server flight (SH/Cert/SKE/SHDone). Feeding the Certificate must make the
    // client fail closed because the leaf does not match "wrong.example".
    // The whole DTLS 1.2 server flight is unauthenticated epoch-0 plaintext,
    // so the rejection is a silent drop (a fatal error there would be a
    // one-spoofed-datagram handshake kill): the client never advances, never
    // answers with its own flight, and the handshake fails closed on the
    // retransmit budget. `accepts_certificate_with_matching_hostname_12` is
    // the control that proves the hostname check is what stops it.
    let s1 = server.pop_outbound_datagrams();
    assert!(!s1.is_empty(), "server should have emitted flight");
    for dg in &s1 {
        assert_eq!(client.feed_datagram(dg), Ok(()));
    }
    assert!(
        client.pop_outbound_datagrams().is_empty(),
        "client must not answer a certificate that does not match the requested host"
    );
    assert!(!pump_handshake(&mut client, &mut server));
    assert!(
        !client.is_handshake_complete(),
        "handshake must not complete with a mismatched server certificate"
    );
}

/// With no usable clock at all — none (`no_std`), or a system clock set
/// before 1970 — and no configured `verification_time`, chain verification
/// fails closed on every build instead of skipping the validity checks.
#[test]
fn chain_verification_needs_a_clock() {
    use crate::dtls::verification_now;
    let pinned = Time::utc(2026, 6, 1, 0, 0, 0);
    let clock = Time::utc(2027, 1, 1, 0, 0, 0);
    assert_eq!(
        verification_now(None, || None),
        Err(crate::tls::Error::BadCertificate)
    );
    assert_eq!(
        verification_now(None, || Some(clock.clone())),
        Ok(clock.clone())
    );
    assert_eq!(
        verification_now(Some(&pinned), || Some(clock.clone())),
        Ok(pinned.clone())
    );
    assert_eq!(verification_now(Some(&pinned), || None), Ok(pinned));
}

/// Sanity counterpart to the rejection test: when the requested `server_name`
/// matches a SAN on the leaf, the handshake completes as normal.
#[test]
fn accepts_certificate_with_matching_hostname_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client_named(&cert, "dtls.example");
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-goodname", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));
}

#[test]
fn reordered_server_flight() {
    // Drive a handshake but deliver the server's first flight in reverse
    // order. The client's reassembler is order-independent within a single
    // record; here we test record-level reordering of the SH/Cert/SKE/SHDone
    // datagrams.
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-reorder", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    // Round 1: client → server (CH).
    let c1 = client.pop_outbound_datagrams();
    for dg in &c1 {
        server.feed_datagram(dg).unwrap();
    }
    // Server emits its full flight (SH..SHDone).
    let s1 = server.pop_outbound_datagrams();
    assert!(!s1.is_empty(), "server should have emitted flight");
    // Reverse delivery.
    for dg in s1.iter().rev() {
        client.feed_datagram(dg).unwrap();
    }
    // Pump the remainder.
    for _ in 0..16 {
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    assert!(client.is_handshake_complete());
    assert!(server.is_handshake_complete());
}

#[test]
fn replay_rejected_silently() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-replay", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));

    // Send a real app-data record from server to client.
    server.send(b"first").unwrap();
    let s = server.pop_outbound_datagrams();
    assert_eq!(s.len(), 1);
    let recorded = s[0].clone();
    client.feed_datagram(&recorded).unwrap();
    assert_eq!(client.take_received(), b"first");

    // Replay the same record: should be silently dropped (anti-replay
    // window). The client must not panic and must not emit data again.
    client.feed_datagram(&recorded).unwrap();
    assert!(
        client.take_received().is_empty(),
        "replay should be silently dropped",
    );

    // A fresh record (seq advances) still works.
    server.send(b"second").unwrap();
    let s2 = server.pop_outbound_datagrams();
    for dg in &s2 {
        client.feed_datagram(dg).unwrap();
    }
    assert_eq!(client.take_received(), b"second");
}

/// DTLS-1 (DTLS 1.2 read path): forged record with a fresh seq number that
/// fails AEAD must NOT burn the replay window. See dtls13 counterpart for
/// the rationale.
#[test]
fn forged_record_does_not_burn_replay_slot_dtls12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-fwd", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));

    server.send(b"one").unwrap();
    let s1 = server.pop_outbound_datagrams();
    assert_eq!(s1.len(), 1);

    server.send(b"two").unwrap();
    let s2 = server.pop_outbound_datagrams();
    assert_eq!(s2.len(), 1);
    // Tamper the ciphertext.
    let mut tampered = s2[0].clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;

    client.feed_datagram(&s1[0]).unwrap();
    assert_eq!(client.take_received(), b"one");
    // Tampered: AEAD fails. The window must NOT mark the slot.
    let _ = client.feed_datagram(&tampered);
    assert!(client.take_received().is_empty());
    // Legit #2 still accepted — its slot wasn't burnt by the forgery.
    client.feed_datagram(&s2[0]).unwrap();
    assert_eq!(client.take_received(), b"two");
}

/// Regression (cookie max-age vs a per-connection clock), DTLS 1.2: the
/// clock given to `set_now` commonly starts at zero with each connection,
/// and stamping cookies from it made every one of them eternally fresh. Two
/// server objects sharing a secret, both driven from zero: a cookie minted
/// by the first is refused by the second once it is older than the max-age
/// on the clock they share, and accepted until then.
#[test]
fn cookie_expires_across_connections_driven_from_zero_12() {
    use crate::dtls::cookie::DEFAULT_MAX_AGE_MIN;
    use core::time::Duration;
    const MINTED: u32 = 30_000_000;
    let (_, cert) = make_server();
    let new_server = |cookie_minutes: u32| {
        let (cfg, _) = make_server();
        let cfg = cfg
            .with_cookie_secret([0xa5; 32])
            .require_cookie_exchange(true);
        let rng = HmacDrbg::<Sha256>::new(b"dtls12-cookie-age", b"nonce", &[]);
        let mut server = DtlsServerConnection12::new(Arc::new(cfg), b"client-addr".to_vec(), rng);
        server.set_cookie_minutes_for_test(cookie_minutes);
        server.set_now(Duration::ZERO);
        server
    };

    let mut client = make_client(&cert);
    let mut first = new_server(MINTED);
    for dg in client.pop_outbound_datagrams() {
        first.feed_datagram(&dg).unwrap();
    }
    for dg in first.pop_outbound_datagrams() {
        client.feed_datagram(&dg).unwrap();
    }
    let ch2 = client.pop_outbound_datagrams();
    assert!(!ch2.is_empty());

    for (age, accepted) in [
        (DEFAULT_MAX_AGE_MIN, true),
        (DEFAULT_MAX_AGE_MIN + 1, false),
    ] {
        let mut second = new_server(MINTED + age);
        for dg in &ch2 {
            assert_eq!(second.feed_datagram(dg), Ok(()));
        }
        assert_eq!(
            !second.pop_outbound_datagrams().is_empty(),
            accepted,
            "cookie {age} minutes old"
        );
    }
}

/// Regression (cookie max-age vs the caller's clock), DTLS 1.2 flavour of
/// `dtls13::stale_ts_zero_cookie_rejected_13`: under `std` a server stamps
/// and validates HelloVerifyRequest cookies with wall time, whether its
/// sans-I/O clock was never driven or is driven from zero, so a `TS = 0`
/// cookie is rejected as expired instead of validating forever.
#[cfg(feature = "std")]
#[test]
fn stale_ts_zero_cookie_rejected_12() {
    use core::time::Duration;
    let secret = [0x42u8; 32];

    // Server B: cookie clock pinned at 0 → issues TS=0 cookies.
    let (cfg_b, cert) = make_server();
    let cfg_b = cfg_b
        .with_cookie_secret(secret)
        .require_cookie_exchange(true);
    let mut client = make_client(&cert);
    let rng_b = HmacDrbg::<Sha256>::new(b"dtls12-cookie-clk-b", b"nonce", &[]);
    let mut server_b = DtlsServerConnection12::new(Arc::new(cfg_b), b"client-addr".to_vec(), rng_b);
    server_b.set_cookie_minutes_for_test(0);

    // CH1 → B → HVR(TS=0 cookie) → client → CH2 echoing the cookie.
    for dg in client.pop_outbound_datagrams() {
        server_b.feed_datagram(&dg).unwrap();
    }
    let hvr = server_b.pop_outbound_datagrams();
    assert!(!hvr.is_empty());
    for dg in &hvr {
        client.feed_datagram(dg).unwrap();
    }
    let ch2 = client.pop_outbound_datagrams();
    assert!(!ch2.is_empty());

    // Server A: same cookie secret + peer address, wall-clock cookies —
    // whether or not its own clock is driven. The TS=0 cookie is decades
    // past the 10-minute window: it must be rejected (no server flight, no
    // error).
    for driven in [false, true] {
        let (cfg_a, _) = make_server();
        let cfg_a = cfg_a
            .with_cookie_secret(secret)
            .require_cookie_exchange(true);
        let rng_a = HmacDrbg::<Sha256>::new(b"dtls12-cookie-clk-a", b"nonce", &[]);
        let mut server_a =
            DtlsServerConnection12::new(Arc::new(cfg_a), b"client-addr".to_vec(), rng_a);
        if driven {
            server_a.set_now(Duration::ZERO);
        }
        for dg in &ch2 {
            assert_eq!(server_a.feed_datagram(dg), Ok(()));
        }
        assert!(
            server_a.pop_outbound_datagrams().is_empty(),
            "expired TS=0 cookie must be silently rejected (clock driven: {driven})"
        );
    }

    // Control: the TS=0-clock server still accepts its own cookie.
    for dg in &ch2 {
        server_b.feed_datagram(dg).unwrap();
    }
    assert!(
        !server_b.pop_outbound_datagrams().is_empty(),
        "control: TS=0 cookie validates on the server whose cookie clock is 0"
    );
}

#[test]
fn application_data_both_ways_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-app", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));

    client.send(b"hello world").unwrap();
    let c = client.pop_outbound_datagrams();
    for dg in &c {
        server.feed_datagram(dg).unwrap();
    }
    assert_eq!(server.take_received(), b"hello world");

    server.send(b"pong from server").unwrap();
    let s = server.pop_outbound_datagrams();
    for dg in &s {
        client.feed_datagram(dg).unwrap();
    }
    assert_eq!(client.take_received(), b"pong from server");
}

/// Regression (retransmit GiveUp must not kill established connections):
/// after a completed DTLS 1.2 handshake, neither side may have a handshake
/// retransmit armed, and driving the clock through every backoff step must
/// produce no retransmissions and never flip the connection to Closed.
/// Previously the server registered its final CCS+Finished flight with the
/// timer-driven retransmit machine, re-emitted it on every backoff step,
/// and then GiveUp-closed the healthy connection ~2 minutes in.
#[test]
fn connection_survives_retransmit_backoff_after_handshake_12() {
    use core::time::Duration;
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-backoff", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));

    // Once established, no handshake retransmit may be armed on either side.
    assert_eq!(client.next_timeout(), None, "client timer must be disarmed");
    assert_eq!(server.next_timeout(), None, "server timer must be disarmed");

    // Walk the clock far past every backoff step (1+2+4+8+16+32+60s).
    for i in 1..=8u64 {
        let t = Duration::from_secs(i * 120);
        client.on_timeout(t);
        server.on_timeout(t);
        assert!(
            client.pop_outbound_datagrams().is_empty(),
            "client must not retransmit after establishment"
        );
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "server must not retransmit after establishment"
        );
    }
    assert!(client.is_handshake_complete(), "client must stay Connected");
    assert!(server.is_handshake_complete(), "server must stay Connected");

    // The connection still carries application data both ways.
    client.send(b"still alive").unwrap();
    for dg in client.pop_outbound_datagrams() {
        server.feed_datagram(&dg).unwrap();
    }
    assert_eq!(server.take_received(), b"still alive");
    server.send(b"ack").unwrap();
    for dg in server.pop_outbound_datagrams() {
        client.feed_datagram(&dg).unwrap();
    }
    assert_eq!(client.take_received(), b"ack");
}

/// Pseudo-random garbage that does not resemble any valid DTLS record:
/// the first byte (11) routes it down the legacy-header path, where the
/// pseudo-random length bytes exceed `MAX_FRAGMENT` (RecordOverflow class).
fn garbage_datagram() -> Vec<u8> {
    (0..64u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect()
}

/// A syntactically valid 13-byte DTLS record header carrying a bogus
/// protocol version (wrong-version class).
fn wrong_version_record() -> Vec<u8> {
    alloc::vec![
        22u8, // handshake
        0xde, 0xad, // bogus version
        0x00, 0x00, // epoch 0
        0x00, 0x00, 0x00, 0x00, 0x00, 0x63, // seq = 99
        0x00, 0x04, // length 4
        0xaa, 0xbb, 0xcc, 0xdd,
    ]
}

/// A DTLS 1.2 plaintext handshake record whose fragment is too short to be
/// a handshake header (fragment-framing class, pre-authentication).
fn short_fragment_record() -> Vec<u8> {
    alloc::vec![
        22u8, // handshake
        0xfe, 0xfd, // DTLS 1.2
        0x00, 0x00, // epoch 0
        0x00, 0x00, 0x00, 0x00, 0x00, 0x63, // seq = 99
        0x00, 0x04, // length 4 (< 12-byte handshake header)
        0xaa, 0xbb, 0xcc, 0xdd,
    ]
}

/// Regression (RFC 6347 §4.1.2.7 — single-packet remote DoS): records an
/// off-path attacker can trivially spoof toward an ESTABLISHED DTLS 1.2
/// connection — (a) garbage, (b) a corrupted AEAD tag, (c) a wrong record
/// version — must be SILENTLY discarded (`feed_datagram` returns `Ok`), and
/// the connection must keep passing application data afterwards.
#[test]
fn spoofed_records_are_silently_dropped_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-spoof", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));

    // (a) Garbage datagram: silently dropped on both sides.
    let garbage = garbage_datagram();
    assert_eq!(client.feed_datagram(&garbage), Ok(()));
    assert_eq!(server.feed_datagram(&garbage), Ok(()));

    // (b) Valid records with a corrupted AEAD tag: silently dropped.
    server.send(b"to-client").unwrap();
    let s = server.pop_outbound_datagrams();
    assert_eq!(s.len(), 1);
    let mut tampered_s = s[0].clone();
    let last = tampered_s.len() - 1;
    tampered_s[last] ^= 0x5a;
    assert_eq!(client.feed_datagram(&tampered_s), Ok(()));
    assert!(client.take_received().is_empty());

    client.send(b"to-server").unwrap();
    let c = client.pop_outbound_datagrams();
    assert_eq!(c.len(), 1);
    let mut tampered_c = c[0].clone();
    let last = tampered_c.len() - 1;
    tampered_c[last] ^= 0x5a;
    assert_eq!(server.feed_datagram(&tampered_c), Ok(()));
    assert!(server.take_received().is_empty());

    // (c) Wrong record version: silently dropped on both sides.
    let bad_version = wrong_version_record();
    assert_eq!(client.feed_datagram(&bad_version), Ok(()));
    assert_eq!(server.feed_datagram(&bad_version), Ok(()));

    // The untampered records still decrypt (the spoofs did not burn the
    // replay slots or any connection state).
    client.feed_datagram(&s[0]).unwrap();
    assert_eq!(client.take_received(), b"to-client");
    server.feed_datagram(&c[0]).unwrap();
    assert_eq!(server.take_received(), b"to-server");

    // And fresh application data keeps flowing both ways.
    client.send(b"still alive c2s").unwrap();
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    assert_eq!(server.take_received(), b"still alive c2s");
    server.send(b"still alive s2c").unwrap();
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    assert_eq!(client.take_received(), b"still alive s2c");
}

/// Regression (RFC 6347 §4.1.2.7): spoofed garbage / wrong-version /
/// short-fragment records injected while the DTLS 1.2 handshake is still
/// IN PROGRESS must not abort it — the handshake completes regardless.
#[test]
fn spoofed_records_during_handshake_are_ignored_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-spoof-hs", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    let spoofs = [
        garbage_datagram(),
        wrong_version_record(),
        short_fragment_record(),
    ];
    // Interleave spoofed datagrams with every legitimate flight.
    for _ in 0..32 {
        for sp in &spoofs {
            assert_eq!(client.feed_datagram(sp), Ok(()));
            assert_eq!(server.feed_datagram(sp), Ok(()));
        }
        let c_out = client.pop_outbound_datagrams();
        for dg in &c_out {
            server.feed_datagram(dg).unwrap();
        }
        let s_out = server.pop_outbound_datagrams();
        for dg in &s_out {
            client.feed_datagram(dg).unwrap();
        }
        if c_out.is_empty() && s_out.is_empty() {
            break;
        }
    }
    assert!(client.is_handshake_complete());
    assert!(server.is_handshake_complete());
}

/// Regression (D1, RFC 6347 §4.1.2.7): well-framed plaintext ClientHellos
/// that fail handshake-layer validation — (a) a forged cookie (here: a
/// corrupted client random, which breaks the cookie's HMAC binding), (b) an
/// oversized `message_seq` — are exactly as spoofable as record-layer
/// garbage. Injected mid-handshake they must be SILENTLY dropped
/// (`feed_datagram` returns `Ok`), emit no server flight, and the genuine
/// handshake must still complete.
#[test]
fn spoofed_client_hellos_mid_handshake_are_ignored_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg
        .with_cookie_secret([0xa5; 32])
        .require_cookie_exchange(true);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-spoof-ch", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    // CH1 → server → HelloVerifyRequest → client.
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    let hvr = server.pop_outbound_datagrams();
    assert!(!hvr.is_empty(), "server should emit HVR");
    for dg in &hvr {
        client.feed_datagram(dg).unwrap();
    }
    // The genuine cookie-bearing CH2 — hold it back while we spoof.
    let ch2 = client.pop_outbound_datagrams();
    assert!(!ch2.is_empty(), "client should emit CH2");

    // (a) CH2 with a corrupted client random: the cookie (which binds the
    // random) no longer validates — equivalent to a forged cookie. Offset
    // 27 = record header (13) + handshake header (12) + legacy_version (2).
    let mut bad_cookie = ch2[0].clone();
    bad_cookie[27] ^= 0x5a;
    assert_eq!(server.feed_datagram(&bad_cookie), Ok(()));
    assert!(
        server.pop_outbound_datagrams().is_empty(),
        "no flight may be emitted for a forged-cookie CH"
    );

    // (b) CH2 with an implausibly large `message_seq` (offset 17 = record
    // header (13) + msg_type (1) + length (3)).
    let mut big_seq = ch2[0].clone();
    big_seq[17] = 0xff;
    big_seq[18] = 0xff;
    assert_eq!(server.feed_datagram(&big_seq), Ok(()));
    assert!(
        server.pop_outbound_datagrams().is_empty(),
        "no flight may be emitted for an oversized-message_seq CH"
    );

    // The genuine CH2 still drives the handshake to completion.
    for dg in &ch2 {
        server.feed_datagram(dg).unwrap();
    }
    assert!(pump_handshake(&mut client, &mut server));
}

/// Frames a single plaintext (epoch-0) DTLS 1.2 handshake message into one
/// record, with the DTLS handshake header (`msg_type || length(3) ||
/// message_seq(2) || fragment_offset(3) || fragment_length(3) || body`).
/// Used to forge spoofed handshake records an off-path attacker could inject.
fn dtls12_plaintext_handshake_record(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let blen = body.len() as u32;
    let mut hs = Vec::new();
    hs.push(msg_type);
    hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
    hs.extend_from_slice(&message_seq.to_be_bytes());
    hs.extend_from_slice(&[0, 0, 0]); // fragment_offset = 0
    hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]); // fragment_length
    hs.extend_from_slice(body);

    let rlen = hs.len() as u16;
    let mut rec = Vec::new();
    rec.push(22u8); // ContentType::Handshake
    rec.extend_from_slice(&[0xfe, 0xfd]); // DTLS 1.2
    rec.extend_from_slice(&[0x00, 0x00]); // epoch 0
    rec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x63]); // seq = 99
    rec.extend_from_slice(&rlen.to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// A no-cookie DTLS 1.2 pair driven until the client has queued its final
/// flight, returned undelivered: `[ClientKeyExchange (epoch 0), CCS (epoch
/// 0), Finished (epoch 1)]`. With no cookie exchange the ClientHello is
/// `message_seq` 0, so the ClientKeyExchange is 1 and the Finished 2; the
/// server's `ServerHello .. ServerHelloDone` are 0..3, so its Finished is 4.
fn no_cookie_pair_until_client_flight_12() -> (
    DtlsClientConnection12,
    DtlsServerConnection12<HmacDrbg<Sha256>>,
    Vec<Vec<u8>>,
) {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-planted", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    let flight = client.pop_outbound_datagrams();
    assert_eq!(flight.len(), 3, "ClientKeyExchange, CCS, Finished");
    assert_eq!(
        flight[0][13],
        crate::tls::codec::hs_type::CLIENT_KEY_EXCHANGE
    );
    assert_eq!(flight[1][0], 20);
    (client, server, flight)
}

/// Both sides established and exchanging data, and nothing was torn down.
fn assert_connected_both_ways_12<R: crate::rng::RngCore>(
    client: &mut DtlsClientConnection12,
    server: &mut DtlsServerConnection12<R>,
) {
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    client.send(b"ping").unwrap();
    for dg in client.pop_outbound_datagrams() {
        server.feed_datagram(&dg).unwrap();
    }
    assert_eq!(server.take_received(), b"ping");
    server.send(b"pong").unwrap();
    for dg in server.pop_outbound_datagrams() {
        client.feed_datagram(&dg).unwrap();
    }
    assert_eq!(client.take_received(), b"pong");
}

/// Regression (off-path one-datagram kill of an established connection):
/// a spoofed plaintext handshake message buffered at `Finished.seq + 1`
/// (or any later slot within the reassembler's look-ahead) used to be
/// popped by the drain loop right after the genuine Finished dispatched,
/// in the `Connected` state and under the authenticated record's error
/// policy — a fatal `UnexpectedMessage` for the server. DTLS 1.2 has no
/// handshake messages after the Finished (renegotiation is refused), so
/// whatever is still buffered when the handshake completes is spoofed and
/// must be discarded. One plant lands before the client's CCS and one
/// after it (both windows are plaintext).
#[test]
fn planted_future_fragments_do_not_kill_server_after_finished_12() {
    let (mut client, mut server, flight) = no_cookie_pair_until_client_flight_12();
    server.feed_datagram(&flight[0]).unwrap();
    let plant = |seq: u16| {
        dtls12_plaintext_handshake_record(crate::tls::codec::hs_type::CERTIFICATE, seq, &[0u8; 3])
    };
    server.feed_datagram(&plant(3)).unwrap();
    server.feed_datagram(&flight[1]).unwrap();
    server.feed_datagram(&plant(5)).unwrap();
    server
        .feed_datagram(&flight[2])
        .expect("the planted fragments must not be fatal after the Finished");
    assert!(server.is_handshake_complete());
    for dg in &server.pop_outbound_datagrams() {
        client.feed_datagram(dg).unwrap();
    }
    assert_connected_both_ways_12(&mut client, &mut server);
}

/// The client-side twin of the test above: plants at `Finished.seq + 1`
/// and `+ 3` before the server's Finished, one on each side of its CCS.
#[test]
fn planted_future_fragments_do_not_kill_client_after_finished_12() {
    let (mut client, mut server, flight) = no_cookie_pair_until_client_flight_12();
    for dg in &flight {
        server.feed_datagram(dg).unwrap();
    }
    let sflight = server.pop_outbound_datagrams();
    assert_eq!(sflight.len(), 2, "CCS, Finished");
    let plant = |seq: u16| {
        dtls12_plaintext_handshake_record(crate::tls::codec::hs_type::CERTIFICATE, seq, &[0u8; 3])
    };
    client.feed_datagram(&plant(5)).unwrap();
    client.feed_datagram(&sflight[0]).unwrap();
    client.feed_datagram(&plant(7)).unwrap();
    client
        .feed_datagram(&sflight[1])
        .expect("the planted fragments must not be fatal after the Finished");
    assert_connected_both_ways_12(&mut client, &mut server);
}

/// Regression (off-path one-datagram DoS / handshake derail): once the DTLS
/// 1.2 client has consumed its (genuine) HelloVerifyRequest, a SECOND HVR —
/// duplicate or off-path spoofed — must be IGNORED. A real HVR resets the
/// transcript, adopts the cookie, advances state and bumps the reassembler;
/// re-applying any of that on a second HVR would derail the in-flight second
/// flight (e.g. discard a just-received genuine ServerHello). Also: a
/// malformed spoofed HVR is silently dropped (never fatal). The genuine
/// handshake must still complete after all the spoof injections.
#[test]
fn spoofed_hello_verify_request_does_not_derail_client_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg
        .with_cookie_secret([0xa5; 32])
        .require_cookie_exchange(true);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-spoof-hvr", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    // CH1 → server → genuine HVR → client. The client adopts the real cookie
    // and emits the cookie-bearing CH2.
    for dg in &client.pop_outbound_datagrams() {
        server.feed_datagram(dg).unwrap();
    }
    let genuine_hvr = server.pop_outbound_datagrams();
    assert!(!genuine_hvr.is_empty(), "server should emit HVR");
    for dg in &genuine_hvr {
        client.feed_datagram(dg).unwrap();
    }
    let ch2 = client.pop_outbound_datagrams();
    assert!(
        !ch2.is_empty(),
        "client should emit a genuine cookie-bearing CH2 after the real HVR"
    );

    // A second, forged HVR carrying the attacker's cookie (well-formed body:
    // server_version(2) || cookie<len>). It must be ignored: no new CH2, no
    // transcript/state reset — and `feed_datagram` stays `Ok`.
    let mut forged_body = Vec::new();
    forged_body.extend_from_slice(&[0xfe, 0xfd]); // server_version
    forged_body.push(8u8); // cookie length
    forged_body.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]);
    let forged_hvr = dtls12_plaintext_handshake_record(3, 0, &forged_body); // 3 = HVR
    assert_eq!(client.feed_datagram(&forged_hvr), Ok(()));
    assert!(
        client.pop_outbound_datagrams().is_empty(),
        "a second/duplicate HVR must be ignored, not re-applied"
    );

    // A malformed spoofed HVR (truncated body: claims a cookie but supplies
    // no bytes) is silently dropped, never fatal.
    let malformed_hvr = dtls12_plaintext_handshake_record(3, 0, &[0xfe, 0xfd, 0x08]);
    assert_eq!(client.feed_datagram(&malformed_hvr), Ok(()));
    assert!(client.pop_outbound_datagrams().is_empty());

    // The genuine CH2 still drives the handshake to completion.
    for dg in &ch2 {
        server.feed_datagram(dg).unwrap();
    }
    assert!(pump_handshake(&mut client, &mut server));
}

/// Regression (off-path one-datagram DoS): a well-framed spoofed plaintext
/// ServerHello carrying a non-offered cipher suite (which fails
/// handshake-layer validation → HandshakeFailure) injected at the DTLS 1.2
/// client mid-handshake must be SILENTLY dropped, not propagated fatally; the
/// genuine handshake still completes.
#[test]
fn spoofed_server_hello_does_not_abort_client_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-spoof-sh", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    // Forge a ServerHello body the client will reject at the handshake layer:
    // legacy_version(2) || random(32) || session_id<0> || cipher_suite(2) ||
    // compression(1) || extensions<0>. cipher_suite = 0x0000
    // (TLS_NULL_WITH_NULL_NULL) is never offered → HandshakeFailure.
    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&[0xfe, 0xfd]); // legacy_version DTLS 1.2
    sh_body.extend_from_slice(&[0x11; 32]); // random
    sh_body.push(0); // session_id length 0
    sh_body.extend_from_slice(&[0x00, 0x00]); // cipher_suite (non-offered)
    sh_body.push(0); // compression_method = null
    sh_body.extend_from_slice(&[0x00, 0x00]); // extensions length 0
    // The client awaits SH at message_seq 0 (no-cookie path).
    let forged_sh = dtls12_plaintext_handshake_record(2, 0, &sh_body); // 2 = ServerHello

    // Inject the forged ServerHello at the very start, while the client is in
    // WaitServerHelloOrHvr: it must be silently dropped.
    assert_eq!(client.feed_datagram(&forged_sh), Ok(()));

    // The handshake still completes with the genuine server.
    assert!(pump_handshake(&mut client, &mut server));
}

/// Regression (off-path one-datagram DoS): the DTLS 1.2 server flight is
/// unauthenticated epoch-0 plaintext all the way to ServerHelloDone, so a
/// spoofed Certificate/ServerKeyExchange/ServerHelloDone must be dropped
/// silently instead of tearing the handshake down. Here a forged
/// Certificate is buffered at message_seq 1 before the genuine ServerHello
/// arrives; dispatching it used to return BadCertificate fatally out of
/// `feed_datagram`.
#[test]
fn spoofed_certificate_does_not_abort_client_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-spoof-cert", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    // Forged Certificate (type 11) at the server's message_seq 1: a
    // 3-byte list length of 1 with no certificate bytes behind it.
    let forged = dtls12_plaintext_handshake_record(11, 1, &[0x00, 0x00, 0x01]);
    assert_eq!(client.feed_datagram(&forged), Ok(()));

    // The genuine handshake still completes: the buffered forgery is
    // dispatched (and dropped) the moment the real ServerHello lands, and
    // the reassembler is rewound so the genuine Certificate at the same
    // message_seq is still accepted.
    assert!(pump_handshake(&mut client, &mut server));
}

/// Regression (off-path flight-eviction DoS): a spoofed plaintext
/// ClientKeyExchange that fails to decode must NOT cancel the DTLS 1.2
/// server's ServerHello..ServerHelloDone retransmit state. The flight is
/// only implicitly acknowledged (RFC 6347 §4.2.4) by a CKE that actually
/// completes the key agreement.
#[test]
fn spoofed_client_key_exchange_keeps_server_flight_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-spoof-cke", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    // CH → server flight (ServerHello..ServerHelloDone), timer armed.
    let ch = client.pop_outbound_datagrams();
    for dg in &ch {
        server.feed_datagram(dg).unwrap();
    }
    let flight = server.pop_outbound_datagrams();
    assert!(!flight.is_empty());
    assert!(server.handshake_flight_pending());

    // Spoofed CKE at the client's next message_seq (1): the ECDH point's
    // length prefix lies, so `ClientKeyExchange::decode` fails.
    let forged = dtls12_plaintext_handshake_record(16, 1, &[0x05, 0x01]);
    assert_eq!(server.feed_datagram(&forged), Ok(()));
    assert!(
        server.handshake_flight_pending(),
        "a spoofed CKE must not clear the server's stored flight"
    );

    // The genuine handshake still completes.
    for dg in &flight {
        client.feed_datagram(dg).unwrap();
    }
    assert!(pump_handshake(&mut client, &mut server));
}

/// A plaintext handshake record carrying the one byte at `offset` of a
/// message that claims to be `total_length` long.
fn dtls12_plaintext_fragment_record(message_seq: u16, total_length: u32, offset: u32) -> Vec<u8> {
    let mut rec = dtls12_plaintext_handshake_record(11, message_seq, &[0xab]);
    rec[14..17].copy_from_slice(&total_length.to_be_bytes()[1..]);
    rec[19..22].copy_from_slice(&offset.to_be_bytes()[1..]);
    rec
}

/// Fires every timer a connection arms, calling `between` after each, until
/// it arms none; returns the time of the last one. The budget of one flight
/// (1 + 2 + 4 + … s, capped at 60 s) is a little over two minutes.
fn run_timers<C>(
    conn: &mut C,
    next: impl Fn(&C) -> Option<core::time::Duration>,
    fire: impl Fn(&mut C, core::time::Duration),
    mut between: impl FnMut(&mut C),
) -> core::time::Duration {
    let mut last = core::time::Duration::ZERO;
    for _ in 0..64 {
        let Some(t) = next(conn) else {
            return last;
        };
        last = last.max(t);
        fire(conn, last);
        between(conn);
    }
    panic!("the timers never end");
}

/// Regression (handshake without a deadline): any 32 bytes are a valid
/// X25519 share, so a plaintext ClientKeyExchange is no evidence of a
/// client that means to finish — but it used to cancel the only timer the
/// half-open handshake had, leaving it (and whatever plaintext fragments
/// were sent along) in memory for good. The timer now runs on: eight claims
/// of 128 KiB are held to the flight budget, more fragments do not postpone
/// the deadline, and when it passes the connection is closed, its buffers
/// are released, and it takes no more.
#[test]
fn abandoned_handshake_expires_after_client_key_exchange_12() {
    use crate::dtls::reassembly::{DTLS12_MAX_BUFFERED, DTLS12_MAX_MESSAGE_LEN};
    use core::time::Duration;
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg
        .with_cookie_secret([0xa5; 32])
        .require_cookie_exchange(true);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-abandoned", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    for _ in 0..2 {
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        for dg in server.pop_outbound_datagrams() {
            client.feed_datagram(&dg).unwrap();
        }
    }
    assert!(server.handshake_flight_pending());

    // Cookie-bearing ClientHello at message_seq 1, so the CKE is 2.
    let mut cke = alloc::vec![32u8];
    cke.extend_from_slice(&[0x09; 32]);
    server
        .feed_datagram(&dtls12_plaintext_handshake_record(16, 2, &cke))
        .unwrap();
    assert!(!server.handshake_flight_pending(), "flight acknowledged");
    for i in 0..8 {
        let dg = dtls12_plaintext_fragment_record(3 + i, DTLS12_MAX_MESSAGE_LEN, 0);
        server.feed_datagram(&dg).unwrap();
    }
    let held = server.reassembler_buffered_bytes_for_test();
    assert!(
        (1..=DTLS12_MAX_BUFFERED).contains(&held),
        "{held} bytes held"
    );

    let mut offset = 0;
    let closed_at = run_timers(
        &mut server,
        |s| s.next_timeout(),
        |s, t| s.on_timeout(t),
        |s| {
            assert!(s.pop_outbound_datagrams().is_empty(), "nothing to resend");
            if !s.is_closed_for_test() {
                offset += 1;
                let dg = dtls12_plaintext_fragment_record(3, DTLS12_MAX_MESSAGE_LEN, offset);
                s.feed_datagram(&dg).unwrap();
                assert!(s.reassembler_buffered_bytes_for_test() > 0);
            }
        },
    );
    assert!(closed_at <= Duration::from_secs(130), "{closed_at:?}");
    assert!(server.is_closed_for_test());
    assert_eq!(server.reassembler_buffered_bytes_for_test(), 0);
    let dg = dtls12_plaintext_fragment_record(3, 1000, 0);
    assert_eq!(server.feed_datagram(&dg), Ok(()));
    assert_eq!(server.reassembler_buffered_bytes_for_test(), 0);
}

/// Regression (handshake without a deadline), the client's side: a
/// ServerHello is plaintext, so a forged one used to cancel the client's
/// retransmit timer and turn "the handshake fails after the retransmission
/// budget" into "it never ends, with no timeout armed".
#[test]
fn handshake_expires_after_a_lone_server_hello_12() {
    use core::time::Duration;
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-lone-sh", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    for dg in client.pop_outbound_datagrams() {
        server.feed_datagram(&dg).unwrap();
    }
    let flight = server.pop_outbound_datagrams();
    client.feed_datagram(&flight[0]).unwrap();
    assert!(!client.handshake_flight_pending(), "ServerHello accepted");
    // One fragment of a Certificate that never completes.
    client
        .feed_datagram(&dtls12_plaintext_fragment_record(1, 1000, 0))
        .unwrap();
    assert_eq!(client.reassembler_buffered_bytes_for_test(), 1000);
    let closed_at = run_timers(
        &mut client,
        |c| c.next_timeout(),
        |c, t| c.on_timeout(t),
        |c| assert!(c.pop_outbound_datagrams().is_empty()),
    );
    assert!(closed_at <= Duration::from_secs(130), "{closed_at:?}");
    assert!(client.is_closed_for_test());
    assert_eq!(client.reassembler_buffered_bytes_for_test(), 0);
}

/// RFC 5705 §4 — DTLS 1.2 exporter agrees on both sides for a given
/// `(label, context)`, and the no-context vs empty-context branches differ.
#[test]
fn exporter_agrees_both_sides_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-exporter", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert!(pump_handshake(&mut client, &mut server));

    let mut c_out = [0u8; 48];
    let mut s_out = [0u8; 48];
    client
        .tls_exporter(b"EXPERIMENTAL-dtls", None, &mut c_out)
        .unwrap();
    server
        .tls_exporter(b"EXPERIMENTAL-dtls", None, &mut s_out)
        .unwrap();
    assert_eq!(c_out, s_out);

    let mut c_ctx = [0u8; 48];
    let mut s_ctx = [0u8; 48];
    client
        .tls_exporter(b"EXPERIMENTAL-dtls", Some(b"binding"), &mut c_ctx)
        .unwrap();
    server
        .tls_exporter(b"EXPERIMENTAL-dtls", Some(b"binding"), &mut s_ctx)
        .unwrap();
    assert_eq!(c_ctx, s_ctx);

    // RFC 5705 §4 — `None` vs `Some(&[])` MUST differ.
    let mut c_empty = [0u8; 48];
    client
        .tls_exporter(b"EXPERIMENTAL-dtls", Some(&[]), &mut c_empty)
        .unwrap();
    assert_ne!(c_out, c_empty);
}

/// Rewrites the `session_id` of the (single, unfragmented) hello carried
/// by an epoch-0 handshake record `dgram` to `n` bytes of `0xab`, fixing
/// the handshake header's `length` / `fragment_length` and the record's
/// `length`. Layout: 13-byte record header, 12-byte handshake header, then
/// `version(2) ‖ random(32) ‖ session_id<0..2^8-1> ‖ …` for both the
/// ClientHello and the ServerHello.
fn with_session_id(dgram: &[u8], n: usize) -> Vec<u8> {
    const REC: usize = 13;
    const HS: usize = 12;
    let body = &dgram[REC + HS..];
    let old_len = body[34] as usize;
    let mut new_body = Vec::with_capacity(body.len() + n);
    new_body.extend_from_slice(&body[..34]);
    new_body.push(n as u8);
    new_body.extend(core::iter::repeat_n(0xab, n));
    new_body.extend_from_slice(&body[35 + old_len..]);
    let mut out = Vec::with_capacity(REC + HS + new_body.len());
    out.extend_from_slice(&dgram[..REC + HS]);
    out.extend_from_slice(&new_body);
    let len = new_body.len() as u32;
    // Handshake `length` (bytes 1..4) and `fragment_length` (bytes 9..12).
    for off in [REC + 1, REC + 9] {
        out[off] = (len >> 16) as u8;
        out[off + 1] = (len >> 8) as u8;
        out[off + 2] = len as u8;
    }
    let rec_len = (HS as u32 + len) as u16;
    out[11..13].copy_from_slice(&rec_len.to_be_bytes());
    out
}

/// RFC 5246 §7.4.1.2: `SessionID<0..32>`. The DTLS 1.2 server used to take
/// a `session_id` of any length its `u8` prefix allows. A 33-byte one must
/// be refused — silently, being spoofable epoch-0 input — while the
/// 32-byte maximum is still served. Mirrors the TLS 1.2 server.
#[test]
fn oversized_client_hello_session_id_is_dropped_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let ch = client.pop_outbound_datagrams().remove(0);

    let srng = HmacDrbg::<Sha256>::new(b"dtls12-sid-33", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    assert_eq!(server.feed_datagram(&with_session_id(&ch, 33)), Ok(()));
    assert!(
        server.pop_outbound_datagrams().is_empty(),
        "a 33-byte session_id must not be served"
    );
    // The maximum legal length is served with a full flight.
    assert_eq!(server.feed_datagram(&with_session_id(&ch, 32)), Ok(()));
    assert!(!server.pop_outbound_datagrams().is_empty());
}

/// RFC 5246 §7.4.1.3: the DTLS 1.2 client ignored the ServerHello's
/// `session_id` entirely. A server-assigned id of legal length is fine
/// (no resumption was offered, so nothing is compared), but an
/// oversized one is a protocol violation: dropped as spoofable epoch-0
/// input, without derailing the genuine ServerHello that follows.
#[test]
fn oversized_server_hello_session_id_is_dropped_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-sh-sid", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    for dg in client.pop_outbound_datagrams() {
        server.feed_datagram(&dg).unwrap();
    }
    let flight = server.pop_outbound_datagrams();
    // First record: the ServerHello (one fragment).
    assert_eq!(flight[0][13], crate::tls::codec::hs_type::SERVER_HELLO);
    assert_eq!(
        client.feed_datagram(&with_session_id(&flight[0], 33)),
        Ok(())
    );
    for dg in &flight[1..] {
        client.feed_datagram(dg).unwrap();
    }
    assert!(
        client.pop_outbound_datagrams().is_empty(),
        "the client must not have acted on the oversized ServerHello"
    );
    // The genuine ServerHello (as the server would retransmit it) is then
    // processed normally: the buffered rest of the flight drains and the
    // client answers with its own flight.
    client.feed_datagram(&flight[0]).unwrap();
    let client_flight = client.pop_outbound_datagrams();
    assert_eq!(client_flight.len(), 3, "CKE, CCS, Finished");
    for dg in &client_flight {
        server.feed_datagram(dg).unwrap();
    }
    assert!(server.is_handshake_complete());

    // A 32-byte server-assigned id is a legal ServerHello the client acts
    // on. (The spliced hello no longer matches the server's transcript, so
    // only the client's acceptance is checked here — on a fresh pair.)
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-sh-sid-32", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    for dg in client.pop_outbound_datagrams() {
        server.feed_datagram(&dg).unwrap();
    }
    let flight = server.pop_outbound_datagrams();
    assert_eq!(
        client.feed_datagram(&with_session_id(&flight[0], 32)),
        Ok(())
    );
    for dg in &flight[1..] {
        client.feed_datagram(dg).unwrap();
    }
    assert_eq!(
        client.pop_outbound_datagrams().len(),
        3,
        "a 32-byte session_id must be accepted"
    );
}

/// DTLS 1.3 end-to-end loopback tests.
mod dtls13 {
    use super::*;
    use crate::dtls::{
        ClientConfig13Internal as PcClientConfig13, DtlsClientConnection13, DtlsServerConnection13,
        ServerConfig13Internal as PcServerConfig13,
    };

    fn make_server13() -> (PcServerConfig13, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"dtls13-test-key", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("dtls.example");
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
            &["dtls.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (
            PcServerConfig13::with_ecdsa(alloc::vec![der.clone()], key),
            der,
        )
    }

    fn make_client13(server_cert: &[u8]) -> DtlsClientConnection13 {
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert.to_vec()).unwrap();
        let cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-client", b"nonce", &[]);
        DtlsClientConnection13::new(cfg, b"client-addr".to_vec(), &mut crng)
    }

    /// A plaintext (epoch 0) handshake record carrying one fragment with
    /// an arbitrary `total_length` claim.
    fn plaintext_fragment_record_13(
        msg_type: u8,
        message_seq: u16,
        total_length: u32,
        fragment: &[u8],
    ) -> Vec<u8> {
        let flen = fragment.len() as u32;
        let mut hs = Vec::new();
        hs.push(msg_type);
        hs.extend_from_slice(&total_length.to_be_bytes()[1..]);
        hs.extend_from_slice(&message_seq.to_be_bytes());
        hs.extend_from_slice(&[0, 0, 0]); // fragment_offset = 0
        hs.extend_from_slice(&flen.to_be_bytes()[1..]);
        hs.extend_from_slice(fragment);
        let mut rec = alloc::vec![22u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0x63];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// Regression (plaintext reassembly budget): before the ServerHello
    /// the client's reassembler sees only unauthenticated, epoch-0 input,
    /// so its caps are sized for a ServerHello / HelloRetryRequest. Eight
    /// one-byte fragments each claiming `total_length = 256 KiB` at
    /// distinct `message_seq`s used to allocate 2 MiB on the spot; now they
    /// are refused outright, in-cap claims pin at most the small budget,
    /// and the genuine handshake still completes around them.
    #[test]
    fn oversized_plaintext_claims_are_refused_before_server_hello_13() {
        use crate::dtls::reassembly::{
            DTLS13_PLAINTEXT_MAX_IN_PROGRESS, DTLS13_PLAINTEXT_MAX_MESSAGE_LEN,
        };
        let (server_cfg, cert) = make_server13();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-reasm-budget", b"nonce", &[]);
        let mut server = DtlsServerConnection13::new(
            Arc::new(server_cfg.with_no_cookie()),
            b"client-addr".to_vec(),
            srng,
        );
        let ch = client.pop_outbound_datagrams();
        for seq in 0..8u16 {
            let rec = plaintext_fragment_record_13(2, seq, 256 * 1024, &[0u8]);
            client.feed_datagram(&rec).unwrap();
        }
        assert_eq!(
            client.reassembler_buffered_bytes_for_test(),
            0,
            "a claim above the plaintext ceiling allocates nothing"
        );
        for seq in 0..8u16 {
            let rec =
                plaintext_fragment_record_13(2, seq, DTLS13_PLAINTEXT_MAX_MESSAGE_LEN, &[0u8]);
            client.feed_datagram(&rec).unwrap();
        }
        assert!(
            client.reassembler_buffered_bytes_for_test()
                <= DTLS13_PLAINTEXT_MAX_IN_PROGRESS * DTLS13_PLAINTEXT_MAX_MESSAGE_LEN as usize,
            "in-cap claims are bounded by the plaintext budget"
        );
        for dg in &ch {
            server.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
        assert_eq!(client.reassembler_buffered_bytes_for_test(), 0);
    }

    fn pump_handshake_13<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection13,
        server: &mut DtlsServerConnection13<R>,
    ) -> bool {
        for _ in 0..32 {
            let c_out = client.pop_outbound_datagrams();
            for dg in &c_out {
                server.feed_datagram(dg).unwrap();
            }
            let s_out = server.pop_outbound_datagrams();
            for dg in &s_out {
                client.feed_datagram(dg).unwrap();
            }
            if c_out.is_empty() && s_out.is_empty() {
                break;
            }
        }
        client.is_handshake_complete() && server.is_handshake_complete()
    }

    #[test]
    fn loopback_no_cookie() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
    }

    /// RFC 9147 §5: "DTLS servers MUST NOT echo the legacy_session_id value
    /// from the client". A client holding a pre-1.3 session ID sends one
    /// (§5.3); the server used to echo it, and wolfSSL's resuming client
    /// aborted with illegal_parameter (`-425`). The ServerHello must carry an
    /// empty `legacy_session_id_echo` whatever the client sent.
    #[test]
    fn server_hello_never_echoes_legacy_session_id() {
        use crate::dtls::reassembly::write_fragments;
        use crate::tls::codec::{ClientHello, ServerHello, hs_type};
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        // One share, so the ClientHello fits one record.
        client_cfg.groups = alloc::vec![crate::tls::codec::NamedGroup::X25519];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-sid-echo", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let dgs = client.pop_outbound_datagrams();
        assert_eq!(dgs.len(), 1);
        // Re-encode the genuine ClientHello with a 32-byte session ID.
        let body = &dgs[0][13 + 12..];
        let (mut ch, _) = ClientHello::decode_dtls(body).unwrap();
        ch.session_id = alloc::vec![0x5c; 32];
        let full = ch.encode_dtls(&[]);
        let mut dg = Vec::new();
        for frag in write_fragments(hs_type::CLIENT_HELLO, 0, &full[4..], 1100) {
            crate::dtls::record::write_record(
                &mut dg,
                crate::tls::ContentType::Handshake,
                crate::tls::ProtocolVersion::DTLSv1_2,
                0,
                0,
                &frag,
            )
            .unwrap();
        }
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-sid-echo-s", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        server.feed_datagram(&dg).unwrap();
        let out = server.pop_outbound_datagrams();
        // The first datagram is the plaintext ServerHello record.
        let sh_body = &out[0][13 + 12..];
        let sh = ServerHello::decode_dtls(sh_body).unwrap();
        assert!(
            sh.session_id.is_empty(),
            "RFC 9147 §5: no legacy_session_id echo"
        );
    }

    /// The cookie-bearing second ClientHello carries the `cookie` extension
    /// FIRST. A stateless server validates the cookie before it keeps any
    /// state, and one that only reassembles a fragmented CH2 once the
    /// cookie has checked out (wolfSSL) needs it in the first fragment —
    /// which a multi-KB hybrid `key_share` ahead of it would push out.
    #[test]
    fn second_client_hello_puts_the_cookie_extension_first() {
        use crate::tls::codec::{ClientHello, ExtensionType};
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-cookie-first", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        for dg in server.pop_outbound_datagrams() {
            client.feed_datagram(&dg).unwrap();
        }
        // CH2, reassembled from its fragments (13-byte record header, then
        // a 12-byte handshake header per fragment).
        let mut body = Vec::new();
        for dg in client.pop_outbound_datagrams() {
            let rec = &dg[13..];
            assert_eq!(rec[0], 1, "ClientHello");
            body.extend_from_slice(&rec[12..]);
        }
        let (ch, legacy_cookie) = ClientHello::decode_dtls(&body).unwrap();
        assert!(
            legacy_cookie.is_empty(),
            "RFC 9147 §5.3: the legacy field stays empty"
        );
        assert_eq!(
            ch.extensions.first().map(|e| e.0),
            Some(ExtensionType(0x002C))
        );
    }

    #[test]
    fn loopback_with_cookie() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-cookie", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
    }

    /// Regression (D1, RFC 9147 §4.5.2): well-framed plaintext ClientHellos
    /// that fail handshake-layer validation — (a) a forged cookie (here: a
    /// corrupted client random, which breaks the cookie's HMAC binding),
    /// (b) an oversized `message_seq` — are exactly as spoofable as
    /// record-layer garbage. Injected mid-handshake they must be SILENTLY
    /// dropped (`feed_datagram` returns `Ok`), emit no server flight, and
    /// the genuine handshake must still complete.
    #[test]
    fn spoofed_client_hellos_mid_handshake_are_ignored_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-spoof-ch", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        // CH1 (possibly fragmented across datagrams) → server → HRR(cookie).
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        let hrr = server.pop_outbound_datagrams();
        assert!(!hrr.is_empty(), "server should emit cookie HRR");
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        // The genuine cookie-bearing CH2 — hold it back while we spoof.
        let ch2 = client.pop_outbound_datagrams();
        assert!(!ch2.is_empty(), "client should emit CH2");

        // (a) Full CH2 with a corrupted client random: the cookie (which
        // binds the random) no longer validates — equivalent to a forged
        // cookie. Corrupt the first fragment (fragment_offset 0 carries the
        // random at offset 27 = record header (13) + handshake header (12)
        // + legacy_version (2)) and deliver every fragment so the
        // reassembled CH reaches cookie validation.
        let mut tampered = ch2.clone();
        tampered[0][27] ^= 0x5a;
        for dg in &tampered {
            assert_eq!(server.feed_datagram(dg), Ok(()));
        }
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "no flight may be emitted for a forged-cookie CH"
        );

        // (b) A CH fragment with an implausibly large `message_seq`
        // (offset 17 = record header (13) + msg_type (1) + length (3)).
        let mut big_seq = ch2[0].clone();
        big_seq[17] = 0xff;
        big_seq[18] = 0xff;
        assert_eq!(server.feed_datagram(&big_seq), Ok(()));
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "no flight may be emitted for an oversized-message_seq CH"
        );

        // The genuine CH2 still drives the handshake to completion.
        for dg in &ch2 {
            server.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
    }

    /// Regression (D2): a pre-cookie ClientHello fragment claiming an
    /// enormous `total_length` must be dropped without seeding a large
    /// reassembly buffer — the pre-state reassembler runs BEFORE any
    /// address validation, so the default 256 KiB × 8-message budget would
    /// let ~2 MiB be pinned by a few spoofed one-byte fragments. The drop
    /// is silent, and a genuine handshake on the same connection still
    /// completes afterwards. (The legitimate fragmented-CH path — e.g. a
    /// multi-share ML-KEM offer — is covered by the default-group loopback
    /// tests above.)
    #[test]
    fn oversized_pre_cookie_ch_claim_is_dropped_13() {
        // A plaintext epoch-0 handshake record carrying one CH fragment
        // that claims total_length = 64 KiB with a 16-byte body.
        let mut frag = alloc::vec![
            0x01, // client_hello
            0x01, 0x00, 0x00, // total_length = 0x010000 (64 KiB)
            0x00, 0x00, // message_seq = 0
            0x00, 0x00, 0x00, // fragment_offset = 0
            0x00, 0x00, 0x10, // fragment_length = 16
        ];
        frag.extend_from_slice(&[0xab; 16]);
        let mut spoof = alloc::vec![
            22u8, // handshake
            0xfe,
            0xfd, // DTLS 1.2 wire version
            0x00,
            0x00, // epoch 0
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x07, // seq
            0x00,
            frag.len() as u8, // length
        ];
        spoof.extend_from_slice(&frag);

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-bigclaim", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        // The oversized claim is silently dropped — no flight, no error.
        assert_eq!(server.feed_datagram(&spoof), Ok(()));
        assert!(server.pop_outbound_datagrams().is_empty());

        // The genuine handshake (cookie roundtrip included) still works.
        assert!(pump_handshake_13(&mut client, &mut server));
    }

    /// Regression (DTLS-cookie fail-closed): DTLS 1.3 server with the cookie
    /// exchange required but no `cookie_secret` must reject the first
    /// ClientHello and emit no HRR / server flight to a spoofable source.
    #[test]
    fn require_cookie_without_secret_fails_closed_13() {
        let (server_cfg, cert) = make_server13();
        // require_cookie defaults to true; do NOT set a cookie_secret.
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-failclosed", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        let c1 = client.pop_outbound_datagrams();
        assert!(!c1.is_empty(), "client should emit CH1");
        let mut saw_err = false;
        for dg in &c1 {
            if server.feed_datagram(dg).is_err() {
                saw_err = true;
            }
        }
        assert!(
            saw_err,
            "cookie-required server with no secret must error on CH1"
        );
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "no server flight may be emitted to an unverified source"
        );
    }

    /// RFC 8446 §7.5 / RFC 5705 — DTLS 1.3 exporter agrees on both sides
    /// for a given `(label, context)`, and distinct contexts diverge.
    #[test]
    fn exporter_agrees_both_sides_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-exporter", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        let mut c_out = [0u8; 64];
        let mut s_out = [0u8; 64];
        client
            .tls_exporter(b"EXPORTER-dtls-test", b"some context", &mut c_out)
            .unwrap();
        server
            .tls_exporter(b"EXPORTER-dtls-test", b"some context", &mut s_out)
            .unwrap();
        assert_eq!(c_out, s_out);

        // Distinct contexts must yield distinct streams.
        let mut c_other = [0u8; 64];
        client
            .tls_exporter(b"EXPORTER-dtls-test", b"other context", &mut c_other)
            .unwrap();
        assert_ne!(c_out, c_other);
    }

    /// Regression (audit 2026-10-31): the DTLS 1.3 server derives its
    /// exporter secret when it sends its flight, before the client's
    /// Finished is verified. The exporter must refuse until the handshake
    /// is complete.
    #[test]
    fn exporter_refused_before_handshake_complete_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-exp-early", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        let mut out = [0u8; 32];
        assert_eq!(
            client.tls_exporter(b"EXPORTER-x", b"", &mut out),
            Err(crate::tls::Error::InappropriateState)
        );
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        // The server flight is out: its exporter secret exists, but the
        // client's Finished has not been seen.
        assert!(!server.pop_outbound_datagrams().is_empty());
        assert!(!server.is_handshake_complete());
        assert_eq!(
            server.tls_exporter(b"EXPORTER-x", b"", &mut out),
            Err(crate::tls::Error::InappropriateState)
        );
    }

    /// DTLS 1.3 + Ed25519 server certificate: proves the generalised
    /// signing path (RFC 8446 §4.4.3 `CertificateVerify` dispatch) works
    /// for non-ECDSA key types in the DTLS server. Before the
    /// `unified-tls-config.md` refactor, the DTLS 1.3 server's signing
    /// site was hard-coded to ECDSA only.
    #[test]
    fn loopback_ed25519() {
        use crate::ec::Ed25519PrivateKey;
        use crate::tls::conn::ServerKey;

        // Build an Ed25519 self-signed server cert.
        let mut rng = HmacDrbg::<Sha256>::new(b"dtls13-ed25519-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("dtls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &name,
            &validity,
            1,
            false,
            &["dtls.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();

        let server_cfg =
            PcServerConfig13::with_signing_key(alloc::vec![der.clone()], ServerKey::Ed25519(key))
                .with_no_cookie();

        let mut client = make_client13(&der);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-ed25519", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // App-data round-trip under Ed25519-signed CertificateVerify.
        client.send(b"ping-ed25519").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-ed25519");

        server.send(b"pong-ed25519").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-ed25519");
    }

    /// DTLS 1.3 + RSA-2048 server certificate: the server signs its
    /// `CertificateVerify` with RSA-PSS-RSAE-SHA256 (RFC 8446 §4.2.3).
    /// Confirms the generalised signing dispatch handles the RSA path
    /// end-to-end, including chain validation under
    /// [`SignaturePolicy::modern`] (which permits RSA-PSS).
    #[test]
    fn loopback_rsa_cert() {
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::test_util::rsa_test_key_a;
        use crate::tls::conn::ServerKey;
        use crate::x509::CertSigner;

        let rsa_key = rsa_test_key_a();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("dtls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Rsa(&boxed),
            &name,
            &validity,
            1,
            false,
            &["dtls.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();

        let server_cfg =
            PcServerConfig13::with_signing_key(alloc::vec![der.clone()], ServerKey::Rsa(boxed))
                .with_no_cookie();

        let mut client = make_client13(&der);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-rsa", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // App-data round-trip under RSA-PSS-signed CertificateVerify.
        client.send(b"ping-rsa").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-rsa");
    }

    /// DTLS 1.3 + ML-DSA-65 server certificate (draft-ietf-tls-mldsa):
    /// covers the post-quantum signing path in DTLS, mirroring the TLS
    /// `tls_mldsa_server_cert` test.
    #[cfg(feature = "mldsa")]
    #[test]
    fn loopback_mldsa65_cert() {
        use crate::tls::conn::ServerKey;

        let mut rng = HmacDrbg::<Sha256>::new(b"dtls13-mldsa-key", b"nonce", &[]);
        let (sk, _pk) = crate::mldsa::MlDsa65PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("dtls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::MlDsa65(&sk),
            &name,
            &validity,
            1,
            false,
            &["dtls.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();

        let server_cfg =
            PcServerConfig13::with_signing_key(alloc::vec![der.clone()], ServerKey::MlDsa65(sk))
                .with_no_cookie();

        let mut client = make_client13(&der);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-mldsa", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // App-data round-trip under ML-DSA-signed CertificateVerify.
        client.send(b"ping-mldsa").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-mldsa");
    }

    /// SSLKEYLOGFILE plumbing for DTLS 1.3: client + server share a
    /// `WriterKeyLog<Vec<u8>>` sink; the captured log contains every
    /// TLS 1.3 label twice (once per peer) with matching secret bytes.
    /// Confirms DTLS picks up the keylog wiring through the shared
    /// `tls::Config` plumbing without a separate code path.
    // `WriterKeyLog` writes through `std::io::Write`.
    #[cfg(feature = "std")]
    #[test]
    fn keylog_loopback_agrees() {
        use crate::tls::WriterKeyLog;
        use alloc::collections::BTreeMap;
        use alloc::string::ToString;

        let buf: Vec<u8> = Vec::new();
        let sink = Arc::new(WriterKeyLog::new(buf));

        let (mut server_cfg, cert) = make_server13();
        server_cfg.key_log = Some(sink.clone());
        let server_cfg = server_cfg.with_no_cookie();

        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.key_log = Some(sink.clone());

        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-kl-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-kl-server", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        drop(client);
        drop(server);

        let log_text: alloc::string::String = {
            let buf = sink.writer_lock_for_test();
            core::str::from_utf8(&buf).unwrap().to_string()
        };
        let want_labels = [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0",
            "SERVER_TRAFFIC_SECRET_0",
            "EXPORTER_SECRET",
        ];
        let mut per_label: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for line in log_text.lines() {
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            assert_eq!(parts.len(), 3, "malformed keylog line: {line}");
            assert_eq!(parts[1].len(), 64);
            per_label.entry(parts[0]).or_default().push(parts[2]);
        }
        for label in want_labels {
            let entries = per_label
                .get(label)
                .unwrap_or_else(|| panic!("missing label {label} in keylog:\n{log_text}"));
            assert_eq!(
                entries.len(),
                2,
                "expected {label} twice, got {}",
                entries.len()
            );
            assert_eq!(entries[0], entries[1], "client/server disagree on {label}");
        }
    }

    #[test]
    fn application_data_both_ways() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-app", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        client.send(b"hello world").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"hello world");

        server.send(b"pong from server").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong from server");
    }

    /// Verify that the on-wire sequence-number bytes differ from the
    /// plaintext seq: i.e. RFC 9147 §4.2.3 sequence-number obfuscation is
    /// actually applied (and the mask isn't all-zeros by coincidence).
    #[test]
    fn encrypted_seq_is_masked() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-mask", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // Drive a few app-data records so we have multiple wire seq values
        // to inspect.
        for i in 0..4u8 {
            client.send(&[i; 8]).unwrap();
        }
        let datagrams = client.pop_outbound_datagrams();
        assert!(datagrams.len() >= 4);

        // First app-data record is at epoch 3, seq 0. The on-wire seq
        // bytes should be the seq XOR'd with the sn_mask. seq=0 means the
        // mask shows directly; if the mask is all-zero, on-wire would be
        // 0x00 0x00 — but with a real sn_key the mask is essentially random,
        // so at least one of the first records' wire seq bytes will be
        // non-zero.
        let mut any_nonzero_seq_byte = false;
        for dg in &datagrams {
            // Unified header: first byte's prefix bits must be 001.
            assert_eq!(dg[0] & 0b1110_0000, 0b0010_0000);
            // S bit set → 2-byte seq follows the first byte.
            if (dg[0] & 0b0000_1000) != 0 && (dg[1] != 0 || dg[2] != 0) {
                any_nonzero_seq_byte = true;
            }
        }
        assert!(
            any_nonzero_seq_byte,
            "expected at least one record to have a non-zero masked seq byte",
        );
    }

    /// ACK-driven retransmit: drop the server's final encrypted record
    /// (Finished), drive the client through the remaining records, let the
    /// client's ACK timer acknowledge what it has (RFC 9147 §7.1), then
    /// fire a timer on the server — it should retransmit only the missing
    /// records (everything still in its in-flight set).
    #[test]
    fn ack_driven_retransmit() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-ack-rt", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        // Round 1: CH → server.
        let c1 = client.pop_outbound_datagrams();
        for dg in &c1 {
            server.feed_datagram(dg).unwrap();
        }
        // Server emits its full encrypted flight (SH plaintext + EE/Cert/
        // CV/Fin protected), coalesced into as few datagrams as fit: taken
        // apart here, since the loss below is of one record.
        let s1: Vec<Vec<u8>> = server
            .pop_outbound_datagrams()
            .iter()
            .flat_map(|dg| crate::dtls::record13::split_records(dg, 0))
            .collect();
        assert!(
            s1.len() >= 4,
            "server should have emitted multi-record flight"
        );
        // Drop the last record (server Finished). Deliver everything else.
        let dropped = s1.last().cloned().unwrap();
        for dg in &s1[..s1.len() - 1] {
            client.feed_datagram(dg).unwrap();
        }
        // Client should NOT yet be complete (didn't see Finished).
        assert!(!client.is_handshake_complete());
        // A flight that is still arriving is not acknowledged at once: the
        // rest never comes, so the ACK timer fires and the client ACKs the
        // records it did receive (RFC 9147 §7.1).
        assert!(client.pop_outbound_datagrams().is_empty());
        let ack_timer = client.next_timeout().expect("ACK timer armed");
        client.on_timeout(ack_timer);
        let c_ack = client.pop_outbound_datagrams();
        assert_eq!(c_ack.len(), 1, "one ACK record");
        // Feed those ACKs to the server.
        for dg in &c_ack {
            server.feed_datagram(dg).unwrap();
        }
        // Server's in-flight set should now contain only the un-ACKed
        // Finished. Fire the retransmit timer.
        let deadline = server.next_timeout().expect("server timer armed");
        server.on_timeout(deadline);
        let retransmitted = server.pop_outbound_datagrams();
        assert!(!retransmitted.is_empty(), "server should retransmit");
        // The retransmitted set must contain the (dropped) Finished and
        // *only* records that haven't been ACKed yet — fewer than the
        // original flight.
        assert!(
            retransmitted.len() < s1.len(),
            "retransmit should drop ACKed records ({} < {})",
            retransmitted.len(),
            s1.len()
        );
        // Exactly the dropped server Finished is re-sent — re-encrypted
        // under a FRESH record number (RFC 9147 §4.5.3), so it is the same
        // size as the original but never a byte-for-byte copy (which the
        // client's replay window would have discarded — DTLS-L3).
        assert_eq!(retransmitted.len(), 1);
        assert_eq!(retransmitted[0].len(), dropped.len());
        assert_ne!(
            retransmitted[0], dropped,
            "retransmit reused the record number"
        );
        // Deliver the retransmit and finish the handshake.
        for dg in &retransmitted {
            client.feed_datagram(dg).unwrap();
        }
        // Drain whatever the client emits in response and finish.
        for _ in 0..16 {
            let c = client.pop_outbound_datagrams();
            for dg in &c {
                server.feed_datagram(dg).unwrap();
            }
            let s = server.pop_outbound_datagrams();
            for dg in &s {
                client.feed_datagram(dg).unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(client.is_handshake_complete());
        assert!(server.is_handshake_complete());
    }

    /// Regression (RFC 9147 §7): received ACK records must NOT themselves
    /// be acknowledged. Two of these endpoints previously locked into a
    /// perpetual encrypted ACK ping-pong — every ACK provoked an ACK in
    /// return. After the handshake completes, the exchange must quiesce.
    #[test]
    fn no_ack_of_ack_ping_pong_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-ackack", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // Keep exchanging whatever is queued: the flow must die out within
        // a couple of rounds instead of ping-ponging ACK-of-ACKs forever.
        let mut quiesced = false;
        for _ in 0..4 {
            let c = client.pop_outbound_datagrams();
            for dg in &c {
                server.feed_datagram(dg).unwrap();
            }
            let s = server.pop_outbound_datagrams();
            for dg in &s {
                client.feed_datagram(dg).unwrap();
            }
            if c.is_empty() && s.is_empty() {
                quiesced = true;
                break;
            }
        }
        assert!(
            quiesced,
            "post-handshake ACK exchange must quiesce: an ACK is never ACKed"
        );
    }

    /// RFC 9147 / RFC 8446 §6.1: an authenticated close_notify from the
    /// peer is a clean shutdown — the connection leaves the Connected
    /// state and refuses further sends, with no error surfaced.
    #[test]
    fn close_notify_closes_connection_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-closenotify", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // Server → client: warning-level close_notify (level 1, desc 0).
        server.send_alert_record_for_test(1, 0);
        for dg in server.pop_outbound_datagrams() {
            // Clean shutdown: no error surfaced.
            client.feed_datagram(&dg).unwrap();
        }
        assert!(
            !client.is_handshake_complete(),
            "close_notify must leave the Connected state"
        );
        assert!(
            client.send(b"after close").is_err(),
            "sends after close_notify must be refused"
        );

        // And the mirror direction: client → server.
        let (server_cfg2, cert2) = make_server13();
        let server_cfg2 = server_cfg2.with_no_cookie();
        let mut client2 = make_client13(&cert2);
        let srng2 = HmacDrbg::<Sha256>::new(b"dtls13-server-closenotify2", b"nonce", &[]);
        let mut server2 =
            DtlsServerConnection13::new(Arc::new(server_cfg2), b"client-addr".to_vec(), srng2);
        assert!(pump_handshake_13(&mut client2, &mut server2));
        client2.send_alert_record_for_test(1, 0);
        for dg in client2.pop_outbound_datagrams() {
            server2.feed_datagram(&dg).unwrap();
        }
        assert!(!server2.is_handshake_complete());
        assert!(server2.send(b"after close").is_err());
    }

    /// RFC 8446 §6: every alert other than close_notify is fatal in (D)TLS
    /// 1.3 — the receiver must surface `Error::AlertReceived` and close.
    /// Previously authenticated alerts were decrypted and silently
    /// discarded.
    #[test]
    fn fatal_alert_surfaces_error_13() {
        use crate::tls::{AlertDescription, Error};
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-fatalalert", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // Client → server: fatal handshake_failure (level 2, desc 40).
        client.send_alert_record_for_test(2, 40);
        let mut got = None;
        for dg in client.pop_outbound_datagrams() {
            if let Err(e) = server.feed_datagram(&dg) {
                got = Some(e);
            }
        }
        assert_eq!(
            got,
            Some(Error::AlertReceived(AlertDescription::HandshakeFailure))
        );
        assert!(!server.is_handshake_complete());
        assert!(server.send(b"after fatal alert").is_err());
    }

    /// Regression (cookie max-age vs the caller's clock): with the sans-I/O
    /// clock never driven, or driven from zero, cookies used to be issued
    /// AND validated at `TS = 0`, which disabled the 10-minute max-age
    /// replay bound entirely. Under `std` the server uses wall time either
    /// way, so a cookie stamped `TS = 0` is rejected as expired (silent
    /// drop — the epoch-0 path is spoofable), while a server whose cookie
    /// clock is pinned at 0 still accepts it.
    #[cfg(feature = "std")]
    #[test]
    fn stale_ts_zero_cookie_rejected_13() {
        use core::time::Duration;
        let secret = [0x42u8; 32];

        // Server B: cookie clock pinned at 0 → issues TS=0 cookies.
        let (cfg_b, cert) = make_server13();
        let cfg_b = cfg_b.with_cookie_secret(secret);
        let mut client = make_client13(&cert);
        let rng_b = HmacDrbg::<Sha256>::new(b"dtls13-cookie-clk-b", b"nonce", &[]);
        let mut server_b =
            DtlsServerConnection13::new(Arc::new(cfg_b), b"client-addr".to_vec(), rng_b);
        server_b.set_cookie_minutes_for_test(0);

        // CH1 → B → HRR(TS=0 cookie) → client → CH2 echoing the cookie.
        for dg in client.pop_outbound_datagrams() {
            server_b.feed_datagram(&dg).unwrap();
        }
        let hrr = server_b.pop_outbound_datagrams();
        assert!(!hrr.is_empty());
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        let ch2 = client.pop_outbound_datagrams();
        assert!(!ch2.is_empty());

        // Server A: same cookie secret + peer address, wall-clock cookies —
        // whether or not its own clock is driven. The TS=0 cookie is
        // decades past the 10-minute window: it must be rejected (no server
        // flight, no error).
        for driven in [false, true] {
            let (cfg_a, _) = make_server13();
            let cfg_a = cfg_a.with_cookie_secret(secret);
            let rng_a = HmacDrbg::<Sha256>::new(b"dtls13-cookie-clk-a", b"nonce", &[]);
            let mut server_a =
                DtlsServerConnection13::new(Arc::new(cfg_a), b"client-addr".to_vec(), rng_a);
            if driven {
                server_a.set_now(Duration::ZERO);
            }
            for dg in &ch2 {
                assert_eq!(server_a.feed_datagram(dg), Ok(()));
            }
            assert!(
                server_a.pop_outbound_datagrams().is_empty(),
                "expired TS=0 cookie must be silently rejected (clock driven: {driven})"
            );
        }

        // Control: the TS=0-clock server still accepts its own cookie.
        for dg in &ch2 {
            server_b.feed_datagram(dg).unwrap();
        }
        assert!(
            !server_b.pop_outbound_datagrams().is_empty(),
            "control: TS=0 cookie validates on the server whose cookie clock is 0"
        );
    }

    /// Regression (retransmit GiveUp must not kill established connections):
    /// after a completed DTLS 1.3 handshake, neither side may have a
    /// handshake retransmit armed (the client's epoch-0 ClientHello is
    /// implicitly acknowledged by the ServerHello, the server's epoch-0
    /// ServerHello by the client's first authenticated record, and the
    /// whole server flight by the client Finished — RFC 9147 §7.1).
    /// Previously the epoch-0 records were never released, the timer kept
    /// firing after establishment, and both roles GiveUp-closed every
    /// connection ~2 minutes in.
    #[test]
    fn connection_survives_retransmit_backoff_after_handshake_13() {
        use core::time::Duration;
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-backoff", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // Once established (and the final ACK delivered), no handshake
        // retransmit may be armed on either side.
        assert_eq!(client.next_timeout(), None, "client timer must be disarmed");
        assert_eq!(server.next_timeout(), None, "server timer must be disarmed");

        // Walk the clock far past every backoff step (1+2+4+8+16+32+60s).
        for i in 1..=8u64 {
            let t = Duration::from_secs(i * 120);
            client.on_timeout(t);
            server.on_timeout(t);
            assert!(
                client.pop_outbound_datagrams().is_empty(),
                "client must not retransmit after establishment"
            );
            assert!(
                server.pop_outbound_datagrams().is_empty(),
                "server must not retransmit after establishment"
            );
        }
        assert!(client.is_handshake_complete(), "client must stay Connected");
        assert!(server.is_handshake_complete(), "server must stay Connected");

        // The connection still carries application data both ways.
        client.send(b"still alive").unwrap();
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        assert_eq!(server.take_received(), b"still alive");
        server.send(b"ack").unwrap();
        for dg in server.pop_outbound_datagrams() {
            client.feed_datagram(&dg).unwrap();
        }
        assert_eq!(client.take_received(), b"ack");
    }

    /// The DTLS 1.3 twin of `handshake_expires_after_a_lone_server_hello_12`:
    /// the deadline armed by the ClientHello outlives the (unauthenticated)
    /// ServerHello.
    #[test]
    fn handshake_expires_after_a_lone_server_hello_13() {
        use core::time::Duration;
        let (server_cfg, cert) = make_server13();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-lone-sh", b"nonce", &[]);
        let mut server = DtlsServerConnection13::new(
            Arc::new(server_cfg.with_no_cookie()),
            b"client-addr".to_vec(),
            srng,
        );
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        // The plaintext (epoch 0) part of the flight: the ServerHello.
        for dg in server.pop_outbound_datagrams() {
            if dg[0] == 22 {
                client.feed_datagram(&dg).unwrap();
            }
        }
        assert!(!client.handshake_flight_pending(), "ServerHello accepted");
        let closed_at = super::run_timers(
            &mut client,
            |c| c.next_timeout(),
            |c, t| c.on_timeout(t),
            |c| assert!(c.pop_outbound_datagrams().is_empty()),
        );
        assert!(closed_at <= Duration::from_secs(130), "{closed_at:?}");
        assert!(client.is_closed_for_test());
    }

    /// Regression (GiveUp guard): when the server's final ACK (covering the
    /// client Finished) is lost, the client legitimately keeps Finished in
    /// flight and retransmits it through the full backoff schedule — but
    /// exhausting the retransmit cap must NOT close the established
    /// connection.
    #[test]
    fn lost_final_ack_does_not_close_established_client_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-lostack", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        // CH → server; full server flight → client; client Finished (+ACKs)
        // → server. Then DROP the server's final output (its ACK of the
        // client Finished).
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        for dg in server.pop_outbound_datagrams() {
            client.feed_datagram(&dg).unwrap();
        }
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        let dropped = server.pop_outbound_datagrams();
        assert!(!dropped.is_empty(), "server should have queued the ACK");
        assert!(client.is_handshake_complete());
        assert!(server.is_handshake_complete());

        // The unACKed Finished keeps the client's timer armed; drive it
        // through every retransmit and the final GiveUp.
        let mut fired = 0;
        while let Some(t) = client.next_timeout() {
            client.on_timeout(t);
            let _ = client.pop_outbound_datagrams();
            fired += 1;
            assert!(fired <= 16, "retransmit schedule must terminate");
        }
        assert!(
            client.is_handshake_complete(),
            "GiveUp must not close an established connection"
        );
        assert_eq!(client.next_timeout(), None);

        // And the connection still works.
        client.send(b"ping").unwrap();
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping");
    }

    /// Multi-suite negotiation (RFC 8446 §4.1.1 / RFC 9147 §5): when the
    /// client advertises only `TLS_CHACHA20_POLY1305_SHA256`, the server
    /// must pick that suite. Confirms the sequence-number obfuscation
    /// (RFC 9147 §4.2.3) and record protection both work under ChaCha20.
    #[test]
    fn loopback_negotiates_chacha20() {
        use crate::tls::codec::CipherSuite;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.cipher_suites = alloc::vec![CipherSuite::CHACHA20_POLY1305_SHA256];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-chacha", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-chacha", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        assert_eq!(client.negotiated_cipher_suite(), Some(0x1303));

        // App-data round-trip under ChaCha20-Poly1305 record protection.
        client.send(b"ping-chacha").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-chacha");

        server.send(b"pong-chacha").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-chacha");
    }

    /// Multi-suite negotiation: when the client advertises only
    /// `TLS_AES_256_GCM_SHA384`, the server must pick that suite, and
    /// the handshake transcript switches to SHA-384.
    #[test]
    fn loopback_negotiates_aes256_gcm() {
        use crate::tls::codec::CipherSuite;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.cipher_suites = alloc::vec![CipherSuite::AES_256_GCM_SHA384];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-aes256", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-aes256", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        assert_eq!(client.negotiated_cipher_suite(), Some(0x1302));

        // App-data round-trip under AES-256-GCM record protection.
        client.send(b"ping-aes256").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-aes256");

        server.send(b"pong-aes256").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-aes256");
    }

    /// Server preference order: when the client offers all three suites
    /// (the default), the server picks `TLS_AES_128_GCM_SHA256` — the
    /// first entry in the server's `SUPPORTED` table.
    #[test]
    fn loopback_prefers_aes128_when_offered() {
        use crate::tls::codec::CipherSuite;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        // Explicit default order: all three, AES-128 first.
        client_cfg.cipher_suites = alloc::vec![
            CipherSuite::AES_128_GCM_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
            CipherSuite::CHACHA20_POLY1305_SHA256,
        ];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-all", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-all", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        assert_eq!(client.negotiated_cipher_suite(), Some(0x1301));
    }

    /// Multi-group negotiation (RFC 8446 §4.2.7-8): when the client offers
    /// only P-256, the server must derive the ECDHE shared secret over
    /// P-256 and the handshake must complete with an app-data round trip.
    #[test]
    fn negotiates_p256() {
        use crate::tls::codec::NamedGroup;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.groups = alloc::vec![NamedGroup::SECP256R1];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-p256", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-p256", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        client.send(b"ping-p256").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-p256");
    }

    /// Multi-group negotiation: the client offers only SECP384R1, so
    /// both sides resolve to the P-384 ECDHE arm in DTLS 1.3.
    #[test]
    fn negotiates_p384() {
        use crate::tls::codec::NamedGroup;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.groups = alloc::vec![NamedGroup::SECP384R1];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-p384", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-p384", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        client.send(b"ping-p384").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-p384");
    }

    /// Multi-group negotiation: the X25519+ML-KEM-768 hybrid
    /// (draft-ietf-tls-ecdhe-mlkem). Client offers only the hybrid; the
    /// server encapsulates against the client's ML-KEM key and the
    /// handshake completes with an app-data round trip.
    #[test]
    fn negotiates_mlkem768() {
        use crate::tls::codec::NamedGroup;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.groups = alloc::vec![NamedGroup::X25519MLKEM768];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-mlkem", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-mlkem", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        client.send(b"ping-mlkem").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-mlkem");

        server.send(b"pong-mlkem").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-mlkem");
    }

    /// A server configured with a ticket key, its clock pinned so tickets
    /// can be issued and expired.
    fn make_ticket_server13(cookie: bool, max_early: u32) -> (PcServerConfig13, Vec<u8>) {
        let (mut cfg, cert) = make_server13();
        cfg = cfg
            .with_ticket_key([0x5a; 32])
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        cfg = if cookie {
            cfg.with_cookie_secret([0xa5; 32])
        } else {
            cfg.with_no_cookie()
        };
        if max_early > 0 {
            cfg = cfg.with_max_early_data(max_early);
        }
        (cfg, cert)
    }

    /// [`make_ticket_server13`] on the system clock. 0-RTT needs it: the
    /// RFC 8446 §8.2 ticket-age check bounds replay only against a clock
    /// that advances, so a pinned verification time never accepts early
    /// data.
    #[cfg(feature = "std")]
    fn make_live_ticket_server13(cookie: bool, max_early: u32) -> (PcServerConfig13, Vec<u8>) {
        let (mut cfg, cert) = make_ticket_server13(cookie, max_early);
        cfg.verification_time = None;
        (cfg, cert)
    }

    /// A first DTLS 1.3 handshake, driven to completion and one extra round
    /// so the server's NewSessionTicket (a post-handshake flight) reaches
    /// the client; returns the stored session.
    fn first_handshake_for_session(
        server_cfg: PcServerConfig13,
        cert: &[u8],
        client_seed: &[u8],
    ) -> crate::tls::conn::StoredSession {
        let mut roots = RootCertStore::new();
        roots.add_der(cert.to_vec()).unwrap();
        let client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        first_handshake_for_session_with(server_cfg, client_cfg, client_seed)
    }

    /// [`first_handshake_for_session`] with the client configuration given.
    fn first_handshake_for_session_with(
        server_cfg: PcServerConfig13,
        client_cfg: PcClientConfig13,
        client_seed: &[u8],
    ) -> crate::tls::conn::StoredSession {
        let mut crng = HmacDrbg::<Sha256>::new(client_seed, b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-ticket-srv", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        // One more round after completion: the client's Finished / ACK
        // reaches the server, which then emits its NewSessionTicket, and
        // the client's ACK for that goes back.
        let mut session = client.take_session();
        for _ in 0..4 {
            if session.is_some() {
                break;
            }
            let c_out = client.pop_outbound_datagrams();
            for dg in &c_out {
                server.feed_datagram(dg).unwrap();
            }
            let s_out = server.pop_outbound_datagrams();
            for dg in &s_out {
                client.feed_datagram(dg).unwrap();
            }
            session = client.take_session();
            if c_out.is_empty() && s_out.is_empty() {
                break;
            }
        }
        session.expect("a NewSessionTicket must arrive")
    }

    /// RFC 8446 §2.2 PSK resumption over DTLS 1.3 (with the cookie
    /// exchange): a first handshake yields a ticket; a second offers it and
    /// the server takes the PSK, skipping Certificate / CertificateVerify.
    #[test]
    fn resumption_round_trip() {
        let (server_cfg, cert) = make_ticket_server13(true, 0);
        let session = first_handshake_for_session(server_cfg, &cert, b"dtls13-resume-c1");

        let (server_cfg, _) = make_ticket_server13(true, 0);
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-resume-c2", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-resume-s2", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        assert!(client.psk_accepted(), "client resumed by PSK");
        assert!(server.psk_used(), "server took the PSK");
        // A resumed handshake sends no server certificate.
        assert!(client.peer_certificates().is_empty());
    }

    /// A session offered to a server whose ticket key differs (a rotated or
    /// foreign key) falls back to a full handshake: the ticket does not open.
    #[test]
    fn resumption_falls_back_on_unknown_ticket_key() {
        let (server_cfg, cert) = make_ticket_server13(false, 0);
        let session = first_handshake_for_session(server_cfg, &cert, b"dtls13-fb-c1");

        let (mut server_cfg, _) = make_server13();
        server_cfg = server_cfg
            .with_no_cookie()
            .with_ticket_key([0x11; 32]) // different key
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-fb-c2", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-fb-s2", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        assert!(!client.psk_accepted());
        assert!(!server.psk_used());
        assert!(!client.peer_certificates().is_empty(), "full handshake");
    }

    /// A resuming ClientHello whose ticket was issued under
    /// `TLS_AES_256_GCM_SHA384` (a 48-byte PSK, SHA-384 binder) but which
    /// also offers `TLS_AES_128_GCM_SHA256`. This crate's client narrows a
    /// resuming offer to the suites of the session's hash, so the hello is
    /// its own, re-encoded with the extra suite and the binder recomputed
    /// over the new bytes — what another stack (or an attacker holding the
    /// session) puts on the wire. Returned as one datagram.
    fn sha384_ticket_hello_offering_sha256_too(cert: &[u8]) -> Vec<u8> {
        use crate::dtls::reassembly::write_fragments;
        use crate::tls::codec::{CipherSuite, ClientHello, NamedGroup, hs_type};
        use crate::tls::crypto::{HashAlg, LabelPrefix, psk_binder_with};

        let client_cfg = || {
            let mut roots = RootCertStore::new();
            roots.add_der(cert.to_vec()).unwrap();
            let mut cfg = PcClientConfig13::new(roots, "dtls.example")
                .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
            cfg.cipher_suites = alloc::vec![CipherSuite::AES_256_GCM_SHA384];
            // One share, so the ClientHello fits one record.
            cfg.groups = alloc::vec![NamedGroup::X25519];
            cfg
        };
        let (issuer, _) = make_ticket_server13(false, 0);
        let session = first_handshake_for_session_with(issuer, client_cfg(), b"dtls13-pskhash-c1");
        assert_eq!(session.cipher_suite_hash, HashAlg::Sha384);
        assert_eq!(session.psk.len(), 48);
        let psk = session.psk.to_vec();

        let mut cfg = client_cfg();
        cfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-pskhash-c2", b"nonce", &[]);
        let mut client = DtlsClientConnection13::new(cfg, b"client-addr".to_vec(), &mut crng);
        let dgs = client.pop_outbound_datagrams();
        assert_eq!(dgs.len(), 1);
        let (mut ch, _) = ClientHello::decode_dtls(&dgs[0][13 + 12..]).unwrap();
        assert_eq!(ch.cipher_suites, [CipherSuite::AES_256_GCM_SHA384]);
        ch.cipher_suites.push(CipherSuite::AES_128_GCM_SHA256);
        let mut raw = ch.encode_dtls(&[]);
        // One identity: the binders field is `len(2) ‖ len(1) ‖ binder(48)`.
        let truncated = raw.len() - (2 + 1 + 48);
        let binder = psk_binder_with(
            LabelPrefix::Dtls13,
            HashAlg::Sha384,
            &psk,
            &[],
            &raw[..truncated],
        );
        let at = raw.len() - 48;
        raw[at..].copy_from_slice(binder.as_slice());

        let mut dg = Vec::new();
        for frag in write_fragments(hs_type::CLIENT_HELLO, 0, &raw[4..], 0) {
            crate::dtls::record::write_record(
                &mut dg,
                crate::tls::ContentType::Handshake,
                crate::tls::ProtocolVersion::DTLSv1_2,
                0,
                0,
                &frag,
            )
            .unwrap();
        }
        dg
    }

    /// RFC 8446 §4.2.11: a PSK is only selectable with a cipher suite of
    /// its hash. A ticket issued under `TLS_AES_256_GCM_SHA384`, offered to
    /// a server that negotiates `TLS_AES_128_GCM_SHA256`, used to be taken
    /// anyway: the binder was verified under SHA-384 (the PSK's length),
    /// `pre_shared_key` echoed, and the key schedule then seeded with the
    /// 48-byte PSK under SHA-256. It is passed over now, and the server
    /// runs a full handshake under the suite it negotiated.
    #[test]
    fn psk_of_another_hash_than_the_suite_is_not_resumed() {
        use crate::tls::codec::CipherSuite;

        let (_, cert) = make_server13();
        let hello = sha384_ticket_hello_offering_sha256_too(&cert);

        // Control: a server that can negotiate the ticket's suite resumes
        // from this very hello — the ticket opens and the binder verifies.
        let (server_cfg, _) = make_ticket_server13(false, 0);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-pskhash-s0", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        // The server's preference puts AES-128 first; restrict it to the
        // ticket's suite for the control.
        let (mut server_cfg, _) = make_ticket_server13(false, 0);
        server_cfg.cipher_suites = alloc::vec![CipherSuite::AES_256_GCM_SHA384];
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-pskhash-s1", b"nonce", &[]);
        let mut control =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        control.feed_datagram(&hello).unwrap();
        assert!(control.psk_used(), "same hash: resumed");

        // Default preference: AES-128-GCM-SHA256 wins, the SHA-384 PSK is
        // not selectable.
        server.feed_datagram(&hello).unwrap();
        assert!(!server.psk_used(), "PSK hash != suite hash: full handshake");
        assert!(
            !server.pop_outbound_datagrams().is_empty(),
            "the hello was answered, not dropped"
        );

        // The same with the server restricted to the SHA-256 suite.
        let (mut server_cfg, _) = make_ticket_server13(false, 0);
        server_cfg.cipher_suites = alloc::vec![CipherSuite::AES_128_GCM_SHA256];
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-pskhash-s2", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        server.feed_datagram(&hello).unwrap();
        assert!(!server.psk_used());
        assert!(!server.pop_outbound_datagrams().is_empty());
    }

    /// The same on a cookie-requiring server: RFC 9147 §5.1 lets a
    /// same-address resumption skip the cookie exchange, but only a PSK
    /// the handshake can actually use earns that — an incompatible one
    /// gets the ordinary stateless HelloRetryRequest.
    #[test]
    fn psk_of_another_hash_does_not_skip_the_cookie_exchange() {
        use crate::tls::codec::CipherSuite;

        let (_, cert) = make_server13();
        let hello = sha384_ticket_hello_offering_sha256_too(&cert);

        let (mut server_cfg, _) = make_ticket_server13(true, 0);
        server_cfg.cipher_suites = alloc::vec![CipherSuite::AES_256_GCM_SHA384];
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-pskhash-s3", b"nonce", &[]);
        let mut control =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        control.set_ticket_clock_for_test(ticket_epoch());
        control.feed_datagram(&hello).unwrap();
        assert!(
            control.psk_used(),
            "compatible PSK: cookie skipped, resumed"
        );

        let (server_cfg, _) = make_ticket_server13(true, 0);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-pskhash-s4", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        server.set_ticket_clock_for_test(ticket_epoch());
        server.feed_datagram(&hello).unwrap();
        assert!(!server.psk_used());
        let out = server.pop_outbound_datagrams();
        assert_eq!(out.len(), 1, "just the HelloRetryRequest");
        assert_eq!(out[0][0], 22, "a plaintext handshake record");
    }

    /// The time [`make_ticket_server13`] and its clients are pinned to, for
    /// servers whose ticket clock has to be live (the cookie skip needs it).
    fn ticket_epoch() -> u64 {
        Time::utc(2026, 6, 1, 0, 0, 0).to_unix()
    }

    /// A client resuming `session`, its ClientHello ready to be popped.
    fn resuming_client13(
        cert: &[u8],
        session: crate::tls::conn::StoredSession,
    ) -> DtlsClientConnection13 {
        let mut roots = RootCertStore::new();
        roots.add_der(cert.to_vec()).unwrap();
        let mut cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        cfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-resuming", b"nonce", &[]);
        DtlsClientConnection13::new(cfg, b"client-addr".to_vec(), &mut crng)
    }

    /// A cookie-requiring server whose ticket clock reads `now`.
    fn server13_at(cfg: PcServerConfig13, now: u64) -> DtlsServerConnection13<HmacDrbg<Sha256>> {
        let rng = HmacDrbg::<Sha256>::new(b"dtls13-resuming-srv", b"nonce", &[]);
        let mut server = DtlsServerConnection13::new(Arc::new(cfg), b"client-addr".to_vec(), rng);
        server.set_ticket_clock_for_test(now);
        server
    }

    /// Regression: a resumption skips the cookie exchange (RFC 9147 §5.1)
    /// only while its reported ticket age is right (RFC 8446 §8.2). The
    /// ClientHello is plaintext and its binder verifies for whoever sends
    /// it, so a captured one used to make the server run a handshake
    /// towards its source address for the whole ticket lifetime. Later
    /// copies get the stateless HelloRetryRequest, after which a genuine
    /// client still resumes.
    #[test]
    fn stale_resumption_hello_takes_the_cookie_exchange_13() {
        let (cfg, cert) = make_ticket_server13(true, 0);
        let session = first_handshake_for_session(cfg, &cert, b"dtls13-stale-c1");
        let mut client = resuming_client13(&cert, session);
        let hello = client.pop_outbound_datagrams();

        let mut first = server13_at(make_ticket_server13(true, 0).0, ticket_epoch());
        for dg in &hello {
            first.feed_datagram(dg).unwrap();
        }
        assert!(first.psk_used(), "a fresh hello skips the cookie");

        let mut later = server13_at(make_ticket_server13(true, 0).0, ticket_epoch() + 30);
        for dg in &hello {
            later.feed_datagram(dg).unwrap();
        }
        assert!(!later.psk_used(), "a 30 s old copy must not");
        let hrr = later.pop_outbound_datagrams();
        assert_eq!(hrr.len(), 1, "just the HelloRetryRequest");
        assert_eq!(later.next_timeout(), None, "no flight to retransmit");

        // The client behind the hello answers the cookie and resumes.
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut later));
        assert!(client.hello_retry_request_seen());
        assert!(later.psk_used() && client.psk_accepted());
    }

    /// Within the freshness window, a configured `ReplayWindow` tells a
    /// copy of a resumption hello from the original: the copy takes the
    /// cookie exchange. The original goes through the window once, so its
    /// 0-RTT is still accepted.
    #[cfg(feature = "std")]
    #[test]
    fn replayed_resumption_hello_takes_the_cookie_exchange_13() {
        let window = crate::tls::conn::ReplayWindow::new();
        let (cfg, cert) = make_live_ticket_server13(true, 4096);
        let session = first_handshake_for_session(cfg, &cert, b"dtls13-replay-c1");
        let mut client = resuming_client13(&cert, session);
        client.write_early_data(b"once").unwrap();
        let hello = client.pop_outbound_datagrams();

        let new_server = || {
            let (cfg, _) = make_live_ticket_server13(true, 4096);
            let rng = HmacDrbg::<Sha256>::new(b"dtls13-replay-srv", b"nonce", &[]);
            DtlsServerConnection13::new(
                Arc::new(cfg.with_replay_window(window.clone())),
                b"client-addr".to_vec(),
                rng,
            )
        };
        let mut original = new_server();
        for dg in &hello {
            original.feed_datagram(dg).unwrap();
        }
        assert!(original.psk_used() && original.early_data_accepted());
        assert_eq!(original.take_early_data(), b"once");

        let mut copy = new_server();
        for dg in &hello {
            copy.feed_datagram(dg).unwrap();
        }
        assert!(!copy.psk_used() && !copy.early_data_accepted());
        assert_eq!(
            copy.pop_outbound_datagrams().len(),
            1,
            "just the HelloRetryRequest"
        );
    }

    /// RFC 9147 §5.1: a flight sent without a cookie exchange is not
    /// retransmitted past three times what its destination sent, as long as
    /// nothing has come back under the handshake keys.
    #[test]
    fn unanswered_cookie_less_flight_is_not_amplified_13() {
        let (cfg, cert) = make_ticket_server13(true, 0);
        let session = first_handshake_for_session(cfg, &cert, b"dtls13-amp-c1");
        let mut client = resuming_client13(&cert, session);
        let hello = client.pop_outbound_datagrams();
        let mut server = server13_at(make_ticket_server13(true, 0).0, ticket_epoch());
        for dg in &hello {
            server.feed_datagram(dg).unwrap();
        }
        assert!(server.psk_used());
        let received: usize = hello.iter().map(Vec::len).sum();
        let mut sent: usize = server.pop_outbound_datagrams().iter().map(Vec::len).sum();
        assert!(sent > 0);
        while let Some(t) = server.next_timeout() {
            server.on_timeout(t);
            sent += server
                .pop_outbound_datagrams()
                .iter()
                .map(Vec::len)
                .sum::<usize>();
        }
        assert!(sent <= 3 * received, "{sent} bytes for {received}");

        // A genuine client whose flight was lost retransmits its hello,
        // which pays for the server's next retransmission.
        let (cfg, _) = make_ticket_server13(true, 0);
        let session = first_handshake_for_session(cfg, &cert, b"dtls13-amp-c2");
        let mut client = resuming_client13(&cert, session);
        let mut server = server13_at(make_ticket_server13(true, 0).0, ticket_epoch());
        for _ in 0..3 {
            for dg in client.pop_outbound_datagrams() {
                server.feed_datagram(&dg).unwrap();
            }
            // Lost.
            assert!(!server.pop_outbound_datagrams().is_empty());
            client.on_timeout(client.next_timeout().unwrap());
            server.on_timeout(server.next_timeout().unwrap());
        }
        assert!(pump_handshake_13(&mut client, &mut server));
        assert!(server.psk_used() && client.psk_accepted());
    }

    /// RFC 8446 §4.2.10 / RFC 9147 §5.6 0-RTT over DTLS 1.3: with the cookie
    /// exchange skipped for a same-address resumption (RFC 9147 §5.1), the
    /// client streams early data in epoch-1 records and the server accepts
    /// it. `EndOfEarlyData` is never sent (§5.6): the epoch change ends it.
    /// The server runs on the system clock (see
    /// `zero_rtt_refused_under_pinned_verification_time`).
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_round_trip() {
        let (server_cfg, cert) = make_live_ticket_server13(true, 4096);
        let session = first_handshake_for_session(server_cfg, &cert, b"dtls13-0rtt-c1");
        assert!(
            matches!(session.max_early_data_size, Some(n) if n > 0),
            "the ticket advertised early data"
        );

        let (server_cfg, _) = make_live_ticket_server13(true, 4096);
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-0rtt-c2", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        assert!(client.early_data_offered(), "0-RTT offered");
        client.write_early_data(b"early data over dtls").unwrap();
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-0rtt-s2", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        assert!(client.psk_accepted());
        assert!(server.psk_used());
        assert!(client.early_data_accepted(), "server accepted 0-RTT");
        assert!(server.early_data_accepted());
        assert_eq!(server.take_early_data(), b"early data over dtls");
    }

    /// A pinned `verification_time` is a clock that never advances, so the
    /// RFC 8446 §8.2 ticket-age check against it cannot bound replay: a
    /// captured 0-RTT flight would stay "fresh" forever. Such a server must
    /// refuse early data (with or without a `ReplayWindow`, whose entries
    /// only outlive the freshness horizon), must not advertise it in its
    /// own tickets, and must still resume over 1-RTT. The live-clock
    /// acceptance path is `zero_rtt_round_trip`. Mirrors the TLS 1.3 test
    /// of the same name.
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_refused_under_pinned_verification_time() {
        // The pinned time is the real "now", so a ticket the live-clock
        // server issues a moment earlier is in its lifetime *and* inside
        // the ±10 s age tolerance: before the fix this flight was accepted.
        let pinned_now = || {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            Time::from_unix(secs)
        };
        let client_cfg = |cert: &[u8], session| {
            let mut roots = RootCertStore::new();
            roots.add_der(cert.to_vec()).unwrap();
            let mut cfg = PcClientConfig13::new(roots, "dtls.example")
                .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
            cfg.session = session;
            cfg
        };

        for with_window in [false, true] {
            // A live-clock server hands out a ticket advertising 0-RTT.
            let (live, cert) = make_live_ticket_server13(true, 4096);
            let session = first_handshake_for_session(live, &cert, b"dtls13-pinned-c1");
            assert_eq!(session.max_early_data_size, Some(4096));

            // The same ticket + early data against a pinned-clock server.
            let (mut pinned, _) = make_live_ticket_server13(true, 4096);
            pinned = pinned.with_verification_time(pinned_now());
            if with_window {
                pinned = pinned.with_replay_window(crate::tls::conn::ReplayWindow::new());
            }
            let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-pinned-c2", b"nonce", &[]);
            let mut client = DtlsClientConnection13::new(
                client_cfg(&cert, Some(session)),
                b"client-addr".to_vec(),
                &mut crng,
            );
            assert!(client.early_data_offered());
            client.write_early_data(b"replayable").unwrap();
            let srng = HmacDrbg::<Sha256>::new(b"dtls13-pinned-s2", b"nonce", &[]);
            let mut server =
                DtlsServerConnection13::new(Arc::new(pinned), b"client-addr".to_vec(), srng);
            assert!(pump_handshake_13(&mut client, &mut server));
            assert!(
                !server.early_data_accepted(),
                "pinned clock must refuse 0-RTT (replay window: {with_window})"
            );
            assert!(!client.early_data_accepted());
            assert!(server.take_early_data().is_empty());
            // ... but the handshake is a 1-RTT *resumption*, not a full one.
            assert!(server.psk_used(), "resumption must survive a pinned clock");
            assert!(client.psk_accepted());
            client.send(b"one-rtt").unwrap();
            for dg in client.pop_outbound_datagrams() {
                server.feed_datagram(&dg).unwrap();
            }
            assert_eq!(server.take_received(), b"one-rtt");
            assert!(server.take_early_data().is_empty());

            // The pinned server's own ticket does not invite early data,
            // and resumes.
            let mut session = client.take_session();
            for _ in 0..4 {
                if session.is_some() {
                    break;
                }
                for dg in server.pop_outbound_datagrams() {
                    client.feed_datagram(&dg).unwrap();
                }
                for dg in client.pop_outbound_datagrams() {
                    server.feed_datagram(&dg).unwrap();
                }
                session = client.take_session();
            }
            let session = session.expect("ticket from pinned server");
            assert!(
                !matches!(session.max_early_data_size, Some(n) if n > 0),
                "a server that never accepts 0-RTT must not advertise it"
            );
            let (mut pinned, _) = make_live_ticket_server13(true, 4096);
            pinned = pinned.with_verification_time(pinned_now());
            let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-pinned-c3", b"nonce", &[]);
            let mut client = DtlsClientConnection13::new(
                client_cfg(&cert, Some(session)),
                b"client-addr".to_vec(),
                &mut crng,
            );
            assert!(!client.early_data_offered());
            let srng = HmacDrbg::<Sha256>::new(b"dtls13-pinned-s3", b"nonce", &[]);
            let mut server =
                DtlsServerConnection13::new(Arc::new(pinned), b"client-addr".to_vec(), srng);
            assert!(pump_handshake_13(&mut client, &mut server));
            assert!(server.psk_used() && client.psk_accepted());
            assert!(!server.early_data_accepted());
        }
    }

    /// A resumption that goes through a HelloRetryRequest (a group change)
    /// still resumes but MUST reject 0-RTT (RFC 8446 §4.2.10): the early
    /// data is skipped and the client resends it after the handshake.
    /// (Live-clock servers: a pinned one refuses 0-RTT regardless.)
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_rejected_after_hrr() {
        use crate::tls::codec::NamedGroup;
        let (server_cfg, cert) = make_live_ticket_server13(true, 4096);
        let session = first_handshake_for_session(server_cfg, &cert, b"dtls13-0rtthrr-c1");

        // Server prefers X25519MLKEM768; the client shares only P-256, so
        // even a same-address resumption takes a group-change HRR.
        let (mut server_cfg, _) = make_server13();
        server_cfg = server_cfg
            .with_cookie_secret([0xa5; 32])
            .with_ticket_key([0x5a; 32])
            .with_max_early_data(4096);
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.groups = alloc::vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
        ];
        client_cfg.key_share_groups = Some(alloc::vec![NamedGroup::SECP256R1]);
        client_cfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-0rtthrr-c2", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let _ = client.write_early_data(b"data that will be rejected");
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-0rtthrr-s2", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));
        assert!(client.psk_accepted(), "still resumed");
        assert!(server.psk_used());
        assert!(client.hello_retry_request_seen());
        assert!(!client.early_data_accepted(), "0-RTT refused after HRR");
        assert!(!server.early_data_accepted());
        assert!(server.take_early_data().is_empty());
    }

    /// Regression (audit 2026-10-31): RFC 8446 §4.2.11 — `pre_shared_key`
    /// MUST be the last ClientHello extension. The DTLS 1.3 server's binder
    /// check assumed the binders were the hello's tail without ever checking
    /// it; a hello with the extension elsewhere is now `illegal_parameter`.
    #[test]
    fn psk_extension_not_last_is_illegal_parameter() {
        use crate::dtls::reassembly::write_fragments;
        use crate::tls::codec::{ClientHello, ExtensionType, hs_type};
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        // The hello, reassembled from its fragments (13-byte record header,
        // then a 12-byte handshake header per fragment).
        let mut body = Vec::new();
        for dg in client.pop_outbound_datagrams() {
            body.extend_from_slice(&dg[13 + 12..]);
        }
        let (mut ch, _) = ClientHello::decode_dtls(&body).unwrap();
        // A (syntactically irrelevant) pre_shared_key placed first.
        ch.extensions
            .insert(0, (ExtensionType::PRE_SHARED_KEY, alloc::vec![0, 0, 0, 0]));
        let full = ch.encode_dtls(&[]);
        let mut dg = Vec::new();
        for frag in write_fragments(hs_type::CLIENT_HELLO, 0, &full[4..], 1100) {
            crate::dtls::record::write_record(
                &mut dg,
                crate::tls::ContentType::Handshake,
                crate::tls::ProtocolVersion::DTLSv1_2,
                0,
                0,
                &frag,
            )
            .unwrap();
        }
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-psk-not-last", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        // Epoch-0 rejections are silent drops (RFC 9147 §4.5.2): no flight.
        assert_eq!(server.feed_datagram(&dg), Ok(()));
        assert!(server.pop_outbound_datagrams().is_empty());
        assert!(!server.is_handshake_complete());
    }

    /// Regression (audit 2026-10-31): with cookies off, a group-change HRR
    /// followed by a CH2 whose PSK binder is wrong must be rejected without
    /// committing any state. The binder used to be checked only after the
    /// suite / transcript / message_seq were committed — the transcript had
    /// already been rewritten to `message_hash(CH1) ‖ HRR` — so the genuine
    /// CH2 then ran `replace_with_message_hash` a second time and the
    /// handshake could never complete.
    #[test]
    fn bad_binder_after_group_hrr_commits_no_state() {
        use crate::tls::codec::NamedGroup;
        let (server_cfg, cert) = make_ticket_server13(false, 0);
        let session = first_handshake_for_session(server_cfg, &cert, b"dtls13-badbinder-c1");

        let (mut server_cfg, _) = make_server13();
        server_cfg = server_cfg
            .with_no_cookie()
            .with_ticket_key([0x5a; 32])
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.groups = alloc::vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
        ];
        client_cfg.key_share_groups = Some(alloc::vec![NamedGroup::SECP256R1]);
        client_cfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-badbinder-c2", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-badbinder-s2", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        // CH1 -> group-change HRR -> CH2.
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        for dg in server.pop_outbound_datagrams() {
            client.feed_datagram(&dg).unwrap();
        }
        assert!(client.hello_retry_request_seen());
        let ch2 = client.pop_outbound_datagrams();
        assert!(!ch2.is_empty());
        // Flip the last byte of the hello: the tail of the last binder.
        let mut tampered = ch2.clone();
        let last = tampered.last_mut().unwrap();
        *last.last_mut().unwrap() ^= 0x01;
        // Rejected — silently, as all epoch-0 input (RFC 9147 §4.5.2).
        for dg in &tampered {
            server.feed_datagram(dg).unwrap();
        }
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "a wrong binder must not be answered"
        );
        // The genuine CH2 still completes the (resumed) handshake.
        for dg in &ch2 {
            server.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
        assert!(client.psk_accepted() && server.psk_used());
    }

    /// HRR-driven group upgrade (RFC 8446 §4.1.4): client offers all three
    /// groups in `supported_groups` but only sends a `key_share` for
    /// P-256. The server prefers X25519MLKEM768 and issues an HRR
    /// requesting that group; the client retries with the hybrid share
    /// and the handshake completes. With cookies disabled, the only HRR
    /// sent is the group-upgrade one.
    #[test]
    fn hrr_upgrades_group() {
        use crate::tls::codec::NamedGroup;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        // Advertise all three groups; ship only a P-256 key_share so the
        // server has to HRR for its preferred (X25519MLKEM768) group.
        client_cfg.groups = alloc::vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
        ];
        client_cfg.key_share_groups = Some(alloc::vec![NamedGroup::SECP256R1]);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-hrr", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-hrr", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        client.send(b"ping-hrr").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-hrr");
    }

    /// Regression: with the cookie exchange off, a group-upgrade
    /// HelloRetryRequest that is lost on the wire used to wedge the
    /// handshake. The client's retransmit timer resends CH1 verbatim, the
    /// server (already in `WaitSecondClientHello`) saw no share for the
    /// group it had demanded, rejected the hello as an illegal CH2 and —
    /// this being spoofable epoch-0 input — dropped it silently. Nothing
    /// ever re-sent the HRR, so the client retransmitted into the void
    /// until its budget ran out (RFC 9147 §5.8.1). A byte-identical CH1
    /// must be answered with the same HRR again, as the stateless cookie
    /// path already does.
    #[test]
    fn lost_group_hrr_is_reissued_on_retransmitted_client_hello() {
        use crate::tls::codec::NamedGroup;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.key_share_groups = Some(alloc::vec![NamedGroup::SECP256R1]);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-cl-hrr-lost", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-srv-hrr-lost", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        let hrr = server.pop_outbound_datagrams();
        assert_eq!(hrr.len(), 1, "group-upgrade HRR expected");
        // Lose the HRR: the client's timer fires and CH1 goes out again.
        let deadline = client.next_timeout().expect("CH1 retransmit armed");
        client.on_timeout(deadline);
        let ch1_again = client.pop_outbound_datagrams();
        assert!(!ch1_again.is_empty(), "client should retransmit CH1");
        for dg in &ch1_again {
            server.feed_datagram(dg).unwrap();
        }
        let hrr_again = server.pop_outbound_datagrams();
        assert_eq!(
            hrr_again.len(),
            1,
            "server must answer the retransmitted CH1 with the HRR again"
        );
        // Same HRR bytes apart from the record sequence number (bytes 5..11).
        assert_eq!(hrr_again[0][..5], hrr[0][..5]);
        assert_eq!(hrr_again[0][11..], hrr[0][11..]);
        for dg in &hrr_again {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
        client.send(b"after-lost-hrr").unwrap();
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        assert_eq!(server.take_received(), b"after-lost-hrr");
    }

    /// Regression: the default ServerHello carries an X25519MLKEM768 share
    /// and is fragmented across two epoch-0 records. Under loss the two
    /// fragments arrive in different rounds, and in between the client's
    /// own retransmit timer fires. That timer used to wipe the client's
    /// reassembler wholesale, discarding the fragment already held, so the
    /// hello only assembled once both fragments survived the same round
    /// trip. Fragments must accumulate across retransmissions (RFC 9147
    /// §5.5 / RFC 6347 §4.2.3).
    #[test]
    fn fragmented_server_hello_survives_client_retransmit_timer() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-sh-frag", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        let flight = server.pop_outbound_datagrams();
        // Two plaintext (legacy header, type 22) records: the two fragments
        // of the ServerHello; everything after is protected.
        assert!(flight.len() >= 3);
        assert_eq!(flight[0][0], 0x16);
        assert_eq!(flight[1][0], 0x16);
        assert_eq!(flight[2][0] & 0b1110_0000, 0b0010_0000);
        // Round 1: only the second fragment gets through.
        client.feed_datagram(&flight[1]).unwrap();
        // The client's CH retransmit timer fires in between.
        let deadline = client.next_timeout().expect("CH in flight");
        client.on_timeout(deadline);
        let _ = client.pop_outbound_datagrams();
        // Round 2: the first fragment (as the server would retransmit it)
        // and the rest of the flight.
        client.feed_datagram(&flight[0]).unwrap();
        for dg in &flight[2..] {
            client.feed_datagram(dg).unwrap();
        }
        assert!(
            client.is_handshake_complete(),
            "ServerHello must assemble from fragments received across a retransmit"
        );
        assert!(pump_handshake_13(&mut client, &mut server));
    }

    /// DTLS-2 / DTLS-4: the cookie-required CH1 path must NOT pin
    /// per-connection handshake state (suite, group, transcript). All such
    /// state must be derived from the cookie's `aux` payload on CH2.
    ///
    /// We exercise this by:
    ///   1. Driving CH1 → HRR(cookie) end-to-end so the server is in
    ///      `WaitSecondClientHello`.
    ///   2. Re-creating a fresh client (different random, different shape)
    ///      and feeding its CH1 to the server again. Because the server is
    ///      stateless across HRR, this second CH1 should also trigger HRR
    ///      with its own cookie, not error out due to stale state.
    ///   3. The originally-issued cookie carries (suite, group, Hash(CH1))
    ///      so the original client's CH2 still completes the handshake.
    #[test]
    fn cookie_round_does_not_pin_state() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-no-pin", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        // CH1 → HRR(cookie).
        let c1 = client.pop_outbound_datagrams();
        assert!(!c1.is_empty(), "client should have emitted CH1");
        for dg in &c1 {
            server.feed_datagram(dg).unwrap();
        }
        let hrr = server.pop_outbound_datagrams();
        assert!(!hrr.is_empty(), "server should emit HRR with cookie");

        // Inject a *different* CH1 from a freshly-built client. If the
        // server pinned state on the first CH1, this would either error or
        // silently keep the old pinned suite/group; with the stateless
        // aux-cookie design, the server simply re-issues a cookie.
        let mut other_client = make_client13(&cert);
        let other_c1 = other_client.pop_outbound_datagrams();
        for dg in &other_c1 {
            server.feed_datagram(dg).unwrap();
        }
        let hrr2 = server.pop_outbound_datagrams();
        assert!(
            !hrr2.is_empty(),
            "server must re-issue HRR for the second client's CH1, not silently drop"
        );

        // Now deliver the original HRR to the original client and finish
        // the handshake. This proves the original cookie still works after
        // the server processed an interloper CH1.
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
    }

    /// DTLS-5: the cookie binds the CH content fingerprint (cipher_suites,
    /// supported_groups, supported_versions, key_share groups). A CH2 with
    /// rewritten cipher_suites fails cookie validation.
    ///
    /// We can't easily produce a CH2 with the right cookie but different
    /// suites from outside the layer, so we instead drive a real
    /// CH1→HRR(cookie) exchange and verify that the issued cookie's HMAC
    /// covers the CH content via the cookie generator directly.
    #[test]
    fn cookie_binds_ch_content_fingerprint() {
        use crate::dtls::cookie::{CookieGenerator, build_ch_fingerprint};

        // Use a fixed secret + addr + random so the cookie is deterministic.
        let cg = CookieGenerator::new([0x11; 32]);
        let addr = b"client";
        let rand = [0x77; 32];
        let fp1 = build_ch_fingerprint(b"\x13\x01\x13\x02", None, None, b"\x00\x1d");
        let fp2 = build_ch_fingerprint(b"\x13\x01", None, None, b"\x00\x1d");
        let ts = 12_345_u32;
        let cookie = cg.generate(addr, &rand, &fp1, ts);
        assert!(cg.validate(addr, &rand, &fp1, ts, &cookie));
        // A CH2 advertising a weaker suite list — same address, same
        // random, same TS, only `cipher_suites` differs — fails validation.
        assert!(!cg.validate(addr, &rand, &fp2, ts, &cookie));
    }

    /// Regression (cookie max-age vs a per-connection clock): the DTLS 1.3
    /// twin of `cookie_expires_across_connections_driven_from_zero_12`.
    #[test]
    fn cookie_expires_across_connections_driven_from_zero_13() {
        use crate::dtls::cookie::DEFAULT_MAX_AGE_MIN;
        use core::time::Duration;
        const MINTED: u32 = 30_000_000;
        let (_, cert) = make_server13();
        let new_server = |cookie_minutes: u32| {
            let (cfg, _) = make_server13();
            let cfg = cfg.with_cookie_secret([0xa5; 32]);
            let rng = HmacDrbg::<Sha256>::new(b"dtls13-cookie-age", b"nonce", &[]);
            let mut server =
                DtlsServerConnection13::new(Arc::new(cfg), b"client-addr".to_vec(), rng);
            server.set_cookie_minutes_for_test(cookie_minutes);
            server.set_now(Duration::ZERO);
            server
        };

        let mut client = make_client13(&cert);
        let mut first = new_server(MINTED);
        for dg in client.pop_outbound_datagrams() {
            first.feed_datagram(&dg).unwrap();
        }
        for dg in first.pop_outbound_datagrams() {
            client.feed_datagram(&dg).unwrap();
        }
        let ch2 = client.pop_outbound_datagrams();
        assert!(!ch2.is_empty());

        for (age, accepted) in [
            (DEFAULT_MAX_AGE_MIN, true),
            (DEFAULT_MAX_AGE_MIN + 1, false),
        ] {
            let mut second = new_server(MINTED + age);
            for dg in &ch2 {
                assert_eq!(second.feed_datagram(dg), Ok(()));
            }
            assert_eq!(
                !second.pop_outbound_datagrams().is_empty(),
                accepted,
                "cookie {age} minutes old"
            );
        }
    }

    /// DTLS-1 (DTLS 1.3 read path): a forged record with a fresh seq number
    /// that fails AEAD verification must NOT burn slots in the anti-replay
    /// window. After the forgery is rejected, legitimate records around the
    /// forged seq must still be accepted.
    ///
    /// This is enforced at the replay-window layer (see
    /// `replay::tests::forged_seq_does_not_burn_slots`); the server-level
    /// regression is that the `check`-then-AEAD-then-`mark` ordering is in
    /// place rather than the old `accept` (which marked unconditionally).
    /// We verify by completing a handshake, then sending a deliberately
    /// corrupted record from the server (tampered ciphertext = AEAD fail),
    /// and checking that a subsequent good record at a smaller seq still
    /// arrives. Without the fix, the bad record's seq would burn the slot
    /// and the good record would be dropped as a duplicate.
    #[test]
    fn forged_record_does_not_burn_replay_slot_dtls13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-fwd", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // Send legit record #1.
        server.send(b"one").unwrap();
        let s1 = server.pop_outbound_datagrams();
        assert_eq!(s1.len(), 1);

        // Now build a tampered version of a future record. We send #2 first
        // to get a baseline ciphertext, tamper it, deliver the tampered
        // version, and observe that the tampering is silently dropped
        // without recording the seq.
        server.send(b"two").unwrap();
        let s2 = server.pop_outbound_datagrams();
        assert_eq!(s2.len(), 1);
        let mut tampered = s2[0].clone();
        // Flip a byte deep inside the ciphertext payload (avoid the header
        // so the record parses).
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;

        // Deliver legit #1, then tampered #2, then legit #1 again as a
        // "replay" to confirm the window state.
        client.feed_datagram(&s1[0]).unwrap();
        assert_eq!(client.take_received(), b"one");

        // Tampered record: AEAD fails. The connection should ignore it
        // without erroring. We don't assert here on the exact behaviour
        // (some impls return Err, some Ok-with-drop); the key property is
        // that the slot is NOT marked.
        let _ = client.feed_datagram(&tampered);
        assert!(client.take_received().is_empty());

        // Deliver legit #2 (untampered): must be accepted, confirming the
        // tampered attempt didn't burn the slot for seq=#2.
        client.feed_datagram(&s2[0]).unwrap();
        assert_eq!(client.take_received(), b"two");
    }

    /// A unified-header record claiming a Connection ID (unsupported —
    /// header layout becomes unparseable for us).
    fn cid_record() -> Vec<u8> {
        let mut v = alloc::vec![0x3Cu8]; // 001 C=1 S=1 L=1 EE=00
        v.extend_from_slice(&[0u8; 24]);
        v
    }

    /// A unified-header record whose declared body is smaller than the
    /// 16-byte AEAD tag (bogus by construction).
    fn short_body_record() -> Vec<u8> {
        // 0x2C = 001 C=0 S=1 L=1 EE=00; seq=0xBEEF, length=5.
        alloc::vec![0x2Cu8, 0xBE, 0xEF, 0x00, 0x05, 1, 2, 3, 4, 5]
    }

    /// A well-formed unified-header record at a wrong epoch (low 2 bits =
    /// 01 — neither the handshake epoch 2 nor the application epoch 3).
    fn wrong_epoch_record() -> Vec<u8> {
        let mut v = alloc::vec![0x2Du8, 0x12, 0x34, 0x00, 0x14]; // len 20
        v.extend_from_slice(&[0x42u8; 20]);
        v
    }

    /// Regression (RFC 9147 §4.5.2 — single-packet remote DoS): records an
    /// off-path attacker can trivially spoof toward an ESTABLISHED DTLS 1.3
    /// connection — (a) garbage, (b) a corrupted AEAD tag, (c) a wrong
    /// record version, plus malformed / wrong-epoch unified headers — must
    /// be SILENTLY discarded (`feed_datagram` returns `Ok`), and the
    /// connection must keep passing application data afterwards.
    #[test]
    fn spoofed_records_are_silently_dropped_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-spoof", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake_13(&mut client, &mut server));

        // Drop any residual post-handshake ACK records still queued so the
        // datagram counts below are exact.
        let _ = client.pop_outbound_datagrams();
        let _ = server.pop_outbound_datagrams();

        // (a) Garbage + malformed unified headers: silently dropped.
        for sp in [
            garbage_datagram(),
            cid_record(),
            short_body_record(),
            wrong_epoch_record(),
        ] {
            assert_eq!(client.feed_datagram(&sp), Ok(()));
            assert_eq!(server.feed_datagram(&sp), Ok(()));
        }

        // (b) Valid records with a corrupted AEAD tag: silently dropped.
        server.send(b"to-client").unwrap();
        let s = server.pop_outbound_datagrams();
        assert_eq!(s.len(), 1);
        let mut tampered_s = s[0].clone();
        let last = tampered_s.len() - 1;
        tampered_s[last] ^= 0x5a;
        assert_eq!(client.feed_datagram(&tampered_s), Ok(()));
        assert!(client.take_received().is_empty());

        client.send(b"to-server").unwrap();
        let c = client.pop_outbound_datagrams();
        assert_eq!(c.len(), 1);
        let mut tampered_c = c[0].clone();
        let last = tampered_c.len() - 1;
        tampered_c[last] ^= 0x5a;
        assert_eq!(server.feed_datagram(&tampered_c), Ok(()));
        assert!(server.take_received().is_empty());

        // (c) Wrong record version on the legacy-header path, and a
        // spoofed plaintext handshake record post-handshake: dropped.
        for sp in [wrong_version_record(), short_fragment_record()] {
            assert_eq!(client.feed_datagram(&sp), Ok(()));
            assert_eq!(server.feed_datagram(&sp), Ok(()));
        }

        // The untampered records still decrypt (the spoofs did not burn
        // the replay slots or any connection state).
        client.feed_datagram(&s[0]).unwrap();
        assert_eq!(client.take_received(), b"to-client");
        server.feed_datagram(&c[0]).unwrap();
        assert_eq!(server.take_received(), b"to-server");

        // And fresh application data keeps flowing both ways.
        client.send(b"still alive c2s").unwrap();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"still alive c2s");
        server.send(b"still alive s2c").unwrap();
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"still alive s2c");
    }

    /// Regression (RFC 9147 §4.5.2): spoofed garbage / wrong-version /
    /// malformed-unified-header records injected while the DTLS 1.3
    /// handshake is still IN PROGRESS must not abort it.
    #[test]
    fn spoofed_records_during_handshake_are_ignored_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-server-spoof-hs", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        let spoofs = [
            garbage_datagram(),
            wrong_version_record(),
            short_fragment_record(),
            cid_record(),
            short_body_record(),
            wrong_epoch_record(),
        ];
        // Interleave spoofed datagrams with every legitimate flight.
        for _ in 0..32 {
            for sp in &spoofs {
                assert_eq!(client.feed_datagram(sp), Ok(()));
                assert_eq!(server.feed_datagram(sp), Ok(()));
            }
            let c_out = client.pop_outbound_datagrams();
            for dg in &c_out {
                server.feed_datagram(dg).unwrap();
            }
            let s_out = server.pop_outbound_datagrams();
            for dg in &s_out {
                client.feed_datagram(dg).unwrap();
            }
            if c_out.is_empty() && s_out.is_empty() {
                break;
            }
        }
        assert!(client.is_handshake_complete());
        assert!(server.is_handshake_complete());
    }

    /// Regression (off-path one-datagram DoS / derail): a well-framed spoofed
    /// plaintext ServerHello carrying a non-offered cipher suite (which fails
    /// handshake-layer validation → HandshakeFailure) injected at the DTLS 1.3
    /// client while it awaits ServerHello must be SILENTLY dropped, not
    /// propagated fatally, and must not advance the reassembler past the
    /// genuine ServerHello (same message_seq). The genuine handshake still
    /// completes.
    #[test]
    fn spoofed_server_hello_does_not_abort_client_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-spoof-sh", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        // Forge a TLS 1.3 ServerHello body the client rejects at the handshake
        // layer: legacy_version(2) || random(32) || session_id<0> ||
        // cipher_suite(2) || compression(1) || extensions<0>. cipher_suite =
        // 0x0000 is never offered → HandshakeFailure. (A random != HRR_RANDOM
        // so it isn't treated as a HelloRetryRequest.)
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        sh_body.extend_from_slice(&[0x11; 32]); // random (not HRR magic)
        sh_body.push(0); // session_id length 0
        sh_body.extend_from_slice(&[0x00, 0x00]); // cipher_suite (non-offered)
        sh_body.push(0); // compression_method = null
        sh_body.extend_from_slice(&[0x00, 0x00]); // extensions length 0
        // ServerHello = handshake type 2; client awaits it at message_seq 0.
        let forged_sh = super::dtls12_plaintext_handshake_record(2, 0, &sh_body);

        // Inject the forged ServerHello while the client awaits SH: it must be
        // silently dropped (Ok) without derailing the handshake.
        assert_eq!(client.feed_datagram(&forged_sh), Ok(()));

        // The handshake still completes with the genuine server.
        assert!(pump_handshake_13(&mut client, &mut server));
    }

    /// The spoofed plaintext records of the planted-fragment tests: one
    /// complete message per `message_seq` in `first..first + 8` (the whole
    /// look-ahead window of the reassembler), each a well-formed KeyUpdate
    /// (`update_not_requested`) except for garbage at `garbage_seq`.
    fn planted_plaintext_messages_13(first: u16, garbage_seq: u16) -> Vec<Vec<u8>> {
        (first..first + 8)
            .map(|seq| {
                if seq == garbage_seq {
                    // HandshakeType 0xee does not exist.
                    super::dtls12_plaintext_handshake_record(0xee, seq, &[0xde, 0xad])
                } else {
                    // KeyUpdate = handshake type 24, body = request_update.
                    super::dtls12_plaintext_handshake_record(24, seq, &[0])
                }
            })
            .collect()
    }

    /// After a planted-fragment handshake: nothing planted was processed
    /// and the session is not deaf in either direction.
    fn assert_untouched_by_planted_messages_13<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection13,
        server: &mut DtlsServerConnection13<R>,
    ) {
        assert_eq!(client.peer_key_updates(), 0, "no planted KeyUpdate ran");
        assert_eq!(client.read_epoch(), Some(3), "read epoch did not rotate");
        assert_eq!(client.reassembler_buffered_bytes_for_test(), 0);
        // A few more rounds (NewSessionTicket / ACKs) must not surface a
        // planted message either.
        for _ in 0..4 {
            for dg in client.pop_outbound_datagrams() {
                server.feed_datagram(&dg).unwrap();
            }
            for dg in server.pop_outbound_datagrams() {
                client.feed_datagram(&dg).unwrap();
            }
        }
        assert_eq!(client.peer_key_updates(), 0);
        assert_eq!(client.read_epoch(), Some(3));
        server.send(b"server-to-client").unwrap();
        for dg in server.pop_outbound_datagrams() {
            client.feed_datagram(&dg).unwrap();
        }
        assert_eq!(client.take_received(), b"server-to-client");
        client.send(b"client-to-server").unwrap();
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        assert_eq!(server.take_received(), b"client-to-server");
    }

    /// Regression (planted plaintext fragment, DTLS 1.3 client): the client
    /// reassembles the plaintext ServerHello and the protected rest of the
    /// server's flight in one reassembler. A spoofed plaintext message at a
    /// LATER `message_seq`, sent between the ClientHello and the
    /// ServerHello, used to be buffered and then popped — and dispatched as
    /// if authenticated — once the genuine protected flight moved the queue
    /// head there: garbage at the Certificate's `message_seq` 2 killed the
    /// handshake with a fatal `UnexpectedMessage`, and a KeyUpdate at 5 (the
    /// first sequence number after the server Finished) rotated the read
    /// keys of the established session to ones the server never uses.
    #[test]
    fn planted_plaintext_fragments_are_not_dispatched_after_server_hello_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-planted", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        let ch = client.pop_outbound_datagrams();
        // ServerHello 0, EncryptedExtensions 1, Certificate 2,
        // CertificateVerify 3, Finished 4; 5.. is post-handshake.
        for rec in planted_plaintext_messages_13(1, 2) {
            assert_eq!(client.feed_datagram(&rec), Ok(()));
        }
        assert_eq!(
            client.reassembler_buffered_bytes_for_test(),
            0,
            "a plaintext fragment ahead of the queue head is never buffered"
        );
        for dg in &ch {
            server.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
        assert_untouched_by_planted_messages_13(&mut client, &mut server);
    }

    /// The same through a HelloRetryRequest: the ServerHello then arrives
    /// at `message_seq` 1 and the whole flight is one later. Messages are
    /// planted both before the HRR and between the HRR and the ServerHello.
    #[test]
    fn planted_plaintext_fragments_are_not_dispatched_after_hrr_13() {
        use crate::tls::codec::NamedGroup;

        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        // Offer only a P-256 share so the server sends a group HRR.
        client_cfg.groups = alloc::vec![NamedGroup::X25519, NamedGroup::SECP256R1];
        client_cfg.key_share_groups = Some(alloc::vec![NamedGroup::SECP256R1]);
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-planted-hrr-c", b"nonce", &[]);
        let mut client =
            DtlsClientConnection13::new(client_cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-planted-hrr-s", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

        // HRR 0, ServerHello 1, EncryptedExtensions 2, Certificate 3,
        // CertificateVerify 4, Finished 5; 6.. is post-handshake.
        let ch1 = client.pop_outbound_datagrams();
        for rec in planted_plaintext_messages_13(1, 3) {
            assert_eq!(client.feed_datagram(&rec), Ok(()));
        }
        for dg in &ch1 {
            server.feed_datagram(dg).unwrap();
        }
        let hrr = server.pop_outbound_datagrams();
        assert!(!hrr.is_empty());
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        assert!(!client.is_handshake_complete());
        let ch2 = client.pop_outbound_datagrams();
        assert!(!ch2.is_empty(), "the HRR was answered with a second CH");
        // The queue head is now 1, so the look-ahead window reaches 8.
        for rec in planted_plaintext_messages_13(2, 3) {
            assert_eq!(client.feed_datagram(&rec), Ok(()));
        }
        assert_eq!(client.reassembler_buffered_bytes_for_test(), 0);
        for dg in &ch2 {
            server.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
        assert_untouched_by_planted_messages_13(&mut client, &mut server);
    }

    /// A plaintext record that carries a genuine-looking ServerHello and
    /// then further handshake fragments: the ServerHello installs the
    /// handshake keys, and the rest of that record — still plaintext —
    /// must not be fed to the reassembler as part of the protected flight.
    #[test]
    fn plaintext_fragments_after_server_hello_in_one_record_are_ignored_13() {
        let (server_cfg, cert) = make_server13();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-planted-tail", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in client.pop_outbound_datagrams() {
            server.feed_datagram(&dg).unwrap();
        }
        let mut flight = server.pop_outbound_datagrams();
        // The first record of the flight is the plaintext ServerHello.
        // Append a KeyUpdate fragment at message_seq 5 and garbage at 1 to
        // its record body (as an on-path attacker rewriting it could).
        let first = &mut flight[0];
        assert_eq!(first[0], 22, "plaintext handshake record");
        let rec_len = u16::from_be_bytes([first[11], first[12]]) as usize;
        let tail = first.split_off(13 + rec_len);
        for (ty, seq, body) in [(24u8, 5u16, &[0u8][..]), (0xee, 1, &[0xde, 0xad])] {
            let planted = super::dtls12_plaintext_handshake_record(ty, seq, body);
            first.extend_from_slice(&planted[13..]);
        }
        let new_len = (first.len() - 13) as u16;
        first[11..13].copy_from_slice(&new_len.to_be_bytes());
        first.extend_from_slice(&tail);
        for dg in &flight {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake_13(&mut client, &mut server));
        assert_untouched_by_planted_messages_13(&mut client, &mut server);
    }
}

/// DTLS 1.2 multi-suite negotiation tests (Phase 4). The server has an
/// ECDSA P-256 key, so only the three ECDSA entries of `SUITES_12` are
/// selectable end-to-end; the client may advertise all six.
mod dtls12 {
    use super::*;
    use crate::tls::codec::CipherSuite;

    /// Drive a client/server pair to completion. Returns whether both sides
    /// reported a complete handshake within the iteration cap.
    fn pump<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection12,
        server: &mut DtlsServerConnection12<R>,
    ) -> bool {
        super::pump_handshake(client, server)
    }

    /// Build a client whose ClientHello advertises only `suites`.
    fn client_with_suites(server_cert: &[u8], suites: Vec<CipherSuite>) -> DtlsClientConnection12 {
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert.to_vec()).unwrap();
        let mut cfg = PcClientConfig12::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        cfg.cipher_suites = suites;
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-multi-suite-cli", b"nonce", &[]);
        DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng)
    }

    /// Multi-suite negotiation (RFC 5246 §7.4.1.3 + RFC 6347 §4.2.1): when
    /// the client advertises only `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`,
    /// the server must pick that suite. Exercises ChaCha20-Poly1305 record
    /// protection on the DTLS path.
    #[test]
    fn negotiates_chacha20() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = client_with_suites(
            &cert,
            alloc::vec![CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256],
        );
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-chacha", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));
        assert_eq!(
            client.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256.0)
        );
        assert_eq!(
            server.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256.0)
        );

        // App-data round-trip under ChaCha20-Poly1305.
        client.send(b"ping-chacha").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-chacha");

        server.send(b"pong-chacha").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-chacha");
    }

    /// The RSA-keyed twin of [`negotiates_chacha20`]:
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (0xCCA8) end to end,
    /// with the RFC 7905 record protection (12-byte write IVs from the key
    /// block, no explicit nonce on the wire) carrying data both ways.
    #[test]
    fn negotiates_chacha20_rsa() {
        let (server_cfg, cert) = make_server_rsa();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = client_with_suites(
            &cert,
            alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256],
        );
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-chacha-rsa", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));
        assert_eq!(
            client.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.0)
        );
        assert_eq!(
            server.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.0)
        );

        client.send(b"ping-chacha-rsa").unwrap();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-chacha-rsa");

        server.send(b"pong-chacha-rsa").unwrap();
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-chacha-rsa");
    }

    /// Multi-suite negotiation: when the client advertises only
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, the server must pick that
    /// suite — exercising the SHA-384 transcript / PRF path along with
    /// AES-256-GCM record protection.
    #[test]
    fn negotiates_aes256_sha384() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = client_with_suites(
            &cert,
            alloc::vec![CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        );
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-aes256", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));
        assert_eq!(
            client.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384.0)
        );
        assert_eq!(
            server.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384.0)
        );

        // App-data round-trip under AES-256-GCM record protection +
        // SHA-384-derived keys.
        client.send(b"ping-sha384").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-sha384");

        server.send(b"pong-sha384").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-sha384");
    }

    /// Server preference order: when the client offers all three ECDSA
    /// entries of `SUITES_12`, the server picks `TLS_ECDHE_ECDSA_*_AES_128_GCM_SHA256`
    /// — the top of our preference table.
    #[test]
    fn prefers_aes128_when_offered() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = client_with_suites(
            &cert,
            alloc::vec![
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            ],
        );
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-pref", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));
        assert_eq!(
            client.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.0)
        );
        assert_eq!(
            server.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.0)
        );
    }

    /// Multi-group negotiation on DTLS 1.2: when the client advertises only
    /// `SECP256R1`, the server must complete the handshake by generating a
    /// P-256 ECDHE share and signing it in the ServerKeyExchange. Exercises
    /// the per-group dispatch in `on_client_hello_after_cookie` (key share
    /// generation), `signed_message` (SKE signing with `group = P-256`),
    /// and `on_client_key_exchange` (ECDH completion under P-256).
    #[test]
    fn negotiates_p256() {
        use crate::tls::codec::NamedGroup;

        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);

        let mut roots = RootCertStore::new();
        roots.add_der(cert.clone()).unwrap();
        let mut client_cfg = PcClientConfig12::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        client_cfg.groups = alloc::vec![NamedGroup::SECP256R1];
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-p256-cli", b"nonce", &[]);
        let mut client =
            DtlsClientConnection12::new(client_cfg, b"client-addr".to_vec(), &mut crng);

        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-p256", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));

        // App-data round-trip on a P-256-derived master secret.
        client.send(b"ping-p256").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-p256");

        server.send(b"pong-p256").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-p256");
    }

    /// Build a DTLS 1.2 server fixture with an RSA-2048 signing key. The
    /// fixture issues a self-signed RSA leaf, advertises it to the
    /// `PcServerConfig12`, and returns both the config and the DER cert
    /// (the latter is used to seed the client's trust store).
    fn make_server_rsa() -> (PcServerConfig12, Vec<u8>) {
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::test_util::rsa_test_key_a;

        let rsa_key = rsa_test_key_a();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("dtls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Rsa(&boxed),
            &name,
            &validity,
            1,
            false,
            &["dtls.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (
            PcServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
            der,
        )
    }

    /// DTLS 1.2 + RSA-2048 server certificate: the server signs its
    /// `ServerKeyExchange` under `rsa_pss_rsae_sha256` (RFC 8446 §4.2.3 /
    /// RFC 8447 IANA registry). With the client offering all six entries
    /// of `SUITES_12`, the RSA-keyed server must pick an `ECDHE-RSA-*`
    /// suite — driving the multi-sig dispatch in
    /// `send_server_key_exchange`.
    #[test]
    fn loopback_rsa_cert() {
        let (server_cfg, cert) = make_server_rsa();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-rsa", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));

        // The server's RSA key forces an ECDHE-RSA-* suite. Verify the
        // negotiated id is one of the three RSA entries of `SUITES_12`.
        let suite = client.negotiated_cipher_suite().expect("negotiated");
        assert!(
            suite == CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.0
                || suite == CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.0
                || suite == CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.0,
            "unexpected suite 0x{suite:04x}"
        );
        assert_eq!(server.negotiated_cipher_suite(), Some(suite));

        // App-data round-trip under the RSA-signed handshake.
        client.send(b"ping-rsa").unwrap();
        let c = client.pop_outbound_datagrams();
        for dg in &c {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping-rsa");

        server.send(b"pong-rsa").unwrap();
        let s = server.pop_outbound_datagrams();
        for dg in &s {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong-rsa");
    }

    /// Multi-sig × multi-suite intersection: the client pins
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` and the RSA-keyed
    /// server must select it — exercising the RSA-PSS signature path
    /// together with ChaCha20-Poly1305 record protection.
    #[test]
    fn loopback_ecdhe_rsa_chacha() {
        let (server_cfg, cert) = make_server_rsa();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = client_with_suites(
            &cert,
            alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256],
        );
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-rsa-chacha", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));
        assert_eq!(
            client.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.0)
        );
        assert_eq!(
            server.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.0)
        );
    }

    /// DTLS 1.2 + an EdDSA server certificate (RFC 8422 §2.2): the server
    /// takes an `ECDHE-ECDSA-*` suite and signs its `ServerKeyExchange`
    /// PureEdDSA under `ed25519` / `ed448` (§5.4, §5.10), which the client
    /// verifies and reports. Data flows both ways afterwards.
    #[test]
    fn loopback_eddsa_cert() {
        use crate::ec::{Ed448PrivateKey, Ed25519PrivateKey};

        for ed448 in [false, true] {
            let mut rng = HmacDrbg::<Sha256>::new(b"dtls12-eddsa-key", b"nonce", &[]);
            let name = DistinguishedName::common_name("dtls.example");
            let validity = Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            );
            let issue = |signer: &CertSigner<'_>| {
                Certificate::self_signed_general(
                    signer,
                    &name,
                    &validity,
                    1,
                    false,
                    &["dtls.example"],
                )
                .unwrap()
                .to_der()
                .to_vec()
            };
            let (server_cfg, cert, scheme) = if ed448 {
                let key = Ed448PrivateKey::generate(&mut rng);
                let der = issue(&CertSigner::Ed448(&key));
                (
                    PcServerConfig12::with_ed448(alloc::vec![der.clone()], key),
                    der,
                    0x0808u16,
                )
            } else {
                let key = Ed25519PrivateKey::generate(&mut rng);
                let der = issue(&CertSigner::Ed25519(&key));
                (
                    PcServerConfig12::with_ed25519(alloc::vec![der.clone()], key),
                    der,
                    0x0807u16,
                )
            };
            let server_cfg = server_cfg.require_cookie_exchange(false);
            let mut client = make_client(&cert);
            let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-eddsa", b"nonce", &[]);
            let mut server =
                DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
            assert!(pump(&mut client, &mut server));
            assert_eq!(
                client.negotiated_cipher_suite(),
                Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.0)
            );
            assert_eq!(client.peer_signature_scheme(), Some(scheme));

            client.send(b"ping-eddsa").unwrap();
            for dg in &client.pop_outbound_datagrams() {
                server.feed_datagram(dg).unwrap();
            }
            assert_eq!(server.take_received(), b"ping-eddsa");
            server.send(b"pong-eddsa").unwrap();
            for dg in &server.pop_outbound_datagrams() {
                client.feed_datagram(dg).unwrap();
            }
            assert_eq!(client.take_received(), b"pong-eddsa");
        }
    }

    /// RFC 5246 §7.4.3: the server signs its ServerKeyExchange only under a
    /// scheme the ClientHello's `signature_algorithms` listed. The DTLS
    /// 1.2 server used to skip the extension altogether and sign under its
    /// key's scheme regardless; a client without `ed25519` in its list —
    /// this one's first entry rewritten to a duplicate ECDSA pair — gets no
    /// ServerHello from an Ed25519 server (the rejection is a silent drop,
    /// like every other pre-cookie one), and none without the extension.
    #[test]
    fn server_signs_only_under_an_offered_scheme() {
        use crate::ec::Ed25519PrivateKey;

        let mut rng = HmacDrbg::<Sha256>::new(b"dtls12-eddsa-unoffered", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut rng);
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &DistinguishedName::common_name("dtls.example"),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["dtls.example"],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let server_cfg = PcServerConfig12::with_ed25519(alloc::vec![cert.clone()], key)
            .require_cookie_exchange(false);
        let server_cfg = Arc::new(server_cfg);

        // The ClientHello's `signature_algorithms` (type 0x000d) opens with
        // ed25519 (0x0807): overwrite that entry with ecdsa_secp256r1_sha256
        // (already listed; a duplicate is harmless).
        let mut client = make_client(&cert);
        let mut ch = client.pop_outbound_datagrams().remove(0);
        let ext = ch
            .windows(8)
            .position(|w| w[..2] == [0x00, 0x0d] && w[6..8] == [0x08, 0x07])
            .expect("signature_algorithms with ed25519 first");
        ch[ext + 6..ext + 8].copy_from_slice(&[0x04, 0x03]);
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-unoffered", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(server_cfg.clone(), b"client-addr".to_vec(), srng);
        server.feed_datagram(&ch).unwrap();
        assert!(server.pop_outbound_datagrams().is_empty());
        assert!(!server.is_handshake_complete());

        // Whereas the unmodified offer is served.
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-srv-offered", b"nonce", &[]);
        let mut server = DtlsServerConnection12::new(server_cfg, b"client-addr".to_vec(), srng);
        assert!(pump(&mut client, &mut server));
        assert_eq!(client.peer_signature_scheme(), Some(0x0807));
    }
}

/// Regression tests for the DTLS security audit (2026-09).
///
/// Each test in here maps to one audited finding; the comment above every
/// group names the primitive it protects.
mod security_regressions {
    use super::*;
    use crate::dtls::cookie::CookieGenerator;
    use crate::dtls::reassembly::{Reassembler, read_fragment, write_message};
    use crate::dtls::{
        ClientConfig13Internal as PcClientConfig13, DtlsClientConnection13, DtlsServerConnection13,
        ServerConfig13Internal as PcServerConfig13,
    };
    use crate::tls::Error;
    use crate::tls::codec::hs_type;

    /// Self-signed ECDSA P-256 leaf for `dtls.example` with a caller-chosen
    /// validity window, so tests can build an EXPIRED certificate. Returns
    /// `(cert_der, key_der)`.
    fn cert_with_validity(
        seed: &[u8],
        not_before: Time,
        not_after: Time,
    ) -> (Vec<u8>, BoxedEcdsaPrivateKey) {
        let mut rng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("dtls.example");
        let validity = Validity::new(not_before, not_after);
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["dtls.example"],
        )
        .unwrap();
        (cert.to_der().to_vec(), key)
    }

    // ---------------------------------------------------------------
    // HIGH 1 — DTLS clients must consult the system clock by default.
    //
    // `verification_time` defaults to `None`, and `verify_chain_inner`
    // skips the whole notBefore/notAfter loop (and CRL freshness) when it
    // is given `None`. Without an `.or_else(system_now)` fallback, ANY
    // expired certificate chaining to a trusted root authenticated to a
    // default-configured DTLS client.
    // ---------------------------------------------------------------

    /// Drives the DTLS 1.2 pair and reports whether the CLIENT refused the
    /// server's flight. The flight is unauthenticated epoch-0 plaintext, so
    /// a rejection is a silent drop (never a fatal error, which a spoofed
    /// datagram could then trigger at will): the refusal shows up as the
    /// client never answering and the handshake never completing.
    fn client_refuses_server_flight<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection12,
        server: &mut DtlsServerConnection12<R>,
    ) -> bool {
        for _ in 0..32 {
            let c_out = client.pop_outbound_datagrams();
            for dg in &c_out {
                server.feed_datagram(dg).unwrap();
            }
            let s_out = server.pop_outbound_datagrams();
            for dg in &s_out {
                assert_eq!(client.feed_datagram(dg), Ok(()));
            }
            if c_out.is_empty() && s_out.is_empty() {
                break;
            }
        }
        !client.is_handshake_complete()
    }

    // Certificate expiry is judged against the wall clock, which only
    // exists in a `std` build.
    #[cfg(feature = "std")]
    #[test]
    fn expired_server_cert_rejected_by_default_client_12() {
        let (der, key) = cert_with_validity(
            b"dtls12-expired",
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2021, 1, 1, 0, 0, 0),
        );

        let server_cfg = PcServerConfig12::with_ecdsa(alloc::vec![der.clone()], key)
            .require_cookie_exchange(false);

        let mut roots = RootCertStore::new();
        roots.add_der(der.clone()).unwrap();
        // The point of the test: NO `with_verification_time`. This is the
        // default configuration a caller gets from `tls::Config`.
        let cfg = PcClientConfig12::new(roots, "dtls.example");
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-expired-client", b"nonce", &[]);
        let mut client = DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-expired-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"peer-a".to_vec(), srng);

        assert!(
            client_refuses_server_flight(&mut client, &mut server),
            "a default-configured DTLS 1.2 client must reject an expired chain"
        );
        assert!(!client.is_handshake_complete());
    }

    /// Control for the test above: the SAME expired certificate is accepted
    /// when the caller explicitly pins a clock inside the validity window.
    /// This proves the rejection comes from the date check and not from
    /// some unrelated chain fault.
    #[test]
    fn expired_cert_accepted_when_clock_pinned_inside_validity_12() {
        let (der, key) = cert_with_validity(
            b"dtls12-expired",
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2021, 1, 1, 0, 0, 0),
        );

        let server_cfg = PcServerConfig12::with_ecdsa(alloc::vec![der.clone()], key)
            .require_cookie_exchange(false);

        let mut roots = RootCertStore::new();
        roots.add_der(der.clone()).unwrap();
        let cfg = PcClientConfig12::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2020, 6, 1, 0, 0, 0));
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-pinned-client", b"nonce", &[]);
        let mut client = DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-pinned-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"peer-a".to_vec(), srng);

        assert!(pump_handshake(&mut client, &mut server));
    }

    // Certificate expiry is judged against the wall clock, which only
    // exists in a `std` build.
    #[cfg(feature = "std")]
    #[test]
    fn expired_server_cert_rejected_by_default_client_13() {
        let (der, key) = cert_with_validity(
            b"dtls13-expired",
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2021, 1, 1, 0, 0, 0),
        );

        let server_cfg =
            PcServerConfig13::with_ecdsa(alloc::vec![der.clone()], key).with_no_cookie();

        let mut roots = RootCertStore::new();
        roots.add_der(der.clone()).unwrap();
        // No `with_verification_time` — the default configuration.
        let cfg = PcClientConfig13::new(roots, "dtls.example");
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-expired-client", b"nonce", &[]);
        let mut client = DtlsClientConnection13::new(cfg, b"client-addr".to_vec(), &mut crng);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-expired-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"peer-a".to_vec(), srng);

        let mut saw_err = false;
        'outer: for _ in 0..32 {
            let c_out = client.pop_outbound_datagrams();
            for dg in &c_out {
                let _ = server.feed_datagram(dg);
            }
            let s_out = server.pop_outbound_datagrams();
            for dg in &s_out {
                if client.feed_datagram(dg).is_err() {
                    saw_err = true;
                    break 'outer;
                }
            }
            if c_out.is_empty() && s_out.is_empty() {
                break;
            }
        }
        assert!(
            saw_err,
            "a default-configured DTLS 1.3 client must reject an expired chain"
        );
        assert!(!client.is_handshake_complete());
    }

    // ---------------------------------------------------------------
    // `no_std` has no wall clock. A client that verifies chains but pins
    // no `verification_time` would otherwise run the chain verification
    // with the date checks silently disabled — it must fail closed, even
    // for a certificate that IS inside its validity period, because
    // nothing can establish that. A pinned clock (the documented `no_std`
    // configuration) accepts the very same chain.
    // ---------------------------------------------------------------

    #[cfg(not(feature = "std"))]
    #[test]
    fn missing_clock_fails_closed_12() {
        let (der, key) = cert_with_validity(
            b"dtls12-noclock",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let server_cfg = Arc::new(
            PcServerConfig12::with_ecdsa(alloc::vec![der.clone()], key)
                .require_cookie_exchange(false),
        );
        let client = |cfg: PcClientConfig12| {
            let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-noclock-client", b"nonce", &[]);
            DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng)
        };
        let roots = || {
            let mut roots = RootCertStore::new();
            roots.add_der(der.clone()).unwrap();
            roots
        };

        // No `with_verification_time`: refused.
        let mut client_a = client(PcClientConfig12::new(roots(), "dtls.example"));
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-noclock-server", b"nonce", &[]);
        let mut server = DtlsServerConnection12::new(server_cfg.clone(), b"peer-a".to_vec(), srng);
        assert!(
            client_refuses_server_flight(&mut client_a, &mut server),
            "a no_std DTLS 1.2 client without a clock must not verify a chain"
        );

        // Control: the same chain with a pinned clock completes.
        let mut client_b = client(
            PcClientConfig12::new(roots(), "dtls.example")
                .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0)),
        );
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-noclock-server-2", b"nonce", &[]);
        let mut server = DtlsServerConnection12::new(server_cfg, b"peer-a".to_vec(), srng);
        assert!(pump_handshake(&mut client_b, &mut server));
    }

    #[cfg(not(feature = "std"))]
    #[test]
    fn missing_clock_fails_closed_13() {
        let (der, key) = cert_with_validity(
            b"dtls13-noclock",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let server_cfg =
            Arc::new(PcServerConfig13::with_ecdsa(alloc::vec![der.clone()], key).with_no_cookie());
        let client = |cfg: PcClientConfig13| {
            let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-noclock-client", b"nonce", &[]);
            DtlsClientConnection13::new(cfg, b"client-addr".to_vec(), &mut crng)
        };
        let roots = || {
            let mut roots = RootCertStore::new();
            roots.add_der(der.clone()).unwrap();
            roots
        };

        // No `with_verification_time`: the (encrypted, authenticated)
        // Certificate is refused with `BadCertificate`.
        let mut client_a = client(PcClientConfig13::new(roots(), "dtls.example"));
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-noclock-server", b"nonce", &[]);
        let mut server = DtlsServerConnection13::new(server_cfg.clone(), b"peer-a".to_vec(), srng);
        for dg in &client_a.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        let results: Vec<_> = server
            .pop_outbound_datagrams()
            .iter()
            .map(|dg| client_a.feed_datagram(dg))
            .collect();
        assert!(
            results.contains(&Err(Error::BadCertificate)),
            "a no_std DTLS 1.3 client without a clock must not verify a chain: {results:?}"
        );
        assert!(!client_a.is_handshake_complete());

        // Control: the same chain with a pinned clock completes.
        let mut client_b = client(
            PcClientConfig13::new(roots(), "dtls.example")
                .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0)),
        );
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-noclock-server-2", b"nonce", &[]);
        let mut server = DtlsServerConnection13::new(server_cfg, b"peer-a".to_vec(), srng);
        assert!(pump_handshake_13_local(&mut client_b, &mut server));
    }

    // ---------------------------------------------------------------
    // HIGH 2 — the HVR / HRR cookie must be bound to the client address.
    //
    // An unbound cookie proves only that SOMEONE completed one round trip
    // with these ClientHello bytes. An attacker harvests one from their
    // own address and replays that CH2 from arbitrary spoofed sources for
    // the cookie's lifetime, turning the server into a ~15-30x UDP
    // reflector that burns one asymmetric signature per spoofed packet.
    // ---------------------------------------------------------------

    #[test]
    fn cookie_is_bound_to_peer_address() {
        let cg = CookieGenerator::new([0x5c; 32]);
        let random = [7u8; 32];
        let fp = [9u8; 32];
        let cookie = cg.generate(b"peer-a", &random, &fp, 100);
        assert!(
            cg.validate(b"peer-a", &random, &fp, 100, &cookie),
            "cookie must validate for the address it was minted for"
        );
        assert!(
            !cg.validate(b"peer-b", &random, &fp, 100, &cookie),
            "a cookie minted for address A must NOT validate for address B"
        );
        // An empty address is just another address, not a wildcard.
        assert!(!cg.validate(b"", &random, &fp, 100, &cookie));
    }

    #[test]
    fn cookie_required_with_empty_peer_addr_fails_closed_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg
            .with_cookie_secret([0xa5; 32])
            .require_cookie_exchange(true);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls12-noaddr", b"nonce", &[]);
        // Empty peer address: the caller never told us who this is.
        let mut server = DtlsServerConnection12::new(Arc::new(server_cfg), Vec::new(), srng);

        let c1 = client.pop_outbound_datagrams();
        assert!(!c1.is_empty());
        let mut saw_err = false;
        for dg in &c1 {
            if matches!(server.feed_datagram(dg), Err(Error::InappropriateState)) {
                saw_err = true;
            }
        }
        assert!(
            saw_err,
            "cookie-required server with no peer address must fail closed"
        );
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "no cookie may be minted, and no flight emitted, without an address"
        );
    }

    #[test]
    fn cookie_required_with_empty_peer_addr_fails_closed_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client13_local(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-noaddr", b"nonce", &[]);
        let mut server = DtlsServerConnection13::new(Arc::new(server_cfg), Vec::new(), srng);

        let c1 = client.pop_outbound_datagrams();
        assert!(!c1.is_empty());
        let mut saw_err = false;
        for dg in &c1 {
            if matches!(server.feed_datagram(dg), Err(Error::InappropriateState)) {
                saw_err = true;
            }
        }
        assert!(
            saw_err,
            "cookie-required server with no peer address must fail closed"
        );
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "no cookie may be minted, and no flight emitted, without an address"
        );
    }

    #[test]
    fn cookie_harvested_at_one_address_is_useless_at_another_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = Arc::new(
            server_cfg
                .with_cookie_secret([0xa5; 32])
                .require_cookie_exchange(true),
        );
        let mut client = make_client(&cert);

        // The attacker's own connection: complete one honest round trip
        // from `peer-a` to harvest a valid cookie.
        let arng = HmacDrbg::<Sha256>::new(b"dtls12-addr-a", b"nonce", &[]);
        let mut server_a =
            DtlsServerConnection12::new(server_cfg.clone(), b"peer-a".to_vec(), arng);
        for dg in &client.pop_outbound_datagrams() {
            server_a.feed_datagram(dg).unwrap();
        }
        let hvr = server_a.pop_outbound_datagrams();
        assert!(!hvr.is_empty(), "server should emit HelloVerifyRequest");
        for dg in &hvr {
            client.feed_datagram(dg).unwrap();
        }
        let ch2 = client.pop_outbound_datagrams();
        assert!(
            !ch2.is_empty(),
            "client should emit CH2 carrying the cookie"
        );

        // Now replay that exact CH2 at a server instance whose peer address
        // is the SPOOFING VICTIM's. It must not be accepted, and above all
        // must not produce a server flight aimed at that victim.
        let brng = HmacDrbg::<Sha256>::new(b"dtls12-addr-b", b"nonce", &[]);
        let mut server_b = DtlsServerConnection12::new(server_cfg, b"peer-b".to_vec(), brng);
        for dg in &ch2 {
            // Unauthenticated epoch-0 input: a cookie mismatch is a silent
            // drop, never fatal.
            server_b.feed_datagram(dg).unwrap();
        }
        assert!(
            server_b.pop_outbound_datagrams().is_empty(),
            "a cookie minted for peer-a must not buy a flight aimed at peer-b"
        );
        assert!(!server_b.is_handshake_complete());
    }

    #[test]
    fn cookie_harvested_at_one_address_is_useless_at_another_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = Arc::new(server_cfg.with_cookie_secret([0xa5; 32]));
        let mut client = make_client13_local(&cert);

        let arng = HmacDrbg::<Sha256>::new(b"dtls13-addr-a", b"nonce", &[]);
        let mut server_a =
            DtlsServerConnection13::new(server_cfg.clone(), b"peer-a".to_vec(), arng);
        for dg in &client.pop_outbound_datagrams() {
            server_a.feed_datagram(dg).unwrap();
        }
        let hrr = server_a.pop_outbound_datagrams();
        assert!(!hrr.is_empty(), "server should emit a cookie HRR");
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        let ch2 = client.pop_outbound_datagrams();
        assert!(
            !ch2.is_empty(),
            "client should emit CH2 carrying the cookie"
        );

        let brng = HmacDrbg::<Sha256>::new(b"dtls13-addr-b", b"nonce", &[]);
        let mut server_b = DtlsServerConnection13::new(server_cfg, b"peer-b".to_vec(), brng);
        for dg in &ch2 {
            server_b.feed_datagram(dg).unwrap();
        }
        assert!(
            server_b.pop_outbound_datagrams().is_empty(),
            "a cookie minted for peer-a must not buy a flight aimed at peer-b"
        );
        assert!(!server_b.is_handshake_complete());
    }

    // ---------------------------------------------------------------
    // MEDIUM 3 — one spoofed fragment must not wedge reassembly forever.
    //
    // The in-progress map used to be keyed on `message_seq` alone, so the
    // FIRST fragment seen pinned `(msg_type, total_length)` for that
    // sequence number. A single spoofed epoch-0 fragment claiming a huge
    // `total_length` therefore starved the genuine message permanently:
    // every real fragment mismatched and was dropped, and nothing ever
    // evicted the poisoned entry.
    // ---------------------------------------------------------------

    /// Builds one raw DTLS handshake fragment header + body.
    fn raw_fragment(
        msg_type: u8,
        total_length: u32,
        message_seq: u16,
        fragment_offset: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(msg_type);
        out.extend_from_slice(&total_length.to_be_bytes()[1..]);
        out.extend_from_slice(&message_seq.to_be_bytes());
        out.extend_from_slice(&fragment_offset.to_be_bytes()[1..]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn conflicting_first_fragment_does_not_wedge_reassembly() {
        let mut r = Reassembler::new();

        // Spoofed: message_seq 0 claiming a 32 KiB ClientHello, of which
        // exactly one byte is ever delivered. It can never complete.
        let poison = raw_fragment(hs_type::CLIENT_HELLO, 32 * 1024, 0, 0, &[0xAA]);
        assert!(r.feed(read_fragment(&poison).unwrap()).is_none());

        // Genuine message at the same message_seq, with the real length.
        let mut good = Vec::new();
        write_message(&mut good, hs_type::CLIENT_HELLO, 0, b"genuine-body", 0);
        let got = r.feed(read_fragment(&good).unwrap());
        assert_eq!(
            got,
            Some((hs_type::CLIENT_HELLO, b"genuine-body".to_vec())),
            "a poisoned candidate must not starve the genuine message"
        );

        // The losing candidate is evicted once the queue head advances, so
        // it cannot hold a slot of the `max_in_progress` budget forever.
        let mut next = Vec::new();
        write_message(&mut next, hs_type::CLIENT_HELLO, 1, b"second", 0);
        assert_eq!(
            r.feed(read_fragment(&next).unwrap()),
            Some((hs_type::CLIENT_HELLO, b"second".to_vec()))
        );
    }

    #[test]
    fn conflicting_msg_type_claims_coexist() {
        let mut r = Reassembler::new();
        // Same message_seq, same length, different type: still two distinct
        // candidates, so the genuine one still completes.
        let poison = raw_fragment(0x63, 5, 0, 0, b"XX");
        assert!(r.feed(read_fragment(&poison).unwrap()).is_none());
        let mut good = Vec::new();
        write_message(&mut good, hs_type::CLIENT_HELLO, 0, b"hello", 0);
        assert_eq!(
            r.feed(read_fragment(&good).unwrap()),
            Some((hs_type::CLIENT_HELLO, b"hello".to_vec()))
        );
    }

    #[test]
    fn clear_drops_partials_but_keeps_expected_seq() {
        let mut r = Reassembler::new();
        let partial = raw_fragment(hs_type::CLIENT_HELLO, 8, 0, 0, b"abcd");
        assert!(r.feed(read_fragment(&partial).unwrap()).is_none());
        r.clear();
        assert_eq!(r.expected_msg_seq(), 0);
        // A fresh, complete message at the same seq still lands.
        let mut good = Vec::new();
        write_message(&mut good, hs_type::CLIENT_HELLO, 0, b"whole", 0);
        assert_eq!(
            r.feed(read_fragment(&good).unwrap()),
            Some((hs_type::CLIENT_HELLO, b"whole".to_vec()))
        );
    }

    /// `clear_if_stalled` keeps partials that grew since the previous call
    /// (the peer's flight is trickling in), tolerates one fire without
    /// progress (a lossy round trip), and drops them on the second
    /// consecutive stalled fire (the flight has stopped; a poisoned
    /// candidate must not outlive the retry).
    #[test]
    fn clear_if_stalled_keeps_growing_partials_and_drops_stale_ones() {
        let mut r = Reassembler::new();
        let first = raw_fragment(hs_type::CLIENT_HELLO, 8, 0, 0, b"abcd");
        assert!(r.feed(read_fragment(&first).unwrap()).is_none());
        r.clear_if_stalled(); // bytes arrived: kept, strike count reset
        // A duplicate of already-held bytes is not progress …
        assert!(r.feed(read_fragment(&first).unwrap()).is_none());
        r.clear_if_stalled(); // … but a single stalled fire still keeps it.
        let second = raw_fragment(hs_type::CLIENT_HELLO, 8, 0, 4, b"efgh");
        assert_eq!(
            r.feed(read_fragment(&second).unwrap()),
            Some((hs_type::CLIENT_HELLO, b"abcdefgh".to_vec()))
        );
        // Next message: two consecutive stalled fires drop the partial.
        let partial = raw_fragment(hs_type::CLIENT_HELLO, 8, 1, 0, b"abcd");
        assert!(r.feed(read_fragment(&partial).unwrap()).is_none());
        r.clear_if_stalled(); // progressed: kept
        r.clear_if_stalled(); // stalled once: kept
        r.clear_if_stalled(); // stalled twice: dropped
        let tail = raw_fragment(hs_type::CLIENT_HELLO, 8, 1, 4, b"efgh");
        assert!(
            r.feed(read_fragment(&tail).unwrap()).is_none(),
            "the stale partial must have been dropped"
        );
        assert_eq!(r.expected_msg_seq(), 1);
    }

    /// End-to-end: a single spoofed epoch-0 ClientHello fragment injected
    /// at the DTLS 1.3 server's pre-cookie reassembler (source address =
    /// the victim client's) must not stop the genuine handshake.
    #[test]
    fn spoofed_ch_fragment_does_not_wedge_server_13() {
        use crate::dtls::record;
        use crate::tls::{ContentType, ProtocolVersion};

        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client13_local(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-wedge", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"peer-a".to_vec(), srng);

        // The poison datagram: message_seq 0, one byte of a claimed CH at
        // the pre-cookie length ceiling (8 KiB), so it IS admitted to the
        // fragment buffer and can never complete.
        let poison_frag = raw_fragment(hs_type::CLIENT_HELLO, 8 * 1024, 0, 0, &[0xAA]);
        let mut poison_dg = Vec::new();
        record::write_record(
            &mut poison_dg,
            ContentType::Handshake,
            ProtocolVersion::DTLSv1_2,
            0,
            0,
            &poison_frag,
        )
        .unwrap();
        server
            .feed_datagram(&poison_dg)
            .expect("spoofed epoch-0 input must never be fatal");
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "an incomplete CH must not produce any flight"
        );

        // Now the genuine handshake, on the very same connection.
        assert!(
            pump_handshake_13_local(&mut client, &mut server),
            "a spoofed fragment must not wedge the genuine handshake"
        );
    }

    // --- local copies of the DTLS 1.3 helpers (the ones in `mod dtls13`
    // --- are private to that module).

    fn make_server13_local() -> (PcServerConfig13, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"dtls13-sec-key", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("dtls.example");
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
            &["dtls.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (
            PcServerConfig13::with_ecdsa(alloc::vec![der.clone()], key),
            der,
        )
    }

    fn make_client13_local(server_cert: &[u8]) -> DtlsClientConnection13 {
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert.to_vec()).unwrap();
        let cfg = PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0));
        let mut crng = HmacDrbg::<Sha256>::new(b"dtls13-sec-client", b"nonce", &[]);
        DtlsClientConnection13::new(cfg, b"client-addr".to_vec(), &mut crng)
    }

    fn pump_handshake_13_local<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection13,
        server: &mut DtlsServerConnection13<R>,
    ) -> bool {
        for _ in 0..32 {
            let c_out = client.pop_outbound_datagrams();
            for dg in &c_out {
                server.feed_datagram(dg).unwrap();
            }
            let s_out = server.pop_outbound_datagrams();
            for dg in &s_out {
                client.feed_datagram(dg).unwrap();
            }
            if c_out.is_empty() && s_out.is_empty() {
                break;
            }
        }
        client.is_handshake_complete() && server.is_handshake_complete()
    }

    // ---------------------------------------------------------------
    // LOW 5 — DTLS 1.3 `send()` must cap the plaintext length rather than
    // let the record's u16 length field truncate silently.
    // ---------------------------------------------------------------

    #[test]
    fn oversized_send_is_rejected_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = make_client13_local(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"dtls13-oversize", b"nonce", &[]);
        let mut server =
            DtlsServerConnection13::new(Arc::new(server_cfg), b"peer-a".to_vec(), srng);
        assert!(pump_handshake_13_local(&mut client, &mut server));

        let big = alloc::vec![0u8; (1 << 14) + 1];
        assert!(matches!(client.send(&big), Err(Error::RecordOverflow)));
        assert!(matches!(server.send(&big), Err(Error::RecordOverflow)));
        // The boundary value itself is still accepted.
        let ok = alloc::vec![0u8; 1 << 14];
        assert!(client.send(&ok).is_ok());
    }
}

/// Regression tests for the DTLS security audit follow-up (2026-09,
/// findings DTLS-M1 / L1..L7 / I4). Each test is the auditor's
/// reproduction turned around: the exploit input is fed and the engine is
/// required to keep working.
mod audit_2026_09 {
    use super::*;
    use crate::dtls::record;
    use crate::dtls::{
        ClientConfig13Internal as PcClientConfig13, DtlsClientConnection13, DtlsServerConnection13,
        ServerConfig13Internal as PcServerConfig13,
    };
    use crate::tls::codec::{CipherSuite, NamedGroup, hs_type};
    use crate::tls::{ContentType, Error, ProtocolVersion};

    fn make_server13_local() -> (PcServerConfig13, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"dtls13-audit-key", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("dtls.example");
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
            &["dtls.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (
            PcServerConfig13::with_ecdsa(alloc::vec![der.clone()], key),
            der,
        )
    }

    fn client13_cfg(server_cert: &[u8]) -> PcClientConfig13 {
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert.to_vec()).unwrap();
        PcClientConfig13::new(roots, "dtls.example")
            .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0))
    }

    fn client13(cfg: PcClientConfig13, seed: &[u8]) -> DtlsClientConnection13 {
        let mut crng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        DtlsClientConnection13::new(cfg, b"peer-a".to_vec(), &mut crng)
    }

    fn server13(cfg: PcServerConfig13, seed: &[u8]) -> DtlsServerConnection13<HmacDrbg<Sha256>> {
        let srng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        DtlsServerConnection13::new(Arc::new(cfg), b"peer-a".to_vec(), srng)
    }

    fn pump13<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection13,
        server: &mut DtlsServerConnection13<R>,
    ) -> bool {
        for _ in 0..32 {
            let c_out = client.pop_outbound_datagrams();
            for dg in &c_out {
                server.feed_datagram(dg).unwrap();
            }
            let s_out = server.pop_outbound_datagrams();
            for dg in &s_out {
                client.feed_datagram(dg).unwrap();
            }
            if c_out.is_empty() && s_out.is_empty() {
                break;
            }
        }
        client.is_handshake_complete() && server.is_handshake_complete()
    }

    /// Exchanges one application-data round trip in both directions.
    fn app_data_round_trip<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection13,
        server: &mut DtlsServerConnection13<R>,
    ) {
        client.send(b"ping").unwrap();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping");
        server.send(b"pong").unwrap();
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong");
    }

    /// Raw DTLS handshake fragment: 12-byte header + body.
    fn raw_fragment(
        msg_type: u8,
        total_length: u32,
        message_seq: u16,
        fragment_offset: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(msg_type);
        out.extend_from_slice(&total_length.to_be_bytes()[1..]);
        out.extend_from_slice(&message_seq.to_be_bytes());
        out.extend_from_slice(&fragment_offset.to_be_bytes()[1..]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(body);
        out
    }

    /// Splits a plaintext record carrying several handshake fragments
    /// (the client packs a fragmented CH into ONE record) into one
    /// datagram per fragment, so a test can interleave other traffic.
    fn split_record_fragments(dg: &[u8]) -> Vec<Vec<u8>> {
        let body = &dg[13..];
        let mut out = Vec::new();
        let mut off = 0;
        let mut seq = 100u64;
        while off < body.len() {
            let flen = ((body[off + 9] as usize) << 16)
                | ((body[off + 10] as usize) << 8)
                | body[off + 11] as usize;
            let end = off + 12 + flen;
            out.push(plain_record(seq, &body[off..end]));
            seq += 1;
            off = end;
        }
        out
    }

    /// Wraps `fragment` in one plaintext (epoch 0) DTLS record.
    fn plain_record(seq: u64, fragment: &[u8]) -> Vec<u8> {
        let mut dg = Vec::new();
        record::write_record(
            &mut dg,
            ContentType::Handshake,
            ProtocolVersion::DTLSv1_2,
            0,
            seq,
            fragment,
        )
        .unwrap();
        dg
    }

    // -----------------------------------------------------------------
    // DTLS-M1: a spoofed epoch-0 ClientHello fragment must not be able to
    // seed the pre-cookie reassembler's expected message_seq.
    // -----------------------------------------------------------------

    /// One spoofed CH fragment with `message_seq` 1..=8 used to pin the
    /// pre-cookie buffer's head at that value, after which the genuine
    /// CH1 (seq 0) / CH2 (seq 1) were dropped as stale for ever.
    #[test]
    fn spoofed_msg_seq_fragment_does_not_wedge_pre_cookie_server_13() {
        for poison_seq in 1..=8u16 {
            let (server_cfg, cert) = make_server13_local();
            let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
            let mut client = client13(client13_cfg(&cert), b"m1-client");
            let mut server = server13(server_cfg, b"m1-server");

            let poison = raw_fragment(hs_type::CLIENT_HELLO, 64, poison_seq, 0, &[0xAA]);
            server.feed_datagram(&plain_record(0, &poison)).unwrap();
            assert!(server.pop_outbound_datagrams().is_empty());

            assert!(
                pump13(&mut client, &mut server),
                "poison message_seq {poison_seq} wedged the server"
            );
            app_data_round_trip(&mut client, &mut server);
        }
    }

    /// Reassembles the client's epoch-0 ClientHello body from its
    /// datagrams (a multi-share CH spans several fragments).
    fn client_hello_body(dgs: &[Vec<u8>]) -> Vec<u8> {
        use crate::dtls::reassembly::read_fragment;
        let mut body = Vec::new();
        for dg in dgs {
            let mut rec_off = 0;
            while rec_off < dg.len() {
                let rec = record::read_record(&dg[rec_off..]).unwrap().unwrap();
                rec_off += rec.len;
                let mut off = 0;
                while off < rec.fragment.len() {
                    let f = read_fragment(&rec.fragment[off..]).unwrap();
                    assert_eq!(f.msg_type, hs_type::CLIENT_HELLO);
                    body.resize(f.total_length as usize, 0);
                    let at = f.fragment_offset as usize;
                    body[at..at + f.fragment.len()].copy_from_slice(f.fragment);
                    off += f.len;
                }
            }
        }
        body
    }

    /// Grows a DTLS ClientHello body to exactly `target` bytes with a
    /// trailing `padding` extension (RFC 7685).
    fn pad_client_hello(body: &[u8], target: usize) -> Vec<u8> {
        let mut p = 2 + 32; // legacy_version, random
        p += 1 + body[p] as usize; // legacy_session_id
        p += 1 + body[p] as usize; // legacy_cookie
        p += 2 + u16::from_be_bytes([body[p], body[p + 1]]) as usize; // cipher_suites
        p += 1 + body[p] as usize; // legacy_compression_methods
        let pad = target - body.len() - 4;
        let mut out = body.to_vec();
        let ext_len = u16::from_be_bytes([out[p], out[p + 1]]) as usize + 4 + pad;
        out[p..p + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());
        out.extend_from_slice(&[0x00, 0x15]);
        out.extend_from_slice(&(pad as u16).to_be_bytes());
        out.resize(target, 0);
        out
    }

    /// Pre-cookie memory: every candidate in the pre-cookie fragment
    /// buffer is allocated to its CLAIMED length on its first fragment, so
    /// `PRE_COOKIE_MAX_CH_LEN` is what one tiny spoofed datagram can pin
    /// (times `PRE_COOKIE_MAX_IN_PROGRESS`). The ceiling is 8 KiB: a
    /// genuine ClientHello padded to exactly that size is still served,
    /// one byte more is dropped before anything is buffered — and the
    /// crate's own default multi-share offer stays far below it.
    #[test]
    fn pre_cookie_client_hello_length_ceiling_13() {
        let (_, cert) = make_server13_local();
        let mut client = client13(client13_cfg(&cert), b"ch-ceiling-client");
        let body = client_hello_body(&client.pop_outbound_datagrams());
        assert!(
            body.len() < 2 * 1024,
            "the default ML-KEM offer is well below the ceiling ({} bytes)",
            body.len()
        );

        let served = |target: usize, seed: &[u8]| -> bool {
            let (server_cfg, _) = make_server13_local();
            let mut server = server13(server_cfg.with_cookie_secret([0xa5; 32]), seed);
            let padded = pad_client_hello(&body, target);
            for (i, chunk) in padded.chunks(1000).enumerate() {
                let frag = raw_fragment(
                    hs_type::CLIENT_HELLO,
                    target as u32,
                    0,
                    (i * 1000) as u32,
                    chunk,
                );
                server
                    .feed_datagram(&plain_record(i as u64, &frag))
                    .unwrap();
            }
            // With a cookie secret, an accepted CH1 is answered with an HRR.
            !server.pop_outbound_datagrams().is_empty()
        };
        assert!(
            served(8 * 1024, b"ch-ceiling-at"),
            "a fragmented ClientHello at the ceiling must be served"
        );
        assert!(
            !served(8 * 1024 + 1, b"ch-ceiling-over"),
            "a ClientHello claim above the ceiling must be dropped"
        );
    }

    /// Slot exhaustion: `PRE_COOKIE_MAX_IN_PROGRESS` spoofed partial
    /// claims at BOTH legitimate sequence numbers (0 and 1), each with a
    /// distinct claimed length so they are distinct candidates. A genuine
    /// client whose ClientHello is fragmented (the default ML-KEM offer is
    /// ~1.4 KiB, i.e. two fragments) must still complete: FIFO eviction
    /// recycles the junk.
    #[test]
    fn pre_cookie_slot_exhaustion_does_not_wedge_server_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = client13(client13_cfg(&cert), b"m1b-client");
        let mut server = server13(server_cfg, b"m1b-server");

        // The genuine CH really is fragmented, otherwise the fast path
        // would sidestep the buffer and prove nothing. Since DTLS-I5 each
        // fragment is its own record and datagram.
        let ch = client.pop_outbound_datagrams();
        assert!(ch.len() >= 2, "expected a fragmented ClientHello");
        for dg in &ch {
            assert_eq!(split_record_fragments(dg).len(), 1);
        }

        let mut seq = 0u64;
        for msg_seq in [0u16, 1] {
            for i in 0..4u32 {
                let junk = raw_fragment(hs_type::CLIENT_HELLO, 2000 + i, msg_seq, 0, &[0xAA]);
                server.feed_datagram(&plain_record(seq, &junk)).unwrap();
                seq += 1;
            }
        }
        assert!(server.pop_outbound_datagrams().is_empty());

        for dg in &ch {
            server.feed_datagram(dg).unwrap();
        }
        let hrr = server.pop_outbound_datagrams();
        assert!(
            !hrr.is_empty(),
            "server must answer the genuine fragmented CH with an HRR"
        );
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump13(&mut client, &mut server));
        app_data_round_trip(&mut client, &mut server);
    }

    /// A spoofed *complete* CH that fails validation (bogus cookie) must
    /// not flush a genuine fragmented CH that is mid-reassembly.
    #[test]
    fn rejected_complete_ch_keeps_partial_genuine_ch_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = client13(client13_cfg(&cert), b"m1c-client");
        let mut server = server13(server_cfg, b"m1c-server");

        // One record (and datagram) per fragment since DTLS-I5.
        let ch = client.pop_outbound_datagrams();
        assert!(ch.len() >= 2, "expected a fragmented ClientHello");
        server.feed_datagram(&ch[0]).unwrap();
        // Spoofed complete CH: body is garbage, so it fails to decode and
        // is dropped silently.
        let bogus = raw_fragment(hs_type::CLIENT_HELLO, 8, 0, 0, &[0xFF; 8]);
        server.feed_datagram(&plain_record(99, &bogus)).unwrap();
        assert!(server.pop_outbound_datagrams().is_empty());
        for dg in &ch[1..] {
            server.feed_datagram(dg).unwrap();
        }
        let hrr = server.pop_outbound_datagrams();
        assert!(!hrr.is_empty(), "genuine CH must still complete reassembly");
        for dg in &hrr {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump13(&mut client, &mut server));
    }

    // -----------------------------------------------------------------
    // DTLS-L1: the DTLS 1.3 server must not pin any state for a CH2
    // that still fails key agreement.
    // -----------------------------------------------------------------

    /// A replayed CH2 (valid cookie) with the X25519 share zeroed fails
    /// key agreement. Nothing may be pinned: the genuine CH2 must still be
    /// accepted, and a follow-up spoofed plaintext handshake fragment must
    /// be a silent drop, not a fatal error.
    #[test]
    fn corrupted_share_ch2_variant_does_not_pin_server_state_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut cfg = client13_cfg(&cert);
        cfg.groups = alloc::vec![NamedGroup::X25519];
        let mut client = client13(cfg, b"l1-client");
        let mut server = server13(server_cfg, b"l1-server");

        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        let c2 = client.pop_outbound_datagrams();
        assert_eq!(c2.len(), 1);
        let ch2 = c2[0].clone();
        // key_share ext: 00 33 | len | shares_len | 00 1d | 00 20 | 32 bytes
        let pos = ch2
            .windows(4)
            .position(|w| w == [0x00, 0x1d, 0x00, 0x20])
            .expect("x25519 share");
        let mut bad = ch2.clone();
        for b in &mut bad[pos + 4..pos + 36] {
            *b = 0;
        }
        assert_eq!(server.feed_datagram(&bad), Ok(()));
        assert!(server.pop_outbound_datagrams().is_empty());

        // A spoofed plaintext handshake fragment (which used to hit the
        // prematurely allocated reassembler and surface UnexpectedMessage).
        let spoof = raw_fragment(hs_type::FINISHED, 0, 2, 0, &[]);
        assert_eq!(server.feed_datagram(&plain_record(9, &spoof)), Ok(()));
        assert!(server.pop_outbound_datagrams().is_empty());

        // Genuine CH2 now completes the handshake.
        server.feed_datagram(&ch2).unwrap();
        let flight = server.pop_outbound_datagrams();
        assert!(!flight.is_empty(), "server must answer the genuine CH2");
        for dg in &flight {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump13(&mut client, &mut server));

        // Once the handshake state exists, plaintext handshake fragments
        // are still a silent drop.
        assert_eq!(server.feed_datagram(&plain_record(10, &spoof)), Ok(()));
        app_data_round_trip(&mut client, &mut server);
    }

    // -----------------------------------------------------------------
    // DTLS-L2: the DTLS 1.2 server must validate a cookie-bearing CH2
    // completely before touching the transcript / reassembler.
    // -----------------------------------------------------------------

    /// Locates the `extended_master_secret` extension inside a DTLS CH
    /// datagram, returning `(ems_ext_offset, extensions_len_offset)`.
    fn find_ems_in_dtls12_ch(ch: &[u8]) -> (usize, usize) {
        // record(13) + hs header(12) = 25; then version(2) random(32).
        let mut w = 25 + 2 + 32;
        w += 1 + ch[w] as usize; // session id
        w += 1 + ch[w] as usize; // cookie
        let csl = u16::from_be_bytes([ch[w], ch[w + 1]]) as usize;
        w += 2 + csl;
        w += 1 + ch[w] as usize; // compression
        let ext_len_at = w;
        w += 2;
        while w < ch.len() {
            let ty = u16::from_be_bytes([ch[w], ch[w + 1]]);
            let l = u16::from_be_bytes([ch[w + 2], ch[w + 3]]) as usize;
            if ty == 0x0017 {
                return (w, ext_len_at);
            }
            w += 4 + l;
        }
        panic!("no extended_master_secret extension");
    }

    fn bump16(b: &mut [u8], at: usize) {
        let v = u16::from_be_bytes([b[at], b[at + 1]]) + 1;
        b[at..at + 2].copy_from_slice(&v.to_be_bytes());
    }

    fn bump24(b: &mut [u8], at: usize) {
        let v = (((b[at] as u32) << 16) | ((b[at + 1] as u32) << 8) | b[at + 2] as u32) + 1;
        b[at] = (v >> 16) as u8;
        b[at + 1] = (v >> 8) as u8;
        b[at + 2] = v as u8;
    }

    /// A replayed CH2 (valid cookie) whose `extended_master_secret` body
    /// was made non-empty used to be rejected only AFTER the transcript
    /// had absorbed it, so the genuine CH2 then appended a second CH and
    /// the client's Finished could never verify.
    #[test]
    fn replayed_ch2_variant_does_not_poison_transcript_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"l2-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        let c2 = client.pop_outbound_datagrams();
        let ch2 = c2[0].clone();

        // Attacker's variant: EMS extension (0x0017, len 0) -> len 1, body [0].
        let (pos, ext_len_at) = find_ems_in_dtls12_ch(&ch2);
        let mut bad = ch2.clone();
        bad[pos + 3] = 1;
        bad.insert(pos + 4, 0x00);
        bump16(&mut bad, 11); // record length
        bump24(&mut bad, 14); // handshake total_length
        bump24(&mut bad, 22); // fragment_length
        bump16(&mut bad, ext_len_at); // extensions length
        assert_eq!(server.feed_datagram(&bad), Ok(()));
        assert!(
            server.pop_outbound_datagrams().is_empty(),
            "variant must not produce a flight"
        );

        // Genuine CH2 → full handshake, both directions of app data.
        for dg in &c2 {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert!(server.is_handshake_complete());
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert!(client.is_handshake_complete());
        client.send(b"hello").unwrap();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"hello");
    }

    /// Removes the (empty-bodied) `extended_master_secret` extension from a
    /// single-datagram DTLS 1.2 ClientHello, fixing up the record, handshake,
    /// fragment and extensions lengths.
    fn strip_ems_from_dtls12_ch(ch: &[u8]) -> Vec<u8> {
        fn dec16(b: &mut [u8], at: usize) {
            let v = u16::from_be_bytes([b[at], b[at + 1]]) - 4;
            b[at..at + 2].copy_from_slice(&v.to_be_bytes());
        }
        fn dec24(b: &mut [u8], at: usize) {
            let v = (((b[at] as u32) << 16) | ((b[at + 1] as u32) << 8) | b[at + 2] as u32) - 4;
            b[at] = (v >> 16) as u8;
            b[at + 1] = (v >> 8) as u8;
            b[at + 2] = v as u8;
        }
        let (pos, ext_len_at) = find_ems_in_dtls12_ch(ch);
        assert_eq!(&ch[pos..pos + 4], &[0x00, 0x17, 0x00, 0x00]);
        let mut out = ch.to_vec();
        out.drain(pos..pos + 4);
        dec16(&mut out, 11); // record length
        dec24(&mut out, 14); // handshake total_length
        dec24(&mut out, 22); // fragment_length
        dec16(&mut out, ext_len_at); // extensions length
        out
    }

    /// RFC 7627 §5.3: DTLS 1.2 inherits TLS 1.2's Extended Master Secret
    /// rules, which the engines used to offer and echo but never enforce. A
    /// server must refuse a ClientHello without the EMS offer, and a client
    /// must abort when its offer is not echoed — otherwise the master secret
    /// is not bound to the transcript (the triple-handshake family). Both
    /// only while `require_ems` (the default) is on, so legacy interop
    /// remains possible by opting out on both sides.
    #[test]
    fn extended_master_secret_is_enforced_12() {
        fn server(cfg: PcServerConfig12, seed: &[u8]) -> DtlsServerConnection12<HmacDrbg<Sha256>> {
            let srng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
            DtlsServerConnection12::new(Arc::new(cfg), b"client-addr".to_vec(), srng)
        }
        fn client(server_cert: &[u8], require_ems: bool) -> DtlsClientConnection12 {
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert.to_vec()).unwrap();
            let cfg = PcClientConfig12::new(roots, "dtls.example")
                .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0))
                .with_require_ems(require_ems);
            let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-ems-client", b"nonce", &[]);
            DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng)
        }

        // Server: a ClientHello without the EMS offer is dropped by default.
        let (server_cfg, cert) = make_server();
        let mut srv = server(server_cfg.require_cookie_exchange(false), b"ems-srv-1");
        let mut cli = client(&cert, true);
        let ch = cli.pop_outbound_datagrams().remove(0);
        assert_eq!(srv.feed_datagram(&strip_ems_from_dtls12_ch(&ch)), Ok(()));
        assert!(
            srv.pop_outbound_datagrams().is_empty(),
            "a ClientHello without the EMS offer must not be answered"
        );
        // The genuine hello (with EMS) is still accepted by that server.
        srv.feed_datagram(&ch).unwrap();
        assert!(!srv.pop_outbound_datagrams().is_empty());

        // Server opted out: the no-EMS hello is answered, and the ServerHello
        // carries no EMS echo — which a default client must refuse. The
        // server flight travels in plaintext, so the client treats the bad
        // ServerHello like any spoofable datagram: it is dropped rather than
        // fatal, and no client flight (ClientKeyExchange / Finished) follows.
        let (server_cfg, cert) = make_server();
        let mut srv = server(
            server_cfg
                .require_cookie_exchange(false)
                .with_require_ems(false),
            b"ems-srv-2",
        );
        let mut cli = client(&cert, true);
        let ch = cli.pop_outbound_datagrams().remove(0);
        srv.feed_datagram(&strip_ems_from_dtls12_ch(&ch)).unwrap();
        let flight = srv.pop_outbound_datagrams();
        assert!(!flight.is_empty());
        for dg in &flight {
            cli.feed_datagram(dg).unwrap();
        }
        assert!(
            cli.pop_outbound_datagrams().is_empty() && !cli.is_handshake_complete(),
            "client must not continue when its EMS offer is not echoed"
        );

        // A client that opted out accepts the un-echoed ServerHello and
        // continues with its own flight. (The handshake cannot be completed
        // here: the EMS offer was stripped on the wire, so the two
        // transcripts differ — a genuinely pre-RFC 7627 peer would omit it
        // from its own transcript too.)
        let (server_cfg, cert) = make_server();
        let mut srv = server(
            server_cfg
                .require_cookie_exchange(false)
                .with_require_ems(false),
            b"ems-srv-3",
        );
        let mut cli = client(&cert, false);
        let ch = cli.pop_outbound_datagrams().remove(0);
        srv.feed_datagram(&strip_ems_from_dtls12_ch(&ch)).unwrap();
        for dg in &srv.pop_outbound_datagrams() {
            cli.feed_datagram(dg).unwrap();
        }
        assert!(
            !cli.pop_outbound_datagrams().is_empty(),
            "an opted-out client must continue without the EMS echo"
        );
    }

    // -----------------------------------------------------------------
    // DTLS-L3: a lost final server flight (DTLS 1.2) must be recoverable.
    // -----------------------------------------------------------------

    /// The server's CCS+Finished is dropped. The client's retransmit timer
    /// re-sends its own flight; the server must answer the retransmitted
    /// Finished by re-sending its final flight (RFC 6347 §4.2.4), after
    /// which the client completes.
    #[test]
    fn lost_final_server_flight_is_recovered_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"l3-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        let s_final = server.pop_outbound_datagrams();
        assert!(server.is_handshake_complete());
        assert_eq!(s_final.len(), 2, "CCS + Finished");
        // ...lost on the wire (kept only to compare record headers below).

        // Client timer fires → its flight is retransmitted.
        let t = client.next_timeout().expect("client flight armed");
        client.on_timeout(t);
        let c_retx = client.pop_outbound_datagrams();
        assert!(!c_retx.is_empty());
        for dg in &c_retx {
            server.feed_datagram(dg).unwrap();
        }
        let s_retx = server.pop_outbound_datagrams();
        assert_eq!(s_retx.len(), 2, "server must re-send CCS + Finished");
        // Fresh record sequence numbers (RFC 6347 §4.1.2.6): the header's
        // 48-bit seq (bytes 5..11) must differ from the originals'.
        assert_ne!(&s_retx[0][5..11], &s_final[0][5..11], "CCS reused its seq");
        assert_ne!(
            &s_retx[1][5..11],
            &s_final[1][5..11],
            "Finished reused its seq"
        );
        assert_eq!(
            &s_retx[1][3..5],
            &s_final[1][3..5],
            "Finished must stay in epoch 1"
        );
        for dg in &s_retx {
            client.feed_datagram(dg).unwrap();
        }
        assert!(client.is_handshake_complete());
        assert!(client.next_timeout().is_none());

        // The connection is fully usable in both directions afterwards.
        client.send(b"after-loss").unwrap();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"after-loss");
        server.send(b"reply").unwrap();
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"reply");
        // Application data from the client proved it holds our Finished:
        // a replayed client Finished no longer triggers a re-send.
        for dg in &c_retx {
            server.feed_datagram(dg).unwrap();
        }
        assert!(server.pop_outbound_datagrams().is_empty());
    }

    /// The re-send trigger is bounded: a captured client Finished replayed
    /// over and over cannot make the server emit its final flight
    /// indefinitely.
    #[test]
    fn final_flight_resend_is_bounded_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"l3b-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        let c_final = client.pop_outbound_datagrams();
        for dg in &c_final {
            server.feed_datagram(dg).unwrap();
        }
        let _ = server.pop_outbound_datagrams();
        let mut resends = 0;
        for _ in 0..20 {
            for dg in &c_final {
                server.feed_datagram(dg).unwrap();
            }
            if !server.pop_outbound_datagrams().is_empty() {
                resends += 1;
            }
        }
        assert!(resends > 0 && resends < 20, "resends = {resends}");
        assert!(server.is_handshake_complete());
    }

    /// DTLS 1.3: the client's Finished (epoch 2) is lost AFTER the client
    /// switched its write keys to epoch 3. The retransmission must be
    /// re-encrypted under the retained epoch-2 keys with a fresh record
    /// number (RFC 9147 §4.2.1 / §4.5.3); the server then completes and
    /// its ACK for the re-sent copy releases the client's in-flight set.
    #[test]
    fn lost_client_finished_is_recovered_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_no_cookie();
        let mut client = client13(client13_cfg(&cert), b"l3c-client");
        let mut server = server13(server_cfg, b"l3c-server");
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert!(client.is_handshake_complete());
        // Client output: ACKs + its Finished. Drop it all.
        let lost = client.pop_outbound_datagrams();
        assert!(!lost.is_empty());
        assert!(!server.is_handshake_complete());

        let t = client.next_timeout().expect("Finished in flight");
        client.on_timeout(t);
        let retx = client.pop_outbound_datagrams();
        assert_eq!(retx.len(), 1, "only the Finished is retransmitted");
        let fin_original = lost
            .iter()
            .find(|dg| dg.len() == retx[0].len())
            .expect("Finished");
        assert_ne!(
            &retx[0], fin_original,
            "retransmit reused the record number"
        );
        for dg in &retx {
            server.feed_datagram(dg).unwrap();
        }
        assert!(
            server.is_handshake_complete(),
            "server must accept the re-encrypted Finished"
        );
        // The server's ACK names the re-sent copy; it must release it.
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert!(
            client.next_timeout().is_none(),
            "ACK of the re-sent copy must disarm the timer"
        );
        app_data_round_trip(&mut client, &mut server);
    }

    /// DTLS 1.2: the client's final flight (CKE + CCS + Finished) is lost;
    /// the timer-driven retransmission carries fresh epoch-0 sequence
    /// numbers for CKE/CCS and a fresh epoch-1 number for Finished, and
    /// the server completes on it.
    #[test]
    fn lost_client_final_flight_is_recovered_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"l3d-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        let lost = client.pop_outbound_datagrams();
        assert_eq!(lost.len(), 3, "CKE + CCS + Finished");
        let t = client.next_timeout().expect("flight armed");
        client.on_timeout(t);
        let retx = client.pop_outbound_datagrams();
        assert_eq!(retx.len(), 3);
        for (a, b) in retx.iter().zip(lost.iter()) {
            assert_eq!(&a[3..5], &b[3..5], "epoch must be preserved");
            assert_ne!(&a[5..11], &b[5..11], "record seq must be fresh");
        }
        for dg in &retx {
            server.feed_datagram(dg).unwrap();
        }
        assert!(server.is_handshake_complete());
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert!(client.is_handshake_complete());
    }

    // -----------------------------------------------------------------
    // DTLS-L4: DTLS 1.3 client-side cipher-suite / HRR checks.
    // -----------------------------------------------------------------

    /// The client offers only AES-256-GCM; a ServerHello patched to select
    /// AES-128-GCM (a crate-supported but NOT offered suite) must be
    /// rejected.
    #[test]
    fn client13_rejects_non_offered_suite_in_server_hello() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_no_cookie();
        let mut cfg = client13_cfg(&cert);
        cfg.cipher_suites = alloc::vec![CipherSuite(0x1302)];
        let mut client = client13(cfg, b"l4-client");
        let mut server = server13(server_cfg, b"l4-server");
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        let s = server.pop_outbound_datagrams();
        // The plaintext ServerHello (its ML-KEM share outgrows one MTU-sized
        // fragment, so since DTLS-I5 it spans the leading epoch-0 records);
        // the protected flight follows.
        let n_sh = s.iter().take_while(|dg| dg[0] < 32).count();
        assert!(n_sh >= 1);
        let mut sh = s[0].clone();
        assert_eq!(&sh[60..62], &[0x13, 0x02], "expected AES-256 suite in SH");
        sh[60] = 0x13;
        sh[61] = 0x01; // AES-128-GCM: never offered
        // Plaintext (epoch 0) input: a rejected SH is a silent drop. The
        // observable is that the CH is still retransmitted — an accepted
        // SH ends that — and that the genuine SH is still accepted
        // afterwards (nothing was pinned by the bad one).
        assert!(client.handshake_flight_pending());
        assert_eq!(client.feed_datagram(&sh), Ok(()));
        for dg in &s[1..n_sh] {
            assert_eq!(client.feed_datagram(dg), Ok(()));
        }
        assert!(
            client.handshake_flight_pending(),
            "patched ServerHello was accepted"
        );
        assert!(!client.is_handshake_complete());
        for dg in &s[..n_sh] {
            client.feed_datagram(dg).unwrap();
        }
        assert!(
            !client.handshake_flight_pending(),
            "genuine SH must release the CH"
        );
        for dg in &s[n_sh..] {
            client.feed_datagram(dg).unwrap();
        }
        assert!(pump13(&mut client, &mut server));
    }

    /// RFC 8446 §4.1.4: the ServerHello after an HRR must carry the same
    /// suite the HRR did. The HRR is patched to a different (offered)
    /// suite; the server's real SH then mismatches it.
    #[test]
    fn client13_rejects_server_hello_suite_differing_from_hrr() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut client = client13(client13_cfg(&cert), b"l4b-client");
        let mut server = server13(server_cfg, b"l4b-server");
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        let hrr = server.pop_outbound_datagrams();
        assert_eq!(hrr.len(), 1);
        let mut patched = hrr[0].clone();
        // ServerHello body: version(2) random(32) sid_len(1) suite(2) —
        // suite sits at 25 + 35.
        assert_eq!(&patched[60..62], &[0x13, 0x01], "server picks AES-128");
        patched[61] = 0x03; // ChaCha20-Poly1305: offered, but not what SH says
        client.feed_datagram(&patched).unwrap();
        // CH2 (with the cookie) → genuine SH with suite 0x1301.
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        let flight = server.pop_outbound_datagrams();
        assert!(!flight.is_empty());
        assert_eq!(&flight[0][60..62], &[0x13, 0x01]);
        // Silent drop (plaintext input): CH2 is still retransmitted and the
        // handshake never completes.
        assert!(client.handshake_flight_pending());
        assert_eq!(client.feed_datagram(&flight[0]), Ok(()));
        assert!(
            client.handshake_flight_pending(),
            "ServerHello with a suite differing from the HRR was accepted"
        );
        for dg in &flight[1..] {
            client.feed_datagram(dg).unwrap();
        }
        assert!(!pump13(&mut client, &mut server));
        assert!(!client.is_handshake_complete());
    }

    /// RFC 8446 §4.2.8: an HRR that selects a group CH1 already carried a
    /// `key_share` for is illegal_parameter.
    #[test]
    fn client13_rejects_hrr_selecting_already_offered_group() {
        use crate::tls::codec::{ExtensionType, ServerHello};
        const HRR_RANDOM: [u8; 32] = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
            0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
            0xC8, 0xA8, 0x33, 0x9C,
        ];
        let (_, cert) = make_server13_local();
        let mut cfg = client13_cfg(&cert);
        cfg.groups = alloc::vec![NamedGroup::X25519, NamedGroup::SECP256R1];
        let mut client = client13(cfg, b"l4c-client");
        let _ = client.pop_outbound_datagrams(); // CH1 carries both shares

        let build_hrr = |group: u16| -> Vec<u8> {
            let mut ks = Vec::new();
            ks.extend_from_slice(&group.to_be_bytes());
            let hrr = ServerHello {
                random: HRR_RANDOM,
                session_id: Vec::new(),
                cipher_suite: CipherSuite(0x1301),
                extensions: alloc::vec![
                    // RFC 9147 §5.3: an HRR selects `0xfefc` (DTLS-I1).
                    crate::dtls::server_supported_versions_dtls13(),
                    (ExtensionType::KEY_SHARE, ks),
                ],
            }
            .encode_dtls();
            let frag = raw_fragment(
                hs_type::SERVER_HELLO,
                (hrr.len() - 4) as u32,
                0,
                0,
                &hrr[4..],
            );
            plain_record(0, &frag)
        };
        // X25519 was offered with a share: illegal. Plaintext input, so
        // the rejection is a silent drop — no CH2 is produced and the CH1
        // retransmit timer stays armed.
        assert_eq!(
            client.feed_datagram(&build_hrr(NamedGroup::X25519.0)),
            Ok(())
        );
        assert!(
            client.pop_outbound_datagrams().is_empty(),
            "HRR selecting an already-offered group was accepted"
        );
        assert!(client.handshake_flight_pending());

        // Control: with only a P-256 share offered, an HRR for X25519 is
        // legitimate and yields a CH2 carrying exactly that share.
        let mut cfg = client13_cfg(&cert);
        cfg.groups = alloc::vec![NamedGroup::X25519, NamedGroup::SECP256R1];
        cfg.key_share_groups = Some(alloc::vec![NamedGroup::SECP256R1]);
        let mut client = client13(cfg, b"l4d-client");
        let _ = client.pop_outbound_datagrams();
        client
            .feed_datagram(&build_hrr(NamedGroup::X25519.0))
            .unwrap();
        let ch2 = client.pop_outbound_datagrams();
        assert_eq!(ch2.len(), 1);
        assert!(ch2[0].windows(4).any(|w| w == [0x00, 0x1d, 0x00, 0x20]));
    }

    /// A `server_name` or ALPN list the ClientHello cannot carry is refused
    /// when a client of either version is constructed. Each used to trip an
    /// encoder assertion and panic.
    #[test]
    fn unencodable_names_are_an_error_not_a_panic() {
        fn build12(name: &str, alpn: Vec<Vec<u8>>) -> Result<(), Error> {
            let cfg = PcClientConfig12::new(RootCertStore::new(), name).with_alpn(alpn);
            let mut rng = HmacDrbg::<Sha256>::new(b"long-names-12", b"nonce", &[]);
            DtlsClientConnection12::try_new(cfg, Vec::new(), &mut rng).map(drop)
        }
        fn build13(name: &str, alpn: Vec<Vec<u8>>) -> Result<(), Error> {
            let mut cfg = PcClientConfig13::new(RootCertStore::new(), name);
            cfg.alpn_protocols = alpn;
            let mut rng = HmacDrbg::<Sha256>::new(b"long-names-13", b"nonce", &[]);
            DtlsClientConnection13::try_new(cfg, Vec::new(), &mut rng).map(drop)
        }
        type Build = fn(&str, Vec<Vec<u8>>) -> Result<(), Error>;
        let refused = Err(Error::IllegalParameter);

        for build in [build12 as Build, build13] {
            assert_eq!(build(&"a".repeat(70_000), Vec::new()), refused);
            assert_eq!(build(&"a".repeat(256), Vec::new()), refused);
            build(&"a".repeat(255), Vec::new()).unwrap();
            build("", Vec::new()).unwrap();

            let h2 = b"h2".to_vec();
            let max = alloc::vec![b'x'; 255];
            let long = alloc::vec![b'x'; 256];
            assert_eq!(build("h", alloc::vec![h2.clone(), long]), refused);
            assert_eq!(build("h", alloc::vec![h2.clone(), Vec::new()]), refused);
            build("h", alloc::vec![h2, max.clone()]).unwrap();
            // Entries that are fine one by one, but not as a list.
            assert_eq!(build("h", alloc::vec![max.clone(); 256]), refused);
            // A list that fits its own extension, but not next to a long name.
            assert_eq!(
                build(&"a".repeat(255), alloc::vec![max; 255]),
                Err(Error::HandshakeFailure)
            );
        }
    }

    /// The retry hello of DTLS 1.3 is longer than the first by what the
    /// server asks for: the longest ALPN list a client accepts at
    /// construction still leaves room for the longest cookie a (plaintext,
    /// hence possibly forged) HelloRetryRequest can carry and for the
    /// longest key share it can ask for.
    #[test]
    fn hello_retry_request_cannot_overflow_the_retry_hello() {
        use crate::dtls::reassembly::DTLS13_PLAINTEXT_MAX_MESSAGE_LEN;
        use crate::tls::codec::{ExtensionType, HRR_RANDOM, ServerHello};
        let (_, cert) = make_server13_local();
        let mut client = (0..256)
            .rev()
            .find_map(|n| {
                let mut cfg = client13_cfg(&cert);
                cfg.alpn_protocols = alloc::vec![alloc::vec![b'x'; 255]; n];
                let mut rng = HmacDrbg::<Sha256>::new(b"retry-hello", b"nonce", &[]);
                DtlsClientConnection13::try_new(cfg, Vec::new(), &mut rng).ok()
            })
            .expect("some list fits");
        let ch1: usize = client.pop_outbound_datagrams().iter().map(Vec::len).sum();
        assert!(ch1 > 40_000, "{ch1}");

        let hrr = |cookie_len: usize| {
            let mut cookie = (cookie_len as u16).to_be_bytes().to_vec();
            cookie.resize(2 + cookie_len, 0xc0);
            ServerHello {
                random: HRR_RANDOM,
                session_id: Vec::new(),
                cipher_suite: CipherSuite(0x1301),
                extensions: alloc::vec![
                    crate::dtls::server_supported_versions_dtls13(),
                    (ExtensionType(0x002c), cookie),
                    (
                        ExtensionType::KEY_SHARE,
                        NamedGroup::SECP384R1MLKEM1024.0.to_be_bytes().to_vec(),
                    ),
                ],
            }
            .encode_dtls()
        };
        let max = DTLS13_PLAINTEXT_MAX_MESSAGE_LEN as usize;
        let overhead = hrr(1).len() - 4 - 1;
        let msg = hrr(max - overhead);
        let body = &msg[4..];
        assert_eq!(body.len(), max);
        for (i, part) in body.chunks(8192).enumerate() {
            let offset = (i * 8192) as u32;
            let frag = raw_fragment(hs_type::SERVER_HELLO, max as u32, 0, offset, part);
            client
                .feed_datagram(&plain_record(i as u64, &frag))
                .unwrap();
        }
        assert!(client.hello_retry_request_seen());
        let ch2: usize = client.pop_outbound_datagrams().iter().map(Vec::len).sum();
        assert!(ch2 > ch1 + 15_000, "cookie echoed: {ch1} then {ch2}");
    }

    // -----------------------------------------------------------------
    // DTLS-L5: cookie-required + group-change HRR must complete.
    // -----------------------------------------------------------------

    /// CH2 narrows `key_share` to the HRR-selected group (RFC 8446
    /// §4.1.2), so a cookie fingerprint covering the offered share groups
    /// could never validate CH2. `hrr_upgrades_group` only ran with
    /// cookies off; this is the same scenario with a cookie secret.
    #[test]
    fn hrr_upgrades_group_with_cookie_13() {
        let (server_cfg, cert) = make_server13_local();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let mut cfg = client13_cfg(&cert);
        cfg.groups = alloc::vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
        ];
        cfg.key_share_groups = Some(alloc::vec![NamedGroup::SECP256R1]);
        let mut client = client13(cfg, b"l5-client");
        let mut server = server13(server_cfg, b"l5-server");
        assert!(client.holds_ephemeral_keys_for_test());
        // The HelloRetryRequest asks for X25519MLKEM768: the keys must
        // survive it for the retried hello's share, and (DTLS-A3) be gone
        // once the final ServerHello's key agreement is done.
        assert!(pump13(&mut client, &mut server));
        assert!(
            !client.holds_ephemeral_keys_for_test(),
            "ephemeral key-exchange secrets must not outlive the ServerHello"
        );
        app_data_round_trip(&mut client, &mut server);
    }

    // -----------------------------------------------------------------
    // DTLS-I4: DTLS 1.2 engines must not deliver application data after
    // close_notify.
    // -----------------------------------------------------------------

    #[test]
    fn application_data_after_close_notify_is_rejected_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"i4-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake(&mut client, &mut server));

        // Server → client: close_notify, then (a misbehaving peer's) data.
        server.send_alert_record_for_test(1, 0);
        let alert = server.pop_outbound_datagrams();
        server.send(b"late").unwrap();
        let late = server.pop_outbound_datagrams();
        for dg in &alert {
            client.feed_datagram(dg).unwrap();
        }
        assert!(!client.is_handshake_complete());
        for dg in &late {
            assert_eq!(client.feed_datagram(dg), Err(Error::UnexpectedMessage));
        }
        assert!(client.take_received().is_empty());

        // And the mirror image, client → server.
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"i4-server-2", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        assert!(pump_handshake(&mut client, &mut server));
        client.send_alert_record_for_test(1, 0);
        let alert = client.pop_outbound_datagrams();
        client.send(b"late").unwrap();
        let late = client.pop_outbound_datagrams();
        for dg in &alert {
            server.feed_datagram(dg).unwrap();
        }
        assert!(!server.is_handshake_complete());
        for dg in &late {
            assert_eq!(server.feed_datagram(dg), Err(Error::UnexpectedMessage));
        }
        assert!(server.take_received().is_empty());
    }

    // -----------------------------------------------------------------
    // DTLS 1.2 server: exactly one ClientKeyExchange per handshake.
    // -----------------------------------------------------------------

    /// The client's CKE travels at epoch 0, unauthenticated. Once the
    /// server has derived the master secret from the genuine one, a second
    /// CKE at the next `message_seq` — an off-path spoofer's replayed copy
    /// — must be ignored: re-running the key exchange would overwrite the
    /// master secret and extend the transcript, so the genuine Finished
    /// (encrypted, already in flight) would fail to verify and the
    /// handshake would stall.
    #[test]
    fn second_client_key_exchange_is_ignored_12() {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.require_cookie_exchange(false);
        let mut client = make_client(&cert);
        let srng = HmacDrbg::<Sha256>::new(b"double-cke-server", b"nonce", &[]);
        let mut server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        let flight = client.pop_outbound_datagrams();
        assert_eq!(flight.len(), 3, "CKE + CCS + Finished");
        let cke = &flight[0];
        assert_eq!(cke[13], hs_type::CLIENT_KEY_EXCHANGE);
        assert_eq!(&cke[17..19], &[0, 1], "CKE is the client's message_seq 1");

        // The genuine CKE, then a copy re-numbered as message_seq 2 (the
        // slot the genuine Finished will occupy) under a fresh record
        // sequence number — exactly what an off-path spoofer can produce.
        server.feed_datagram(cke).unwrap();
        let mut forged = cke.clone();
        forged[17..19].copy_from_slice(&[0, 2]);
        forged[5..11].copy_from_slice(&[0, 0, 0, 0, 0, 99]);
        assert_eq!(server.feed_datagram(&forged), Ok(()));

        // CCS + Finished still complete the handshake: the forged CKE
        // touched neither the master secret nor the transcript, and the
        // reassembler still expects message_seq 2.
        for dg in &flight[1..] {
            server.feed_datagram(dg).unwrap();
        }
        assert!(server.is_handshake_complete());
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert!(client.is_handshake_complete());
        client.send(b"ping").unwrap();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping");
    }
}

/// The DTLS 1.2 server's stateless cookie path (RFC 6347 §4.2.1) used to
/// require every ClientHello to arrive as one whole fragment: a client on
/// a small path MTU — `openssl s_client -dtls1_2` splits even a plain
/// ClientHello at its 256-byte minimum link MTU — could never complete the
/// HelloVerifyRequest round trip. The fragments are now reassembled inside
/// the bounded [`super::reassembly::PreCookieBuffer`] the DTLS 1.3 server
/// already used; these tests cover the reassembly and each of its bounds.
mod fragmented_client_hello_12 {
    use super::*;
    use crate::dtls::reassembly::{
        PRE_COOKIE_MAX_CH_LEN, PRE_COOKIE_MAX_FRAGMENTS, PRE_COOKIE_MAX_IN_PROGRESS, read_fragment,
    };
    use crate::dtls::record;
    use crate::tls::codec::hs_type;
    use crate::tls::{ContentType, ProtocolVersion};

    /// A DTLS 1.2 server requiring the cookie exchange.
    fn server12(seed: &[u8]) -> (DtlsServerConnection12<HmacDrbg<Sha256>>, Vec<u8>) {
        let (server_cfg, cert) = make_server();
        let server_cfg = server_cfg.with_cookie_secret([0xa5; 32]);
        let srng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        let server =
            DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
        (server, cert)
    }

    /// Raw DTLS handshake fragment: 12-byte header + body.
    fn raw_fragment(
        msg_type: u8,
        total_length: u32,
        message_seq: u16,
        fragment_offset: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(msg_type);
        out.extend_from_slice(&total_length.to_be_bytes()[1..]);
        out.extend_from_slice(&message_seq.to_be_bytes());
        out.extend_from_slice(&fragment_offset.to_be_bytes()[1..]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(body);
        out
    }

    /// Wraps `fragment` in one plaintext (epoch 0) DTLS record.
    fn plain_record(seq: u64, fragment: &[u8]) -> Vec<u8> {
        let mut dg = Vec::new();
        record::write_record(
            &mut dg,
            ContentType::Handshake,
            ProtocolVersion::DTLSv1_2,
            0,
            seq,
            fragment,
        )
        .unwrap();
        dg
    }

    /// The `(message_seq, body)` of the single-record, single-fragment
    /// ClientHello the DTLS 1.2 client emits.
    fn client_hello(dgs: &[Vec<u8>]) -> (u16, Vec<u8>) {
        assert_eq!(dgs.len(), 1, "the 1.2 client sends its CH in one datagram");
        let rec = record::read_record(&dgs[0]).unwrap().unwrap();
        assert_eq!(rec.len, dgs[0].len());
        let f = read_fragment(rec.fragment).unwrap();
        assert_eq!(f.msg_type, hs_type::CLIENT_HELLO);
        assert_eq!(f.len, rec.fragment.len());
        assert_eq!(f.fragment_offset, 0);
        assert_eq!(f.fragment.len() as u32, f.total_length);
        (f.message_seq, f.fragment.to_vec())
    }

    /// Splits a ClientHello body into `pieces` fragments, each in its own
    /// plaintext record and datagram (RFC 6347 §4.2.3), as a client on a
    /// small path MTU would send it.
    fn fragmented(msg_seq: u16, body: &[u8], pieces: usize, first_rec_seq: u64) -> Vec<Vec<u8>> {
        let chunk = body.len().div_ceil(pieces);
        body.chunks(chunk)
            .enumerate()
            .map(|(i, c)| {
                let frag = raw_fragment(
                    hs_type::CLIENT_HELLO,
                    body.len() as u32,
                    msg_seq,
                    (i * chunk) as u32,
                    c,
                );
                plain_record(first_rec_seq + i as u64, &frag)
            })
            .collect()
    }

    /// Feeds `dgs` to the server and returns what it answered.
    fn feed_all<R: crate::rng::RngCore>(
        server: &mut DtlsServerConnection12<R>,
        dgs: &[Vec<u8>],
    ) -> Vec<Vec<u8>> {
        for dg in dgs {
            server.feed_datagram(dg).unwrap();
        }
        server.pop_outbound_datagrams()
    }

    /// Replays the client's CH, fragmented into `pieces` datagrams, at
    /// the server; asserts the reply is exactly one HelloVerifyRequest and
    /// hands it to the client.
    fn fragmented_ch1_gets_hvr<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection12,
        server: &mut DtlsServerConnection12<R>,
        pieces: usize,
        order: impl Fn(Vec<Vec<u8>>) -> Vec<Vec<u8>>,
    ) {
        let (seq, body) = client_hello(&client.pop_outbound_datagrams());
        assert_eq!(seq, 0, "a first ClientHello is message_seq 0");
        let frags = order(fragmented(0, &body, pieces, 0));
        assert_eq!(frags.len(), pieces);
        // No reply until the last fragment lands.
        let head = feed_all(server, &frags[..pieces - 1]);
        assert!(head.is_empty(), "no HVR before the CH is complete");
        let hvr = feed_all(server, &frags[pieces - 1..]);
        assert_eq!(hvr.len(), 1, "one HelloVerifyRequest");
        assert_eq!(hvr[0][13], 3, "HelloVerifyRequest handshake type");
        client.feed_datagram(&hvr[0]).unwrap();
    }

    /// Replays the client's cookie-bearing CH2, fragmented into `pieces`
    /// datagrams, at the server and asserts the server flight came back.
    fn fragmented_ch2_gets_server_flight<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection12,
        server: &mut DtlsServerConnection12<R>,
        pieces: usize,
        order: impl Fn(Vec<Vec<u8>>) -> Vec<Vec<u8>>,
    ) {
        let (seq, body) = client_hello(&client.pop_outbound_datagrams());
        assert_eq!(seq, 1, "the cookie-bearing CH is message_seq 1");
        let frags = order(fragmented(1, &body, pieces, 10));
        let flight = feed_all(server, &frags);
        assert!(
            flight.len() >= 4,
            "ServerHello, Certificate, ServerKeyExchange, ServerHelloDone"
        );
        for dg in &flight {
            client.feed_datagram(dg).unwrap();
        }
    }

    /// Finishes the handshake from the client's second flight on and
    /// exchanges application data both ways.
    fn finish_and_exchange<R: crate::rng::RngCore>(
        client: &mut DtlsClientConnection12,
        server: &mut DtlsServerConnection12<R>,
    ) {
        assert!(pump_handshake(client, server), "handshake must complete");
        client.send(b"ping").unwrap();
        for dg in &client.pop_outbound_datagrams() {
            server.feed_datagram(dg).unwrap();
        }
        assert_eq!(server.take_received(), b"ping");
        server.send(b"pong").unwrap();
        for dg in &server.pop_outbound_datagrams() {
            client.feed_datagram(dg).unwrap();
        }
        assert_eq!(client.take_received(), b"pong");
    }

    fn in_order(v: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        v
    }

    fn reversed(mut v: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        v.reverse();
        v
    }

    /// A first ClientHello split into three datagrams is answered with a
    /// HelloVerifyRequest once the last piece lands — the server used to
    /// drop every piece and the client could never get a cookie.
    #[test]
    fn fragmented_first_client_hello_gets_hello_verify_request_12() {
        let (mut server, cert) = server12(b"frag-ch1");
        let mut client = make_client(&cert);
        fragmented_ch1_gets_hvr(&mut client, &mut server, 3, in_order);
    }

    /// Both the first and the cookie-bearing ClientHello fragmented: the
    /// cookie validates on the reassembled CH2, the handshake completes and
    /// data flows. The client hashes its CH2 as one message under its
    /// 12-byte DTLS header (RFC 6347 §4.2.6); the client's Finished
    /// verifying at the server proves the server hashed the reassembled
    /// body the same way rather than the fragments it received.
    #[test]
    fn fragmented_cookie_client_hello_completes_handshake_12() {
        let (mut server, cert) = server12(b"frag-ch2");
        let mut client = make_client(&cert);
        fragmented_ch1_gets_hvr(&mut client, &mut server, 3, in_order);
        fragmented_ch2_gets_server_flight(&mut client, &mut server, 3, in_order);
        finish_and_exchange(&mut client, &mut server);
    }

    /// Fragments of both ClientHellos delivered last-first still reassemble
    /// (RFC 6347 §4.2.3: any order).
    #[test]
    fn out_of_order_client_hello_fragments_12() {
        let (mut server, cert) = server12(b"frag-ooo");
        let mut client = make_client(&cert);
        fragmented_ch1_gets_hvr(&mut client, &mut server, 3, reversed);
        fragmented_ch2_gets_server_flight(&mut client, &mut server, 4, reversed);
        finish_and_exchange(&mut client, &mut server);
    }

    /// A single-fragment ClientHello never enters the buffer: with junk
    /// occupying every candidate slot at both legitimate sequence numbers,
    /// a whole CH1 / CH2 still go straight through.
    #[test]
    fn whole_client_hello_bypasses_full_buffer_12() {
        let (mut server, cert) = server12(b"frag-bypass");
        let mut client = make_client(&cert);
        let mut rec_seq = 0u64;
        for msg_seq in [0u16, 1] {
            for i in 0..PRE_COOKIE_MAX_IN_PROGRESS as u32 {
                let junk = raw_fragment(hs_type::CLIENT_HELLO, 2000 + i, msg_seq, 0, &[0xAA]);
                server.feed_datagram(&plain_record(rec_seq, &junk)).unwrap();
                rec_seq += 1;
            }
        }
        assert!(server.pop_outbound_datagrams().is_empty());
        assert!(pump_handshake(&mut client, &mut server));
    }

    /// A spoofed fragment claiming the maximum admissible length at each
    /// legitimate `message_seq`, sitting in the buffer next to the genuine
    /// fragmented CH, does not stop the genuine one: candidates are keyed
    /// on `(message_seq, msg_type, total_length)`, and the budget is more
    /// than one slot precisely so a spoofed claim and the genuine CH can
    /// coexist (`PRE_COOKIE_MAX_IN_PROGRESS`).
    #[test]
    fn spoofed_max_length_claim_beside_genuine_fragmented_ch_12() {
        let (mut server, cert) = server12(b"frag-spoof-max");
        let mut client = make_client(&cert);
        let poison = |msg_seq: u16, rec_seq: u64| {
            plain_record(
                rec_seq,
                &raw_fragment(
                    hs_type::CLIENT_HELLO,
                    PRE_COOKIE_MAX_CH_LEN,
                    msg_seq,
                    PRE_COOKIE_MAX_CH_LEN - 1,
                    &[0xAA],
                ),
            )
        };
        // The poison lands first, then interleaves with the genuine pieces.
        server.feed_datagram(&poison(0, 100)).unwrap();
        server.feed_datagram(&poison(1, 101)).unwrap();
        assert!(server.pop_outbound_datagrams().is_empty());
        let interleave = |v: Vec<Vec<u8>>| {
            let mut out = Vec::new();
            for (i, dg) in v.into_iter().enumerate() {
                out.push(dg);
                if i == 0 {
                    out.push(poison(0, 102));
                    out.push(poison(1, 103));
                }
            }
            out
        };
        let (seq, body) = client_hello(&client.pop_outbound_datagrams());
        assert_eq!(seq, 0);
        let hvr = feed_all(&mut server, &interleave(fragmented(0, &body, 3, 0)));
        assert_eq!(
            hvr.len(),
            1,
            "genuine CH1 completes beside the spoofed claim"
        );
        client.feed_datagram(&hvr[0]).unwrap();
        let (seq, body) = client_hello(&client.pop_outbound_datagrams());
        assert_eq!(seq, 1);
        let flight = feed_all(&mut server, &interleave(fragmented(1, &body, 3, 10)));
        assert!(
            flight.len() >= 4,
            "genuine CH2 completes beside the spoofed claim"
        );
        for dg in &flight {
            client.feed_datagram(dg).unwrap();
        }
        finish_and_exchange(&mut client, &mut server);
    }

    /// `PRE_COOKIE_MAX_IN_PROGRESS` spoofed partial claims at BOTH
    /// legitimate sequence numbers, each with a distinct claimed length so
    /// they are distinct candidates, fill every slot before the genuine
    /// fragmented CH arrives. FIFO eviction recycles the junk and the
    /// genuine CH still completes.
    #[test]
    fn slot_exhaustion_does_not_wedge_fragmented_ch_12() {
        let (mut server, cert) = server12(b"frag-slots");
        let mut client = make_client(&cert);
        let mut rec_seq = 100u64;
        let mut fill = |server: &mut DtlsServerConnection12<_>| {
            for msg_seq in [0u16, 1] {
                for i in 0..PRE_COOKIE_MAX_IN_PROGRESS as u32 {
                    let junk = raw_fragment(hs_type::CLIENT_HELLO, 2000 + i, msg_seq, 0, &[0xAA]);
                    server.feed_datagram(&plain_record(rec_seq, &junk)).unwrap();
                    rec_seq += 1;
                }
            }
            assert!(server.pop_outbound_datagrams().is_empty());
        };
        fill(&mut server);
        fragmented_ch1_gets_hvr(&mut client, &mut server, 2, in_order);
        fill(&mut server);
        fragmented_ch2_gets_server_flight(&mut client, &mut server, 2, in_order);
        finish_and_exchange(&mut client, &mut server);
    }

    /// A spoofed *complete* CH that fails validation (undecodable body)
    /// must not flush a genuine fragmented CH that is mid-reassembly.
    #[test]
    fn rejected_complete_ch_keeps_partial_genuine_ch_12() {
        let (mut server, cert) = server12(b"frag-keep");
        let mut client = make_client(&cert);
        let (seq, body) = client_hello(&client.pop_outbound_datagrams());
        assert_eq!(seq, 0);
        let frags = fragmented(0, &body, 3, 0);
        assert!(feed_all(&mut server, &frags[..2]).is_empty());
        let bogus = raw_fragment(hs_type::CLIENT_HELLO, 8, 0, 0, &[0xFF; 8]);
        assert_eq!(server.feed_datagram(&plain_record(99, &bogus)), Ok(()));
        assert!(server.pop_outbound_datagrams().is_empty());
        let hvr = feed_all(&mut server, &frags[2..]);
        assert_eq!(hvr.len(), 1, "genuine CH must still complete reassembly");
        client.feed_datagram(&hvr[0]).unwrap();
        assert!(pump_handshake(&mut client, &mut server));
    }

    /// Grows a DTLS 1.2 ClientHello body to exactly `target` bytes with a
    /// trailing `padding` extension (RFC 7685).
    fn pad_client_hello(body: &[u8], target: usize) -> Vec<u8> {
        let mut p = 2 + 32; // client_version, random
        p += 1 + body[p] as usize; // session_id
        p += 1 + body[p] as usize; // cookie
        p += 2 + u16::from_be_bytes([body[p], body[p + 1]]) as usize; // cipher_suites
        p += 1 + body[p] as usize; // compression_methods
        let pad = target - body.len() - 4;
        let mut out = body.to_vec();
        let ext_len = u16::from_be_bytes([out[p], out[p + 1]]) as usize + 4 + pad;
        out[p..p + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());
        out.extend_from_slice(&[0x00, 0x15]);
        out.extend_from_slice(&(pad as u16).to_be_bytes());
        out.resize(target, 0);
        out
    }

    /// Every candidate in the pre-cookie buffer is allocated to its
    /// CLAIMED length on its first fragment, so `PRE_COOKIE_MAX_CH_LEN`
    /// (8 KiB) is what one tiny spoofed datagram can pin, times
    /// `PRE_COOKIE_MAX_IN_PROGRESS`. A genuine ClientHello padded to
    /// exactly the ceiling is still served; one byte more is dropped
    /// before anything is buffered.
    #[test]
    fn client_hello_length_ceiling_12() {
        let (_, cert) = make_server();
        let mut client = make_client(&cert);
        let (_, body) = client_hello(&client.pop_outbound_datagrams());
        assert!(body.len() < 512, "a plain 1.2 CH is far below the ceiling");

        let served = |target: usize, seed: &[u8]| -> bool {
            let (mut server, _) = server12(seed);
            let padded = pad_client_hello(&body, target);
            let pieces = target.div_ceil(1000);
            !feed_all(&mut server, &fragmented(0, &padded, pieces, 0)).is_empty()
        };
        let max = PRE_COOKIE_MAX_CH_LEN as usize;
        assert!(
            served(max, b"ceiling-at"),
            "a fragmented ClientHello at the ceiling must be served"
        );
        assert!(
            !served(max + 1, b"ceiling-over"),
            "a ClientHello claim above the ceiling must be dropped"
        );
    }

    /// The pre-cookie buffer has no other expiry than
    /// `PRE_COOKIE_MAX_FRAGMENTS`: after that many fragments without a
    /// completed ClientHello everything is flushed. A partially delivered
    /// genuine CH is lost with the junk — the client retransmits it into a
    /// clean buffer — and a whole CH afterwards goes straight through.
    #[test]
    fn junk_fragments_flush_buffer_and_ch_still_works_12() {
        let (mut server, cert) = server12(b"frag-flush");
        let mut client = make_client(&cert);
        let (seq, body) = client_hello(&client.pop_outbound_datagrams());
        assert_eq!(seq, 0);
        let frags = fragmented(0, &body, 3, 0);

        // Two genuine pieces, then more junk than the budget: every junk
        // fragment is a distinct one-byte slice of the same 4 KiB claim, so
        // none of them completes anything.
        assert!(feed_all(&mut server, &frags[..2]).is_empty());
        for i in 0..PRE_COOKIE_MAX_FRAGMENTS + 1 {
            let junk = raw_fragment(hs_type::CLIENT_HELLO, 4096, 1, i, &[0xAA]);
            server
                .feed_datagram(&plain_record(100 + i as u64, &junk))
                .unwrap();
        }
        assert!(server.pop_outbound_datagrams().is_empty());
        // The buffer was flushed: the genuine tail alone no longer
        // completes the CH ...
        assert!(
            feed_all(&mut server, &frags[2..]).is_empty(),
            "the flushed buffer must not still hold the genuine head"
        );
        // ... the client's retransmit of the whole fragmented CH does ...
        let hvr = feed_all(&mut server, &frags);
        assert_eq!(hvr.len(), 1, "a retransmitted fragmented CH is served");
        // ... and so does a whole CH2 after another burst of junk.
        client.feed_datagram(&hvr[0]).unwrap();
        let ch2 = client.pop_outbound_datagrams();
        for i in 0..PRE_COOKIE_MAX_FRAGMENTS + 1 {
            let junk = raw_fragment(hs_type::CLIENT_HELLO, 4096, 0, i, &[0xAA]);
            server
                .feed_datagram(&plain_record(200 + i as u64, &junk))
                .unwrap();
        }
        assert!(server.pop_outbound_datagrams().is_empty());
        let flight = feed_all(&mut server, &ch2);
        assert!(flight.len() >= 4, "a whole CH2 after the flush is served");
        for dg in &flight {
            client.feed_datagram(dg).unwrap();
        }
        finish_and_exchange(&mut client, &mut server);
    }

    /// A spoofed ClientHello fragment with `message_seq` 2..=8 — a value no
    /// pre-cookie CH can legitimately carry (RFC 6347 §4.2.2) — is dropped
    /// before it can seed anything; the genuine CH1 (seq 0) / CH2 (seq 1)
    /// still complete (DTLS-M1, mirrored from the 1.3 server).
    #[test]
    fn spoofed_msg_seq_fragment_does_not_wedge_pre_cookie_server_12() {
        for poison_seq in 2..=8u16 {
            let (mut server, cert) = server12(b"frag-m1");
            let mut client = make_client(&cert);
            let poison = raw_fragment(hs_type::CLIENT_HELLO, 64, poison_seq, 0, &[0xAA]);
            server.feed_datagram(&plain_record(0, &poison)).unwrap();
            assert!(server.pop_outbound_datagrams().is_empty());
            fragmented_ch1_gets_hvr(&mut client, &mut server, 2, in_order);
            fragmented_ch2_gets_server_flight(&mut client, &mut server, 2, in_order);
            finish_and_exchange(&mut client, &mut server);
        }
    }

    /// A ClientHello fragment carrying a `message_seq` above 1 is not a
    /// legitimate pre-cookie CH even when it is whole: it is dropped, and
    /// never reaches the cookie check.
    #[test]
    fn whole_client_hello_at_msg_seq_2_is_dropped_12() {
        let (mut server, cert) = server12(b"frag-seq2");
        let mut client = make_client(&cert);
        let (_, body) = client_hello(&client.pop_outbound_datagrams());
        let renumbered = raw_fragment(hs_type::CLIENT_HELLO, body.len() as u32, 2, 0, &body);
        assert_eq!(server.feed_datagram(&plain_record(0, &renumbered)), Ok(()));
        assert!(server.pop_outbound_datagrams().is_empty());
        // The same bytes at message_seq 0 are served.
        let genuine = raw_fragment(hs_type::CLIENT_HELLO, body.len() as u32, 0, 0, &body);
        assert_eq!(feed_all(&mut server, &[plain_record(1, &genuine)]).len(), 1);
    }

    /// The fragmented path does not bypass the cookie check: a fragmented
    /// CH2 carrying a forged cookie is dropped silently, and the genuine
    /// fragmented CH2 afterwards is served.
    #[test]
    fn fragmented_ch2_with_forged_cookie_is_dropped_12() {
        let (mut server, cert) = server12(b"frag-forged");
        let mut client = make_client(&cert);
        fragmented_ch1_gets_hvr(&mut client, &mut server, 2, in_order);
        let (seq, body) = client_hello(&client.pop_outbound_datagrams());
        assert_eq!(seq, 1);
        // Flip a cookie byte: the cookie sits right after session_id.
        let mut forged = body.clone();
        let mut p = 2 + 32;
        p += 1 + forged[p] as usize;
        assert!(forged[p] > 0, "CH2 carries a cookie");
        forged[p + 1] ^= 0x01;
        assert!(
            feed_all(&mut server, &fragmented(1, &forged, 3, 10)).is_empty(),
            "a forged cookie must not be served, fragmented or not"
        );
        let flight = feed_all(&mut server, &fragmented(1, &body, 3, 20));
        assert!(flight.len() >= 4, "the genuine CH2 is still served");
        for dg in &flight {
            client.feed_datagram(dg).unwrap();
        }
        finish_and_exchange(&mut client, &mut server);
    }
}

/// Records captured from wolfSSL 5.9.4 (`examples/client/client -u -v 4 -t`,
/// with its `SSLKEYLOGFILE` export) talking to the purecrypto DTLS 1.3
/// server. They pin what loopback cannot: RFC 9147 §5.9 makes every
/// HKDF-Expand-Label in DTLS 1.3 use the `"dtls13"` prefix instead of TLS
/// 1.3's `"tls13 "`. Both sides of a loopback that got the prefix wrong
/// agree with each other and never notice; the wolfSSL client's records
/// only decrypt under the right one.
mod wolfssl_capture {
    use crate::dtls::client13::decrypt_dtls13_record;
    use crate::dtls::epoch13::ReadEpoch;
    use crate::dtls::record13::{decode_record, reconstruct_seq, sn_mask_for};
    use crate::test_util::from_hex_vec;
    use crate::tls::ContentType;
    use crate::tls::codec::CipherSuite;
    use crate::tls::crypto::{LabelPrefix, RecordCrypter, Secret, expand_label_dyn, lookup_suite};
    use alloc::vec::Vec;

    /// wolfSSL's `CLIENT_HANDSHAKE_TRAFFIC_SECRET` for the capture (the
    /// suite was `TLS_AES_128_GCM_SHA256`).
    const CLIENT_HS_SECRET: &str =
        "52b93a732d8bb4e2a08ced6c2ae7cf96392870fc3a823f84eb87af057bef56b5";
    /// Its `CLIENT_TRAFFIC_SECRET_0`.
    const CLIENT_APP_SECRET: &str =
        "7522a7987c03aa7c3d42570a328e512026b98f7e80a60dc19697be0d7f005925";
    /// The client's epoch-2 record carrying its `Finished` (unified header
    /// `0x2e`: 16-bit masked sequence number, explicit length).
    const FINISHED_RECORD: &str = "2e8a04003d729d46b5b0b355a2bdcd4f446e2b2aff9ab0b8cda0998fa0ce939d\
         a46ed060d7c360524fbbb837288c2c4c912aed7f4f501a01a604b3522e5237f1ca12";
    /// The client's first epoch-3 record: the example client's greeting.
    const APP_RECORD: &str =
        "2f512e001f3704a764c1f8bda8be64a3627f60a220693c770b4a1638937b50a785036d1c";

    /// Unmasks, authenticates and decrypts one captured record under the
    /// read keys `epoch` holds.
    fn open(epoch: &mut ReadEpoch, wire: &[u8]) -> Option<(ContentType, Vec<u8>)> {
        let suite = lookup_suite(CipherSuite(0x1301)).unwrap();
        let body = &wire[5..];
        let mask_full = sn_mask_for(suite, epoch.sn_key.as_slice(), body).ok()?;
        let (hdr, ct) = decode_record(wire, &mask_full[..2], 0).ok()?;
        let seq = reconstruct_seq(hdr.seq_low, hdr.seq_is_16bit, 0);
        let mut aad = wire[..hdr.header_len].to_vec();
        aad[1] ^= mask_full[0];
        aad[2] ^= mask_full[1];
        decrypt_dtls13_record(&mut epoch.crypter, seq, &aad, ct).ok()
    }

    #[test]
    fn wolfssl_records_decrypt_under_the_dtls13_label_prefix() {
        let suite = lookup_suite(CipherSuite(0x1301)).unwrap();
        let mut hs = ReadEpoch::new(suite, 2, &Secret::new(&from_hex_vec(CLIENT_HS_SECRET)));
        let (ct, plain) = open(&mut hs, &from_hex_vec(FINISHED_RECORD)).expect("Finished");
        assert_eq!(ct, ContentType::Handshake);
        // A DTLS handshake fragment: type 20 (finished), 32-byte verify_data,
        // message_seq 1 (after the ClientHello), offset 0, length 32.
        assert_eq!(&plain[..12], &[20, 0, 0, 32, 0, 1, 0, 0, 0, 0, 0, 32]);
        assert_eq!(plain.len(), 12 + 32);

        let mut app = ReadEpoch::new(suite, 3, &Secret::new(&from_hex_vec(CLIENT_APP_SECRET)));
        let (ct, plain) = open(&mut app, &from_hex_vec(APP_RECORD)).expect("application data");
        assert_eq!(ct, ContentType::ApplicationData);
        assert_eq!(plain, b"hello wolfssl!");
    }

    /// The same records under the TLS 1.3 prefix — what the engines derived
    /// before the fix — fail authentication: the prefix is the only input
    /// that differs. Checked for the record keys and for the
    /// sequence-number key separately.
    #[test]
    fn wolfssl_records_do_not_decrypt_under_the_tls13_label_prefix() {
        let suite = lookup_suite(CipherSuite(0x1301)).unwrap();
        let secret = Secret::new(&from_hex_vec(CLIENT_HS_SECRET));
        let mut wrong_keys = ReadEpoch::new(suite, 2, &secret);
        wrong_keys.crypter = RecordCrypter::new_with(
            LabelPrefix::Tls13,
            suite.hash,
            suite.aead,
            suite.key_len,
            &secret,
        );
        assert!(open(&mut wrong_keys, &from_hex_vec(FINISHED_RECORD)).is_none());

        let mut wrong_sn = ReadEpoch::new(suite, 2, &secret);
        let mut sn = [0u8; 16];
        expand_label_dyn(suite.hash, secret.as_slice(), b"sn", &[], &mut sn);
        wrong_sn.sn_key = crate::dtls::record13::SnKey::new(suite.aead, Secret::new(&sn));
        assert!(open(&mut wrong_sn, &from_hex_vec(FINISHED_RECORD)).is_none());
    }
}

/// DTLS 1.2 RFC 5077 session-ticket resumption (abbreviated handshake,
/// RFC 6347 §4.2.4 figure 2) loopback tests.
mod resume12 {
    use super::*;
    use crate::tls::conn::StoredSession12;

    const TICKET_KEY: [u8; 32] = [0x7e; 32];

    fn now() -> Time {
        Time::utc(2026, 6, 1, 0, 0, 0)
    }

    fn server(cookie: bool, key: [u8; 32]) -> (Arc<PcServerConfig12>, Vec<u8>) {
        let (cfg, cert) = make_server();
        let mut cfg = cfg
            .with_ticket_key(key)
            .with_verification_time(now())
            .require_cookie_exchange(cookie);
        if cookie {
            cfg = cfg.with_cookie_secret([0xa5; 32]);
        }
        (Arc::new(cfg), cert)
    }

    fn client_cfg(cert: &[u8]) -> PcClientConfig12 {
        let mut roots = RootCertStore::new();
        roots.add_der(cert.to_vec()).unwrap();
        PcClientConfig12::new(roots, "dtls.example").with_verification_time(now())
    }

    fn client(
        cert: &[u8],
        session: Option<StoredSession12>,
        seed: &[u8],
    ) -> DtlsClientConnection12 {
        let mut cfg = client_cfg(cert);
        cfg.session = session;
        let mut crng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng)
    }

    fn server_conn(
        cfg: &Arc<PcServerConfig12>,
        seed: &[u8],
    ) -> DtlsServerConnection12<HmacDrbg<Sha256>> {
        let srng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        DtlsServerConnection12::new(cfg.clone(), b"client-addr".to_vec(), srng)
    }

    /// A full handshake under `cfg`, returning the session it issued.
    fn first_session(cfg: &Arc<PcServerConfig12>, cert: &[u8]) -> StoredSession12 {
        let mut c = client(cert, None, b"resume12-c1");
        let mut s = server_conn(cfg, b"resume12-s1");
        assert!(pump_handshake(&mut c, &mut s));
        assert!(!c.did_resume() && !s.did_resume());
        c.take_session().expect("the server issued a ticket")
    }

    fn app_round_trip<R: crate::rng::RngCore>(
        c: &mut DtlsClientConnection12,
        s: &mut DtlsServerConnection12<R>,
    ) {
        c.send(b"ping").unwrap();
        for dg in c.pop_outbound_datagrams() {
            s.feed_datagram(&dg).unwrap();
        }
        assert_eq!(s.take_received(), b"ping");
        s.send(b"pong").unwrap();
        for dg in s.pop_outbound_datagrams() {
            c.feed_datagram(&dg).unwrap();
        }
        assert_eq!(c.take_received(), b"pong");
    }

    /// Runs the first three flights of a full handshake and returns the
    /// server's final flight (NST, CCS, Finished) undelivered.
    fn to_server_final_flight<R: crate::rng::RngCore>(
        c: &mut DtlsClientConnection12,
        s: &mut DtlsServerConnection12<R>,
    ) -> Vec<Vec<u8>> {
        for dg in c.pop_outbound_datagrams() {
            s.feed_datagram(&dg).unwrap();
        }
        for dg in s.pop_outbound_datagrams() {
            c.feed_datagram(&dg).unwrap();
        }
        for dg in c.pop_outbound_datagrams() {
            s.feed_datagram(&dg).unwrap();
        }
        let fin = s.pop_outbound_datagrams();
        assert_eq!(fin.len(), 3, "NST, CCS, Finished");
        assert_eq!(fin[0][13], crate::tls::codec::hs_type::NEW_SESSION_TICKET);
        assert_eq!(fin[1][0], 20);
        fin
    }

    /// RFC 5077 §3.1/§3.4 with the RFC 6347 §4.2.1 cookie exchange still
    /// applied: the resumed ClientHello is answered by a HelloVerifyRequest
    /// first, then by the abbreviated flight, and both sides agree on keys.
    #[test]
    fn resumption_round_trip_with_cookie() {
        let (cfg, cert) = server(true, TICKET_KEY);
        let session = first_session(&cfg, &cert);
        let mut c = client(&cert, Some(session), b"resume12-c2");
        let mut s = server_conn(&cfg, b"resume12-s2");

        for dg in c.pop_outbound_datagrams() {
            s.feed_datagram(&dg).unwrap();
        }
        let hvr = s.pop_outbound_datagrams();
        assert_eq!(hvr.len(), 1);
        assert_eq!(
            hvr[0][13], 3,
            "the resumed ClientHello still gets a HelloVerifyRequest"
        );
        for dg in &hvr {
            c.feed_datagram(dg).unwrap();
        }
        assert!(pump_handshake(&mut c, &mut s));
        assert!(c.did_resume(), "client resumed");
        assert!(s.did_resume(), "server resumed");
        assert!(
            c.peer_certificates().is_empty(),
            "no Certificate on resumption"
        );
        app_round_trip(&mut c, &mut s);
        // The resumed handshake issues no new ticket.
        assert!(c.take_session().is_none());
    }

    /// The abbreviated handshake: SH, CCS, Finished from the server; CCS +
    /// Finished from the client (RFC 5077 §3.1 figure 2).
    #[test]
    fn abbreviated_flight_shape() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let session = first_session(&cfg, &cert);
        let mut c = client(&cert, Some(session), b"resume12-shape-c");
        let mut s = server_conn(&cfg, b"resume12-shape-s");
        for dg in c.pop_outbound_datagrams() {
            s.feed_datagram(&dg).unwrap();
        }
        let flight = s.pop_outbound_datagrams();
        assert_eq!(flight.len(), 3, "SH, CCS, Finished");
        assert_eq!(flight[0][0], 22);
        assert_eq!(flight[0][13], crate::tls::codec::hs_type::SERVER_HELLO);
        assert_eq!(flight[1][0], 20, "ChangeCipherSpec");
        assert_eq!(flight[2][0], 22);
        assert_eq!(&flight[2][3..5], &[0, 1], "Finished at epoch 1");
        for dg in &flight {
            c.feed_datagram(dg).unwrap();
        }
        assert!(c.is_handshake_complete());
        let fin = c.pop_outbound_datagrams();
        assert_eq!(fin.len(), 2, "client CCS + Finished");
        assert_eq!(fin[0][0], 20);
        for dg in &fin {
            s.feed_datagram(dg).unwrap();
        }
        assert!(s.is_handshake_complete() && s.did_resume());
        app_round_trip(&mut c, &mut s);
    }

    /// RFC 6347 §4.2.4: the client's CCS + Finished is the resumed
    /// handshake's final flight. When it is lost the server retransmits its
    /// flight; the client, already Connected, answers the retransmitted
    /// Finished by re-sending its final flight, and the server completes.
    #[test]
    fn lost_final_flight_is_resent_on_server_retransmit() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let session = first_session(&cfg, &cert);
        let mut c = client(&cert, Some(session), b"resume12-rtx-c");
        let mut s = server_conn(&cfg, b"resume12-rtx-s");
        for dg in c.pop_outbound_datagrams() {
            s.feed_datagram(&dg).unwrap();
        }
        for dg in s.pop_outbound_datagrams() {
            c.feed_datagram(&dg).unwrap();
        }
        assert!(c.is_handshake_complete());
        assert!(c.handshake_flight_pending(), "final flight kept");
        // Lose the client's final flight.
        assert_eq!(c.pop_outbound_datagrams().len(), 2);
        assert!(!s.is_handshake_complete());
        let t = s.next_timeout().expect("server retransmit armed");
        s.on_timeout(t);
        let rtx = s.pop_outbound_datagrams();
        assert!(!rtx.is_empty(), "server retransmits its flight");
        for dg in &rtx {
            c.feed_datagram(dg).unwrap();
        }
        let again = c.pop_outbound_datagrams();
        assert_eq!(again.len(), 2, "client re-sends CCS + Finished");
        for dg in &again {
            s.feed_datagram(dg).unwrap();
        }
        assert!(s.is_handshake_complete() && s.did_resume());
        assert_eq!(s.next_timeout(), None);
        // The server's first application data releases the kept flight.
        app_round_trip(&mut c, &mut s);
        assert!(!c.handshake_flight_pending());
    }

    /// A ticket sealed under another key does not open: the server runs a
    /// full handshake (RFC 5077 §3.4) and issues a fresh ticket.
    #[test]
    fn unknown_ticket_key_falls_back_to_full_handshake() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let session = first_session(&cfg, &cert);
        let (cfg_other, cert_other) = server(false, [0x11; 32]);
        assert_eq!(cert, cert_other, "make_server is deterministic");
        let mut c = client(&cert, Some(session), b"resume12-unk-c");
        let mut s = server_conn(&cfg_other, b"resume12-unk-s");
        assert!(pump_handshake(&mut c, &mut s));
        assert!(!c.did_resume() && !s.did_resume());
        assert!(!c.peer_certificates().is_empty());
        assert!(c.take_session().is_some(), "a fresh ticket was issued");
    }

    /// A server without a ticket key neither issues nor accepts tickets.
    #[test]
    fn no_ticket_key_no_ticket() {
        let (cfg, cert) = make_server();
        let cfg = Arc::new(cfg.require_cookie_exchange(false));
        let mut c = client(&cert, None, b"resume12-nokey-c");
        let mut s = server_conn(&cfg, b"resume12-nokey-s");
        assert!(pump_handshake(&mut c, &mut s));
        assert!(c.take_session().is_none());
    }

    /// RFC 7627 §5.3 on the client: a server resuming a session under an
    /// EMS status different from the original is refused.
    #[test]
    fn client_refuses_ems_status_change() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let mut session = first_session(&cfg, &cert);
        assert!(session.ems_used);
        // The server still resumes (its ticket says EMS); the client's copy
        // claims the original session had none.
        session.ems_used = false;
        let mut c = client(&cert, Some(session), b"resume12-ems-c");
        let mut s = server_conn(&cfg, b"resume12-ems-s");
        for dg in c.pop_outbound_datagrams() {
            s.feed_datagram(&dg).unwrap();
        }
        for dg in s.pop_outbound_datagrams() {
            let _ = c.feed_datagram(&dg);
        }
        assert!(!c.is_handshake_complete());
        assert!(!c.did_resume());
        assert!(c.pop_outbound_datagrams().is_empty());
    }

    /// RFC 7627 §5.3 on the server: a session that used EMS is never
    /// resumed by a ClientHello that no longer offers it.
    #[test]
    fn server_refuses_ems_downgrade_on_resumption() {
        use crate::tls::codec::{ClientHello, ExtensionType};
        let (cfg, cert) = make_server();
        let cfg = Arc::new(
            cfg.with_ticket_key(TICKET_KEY)
                .with_verification_time(now())
                .with_require_ems(false)
                .require_cookie_exchange(false),
        );
        let session = first_session(&cfg, &cert);
        assert!(session.ems_used);
        let mut c = client(&cert, Some(session), b"resume12-emsdown-c");
        let dgs = c.pop_outbound_datagrams();
        assert_eq!(dgs.len(), 1);
        let (mut ch, _) = ClientHello::decode_dtls(&dgs[0][13 + 12..]).unwrap();
        let before = ch.extensions.len();
        ch.extensions
            .retain(|(t, _)| *t != ExtensionType::EXTENDED_MASTER_SECRET);
        assert_eq!(ch.extensions.len(), before - 1);
        let dg = client_hello_datagram(&ch);
        let mut s = server_conn(&cfg, b"resume12-emsdown-s");
        let _ = s.feed_datagram(&dg);
        assert!(!s.did_resume());
        let out = s.pop_outbound_datagrams();
        assert!(
            out.len() < 2 || out[1][0] != 20,
            "no abbreviated flight for an EMS downgrade"
        );
    }

    /// Re-frames `ch` as the one-record, message_seq 0 ClientHello datagram.
    fn client_hello_datagram(ch: &crate::tls::codec::ClientHello) -> Vec<u8> {
        use crate::dtls::reassembly::write_fragments;
        use crate::tls::codec::hs_type;
        let full = ch.encode_dtls(&[]);
        let mut dg = Vec::new();
        for frag in write_fragments(hs_type::CLIENT_HELLO, 0, &full[4..], 1100) {
            crate::dtls::record::write_record(
                &mut dg,
                crate::tls::ContentType::Handshake,
                crate::tls::ProtocolVersion::DTLSv1_2,
                0,
                0,
                &frag,
            )
            .unwrap();
        }
        dg
    }

    /// RFC 5077 §3.4: "the client MAY include an empty Session ID in the
    /// ClientHello" alongside its ticket (wolfSSL does), and then tells the
    /// resumption apart by the handshake messages that follow. The server
    /// used to require a session ID and fell back to a full handshake; it
    /// now resumes, echoing the empty ID.
    #[test]
    fn ticket_with_empty_session_id_resumes() {
        use crate::tls::codec::{ClientHello, ServerHello};
        let (cfg, cert) = server(false, TICKET_KEY);
        let session = first_session(&cfg, &cert);
        let mut c = client(&cert, Some(session), b"resume12-nosid-c");
        let dgs = c.pop_outbound_datagrams();
        assert_eq!(dgs.len(), 1);
        let (mut ch, _) = ClientHello::decode_dtls(&dgs[0][13 + 12..]).unwrap();
        assert_eq!(ch.session_id.len(), 32, "this client sends one");
        ch.session_id.clear();
        let mut s = server_conn(&cfg, b"resume12-nosid-s");
        s.feed_datagram(&client_hello_datagram(&ch)).unwrap();
        let flight = s.pop_outbound_datagrams();
        assert_eq!(flight.len(), 3, "SH, CCS, Finished: abbreviated");
        assert_eq!(flight[1][0], 20);
        let sh = ServerHello::decode_dtls(&flight[0][13 + 12..]).unwrap();
        assert!(sh.session_id.is_empty());
        assert!(s.did_resume());
    }

    /// RFC 9146 §3: connection IDs are negotiated on every handshake, the
    /// abbreviated one included — the resumed ServerHello answers the
    /// client's `connection_id` offer, and the resumed connection's records
    /// carry the CIDs both ways.
    #[test]
    fn resumption_negotiates_connection_ids() {
        const CLIENT_CID: &[u8] = &[0xc1, 0xc2, 0xc3, 0xc4];
        const SERVER_CID: &[u8] = &[0x51, 0x52, 0x53, 0x54, 0x55, 0x56];
        let (cfg, cert) = make_server();
        let cfg = Arc::new(
            cfg.with_ticket_key(TICKET_KEY)
                .with_verification_time(now())
                .require_cookie_exchange(false)
                .with_connection_id(Some(SERVER_CID.to_vec())),
        );
        let session = first_session(&cfg, &cert);
        let mut ccfg = client_cfg(&cert);
        ccfg.session = Some(session);
        ccfg.connection_id = Some(CLIENT_CID.to_vec());
        let mut crng = HmacDrbg::<Sha256>::new(b"resume12-cid-c", b"nonce", &[]);
        let mut c = DtlsClientConnection12::new(ccfg, b"client-addr".to_vec(), &mut crng);
        let mut s = server_conn(&cfg, b"resume12-cid-s");
        assert!(pump_handshake(&mut c, &mut s));
        assert!(c.did_resume() && s.did_resume());
        assert_eq!(c.local_connection_id(), Some(CLIENT_CID));
        assert_eq!(c.peer_connection_id(), Some(SERVER_CID));
        assert_eq!(s.local_connection_id(), Some(SERVER_CID));
        assert_eq!(s.peer_connection_id(), Some(CLIENT_CID));
        c.send(b"ping").unwrap();
        let dgs = c.pop_outbound_datagrams();
        assert_eq!(
            crate::dtls::peek_connection_id(&dgs[0], SERVER_CID.len()),
            Some(SERVER_CID)
        );
        for dg in &dgs {
            s.feed_datagram(dg).unwrap();
        }
        assert_eq!(s.take_received(), b"ping");
    }

    /// A session is only offered to the name that authenticated it
    /// (RFC 5246 §7.4.1.2 scoping): another name gets a full handshake.
    #[test]
    fn session_not_offered_to_another_name() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let mut session = first_session(&cfg, &cert);
        session.server_name = "other.example".into();
        let mut c = client(&cert, Some(session), b"resume12-name-c");
        let mut s = server_conn(&cfg, b"resume12-name-s");
        assert!(pump_handshake(&mut c, &mut s));
        assert!(!c.did_resume() && !s.did_resume());
    }

    /// `StoredSession12` is shared with the TLS 1.2 client, whose
    /// ClientHello encoder once panicked on a ticket too large for the
    /// `session_ticket` extension's u16 length. The DTLS 1.2 client must
    /// drop such a cached session at construction (it caps tickets at
    /// `MAX_DTLS_SESSION_TICKET_LEN`, both on receipt and on reuse) and run
    /// a full handshake instead of panicking or offering it.
    #[test]
    fn oversized_cached_ticket_is_not_offered() {
        let (cfg, cert) = server(false, TICKET_KEY);
        for len in [
            crate::dtls::ticket::MAX_DTLS_SESSION_TICKET_LEN + 1,
            u16::MAX as usize + 1,
            200_000,
        ] {
            let mut session = first_session(&cfg, &cert);
            session.ticket = alloc::vec![0x42; len];
            let mut c = client(&cert, Some(session), b"resume12-bigticket-c");
            let ch = c.pop_outbound_datagrams();
            assert!(ch.iter().all(|dg| dg.len() < 4096), "ticket not offered");
            let mut s = server_conn(&cfg, b"resume12-bigticket-s");
            for dg in &ch {
                s.feed_datagram(dg).unwrap();
            }
            assert!(pump_handshake(&mut c, &mut s));
            assert!(!c.did_resume() && !s.did_resume());
        }
    }

    /// RFC 5246 §7.4.1.3: a resumed session keeps its suite, and the
    /// server only resumes one the client still offers.
    #[test]
    fn ticket_suite_not_offered_runs_full_handshake() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let session = first_session(&cfg, &cert);
        let mut ccfg = client_cfg(&cert);
        ccfg.cipher_suites.retain(|s| s.0 != session.cipher_suite);
        assert!(!ccfg.cipher_suites.is_empty());
        ccfg.session = Some(session);
        let mut crng = HmacDrbg::<Sha256>::new(b"resume12-suite-c", b"nonce", &[]);
        let mut c = DtlsClientConnection12::new(ccfg, b"client-addr".to_vec(), &mut crng);
        let mut s = server_conn(&cfg, b"resume12-suite-s");
        assert!(pump_handshake(&mut c, &mut s));
        assert!(!c.did_resume() && !s.did_resume());
    }

    /// The session is only released once the handshake completed: the
    /// NewSessionTicket precedes the server Finished that authenticates it.
    #[test]
    fn take_session_waits_for_completion() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let mut c = client(&cert, None, b"resume12-wait-c");
        let mut s = server_conn(&cfg, b"resume12-wait-s");
        let fin = to_server_final_flight(&mut c, &mut s);
        c.feed_datagram(&fin[0]).unwrap();
        assert!(c.take_session().is_none(), "not before the Finished");
        for dg in &fin[1..] {
            c.feed_datagram(dg).unwrap();
        }
        assert!(c.is_handshake_complete());
        assert!(c.take_session().is_some());
    }

    /// After the handshake completed with the ticket in hand: the session
    /// is released, data flows, and epoch 0 is closed for good — a late
    /// plaintext handshake record is ignored, never fatal.
    fn assert_done_with_ticket<R: crate::rng::RngCore>(
        c: &mut DtlsClientConnection12,
        s: &mut DtlsServerConnection12<R>,
    ) {
        assert!(c.is_handshake_complete());
        assert!(c.take_session().is_some(), "the ticket was kept");
        let late = dtls12_plaintext_handshake_record(
            crate::tls::codec::hs_type::NEW_SESSION_TICKET,
            9,
            &[0u8; 6],
        );
        c.feed_datagram(&late).unwrap();
        app_round_trip(c, s);
    }

    /// Regression: the server's CCS (plaintext, epoch 0) delivered ahead
    /// of its NewSessionTicket — an ordinary datagram reorder. The CCS
    /// used to retire epoch 0 on the spot, so the ticket, and every
    /// retransmission of it, was dropped while the Finished sat in the
    /// reassembler forever. RFC 5077 §3.3 fixes the ticket's place in the
    /// transcript by `message_seq`, which the reassembler enforces, and
    /// the Finished covers it: epoch-0 handshake records must stay
    /// readable until that Finished has verified.
    #[test]
    fn ticket_reordered_after_ccs_is_still_accepted() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let mut c = client(&cert, None, b"resume12-late-c");
        let mut s = server_conn(&cfg, b"resume12-late-s");
        let fin = to_server_final_flight(&mut c, &mut s);
        // CCS, NewSessionTicket, Finished.
        c.feed_datagram(&fin[1]).unwrap();
        c.feed_datagram(&fin[0]).unwrap();
        c.feed_datagram(&fin[2]).unwrap();
        assert_done_with_ticket(&mut c, &mut s);
    }

    /// Regression: a forged plaintext CCS — `20 fe fd 00 00 00 00 00 00 00
    /// 7f 00 01 01`, all an off-path spoofer who knows the 4-tuple needs —
    /// lands before the server's genuine final flight. The client's read
    /// keys exist from the moment its own flight leaves, so the forgery
    /// is honoured and the genuine CCS becomes a duplicate: harmless, as
    /// long as the NewSessionTicket that follows at epoch 0 is still read.
    #[test]
    fn spoofed_ccs_before_final_flight_does_not_wedge_client() {
        let (cfg, cert) = server(false, TICKET_KEY);
        let mut c = client(&cert, None, b"resume12-spoof-c");
        let mut s = server_conn(&cfg, b"resume12-spoof-s");
        let fin = to_server_final_flight(&mut c, &mut s);
        let spoofed_ccs = [20u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0x7f, 0, 1, 1];
        c.feed_datagram(&spoofed_ccs).unwrap();
        assert!(!c.is_handshake_complete());
        for dg in &fin {
            c.feed_datagram(dg).unwrap();
        }
        assert_done_with_ticket(&mut c, &mut s);
    }
}

/// Regression (audit 2026-10-31): a spoofed plaintext ServerHello that
/// carries ALPN (and EMS) and then fails a later check (an unsolicited
/// `connection_id`) is silently dropped on the epoch-0 path. It must leave
/// nothing behind: the genuine, ALPN-less handshake then completes with no
/// protocol selected — not with the attacker-planted one.
#[test]
fn spoofed_server_hello_does_not_plant_alpn_12() {
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut roots = RootCertStore::new();
    roots.add_der(cert.clone()).unwrap();
    let cfg = PcClientConfig12::new(roots, "dtls.example")
        .with_verification_time(Time::utc(2026, 6, 1, 0, 0, 0))
        .with_alpn(alloc::vec![b"safe".to_vec(), b"evil".to_vec()]);
    let mut crng = HmacDrbg::<Sha256>::new(b"dtls12-client", b"nonce", &[]);
    let mut client = DtlsClientConnection12::new(cfg, b"client-addr".to_vec(), &mut crng);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-alpn", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);

    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&[0xfe, 0xfd]);
    sh_body.extend_from_slice(&[0x11; 32]);
    sh_body.push(0);
    sh_body.extend_from_slice(&[0xc0, 0x2b]); // offered suite
    sh_body.push(0);
    // extensions: EMS + ALPN("evil") + connection_id (unsolicited -> error)
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]); // EMS
    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04]);
    exts.extend_from_slice(b"evil");
    exts.extend_from_slice(&[0x00, 0x36, 0x00, 0x01, 0x00]); // connection_id (54), empty cid
    sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&exts);
    let forged_sh = dtls12_plaintext_handshake_record(2, 0, &sh_body);
    assert_eq!(client.feed_datagram(&forged_sh), Ok(()));
    assert!(pump_handshake(&mut client, &mut server));
    assert_eq!(server.alpn_protocol(), None);
    assert_eq!(client.alpn_protocol(), None);
}

/// Regression (audit 2026-10-31): the DTLS 1.2 exporter refuses before the
/// handshake has completed — the client holds a master secret as soon as it
/// sends its final flight, before the server's Finished is verified — and
/// refuses a context that cannot be length-prefixed as a uint16 (RFC 5705
/// §4), matching the TLS 1.2 engines.
#[test]
fn exporter_refused_before_complete_and_oversized_context_12() {
    use crate::tls::Error;
    let (server_cfg, cert) = make_server();
    let server_cfg = server_cfg.require_cookie_exchange(false);
    let mut client = make_client(&cert);
    let srng = HmacDrbg::<Sha256>::new(b"dtls12-server-exp-early", b"nonce", &[]);
    let mut server =
        DtlsServerConnection12::new(Arc::new(server_cfg), b"client-addr".to_vec(), srng);
    let mut out = [0u8; 32];
    for dg in client.pop_outbound_datagrams() {
        server.feed_datagram(&dg).unwrap();
    }
    for dg in server.pop_outbound_datagrams() {
        client.feed_datagram(&dg).unwrap();
    }
    // The client has derived its master secret and sent CKE/CCS/Finished,
    // but has not yet verified the server's Finished.
    assert!(!client.is_handshake_complete());
    assert_eq!(
        client.tls_exporter(b"EXPERIMENTAL-x", None, &mut out),
        Err(Error::InappropriateState)
    );
    assert_eq!(
        server.tls_exporter(b"EXPERIMENTAL-x", None, &mut out),
        Err(Error::InappropriateState)
    );
    assert!(pump_handshake(&mut client, &mut server));
    client
        .tls_exporter(b"EXPERIMENTAL-x", None, &mut out)
        .unwrap();
    let big = alloc::vec![0u8; u16::MAX as usize + 1];
    assert_eq!(
        client.tls_exporter(b"EXPERIMENTAL-x", Some(&big), &mut out),
        Err(Error::IllegalParameter)
    );
    assert_eq!(
        server.tls_exporter(b"EXPERIMENTAL-x", Some(&big), &mut out),
        Err(Error::IllegalParameter)
    );
    let max = alloc::vec![0u8; u16::MAX as usize];
    server
        .tls_exporter(b"EXPERIMENTAL-x", Some(&max), &mut out)
        .unwrap();
}
