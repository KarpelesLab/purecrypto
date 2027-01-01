//! Connection state machines over the sans-I/O [`ConnectionCore`].

mod client;
mod client12;
mod common;
mod server;
mod server12;
#[cfg(feature = "std")]
mod stream;
mod ticket12;

pub(crate) use client::ClientConfig;
// `Connection::ech_accepted` (and the QUIC loopback tests) read the client
// engine's ECH outcome from outside this module.
#[cfg(feature = "ech")]
pub(crate) use client::EchOutcome;
#[allow(unused_imports)]
pub(crate) use client::{
    ClientCertConfig, ClientConnection, DEFAULT_GROUPS, DEFAULT_SHARE_GROUPS,
    ReceivedSessionTicket, SUPPORTED_GROUPS, StoredSession, select_offered_groups,
};
// The signing key behind a client identity: `tls::crypto::sign` signs the
// client `CertificateVerify` of every engine with it, and the DTLS clients
// tell an external key from an in-process one.
pub(crate) use client::ClientKey;
pub(crate) use client12::ClientConfig12;
pub(crate) use client12::ClientConnection12;
pub(crate) use client12::StoredSession12;
// The handshake-message ceiling: RFC 8879 §5 wants the same limit on a
// decompressed Certificate as on a plain one, the DTLS 1.2 engines cap their
// plaintext handshake reassembly at it, and the ClientHello peek waits for no
// more than that.
pub(crate) use common::MAX_HANDSHAKE_REASSEMBLY;
// Re-exported for the DTLS 1.2 client / server, which drive suite negotiation
// from the same 6-entry SUITES_12 table as the TLS 1.2 layer.
#[allow(unused_imports)]
pub(crate) use client12::{GROUPS_12, SUITES_12, SigKind, SuiteParams12, lookup_suite_12};
#[cfg(feature = "std")]
pub(crate) use server::ReplayWindow;
#[allow(unused_imports)]
pub(crate) use server::ServerConnection;
pub(crate) use server::{ServerConfig, ServerKey};
pub(crate) use server12::ServerConfig12;
pub(crate) use server12::ServerConnection12;
// The client-certificate policies and the `Certificate` decoders of both
// versions, shared with the DTLS servers (mutual authentication).
#[allow(unused_imports)]
pub(crate) use client12::parse_certificate_list_12;
#[allow(unused_imports)]
pub(crate) use common::parse_certificate_request_13;
#[allow(unused_imports)]
pub(crate) use server::parse_certificate_list as parse_certificate_list_server;
#[allow(unused_imports)]
pub(crate) use server12::ClientAuthPolicy12;
// The ticket formats, shared with the DTLS engines: each seals the same
// plaintext layout under its own associated data, so a ticket minted for one
// protocol never opens at another.
#[cfg(feature = "dtls")]
pub(crate) use common::{check_client_names, check_raw_public_key};
#[cfg(feature = "dtls")]
#[allow(unused_imports)]
pub(crate) use server::{ClientAuthPolicy, TicketPlaintext, open_ticket13, seal_ticket13};
#[cfg(feature = "dtls")]
pub(crate) use ticket12::{Ticket12Plaintext, open_ticket_with_aad, seal_ticket_with_aad};

// Fuzz-only re-exports of crate-private decoders; see `tls::fuzz`.
#[cfg(feature = "__fuzz")]
pub(crate) use client::parse_certificate_list as parse_certificate_list_client;
#[cfg(feature = "__fuzz")]
pub(crate) use common::parse_alert;

use crate::tls::codec::CipherSuite;
use alloc::vec::Vec;

/// Applies an optional client cipher-suite restriction to an engine's
/// `supported` set (in that engine's preference order).
///
/// `None` returns the full `supported` set. `Some(list)` keeps only the suites
/// present in BOTH `list` and `supported`, ordered by `list` (the caller's
/// preference) — the curl `--ciphers` semantics.
///
/// Fail-closed: if the intersection is empty the restriction excludes
/// everything this engine could ever offer — `supported` already spans every
/// protocol version the engine is configured to negotiate (the TLS 1.2
/// engine merges its AEAD and `tls-legacy` CBC tables per min/max version),
/// so an empty intersection means no enabled version has anything left.
/// That surfaces as [`Error::NoUsableCipherSuites`] instead of silently
/// widening the offer back to the full set: a typo'd suite ID must not
/// re-enable suites the caller deliberately disabled. A restriction that
/// matches only SOME of the engine's versions is fine — the unmatched
/// versions are simply never negotiated because none of their suites are
/// offered.
pub(crate) fn select_offered_suites(
    restriction: &Option<Vec<u16>>,
    supported: &[CipherSuite],
) -> Result<Vec<CipherSuite>, crate::tls::Error> {
    match restriction {
        None => Ok(supported.to_vec()),
        Some(list) => {
            let picked: Vec<CipherSuite> = list
                .iter()
                .map(|&id| CipherSuite(id))
                .filter(|s| supported.contains(s))
                .collect();
            if picked.is_empty() {
                Err(crate::tls::Error::NoUsableCipherSuites)
            } else {
                Ok(picked)
            }
        }
    }
}

/// The cipher suite a server negotiates: `candidates` is everything it
/// accepts, in its own preference order, and `offered` the ClientHello's
/// `cipher_suites` in the client's order. By default the server's order
/// decides (the first candidate the client offered); with `client_order`
/// the client's does (the first offered suite that is a candidate), which
/// is OpenSSL's behaviour without `SSL_OP_CIPHER_SERVER_PREFERENCE`.
pub(crate) fn choose_suite<T: Copy>(
    candidates: &[T],
    suite_of: impl Fn(&T) -> CipherSuite,
    offered: &[CipherSuite],
    client_order: bool,
) -> Option<T> {
    if client_order {
        offered
            .iter()
            .find_map(|s| candidates.iter().copied().find(|c| suite_of(c) == *s))
    } else {
        candidates
            .iter()
            .copied()
            .find(|c| offered.contains(&suite_of(c)))
    }
}

/// Best-effort wipe of a secret buffer via [`crate::zeroize::Zeroize`]
/// (volatile stores plus a compiler fence, so the writes are not elided as
/// dead stores). Used by the TLS and DTLS 1.2 engines to scrub master-secret
/// copies on drop.
pub(crate) fn wipe(buf: &mut [u8]) {
    crate::zeroize::Zeroize::zeroize(buf);
}

#[cfg(test)]
mod select_suites_tests {
    use super::select_offered_suites;
    use crate::tls::codec::CipherSuite;

    const A: CipherSuite = CipherSuite(0x1301);
    const B: CipherSuite = CipherSuite(0x1302);
    const C: CipherSuite = CipherSuite(0x1303);

    #[test]
    fn none_returns_full_set() {
        assert_eq!(
            select_offered_suites(&None, &[A, B, C]),
            Ok(alloc::vec![A, B, C])
        );
    }

    #[test]
    fn restriction_filters_and_reorders() {
        // Caller order wins, unknown ids dropped, supported-but-unlisted dropped.
        let r = Some(alloc::vec![0x1303u16, 0x9999, 0x1301]);
        assert_eq!(select_offered_suites(&r, &[A, B, C]), Ok(alloc::vec![C, A]));
    }

    #[test]
    fn empty_intersection_fails_closed() {
        // A TLS-1.3-only restriction handed to a 1.2-only set excludes every
        // suite the engine could offer. Widening back to the full set here
        // would let a typo'd suite ID silently re-enable everything the
        // caller meant to disable, so this must error instead.
        let r = Some(alloc::vec![0x1301u16, 0x1302]);
        let tls12 = [CipherSuite(0xC02F), CipherSuite(0xC030)];
        assert_eq!(
            select_offered_suites(&r, &tls12),
            Err(crate::tls::Error::NoUsableCipherSuites)
        );
    }

    #[test]
    fn explicitly_empty_restriction_fails_closed() {
        // `Some(vec![])` is a deliberate-but-vacuous restriction, not "use
        // defaults" (that is spelled `None`) — it matches nothing, so error.
        let r = Some(alloc::vec![]);
        assert_eq!(
            select_offered_suites(&r, &[A, B, C]),
            Err(crate::tls::Error::NoUsableCipherSuites)
        );
    }
}

// The `QuicHooks` bridge is `Send`, so the shared capture state uses
// `std::sync::Mutex`; QUIC mode itself is a `std` feature.
#[cfg(all(test, feature = "std"))]
mod quic_mode_tests {
    //! QUIC-mode (RFC 9001) loopback. Drives a TLS 1.3 handshake through
    //! the same `ClientConnection` / `ServerConnection` engines but with
    //! `EngineMode::Quic` — handshake bytes flow through `QuicHooks`
    //! instead of records; secrets are surfaced per level / direction;
    //! `ChangeCipherSpec` is suppressed.
    use super::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
    use crate::ec::Ed25519PrivateKey;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::tls::RootCertStore;
    use crate::tls::codec::{CipherSuite, NamedGroup};
    use crate::tls::quic_hooks::{BoxedHooks, Direction, Level, QuicHooks};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use std::sync::Mutex;

    /// Ed25519 self-signed server config plus its certificate DER.
    fn ed25519_server() -> (ServerConfig, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"quic-loopback-ed-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("loopback.example");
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
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (
            ServerConfig::with_ed25519(alloc::vec![der.clone()], key),
            der,
        )
    }

    /// The captured state of a [`SharedHooks`] instance: every callback
    /// the engine fires while in QUIC mode, exposed to the test driver.
    #[derive(Default)]
    struct Captured {
        peer_params: Vec<u8>,
        peer_params_seen: bool,
        tx_handshake: Vec<(Level, Vec<u8>)>,
        secrets: Vec<(Level, Direction, Vec<u8>)>,
    }

    /// A shared captured-state container so the test driver can inspect
    /// callbacks while the engine still owns its hooks. `our_params` is
    /// kept outside the mutex so [`QuicHooks::our_transport_params`] can
    /// return a borrow without taking the lock (and without `unsafe`).
    #[derive(Clone)]
    struct HookHandle {
        our_params: Arc<Vec<u8>>,
        state: Arc<Mutex<Captured>>,
    }

    impl HookHandle {
        fn install(params: Vec<u8>) -> (BoxedHooks, Self) {
            let our_params = Arc::new(params);
            let state = Arc::new(Mutex::new(Captured::default()));
            let handle = HookHandle {
                our_params: our_params.clone(),
                state: state.clone(),
            };
            (
                Box::new(SharedHooks { our_params, state }) as BoxedHooks,
                handle,
            )
        }

        fn lock(&self) -> std::sync::MutexGuard<'_, Captured> {
            self.state.lock().expect("hooks mutex poisoned")
        }

        fn our_params(&self) -> &[u8] {
            self.our_params.as_slice()
        }
    }

    /// The engine-side end of [`HookHandle`]. Forwards every callback into
    /// the shared `Captured` state and returns an immutable borrow for
    /// `our_transport_params` straight from the `Arc<Vec<u8>>`.
    struct SharedHooks {
        our_params: Arc<Vec<u8>>,
        state: Arc<Mutex<Captured>>,
    }

    impl QuicHooks for SharedHooks {
        fn on_handshake_data(&mut self, level: Level, data: &[u8]) {
            self.state
                .lock()
                .unwrap()
                .tx_handshake
                .push((level, data.to_vec()));
        }
        fn on_traffic_secret(&mut self, level: Level, dir: Direction, secret: &[u8]) {
            self.state
                .lock()
                .unwrap()
                .secrets
                .push((level, dir, secret.to_vec()));
        }
        fn our_transport_params(&self) -> Vec<u8> {
            self.our_params.as_slice().to_vec()
        }
        fn on_peer_transport_params(&mut self, raw: &[u8]) {
            let mut s = self.state.lock().unwrap();
            s.peer_params = raw.to_vec();
            s.peer_params_seen = true;
        }
    }

    /// The pumped-out history of one side's `tx_handshake` queue,
    /// retained for assertions after the driver finishes draining.
    type HandshakeHistory = Vec<(Level, Vec<u8>)>;

    /// Drives a QUIC-mode TLS 1.3 handshake to completion via the hooks
    /// pump and returns the captured state on each side, alongside the
    /// finalized client/server engines for further inspection.
    fn run_quic_handshake(
        suite: CipherSuite,
        group: NamedGroup,
    ) -> (
        ClientConnection,
        ServerConnection<HmacDrbg<Sha256>>,
        HookHandle,
        HookHandle,
        HandshakeHistory, // client's tx_handshake in emit order
        HandshakeHistory, // server's tx_handshake in emit order
    ) {
        let (server_config, cert_der) = ed25519_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"quic-mode-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"quic-mode-server", b"nonce", &[]);

        let (client_box, client_handle) = HookHandle::install(alloc::vec![0xc1u8, 0xc2, 0xc3]);
        let (server_box, server_handle) = HookHandle::install(alloc::vec![0x51u8, 0x52, 0x53]);

        let mut client = ClientConnection::new_for_quic(
            ClientConfig::new(roots),
            "loopback.example",
            &mut crng,
            &[suite],
            &[group],
            client_box,
        )
        .unwrap();
        let mut server = ServerConnection::new_for_quic(server_config, srng, server_box);

        // Accumulate the full emit history for assertions, since the
        // driver below drains `tx_handshake` each iteration.
        let mut client_history: HandshakeHistory = Vec::new();
        let mut server_history: HandshakeHistory = Vec::new();

        // Drive the handshake by pumping each side's tx_handshake queue
        // into the other side's `process_quic_handshake_bytes`. Cap at
        // 8 rounds to keep a buggy state machine from spinning forever.
        for _ in 0..8 {
            // Client → Server.
            let client_drain: Vec<(Level, Vec<u8>)> = {
                let mut h = client_handle.lock();
                core::mem::take(&mut h.tx_handshake)
            };
            client_history.extend(client_drain.iter().cloned());
            for (level, bytes) in client_drain {
                server.process_quic_handshake_bytes(level, &bytes).unwrap();
            }
            // Server → Client.
            let server_drain: Vec<(Level, Vec<u8>)> = {
                let mut h = server_handle.lock();
                core::mem::take(&mut h.tx_handshake)
            };
            server_history.extend(server_drain.iter().cloned());
            for (level, bytes) in server_drain {
                client.process_quic_handshake_bytes(level, &bytes).unwrap();
            }

            let client_empty = client_handle.lock().tx_handshake.is_empty();
            let server_empty = server_handle.lock().tx_handshake.is_empty();
            if !client.is_handshaking() && !server.is_handshaking() && client_empty && server_empty
            {
                break;
            }
        }

        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");

        (
            client,
            server,
            client_handle,
            server_handle,
            client_history,
            server_history,
        )
    }

    /// In QUIC mode the full TLS 1.3 handshake completes through hooks
    /// alone: each side records handshake messages at the right
    /// encryption level, the traffic secrets agree across peers, and the
    /// 0x39 extension survives a round-trip in both directions.
    #[test]
    fn quic_mode_loopback_records_per_level_traffic() {
        let (client, server, client_h, server_h, ch_tx_handshake, sh_tx_handshake) =
            run_quic_handshake(CipherSuite::AES_128_GCM_SHA256, NamedGroup::X25519);

        // Snapshot the captured state so we can drop the locks before any
        // further engine calls. `tx_handshake` is consumed by the driver
        // and instead returned as the *_history vectors above.
        let (ch_secrets, ch_peer_params, ch_peer_params_seen) = {
            let g = client_h.lock();
            (g.secrets.clone(), g.peer_params.clone(), g.peer_params_seen)
        };
        let (sh_secrets, sh_peer_params, sh_peer_params_seen) = {
            let g = server_h.lock();
            (g.secrets.clone(), g.peer_params.clone(), g.peer_params_seen)
        };

        // Client must have emitted at least ClientHello (Initial) and a
        // Finished (Handshake).
        assert!(!ch_tx_handshake.is_empty(), "client emitted no handshake");
        assert_eq!(ch_tx_handshake[0].0, Level::Initial, "CH is Initial");
        let client_last = ch_tx_handshake.last().expect("client tx_handshake");
        assert_eq!(
            client_last.0,
            Level::Handshake,
            "client Finished is Handshake"
        );

        // Server's first emit is ServerHello at Initial; subsequent EE /
        // Cert / CV / Fin at Handshake.
        assert!(!sh_tx_handshake.is_empty(), "server emitted no handshake");
        assert_eq!(sh_tx_handshake[0].0, Level::Initial, "SH is Initial");
        let server_handshake_levels: Vec<Level> = sh_tx_handshake
            .iter()
            .skip(1) // skip ServerHello
            .map(|(l, _)| *l)
            .collect();
        assert!(
            server_handshake_levels
                .iter()
                .all(|l| *l == Level::Handshake),
            "server post-SH emits must all be Handshake level: {server_handshake_levels:?}"
        );

        // Both sides recorded matching traffic secrets at Handshake +
        // OneRtt levels (Handshake Tx of one side == Handshake Rx of
        // the other side).
        let pick = |secrets: &[(Level, Direction, Vec<u8>)], lvl: Level, dir: Direction| {
            secrets
                .iter()
                .find(|(l, d, _)| *l == lvl && *d == dir)
                .map(|(_, _, s)| s.clone())
                .unwrap_or_default()
        };
        // Handshake: client.Tx == server.Rx ; client.Rx == server.Tx.
        let c_tx_hs = pick(&ch_secrets, Level::Handshake, Direction::Tx);
        let c_rx_hs = pick(&ch_secrets, Level::Handshake, Direction::Rx);
        let s_tx_hs = pick(&sh_secrets, Level::Handshake, Direction::Tx);
        let s_rx_hs = pick(&sh_secrets, Level::Handshake, Direction::Rx);
        assert!(!c_tx_hs.is_empty(), "client Handshake Tx secret missing");
        assert_eq!(
            c_tx_hs, s_rx_hs,
            "client.Tx (Handshake) must equal server.Rx"
        );
        assert_eq!(
            c_rx_hs, s_tx_hs,
            "client.Rx (Handshake) must equal server.Tx"
        );

        // OneRtt: same identity flip.
        let c_tx_app = pick(&ch_secrets, Level::OneRtt, Direction::Tx);
        let s_rx_app = pick(&sh_secrets, Level::OneRtt, Direction::Rx);
        assert!(!c_tx_app.is_empty(), "client OneRtt Tx secret missing");
        assert_eq!(
            c_tx_app, s_rx_app,
            "client.Tx (OneRtt) == server.Rx (OneRtt)"
        );
        let c_rx_app = pick(&ch_secrets, Level::OneRtt, Direction::Rx);
        let s_tx_app = pick(&sh_secrets, Level::OneRtt, Direction::Tx);
        assert_eq!(
            c_rx_app, s_tx_app,
            "client.Rx (OneRtt) == server.Tx (OneRtt)"
        );

        // The peer's transport parameters made it through both directions.
        assert!(ch_peer_params_seen, "client never saw server params");
        assert_eq!(ch_peer_params.as_slice(), server_h.our_params());
        assert!(sh_peer_params_seen, "server never saw client params");
        assert_eq!(sh_peer_params.as_slice(), client_h.our_params());

        // NO record bytes were ever produced in QUIC mode — the engines
        // bypass the record stream entirely.
        let mut tmp_client = client;
        let mut tmp_server = server;
        assert!(
            tmp_client.write_tls().is_empty(),
            "client emitted record bytes in QUIC mode"
        );
        assert!(
            tmp_server.write_tls().is_empty(),
            "server emitted record bytes in QUIC mode"
        );
    }

    /// In QUIC mode the transcript hash on both sides MUST agree: the
    /// engine never emits a record but it MUST still feed the transcript
    /// from `emit_handshake_at`. The cleanest cross-peer assertion is
    /// that the handshake- and application-secret derivations agree
    /// between client.Tx and server.Rx (and vice versa), since each
    /// secret is the output of HKDF over the transcript hash. The
    /// loopback test already does that. Here we additionally compare to
    /// pure TLS mode for the cross-mode case where the QUIC-only 0x39
    /// extension is omitted (no transport params configured) — that
    /// way the ClientHello byte-stream is identical between modes.
    #[test]
    fn quic_mode_transcript_hash_matches_tls_mode() {
        // QUIC-mode handshake with EMPTY transport params on both sides
        // so the 0x39 extension is suppressed and the ClientHello is
        // byte-equal to the TLS-mode ClientHello.
        let (server_config_q, cert_der_q) = ed25519_server();
        let mut roots_q = RootCertStore::new();
        roots_q.add_der(cert_der_q).unwrap();
        let mut crng_q = HmacDrbg::<Sha256>::new(b"quic-cross", b"nonce", &[]);
        let srng_q = HmacDrbg::<Sha256>::new(b"quic-cross-srv", b"nonce", &[]);

        let (client_box, client_handle) = HookHandle::install(Vec::new()); // empty params → no extension
        let (server_box, server_handle) = HookHandle::install(Vec::new());

        let mut q_client = ClientConnection::new_for_quic(
            ClientConfig::new(roots_q),
            "loopback.example",
            &mut crng_q,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
            client_box,
        )
        .unwrap();
        let mut q_server = ServerConnection::new_for_quic(server_config_q, srng_q, server_box);

        for _ in 0..8 {
            let cd: Vec<(Level, Vec<u8>)> = {
                let mut h = client_handle.lock();
                core::mem::take(&mut h.tx_handshake)
            };
            for (l, b) in cd {
                q_server.process_quic_handshake_bytes(l, &b).unwrap();
            }
            let sd: Vec<(Level, Vec<u8>)> = {
                let mut h = server_handle.lock();
                core::mem::take(&mut h.tx_handshake)
            };
            for (l, b) in sd {
                q_client.process_quic_handshake_bytes(l, &b).unwrap();
            }
            if !q_client.is_handshaking() && !q_server.is_handshaking() {
                break;
            }
        }
        assert!(!q_client.is_handshaking() && !q_server.is_handshaking());

        let q_client_app_tx = client_handle
            .lock()
            .secrets
            .iter()
            .find(|(l, d, _)| *l == Level::OneRtt && *d == Direction::Tx)
            .map(|(_, _, s)| s.clone())
            .expect("client one-rtt tx");
        let q_server_app_tx = server_handle
            .lock()
            .secrets
            .iter()
            .find(|(l, d, _)| *l == Level::OneRtt && *d == Direction::Tx)
            .map(|(_, _, s)| s.clone())
            .expect("server one-rtt tx");

        // Run the same handshake in TLS mode and compare via the public
        // *_application_traffic_secret_0 getters.
        let (server_config, cert_der) = ed25519_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"quic-cross", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"quic-cross-srv", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            ClientConfig::new(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let tls_client_app = client.client_application_traffic_secret_0().unwrap();
        let tls_server_app = server.server_application_traffic_secret_0().unwrap();

        // With matching seeds, no transport params, no NewSessionTicket
        // (no ticket_key configured), no 0x39 extension — both modes
        // produce byte-identical handshakes, so the derived secrets must
        // match. A divergence here is the smoking gun for a missed
        // transcript update at a `core.emit_handshake` site.
        assert_eq!(
            q_client_app_tx, tls_client_app,
            "client app secret must agree across modes"
        );
        assert_eq!(
            q_server_app_tx, tls_server_app,
            "server app secret must agree across modes"
        );
    }

    /// RFC 9001 §8.4: no ChangeCipherSpec must ride in CRYPTO frames.
    /// CCS in TLS lives in the record stream, never in handshake bytes —
    /// so we just verify that no QUIC-mode handshake byte stream looks
    /// like a CCS record.
    #[test]
    fn quic_mode_does_not_emit_ccs() {
        let (_c, _s, _ch, _sh, c_hist, s_hist) =
            run_quic_handshake(CipherSuite::AES_128_GCM_SHA256, NamedGroup::X25519);
        for (_, msg) in &c_hist {
            // Handshake messages must be well-formed (4-byte header at
            // minimum) and must not look like a CCS record fragment
            // (`[0x01]`, length 1).
            assert!(msg.len() >= 4, "handshake message too short: {msg:?}");
            assert_ne!(
                msg.as_slice(),
                [0x01_u8].as_slice(),
                "CCS leaked into CRYPTO stream"
            );
        }
        for (_, msg) in &s_hist {
            assert!(msg.len() >= 4, "handshake message too short");
            assert_ne!(
                msg.as_slice(),
                [0x01_u8].as_slice(),
                "CCS leaked into CRYPTO stream"
            );
        }
        // The strongest assertion: in QUIC mode `write_tls()` is empty —
        // the record stream is never used (covered by the loopback test).
    }

    /// RFC 9001 §6: QUIC does not use the TLS 1.3 `KeyUpdate` message —
    /// key updates ride the Key Phase bit instead. A peer sending one over
    /// the QUIC handshake stream must be rejected with `unexpected_message`
    /// on both sides (it used to be silently accepted in release builds,
    /// re-keying a record layer QUIC does not use, and a
    /// `KeyUpdate(update_requested)` then walked into `send_key_update`'s
    /// `debug_assert!(false)`).
    #[test]
    fn quic_mode_rejects_tls_key_update() {
        let (mut client, mut server, _ch, _sh, _c_hist, _s_hist) =
            run_quic_handshake(CipherSuite::AES_128_GCM_SHA256, NamedGroup::X25519);
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // `KeyUpdate(update_requested)`: type 24, length 1, body `0x01`.
        let ku: Vec<u8> = alloc::vec![24, 0x00, 0x00, 0x01, 0x01];
        assert!(matches!(
            client.handle_handshake_for_test(ku.clone()),
            Err(crate::tls::Error::UnexpectedMessage)
        ));
        assert!(matches!(
            server.handle_handshake_for_test(ku),
            Err(crate::tls::Error::UnexpectedMessage)
        ));
    }

    /// The 0x39 extension survives a round-trip through ClientHello,
    /// AND through EncryptedExtensions (the other test asserts equality
    /// of the captured bodies). This test additionally encodes a CH
    /// directly via the codec helpers and decodes it back.
    #[test]
    fn extension_0x39_roundtrip_in_ch() {
        use crate::tls::codec::ExtensionType;
        use crate::tls::codec::extension::quic_transport_parameters;
        let body: Vec<u8> = alloc::vec![0xde, 0xad, 0xbe, 0xef];
        let (ty, encoded) = quic_transport_parameters(&body);
        assert_eq!(ty, ExtensionType::QUIC_TRANSPORT_PARAMETERS);
        assert_eq!(encoded, body);
    }

    /// Smoke test for the parser shim.
    #[test]
    fn extension_0x39_parse_is_identity() {
        let body: Vec<u8> = alloc::vec![1, 2, 3, 4, 5];
        let parsed = crate::tls::codec::extension::parse_quic_transport_parameters(&body);
        assert_eq!(parsed, body.as_slice());
    }
}

/// Client-config fixtures shared by the loopback and audit-regression tests.
///
/// The test certificates are valid 2024-01-01 .. 2034-01-01. Without the
/// `std` feature there is no clock, and a verifying client with no
/// `verification_time` fails closed (`BadCertificate`), so the fixtures pin
/// a time inside that window. Under `std` this matches what the system
/// clock would give, and keeps the runs reproducible. Tests exercising a
/// different time (expired chains, CRL windows) still override the field.
/// mTLS servers fail closed the same way, so the tests that verify a client
/// certificate pin the server with `.with_verification_time(fixture_time())`.
#[cfg(test)]
mod test_fixtures {
    use super::{ClientConfig, ClientConfig12};
    use crate::tls::RootCertStore;
    use crate::x509::Time;

    /// A verification time inside the test certificates' validity.
    pub(super) fn fixture_time() -> Time {
        Time::utc(2026, 5, 1, 0, 0, 0)
    }

    /// [`ClientConfig::new`] with `verification_time` pinned to
    /// [`fixture_time`].
    pub(super) fn client_config(roots: RootCertStore) -> ClientConfig {
        let mut config = ClientConfig::new(roots);
        config.verification_time = Some(fixture_time());
        config
    }

    /// [`ClientConfig12::new`] with `verification_time` pinned to
    /// [`fixture_time`].
    pub(super) fn client_config12(roots: RootCertStore) -> ClientConfig12 {
        ClientConfig12::new(roots).with_verification_time(fixture_time())
    }
}

#[cfg(test)]
mod loopback_tests {
    use super::test_fixtures::{client_config, fixture_time};
    use super::{ClientConnection, ServerConfig, ServerConnection};
    use crate::ec::{Ed448PrivateKey, Ed25519PrivateKey};
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::test_util::rsa_test_key_a;
    use crate::tls::RootCertStore;
    use crate::tls::codec::{CipherSuite, NamedGroup};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::vec::Vec;

    /// An RSA self-signed server config plus its certificate DER (for the
    /// client's trust store).
    fn rsa_server() -> (ServerConfig, Vec<u8>) {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        (ServerConfig::with_rsa(alloc::vec![der.clone()], boxed), der)
    }

    /// An RSA server config whose leaf certifies the key as `id-RSASSA-PSS`
    /// (RFC 4055): pinned to `hash` when `Some`, unrestricted when `None`.
    /// Plus the certificate DER.
    fn rsa_pss_server(hash: Option<crate::x509::PssHash>) -> (ServerConfig, Vec<u8>) {
        use crate::x509::{AnyPublicKey, PssRestriction};
        let key = rsa_test_key_a();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = match hash {
            Some(hash) => Certificate::self_signed_general(
                &CertSigner::RsaPss(&boxed, hash),
                &name,
                &validity,
                1,
                false,
                &["loopback.example"],
            ),
            // Absent RSASSA-PSS-params: self-issued (PSS-SHA-256, since a
            // PSS-form anchor key refuses PKCS#1 v1.5) over the unrestricted
            // PSS form of the key.
            None => Certificate::issue_general(
                &CertSigner::RsaPss(&boxed, crate::x509::PssHash::Sha256),
                &name,
                &name,
                &AnyPublicKey::RsaPss(boxed.public_key(), PssRestriction::Unrestricted),
                &validity,
                1,
                false,
                &["loopback.example"],
            ),
        }
        .unwrap();
        let der = cert.to_der().to_vec();
        (ServerConfig::with_rsa(alloc::vec![der.clone()], boxed), der)
    }

    /// An Ed25519 self-signed server config plus its certificate DER.
    fn ed25519_server() -> (ServerConfig, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-ed-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("loopback.example");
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
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (
            ServerConfig::with_ed25519(alloc::vec![der.clone()], key),
            der,
        )
    }

    /// An Ed448 self-signed server config plus its certificate DER.
    fn ed448_server() -> (ServerConfig, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-ed448-key", b"nonce", &[]);
        let key = Ed448PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed448(&key),
            &name,
            &validity,
            1,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (ServerConfig::with_ed448(alloc::vec![der.clone()], key), der)
    }

    /// An ECDSA self-signed server config on `curve` plus its certificate
    /// DER. The certificate is signed with the curve's matched hash and
    /// the server signs `CertificateVerify` with the matching IANA scheme.
    fn ecdsa_server(curve: crate::ec::CurveId) -> (ServerConfig, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-ecdsa-key", b"nonce", &[]);
        let key = crate::ec::BoxedEcdsaPrivateKey::generate(curve, &mut rng);
        let name = DistinguishedName::common_name("loopback.example");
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
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (ServerConfig::with_ecdsa(alloc::vec![der.clone()], key), der)
    }

    /// One TLS 1.3 handshake per ECDSA curve with an IANA signature scheme:
    /// the chain signature (`ecdsa-with-SHA*`, any-curve entry) and the
    /// `CertificateVerify` (strict curve/hash entry) both go through the
    /// registry, so a completed handshake pins the curve <-> hash <-> scheme
    /// mapping end to end for P-256, P-384 and P-521.
    #[test]
    fn ecdsa_server_certificates_all_nist_curves() {
        for curve in [
            crate::ec::CurveId::P256,
            crate::ec::CurveId::P384,
            crate::ec::CurveId::P521,
        ] {
            run_with(
                ecdsa_server(curve),
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
        }
    }

    /// RFC 8446 §4.2.3: a server whose leaf carries an `id-RSASSA-PSS` SPKI
    /// signs its `CertificateVerify` under `rsa_pss_pss_*` — the digest the
    /// SPKI's RSASSA-PSS-params pin, SHA-256 when unrestricted — which the
    /// client offers by default and verifies only under a PSS-form key;
    /// the same RSA key certified as `rsaEncryption` keeps signing
    /// `rsa_pss_rsae_sha256`. The chain signature (`id-RSASSA-PSS` with
    /// explicit parameters, or `sha256WithRSAEncryption`) rides the
    /// registry too.
    #[test]
    fn rsa_pss_spki_server_negotiates_rsa_pss_pss_schemes() {
        use crate::tls::codec::SignatureScheme;
        use crate::x509::PssHash;
        let cases = [
            (rsa_server(), SignatureScheme::RSA_PSS_RSAE_SHA256),
            (rsa_pss_server(None), SignatureScheme::RSA_PSS_PSS_SHA256),
            (
                rsa_pss_server(Some(PssHash::Sha256)),
                SignatureScheme::RSA_PSS_PSS_SHA256,
            ),
            (
                rsa_pss_server(Some(PssHash::Sha384)),
                SignatureScheme::RSA_PSS_PSS_SHA384,
            ),
            (
                rsa_pss_server(Some(PssHash::Sha512)),
                SignatureScheme::RSA_PSS_PSS_SHA512,
            ),
        ];
        for ((server_config, cert_der), want) in cases {
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(b"loopback-pss-client", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"loopback-pss-server", b"nonce", &[]);
            let mut client = ClientConnection::new_with_offer(
                client_config(roots),
                "loopback.example",
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection::new(server_config, srng);
            for _ in 0..16 {
                let c = client.write_tls();
                if !c.is_empty() {
                    server.read_tls(&c);
                    server.process_new_packets().unwrap();
                }
                let s = server.write_tls();
                if !s.is_empty() {
                    client.read_tls(&s);
                    client.process_new_packets().unwrap();
                }
                if c.is_empty() && s.is_empty() {
                    break;
                }
            }
            assert!(!client.is_handshaking(), "{want:?}: client did not finish");
            assert!(!server.is_handshaking(), "{want:?}: server did not finish");
            assert_eq!(
                server.negotiated_signature_scheme(),
                Some(want),
                "CertificateVerify scheme"
            );
            client.send_application_data(b"ping").unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"ping");
        }
    }

    /// mTLS with RSA client certificates: the client signs its
    /// `CertificateVerify` with `rsa_pss_rsae_sha256` when its leaf carries
    /// an `rsaEncryption` SPKI and with `rsa_pss_pss_*` (over the pinned
    /// digest) when it carries `id-RSASSA-PSS`, using a salt derived from
    /// the key and the transcript (the client engine has no RNG); the
    /// server verifies each under the matching key form.
    #[test]
    fn rsa_client_certificates_under_mtls() {
        use super::ClientCertConfig;
        use crate::test_util::rsa_test_key_b;
        use crate::x509::PssHash;

        let client_key = rsa_test_key_b();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("mtls-rsa-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let rsae_cert = Certificate::self_signed(&client_key, &name, &validity, 1, false).unwrap();
        let pss384_cert = Certificate::self_signed_general(
            &CertSigner::RsaPss(&boxed, PssHash::Sha384),
            &name,
            &validity,
            2,
            false,
            &["mtls-rsa-client"],
        )
        .unwrap();
        for client_cert in [rsae_cert, pss384_cert] {
            let (server_config, server_cert_der) = rsa_server();
            let client_cert_der = client_cert.to_der().to_vec();
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            let server_config = server_config
                .with_client_auth(server_roots, true)
                .with_verification_time(fixture_time());
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            let cc = ClientCertConfig::with_rsa(alloc::vec![client_cert_der], boxed.clone());
            let mut crng = HmacDrbg::<Sha256>::new(b"mtls-rsa-client-rng", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"mtls-rsa-server-rng", b"nonce", &[]);
            let mut client = ClientConnection::new_with_offer(
                client_config(roots).with_client_cert(cc),
                "loopback.example",
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection::new(server_config, srng);
            for _ in 0..16 {
                let c = client.write_tls();
                if !c.is_empty() {
                    server.read_tls(&c);
                    server.process_new_packets().unwrap();
                }
                let s = server.write_tls();
                if !s.is_empty() {
                    client.read_tls(&s);
                    client.process_new_packets().unwrap();
                }
                if c.is_empty() && s.is_empty() {
                    break;
                }
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
            assert_eq!(server.peer_certificates().len(), 1);
            client.send_application_data(b"mtls-rsa-ping").unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"mtls-rsa-ping");
        }
    }

    /// One TLS 1.3 handshake per Brainpool curve (RFC 8734): the server's
    /// `CertificateVerify` is signed under the
    /// `ecdsa_brainpoolP*r1tls13_sha*` code point — which the client offers
    /// by default and verifies through the matched-pair registry entry —
    /// and the chain signature rides `ecdsa-with-SHA*`. The negotiated
    /// scheme is asserted to be the RFC 8734 one, not a NIST stand-in.
    #[test]
    fn ecdsa_server_certificates_brainpool_curves_use_rfc8734_schemes() {
        use crate::tls::codec::SignatureScheme;
        for (curve, want) in [
            (
                crate::ec::CurveId::BrainpoolP256r1,
                SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            ),
            (
                crate::ec::CurveId::BrainpoolP384r1,
                SignatureScheme::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
            ),
            (
                crate::ec::CurveId::BrainpoolP512r1,
                SignatureScheme::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
            ),
        ] {
            let (server_config, cert_der) = ecdsa_server(curve);
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(b"loopback-bp-client", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"loopback-bp-server", b"nonce", &[]);
            let mut client = ClientConnection::new_with_offer(
                client_config(roots),
                "loopback.example",
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection::new(server_config, srng);
            for _ in 0..16 {
                let c = client.write_tls();
                if !c.is_empty() {
                    server.read_tls(&c);
                    server.process_new_packets().unwrap();
                }
                let s = server.write_tls();
                if !s.is_empty() {
                    client.read_tls(&s);
                    client.process_new_packets().unwrap();
                }
                if c.is_empty() && s.is_empty() {
                    break;
                }
            }
            assert!(!client.is_handshaking(), "{curve:?}: client did not finish");
            assert!(!server.is_handshaking(), "{curve:?}: server did not finish");
            assert_eq!(
                server.negotiated_signature_scheme(),
                Some(want),
                "{curve:?}: CertificateVerify scheme"
            );
            client.send_application_data(b"ping").unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"ping");
        }
    }

    /// ML-DSA-44 and ML-DSA-87 server certificates complete a handshake
    /// (ML-DSA-65 is covered by `tls_mldsa_server_cert`), so all three
    /// `id-ml-dsa-*` OIDs and `mldsa*` scheme code points are exercised.
    #[cfg(feature = "mldsa")]
    #[test]
    fn mldsa44_and_mldsa87_server_certificates() {
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-mldsa-44-87", b"nonce", &[]);
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let (sk44, _) = crate::mldsa::MlDsa44PrivateKey::generate(&mut rng);
        let cert = Certificate::self_signed_general(
            &CertSigner::MlDsa44(&sk44),
            &name,
            &validity,
            1,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        run_with(
            (
                ServerConfig::with_mldsa44(alloc::vec![der.clone()], sk44),
                der,
            ),
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );

        let (sk87, _) = crate::mldsa::MlDsa87PrivateKey::generate(&mut rng);
        let cert = Certificate::self_signed_general(
            &CertSigner::MlDsa87(&sk87),
            &name,
            &validity,
            1,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        run_with(
            (
                ServerConfig::with_mldsa87(alloc::vec![der.clone()], sk87),
                der,
            ),
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    /// An ML-DSA-87 server chain — leaf, two intermediates — plus the
    /// self-signed ML-DSA-87 root that anchors it. Each certificate carries
    /// a 2592-byte key and a 4627-byte signature, so the three the server
    /// sends run past 16 KiB: `Certificate` cannot fit one record.
    #[cfg(feature = "mldsa")]
    fn mldsa87_chain_server() -> (ServerConfig, Vec<u8>) {
        use crate::mldsa::MlDsa87PrivateKey;
        use crate::x509::AnyPublicKey;
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-mldsa87-chain", b"nonce", &[]);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let root_name = DistinguishedName::common_name("ML-DSA-87 Root");
        let int1_name = DistinguishedName::common_name("ML-DSA-87 Intermediate 1");
        let int2_name = DistinguishedName::common_name("ML-DSA-87 Intermediate 2");
        let leaf_name = DistinguishedName::common_name("loopback.example");

        let (root_sk, _) = MlDsa87PrivateKey::generate(&mut rng);
        let (int1_sk, int1_pk) = MlDsa87PrivateKey::generate(&mut rng);
        let (int2_sk, int2_pk) = MlDsa87PrivateKey::generate(&mut rng);
        let (leaf_sk, leaf_pk) = MlDsa87PrivateKey::generate(&mut rng);

        let root = Certificate::self_signed_general(
            &CertSigner::MlDsa87(&root_sk),
            &root_name,
            &validity,
            1,
            true,
            &[],
        )
        .unwrap();
        let int1 = Certificate::issue_general(
            &CertSigner::MlDsa87(&root_sk),
            &root_name,
            &int1_name,
            &AnyPublicKey::MlDsa87(int1_pk),
            &validity,
            2,
            true,
            &[],
        )
        .unwrap();
        let int2 = Certificate::issue_general(
            &CertSigner::MlDsa87(&int1_sk),
            &int1_name,
            &int2_name,
            &AnyPublicKey::MlDsa87(int2_pk),
            &validity,
            3,
            true,
            &[],
        )
        .unwrap();
        let leaf = Certificate::issue_general(
            &CertSigner::MlDsa87(&int2_sk),
            &int2_name,
            &leaf_name,
            &AnyPublicKey::MlDsa87(leaf_pk),
            &validity,
            4,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let chain = alloc::vec![
            leaf.to_der().to_vec(),
            int2.to_der().to_vec(),
            int1.to_der().to_vec(),
        ];
        let total: usize = chain.iter().map(Vec::len).sum();
        assert!(
            total > (1 << 14),
            "the chain must exceed one record's plaintext ({total} bytes)"
        );
        (
            ServerConfig::with_mldsa87(chain, leaf_sk),
            root.to_der().to_vec(),
        )
    }

    /// Finding: handshake messages were never fragmented across records, so
    /// a `Certificate` past 2^14 bytes — three ML-DSA-87 certificates — hit
    /// the record crypter's `RecordOverflow`, latched as a write error, and
    /// the server's first flight never left. RFC 8446 §5.1 requires the
    /// sender to split it; the client reassembles.
    #[cfg(feature = "mldsa")]
    #[test]
    fn certificate_chain_past_one_record_spans_records() {
        run_with(
            mldsa87_chain_server(),
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    /// RFC 8449 §4: the peer's `record_size_limit` bounds every protected
    /// record we send, handshake records included — not only application
    /// data. With the client at the minimum limit of 64, each protected
    /// record of the server's flight (EncryptedExtensions through Finished,
    /// then NewSessionTicket) carries at most 63 bytes of content.
    #[test]
    fn record_size_limit_bounds_handshake_records() {
        use crate::tls::codec::{ParsedRecord, read_record};

        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"rsl-hs-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rsl-hs-server", b"nonce", &[]);
        let mut client = ClientConnection::new(
            client_config(roots).with_record_size_limit(64),
            "loopback.example",
            &mut crng,
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        let mut protected_records = 0;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            let mut off = 0;
            while off < s.len() {
                let ParsedRecord {
                    content_type,
                    fragment,
                    len,
                    ..
                } = read_record(&s[off..]).unwrap().expect("whole records");
                // Only protected records are subject to the limit: the
                // ServerHello and the middlebox CCS go out in the clear.
                if content_type == crate::tls::ContentType::ApplicationData {
                    assert!(
                        fragment.len() <= 64 + 16,
                        "protected handshake record carries {} bytes",
                        fragment.len()
                    );
                    protected_records += 1;
                }
                off += len;
            }
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        // An RSA certificate alone is several hundred bytes, so the flight
        // had to split many times over.
        assert!(
            protected_records > 10,
            "expected a fragmented server flight, saw {protected_records} records"
        );

        // The reassembled handshake authenticated: data flows both ways.
        client.send_application_data(b"ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping");
        server.send_application_data(b"pong").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong");
    }

    /// Runs a full in-process handshake with an RSA server, then exchanges
    /// application data in both directions.
    fn run(suites: &[CipherSuite], groups: &[NamedGroup]) {
        run_with(rsa_server(), suites, groups);
    }

    /// Runs a full in-process handshake against `(server_config, cert_der)`,
    /// then exchanges application data in both directions.
    fn run_with(server: (ServerConfig, Vec<u8>), suites: &[CipherSuite], groups: &[NamedGroup]) {
        let (server_config, cert_der) = server;
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"loopback-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback-server", b"nonce", &[]);

        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            suites,
            groups,
        );
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }

        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");

        // Application data, client -> server.
        client.send_application_data(b"ping from client").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping from client");

        // Application data, server -> client.
        server.send_application_data(b"pong from server").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong from server");
    }

    /// Issue #30 — `received_close_notify()` distinguishes a graceful TLS
    /// shutdown from an abrupt transport close. Before the peer's
    /// close_notify is processed the flag is false (so transport EOF at
    /// that point means truncation); after processing it flips to true.
    #[test]
    fn close_notify_sets_received_flag() {
        let (server_config, cert_der) = ed25519_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"loopback-cn-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback-cn-server", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // An EOF here would be a truncation: no close_notify seen yet.
        assert!(!client.received_close_notify());
        assert!(!server.received_close_notify());

        // Server initiates a graceful shutdown.
        server.send_close_notify();
        let s = server.write_tls();
        assert!(!s.is_empty());
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert!(client.received_close_notify());
        assert!(!server.received_close_notify());

        // Client responds in kind.
        client.send_close_notify();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert!(server.received_close_notify());
    }

    #[test]
    fn x25519_aes128_sha256() {
        run(&[CipherSuite::AES_128_GCM_SHA256], &[NamedGroup::X25519]);
    }

    #[test]
    fn secp256r1_aes256_sha384() {
        run(&[CipherSuite::AES_256_GCM_SHA384], &[NamedGroup::SECP256R1]);
    }

    #[test]
    fn secp384r1_aes128_sha256() {
        // Pin SECP384R1 so the server is forced down the P-384 ECDHE arm
        // and the client's `key_agreement` resolves the P-384 share.
        run(&[CipherSuite::AES_128_GCM_SHA256], &[NamedGroup::SECP384R1]);
    }

    #[test]
    fn x25519_chacha20poly1305_sha256() {
        run(
            &[CipherSuite::CHACHA20_POLY1305_SHA256],
            &[NamedGroup::X25519],
        );
    }

    #[test]
    fn x25519mlkem768_hybrid_kex() {
        // The post-quantum hybrid group completes a full handshake and agrees on
        // application data both ways.
        run(
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519MLKEM768],
        );
    }

    #[test]
    fn secp521r1_aes256_sha384() {
        run(&[CipherSuite::AES_256_GCM_SHA384], &[NamedGroup::SECP521R1]);
    }

    #[test]
    fn secp256r1mlkem768_hybrid_kex() {
        // RFC 10024 SecP256r1MLKEM768: ECDH-first shares and secret.
        run(
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::SECP256R1MLKEM768],
        );
    }

    #[test]
    fn secp384r1mlkem1024_hybrid_kex() {
        // RFC 10024 SecP384r1MLKEM1024: the 80-byte shared secret feeds the
        // SHA-384 schedule.
        run(
            &[CipherSuite::AES_256_GCM_SHA384],
            &[NamedGroup::SECP384R1MLKEM1024],
        );
    }

    #[test]
    fn ed25519_server_certificate() {
        // An Ed25519 server cert exercises Ed25519 chain verification and the
        // Ed25519 CertificateVerify signature end to end.
        run_with(
            ed25519_server(),
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    #[test]
    fn ed448_server_certificate() {
        // An Ed448 server cert exercises Ed448 chain verification and the
        // Ed448 CertificateVerify signature (scheme ed448 = 0x0808) end to end:
        // the server signs CertificateVerify with its Ed448 key and the client
        // verifies it, so a completed handshake is proof the 0x0808 path works.
        assert_eq!(crate::tls::codec::SignatureScheme::ED448.0, 0x0808);
        run_with(
            ed448_server(),
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    #[test]
    fn both_offered_negotiates() {
        run(
            &[
                CipherSuite::AES_128_GCM_SHA256,
                CipherSuite::AES_256_GCM_SHA384,
            ],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
        );
    }

    /// Drives a handshake expecting the client to reject the server flight,
    /// returning the client's error.
    fn drive_until_client_error(
        client: &mut ClientConnection,
        server: &mut ServerConnection<HmacDrbg<Sha256>>,
    ) -> crate::tls::Error {
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                if let Err(e) = client.process_new_packets() {
                    return e;
                }
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        panic!("expected the client to reject the certificate");
    }

    /// RFC 7250 server-side raw public key: the server advertises an SPKI
    /// directly in its `Certificate` message and the client accepts it via
    /// an SPKI allowlist (no PKI). The handshake completes and application
    /// data round-trips, demonstrating that the negotiation, echo, send,
    /// and verify paths all line up.
    #[test]
    fn server_raw_public_key_loopback() {
        use crate::tls::codec::cert_type;
        use crate::x509::AnyPublicKey;

        // Generate an Ed25519 server identity. The SPKI is the public key
        // wrapped in a PKIX SubjectPublicKeyInfo (RFC 8410); that's the
        // exact byte string the server will hand back as its
        // CertificateEntry body when RawPublicKey is negotiated.
        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-server-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut keygen_rng);
        let spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();

        let server_config = ServerConfig::with_ed25519(alloc::vec::Vec::new(), key)
            .with_raw_public_key_spki(spki.clone())
            .with_server_cert_type_preference(alloc::vec![
                cert_type::RAW_PUBLIC_KEY,
                cert_type::X509,
            ]);

        let mut crng = HmacDrbg::<Sha256>::new(b"rpk-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk-server", b"nonce", &[]);

        // The client offers RawPublicKey ahead of X.509 and pins the
        // server's SPKI on an allowlist. `RootCertStore` stays empty —
        // there's no PKI to consult when RPK is in use.
        let client_cfg = client_config(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![
                cert_type::RAW_PUBLIC_KEY,
                cert_type::X509,
            ])
            .add_expected_raw_public_key(spki.clone());
        let mut client = ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            !client.is_handshaking(),
            "client did not finish RPK handshake"
        );
        assert!(
            !server.is_handshaking(),
            "server did not finish RPK handshake"
        );

        // App data round-trips both ways under the RPK-authenticated
        // session.
        client.send_application_data(b"ping rpk").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping rpk");

        server.send_application_data(b"pong rpk").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong rpk");
    }

    /// RFC 7250 client-side raw public key (mTLS): the server requests a
    /// client certificate and accepts `RawPublicKey`; the client presents a
    /// bare SPKI (no X.509 chain) and signs `CertificateVerify` with the
    /// matching key. The handshake completes, the server recovers the SPKI as
    /// the peer identity, and application data round-trips — exercising the
    /// client send path that previously only emitted X.509.
    #[test]
    fn client_raw_public_key_mtls_loopback() {
        use crate::tls::codec::cert_type;
        use crate::tls::{ClientCertConfig, RootCertStore};
        use crate::x509::AnyPublicKey;

        // Normal X.509 server identity; the client trusts it via roots.
        let (server_config, server_cert_der) = rsa_server();

        // Client RPK identity: a bare Ed25519 key and its SPKI.
        let mut ckeygen = HmacDrbg::<Sha256>::new(b"client-rpk-key", b"nonce", &[]);
        let client_key = Ed25519PrivateKey::generate(&mut ckeygen);
        let client_spki = AnyPublicKey::Ed25519(client_key.public_key()).to_spki_der();

        // Server: require client auth and accept RawPublicKey. RPK skips PKI,
        // so the client-auth root store is unused — pass an empty one; the
        // client's raw key is authenticated against the SPKI allowlist
        // instead (without one the server refuses to negotiate RPK at all).
        let server_config = server_config
            .with_client_auth(RootCertStore::new(), true)
            .with_client_cert_type_preference(alloc::vec![
                cert_type::RAW_PUBLIC_KEY,
                cert_type::X509,
            ])
            .add_expected_client_raw_public_key(client_spki.clone());

        // Client: trust the server cert; present RPK (no X.509 chain sent).
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = ClientCertConfig::with_ed25519(alloc::vec::Vec::new(), client_key);
        let client_cfg = client_config(roots)
            .with_client_cert(cc)
            .with_client_cert_type_preference(alloc::vec![
                cert_type::RAW_PUBLIC_KEY,
                cert_type::X509,
            ])
            .with_client_raw_public_key_spki(client_spki.clone());

        let mut crng = HmacDrbg::<Sha256>::new(b"crpk-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"crpk-server", b"nonce", &[]);
        let mut client = ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            !client.is_handshaking() && !server.is_handshaking(),
            "client-RPK mTLS handshake did not complete"
        );
        // The server recovered exactly the client's SPKI as the leaf identity.
        assert_eq!(server.peer_certificates(), &[client_spki]);

        client.send_application_data(b"crpk-ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"crpk-ping");
    }

    /// RFC 7250 §4.4 fail-closed: a client raw public key carries no chain,
    /// so the only thing that can authenticate it is the server's SPKI
    /// allowlist. A client key that is not on the list must be rejected —
    /// it used to satisfy `client_auth.required` outright. And with no
    /// allowlist configured the server must not even negotiate
    /// `client_certificate_type = RawPublicKey`.
    #[test]
    fn server_rejects_untrusted_client_raw_public_key() {
        use crate::tls::codec::cert_type;
        use crate::tls::{ClientCertConfig, RootCertStore};
        use crate::x509::AnyPublicKey;

        // `allowlist`: what the server is configured to trust (empty = none).
        // Returns whether the handshake completed with the server having
        // authenticated the client.
        fn attempt(allowlist: Option<Vec<u8>>) -> bool {
            let (server_config, server_cert_der) = rsa_server();
            let mut ckeygen = HmacDrbg::<Sha256>::new(b"crpk-untrusted-key", b"nonce", &[]);
            let client_key = Ed25519PrivateKey::generate(&mut ckeygen);
            let client_spki = AnyPublicKey::Ed25519(client_key.public_key()).to_spki_der();

            let mut server_config = server_config
                .with_client_auth(RootCertStore::new(), true)
                .with_client_cert_type_preference(alloc::vec![
                    cert_type::RAW_PUBLIC_KEY,
                    cert_type::X509,
                ]);
            if let Some(spki) = allowlist {
                server_config = server_config.add_expected_client_raw_public_key(spki);
            }

            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            let cc = ClientCertConfig::with_ed25519(alloc::vec::Vec::new(), client_key);
            let client_cfg = client_config(roots)
                .with_client_cert(cc)
                .with_client_cert_type_preference(alloc::vec![
                    cert_type::RAW_PUBLIC_KEY,
                    cert_type::X509,
                ])
                .with_client_raw_public_key_spki(client_spki);

            let mut crng = HmacDrbg::<Sha256>::new(b"crpk-untrusted-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"crpk-untrusted-s", b"nonce", &[]);
            let mut client =
                ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection::new(server_config, srng);
            for _ in 0..16 {
                let c = client.write_tls();
                if !c.is_empty() {
                    server.read_tls(&c);
                    if server.process_new_packets().is_err() {
                        return false;
                    }
                }
                let s = server.write_tls();
                if !s.is_empty() {
                    client.read_tls(&s);
                    if client.process_new_packets().is_err() {
                        return false;
                    }
                }
                if c.is_empty() && s.is_empty() {
                    break;
                }
            }
            !client.is_handshaking() && !server.is_handshaking()
        }

        // A key the server does not know: rejected.
        let mut other_rng = HmacDrbg::<Sha256>::new(b"crpk-other-key", b"nonce", &[]);
        let other_spki =
            AnyPublicKey::Ed25519(Ed25519PrivateKey::generate(&mut other_rng).public_key())
                .to_spki_der();
        assert!(
            !attempt(Some(other_spki)),
            "a client raw public key outside the allowlist must not authenticate"
        );
        // No allowlist at all: RawPublicKey must not be selected, and the
        // client has no X.509 chain to fall back to, so the handshake fails.
        assert!(
            !attempt(None),
            "RawPublicKey must not be negotiated for the client direction without an allowlist"
        );
    }

    /// RFC 7250 SPKI allowlist mismatch: the client offers RawPublicKey and
    /// the server agrees, but the client's expected SPKI doesn't match
    /// what the server actually sends. The handshake aborts at
    /// `CertificateVerify` time with `BadCertificate`.
    #[test]
    fn server_raw_public_key_allowlist_mismatch() {
        use crate::tls::codec::cert_type;
        use crate::x509::AnyPublicKey;

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-server-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut keygen_rng);
        let real_spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();

        // A different key — its SPKI is what the client pins, so the
        // server's SPKI will not match the allowlist.
        let mut other_rng = HmacDrbg::<Sha256>::new(b"rpk-other-key", b"nonce", &[]);
        let other_key = Ed25519PrivateKey::generate(&mut other_rng);
        let pinned_spki = AnyPublicKey::Ed25519(other_key.public_key()).to_spki_der();
        assert_ne!(real_spki, pinned_spki);

        let server_config = ServerConfig::with_ed25519(alloc::vec::Vec::new(), key)
            .with_raw_public_key_spki(real_spki)
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY]);

        let mut crng = HmacDrbg::<Sha256>::new(b"rpk-mismatch-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk-mismatch-server", b"nonce", &[]);

        let client_cfg = client_config(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY])
            .add_expected_raw_public_key(pinned_spki);
        let mut client = ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        assert_eq!(
            drive_until_client_error(&mut client, &mut server),
            crate::tls::Error::BadCertificate
        );
    }

    /// When the client opts into RPK but never adds anything to the SPKI
    /// allowlist, verification must refuse — there is no way to establish
    /// trust over a bare key without an out-of-band identity policy.
    #[test]
    fn server_raw_public_key_empty_allowlist_rejects() {
        use crate::tls::codec::cert_type;
        use crate::x509::AnyPublicKey;

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-server-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut keygen_rng);
        let spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();

        let server_config = ServerConfig::with_ed25519(alloc::vec::Vec::new(), key)
            .with_raw_public_key_spki(spki)
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY]);

        let mut crng = HmacDrbg::<Sha256>::new(b"rpk-empty-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk-empty-server", b"nonce", &[]);

        let client_cfg = client_config(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY]);
        // No add_expected_raw_public_key — allowlist intentionally empty.
        let mut client = ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        assert_eq!(
            drive_until_client_error(&mut client, &mut server),
            crate::tls::Error::BadCertificate
        );
    }

    /// RFC 7250 §4.2: a server that does not implement raw public keys
    /// ignores the client's `server_certificate_type` offer and sends an
    /// EncryptedExtensions without it — which means X.509. A client that
    /// offered *only* RawPublicKey never offered X.509, so it must abort
    /// (`handshake_failure`) instead of assuming X.509 and trying to read
    /// the server's leaf as a certificate. Loopback against a server that
    /// negotiates RPK but is told to stay silent about it.
    #[test]
    fn client_offering_only_raw_public_key_aborts_when_server_is_silent() {
        use crate::tls::codec::cert_type;
        use crate::x509::AnyPublicKey;

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-silent-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut keygen_rng);
        let spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();
        let server_config = ServerConfig::with_ed25519(alloc::vec::Vec::new(), key)
            .with_raw_public_key_spki(spki.clone())
            .with_server_cert_type_preference(alloc::vec![
                cert_type::RAW_PUBLIC_KEY,
                cert_type::X509,
            ]);

        let mut crng = HmacDrbg::<Sha256>::new(b"rpk-silent-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk-silent-server", b"nonce", &[]);
        let client_cfg = client_config(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY])
            .add_expected_raw_public_key(spki);
        let mut client = ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        server.suppress_server_cert_type_echo_for_test();

        // CH → server flight (SH, EE without server_certificate_type, ...).
        let ch = client.write_tls();
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        client.read_tls(&flight);
        let err = client.process_new_packets().unwrap_err();
        assert!(
            matches!(err, crate::tls::Error::HandshakeFailure),
            "silent server + RPK-only offer must be handshake_failure, got {err:?}"
        );
        // The engine is closed by the failure: never `Connected`, so no
        // application data is accepted.
        assert!(
            matches!(
                client.send_application_data(b"x"),
                Err(crate::tls::Error::InappropriateState)
            ),
            "the failed client accepts no application data"
        );
        // The server sees the fatal handshake_failure alert.
        let alert = client.write_tls();
        assert!(!alert.is_empty(), "the client tells the server why");
        server.read_tls(&alert);
        assert!(matches!(
            server.process_new_packets(),
            Err(crate::tls::Error::AlertReceived(
                crate::tls::AlertDescription::HandshakeFailure
            ))
        ));
    }

    /// If the client only offers RawPublicKey but the server has no SPKI
    /// configured, negotiation cannot pick a usable type and the server
    /// terminates with `handshake_failure`.
    #[test]
    fn server_raw_public_key_no_overlap_fails() {
        use crate::tls::codec::cert_type;

        // Server configured with X.509 only (no raw_public_key_spki).
        let (server_config, _cert_der) = ed25519_server();
        let server_config =
            server_config.with_server_cert_type_preference(alloc::vec![cert_type::X509]);

        let mut crng = HmacDrbg::<Sha256>::new(b"rpk-noov-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk-noov-server", b"nonce", &[]);

        // Client offers RPK only, so no overlap with the server's
        // accept-set.
        let client_cfg = client_config(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY]);
        let mut client = ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        // The server fails the CH; the client sees the resulting alert.
        let mut last_err: Option<crate::tls::Error> = None;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty()
                && let Err(e) = {
                    server.read_tls(&c);
                    server.process_new_packets()
                }
            {
                last_err = Some(e);
                break;
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                let _ = client.process_new_packets();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert_eq!(last_err, Some(crate::tls::Error::HandshakeFailure));
    }

    #[test]
    fn rejects_wrong_hostname() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"hostname-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"hostname-server", b"nonce", &[]);
        // The server cert is for "loopback.example"; connect to a different name.
        let mut client =
            ClientConnection::new(client_config(roots), "attacker.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        assert_eq!(
            drive_until_client_error(&mut client, &mut server),
            crate::tls::Error::BadCertificate
        );
    }

    /// A server-emitted `NewSessionTicket` post-handshake is parsed and
    /// stashed in `ClientConnection::last_session_ticket()`. This mirrors the
    /// Cloudflare / real-world case where the peer sends one or more NSTs
    /// immediately after `Finished`.
    #[test]
    fn accepts_post_handshake_new_session_ticket() {
        use crate::tls::codec::ExtensionType;
        use crate::tls::codec::NewSessionTicket;

        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"nst-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"nst-server", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        // Complete the handshake.
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());

        // Server emits a NewSessionTicket carrying an early_data extension.
        let nst = NewSessionTicket {
            ticket_lifetime: 3600,
            ticket_age_add: 0xdeadbeef,
            ticket_nonce: alloc::vec![1, 2, 3, 4],
            ticket: alloc::vec![0xab; 32],
            extensions: alloc::vec![(ExtensionType(0x002a), alloc::vec![0x00, 0x00, 0x40, 0x00],)],
        };
        server.emit_post_handshake(nst.encode());
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();

        let got = client.last_session_ticket().expect("ticket stored");
        assert_eq!(got.lifetime_seconds, 3600);
        assert_eq!(got.age_add, 0xdeadbeef);
        assert_eq!(got.nonce, alloc::vec![1u8, 2, 3, 4]);
        assert_eq!(got.ticket, alloc::vec![0xab; 32]);
        assert_eq!(got.max_early_data_size, Some(16384));

        // The handshake state is unaffected; we can still exchange app data.
        server.send_application_data(b"after ticket").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"after ticket");
    }

    /// `request_key_update` on the client side rolls the client's write keys
    /// forward, the server replies with its own `KeyUpdate(not_requested)`,
    /// and application data continues to flow under the new keys in both
    /// directions.
    #[test]
    fn key_update_client_initiated_round_trip() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"ku-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ku-server", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());

        // App data under the original keys.
        client.send_application_data(b"before").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"before");

        // Client requests a key update; flush.
        client.request_key_update().unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        // Server now responds with its own KeyUpdate(not_requested).
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();

        // App data under the *new* keys, both directions.
        client.send_application_data(b"after-client").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"after-client");

        server.send_application_data(b"after-server").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"after-server");
    }

    /// An RSA-server loopback pair driven to `Connected`.
    fn connected_pair(label: &[u8]) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(label, b"client", &[]);
        let srng = HmacDrbg::<Sha256>::new(label, b"server", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    /// Number of records in `wire`.
    fn record_count(wire: &[u8]) -> usize {
        let mut off = 0;
        let mut n = 0;
        while let Some(rec) = crate::tls::codec::read_record(&wire[off..]).unwrap() {
            off += rec.len;
            n += 1;
        }
        assert_eq!(off, wire.len(), "trailing partial record");
        n
    }

    /// Finding: every `KeyUpdate(update_requested)` got its own reply.
    /// RFC 8446 §4.6.3 only obliges one KeyUpdate before our next
    /// application record, and a peer interleaving an empty
    /// `application_data` record before each request (which resets the
    /// back-to-back flood guard) could make us rotate our write key and
    /// queue an outbound record per request, without bound. A drain of any
    /// number of requests now yields exactly one reply.
    #[test]
    fn key_update_requests_in_one_drain_get_one_reply() {
        for interleave_empty_records in [false, true] {
            let (mut client, mut server) = connected_pair(b"ku-coalesce");
            // Past the 64-in-a-row flood guard when the empty records reset
            // it; five back-to-back requests otherwise.
            let requests = if interleave_empty_records { 200 } else { 5 };
            for _ in 0..requests {
                if interleave_empty_records {
                    client.emit_unfragmented_application_data_for_test(b"");
                }
                client.request_key_update().unwrap();
            }
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();

            let s = server.write_tls();
            assert_eq!(
                record_count(&s),
                1,
                "{requests} requests must be answered by a single KeyUpdate"
            );
            client.read_tls(&s);
            client.process_new_packets().unwrap();

            // Both directions stay in step on the new keys.
            client.send_application_data(b"after-client").unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"after-client");
            server.send_application_data(b"after-server").unwrap();
            let s = server.write_tls();
            assert_eq!(record_count(&s), 1, "no stray KeyUpdate after the reply");
            client.read_tls(&s);
            client.process_new_packets().unwrap();
            assert_eq!(client.take_received_plaintext(), b"after-server");
        }
    }

    /// The deferred reply still goes out before our next application
    /// record even when no drain end intervenes (RFC 8446 §4.6.3: "prior to
    /// sending its next Application Data record"), and only once.
    #[test]
    fn deferred_key_update_reply_precedes_next_application_record() {
        use crate::tls::codec::KeyUpdate;
        let (mut client, mut server) = connected_pair(b"ku-before-data");
        // Hand the client two requests straight to the state machine, so no
        // processing drain flushes the reply. (Its read key rotates twice;
        // this test only reads in the other direction.)
        for _ in 0..2 {
            client
                .handle_handshake_for_test(
                    KeyUpdate {
                        request_update: true,
                    }
                    .encode(),
                )
                .unwrap();
        }
        assert!(client.write_tls().is_empty(), "the reply is deferred");
        client.send_application_data(b"data").unwrap();
        let c = client.write_tls();
        assert_eq!(record_count(&c), 2, "one KeyUpdate, then the data record");
        // The server steps its read key on the KeyUpdate and decrypts the
        // data under the new one.
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"data");
        client.send_application_data(b"more").unwrap();
        assert_eq!(record_count(&client.write_tls()), 1);
    }

    /// The client drops its ephemeral key-exchange secrets (EC keys,
    /// ML-KEM keys, FFDHE keys and their seeds) once the ServerHello's key
    /// agreement is done, rather than holding them for the connection's
    /// lifetime.
    #[test]
    fn client_discards_ephemeral_keys_after_server_hello() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"eph-drop-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"eph-drop-s", b"nonce", &[]);
        let mut cfg = client_config(roots);
        // Offer an FFDHE group too so its seed is drawn.
        cfg.groups = alloc::vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::FFDHE2048
        ];
        let mut client = ClientConnection::new(cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        assert!(client.holds_ephemeral_keys());
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(client.is_handshake_complete());
        assert!(!client.holds_ephemeral_keys());
    }

    /// Both engines drop the key schedule and the handshake traffic secrets
    /// once the handshake is over (RFC 8446 §7.1). They used to keep the
    /// Master Secret next to them for the connection's lifetime, from which
    /// every application traffic secret — also the generations `KeyUpdate`
    /// had retired — can be recomputed. What comes after the handshake still
    /// works without them: application data, `KeyUpdate` both ways and the
    /// exporter.
    #[test]
    fn handshake_secrets_are_dropped_at_completion() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"hs-drop-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"hs-drop-s", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert!(server.holds_handshake_secrets(), "client Finished pending");
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(client.is_handshake_complete());
        assert!(!client.holds_handshake_secrets());
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert!(server.is_handshake_complete());
        assert!(!server.holds_handshake_secrets());

        client.request_key_update().unwrap();
        client.send_application_data(b"ping").unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping");
        server.request_key_update().unwrap();
        server.send_application_data(b"pong").unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong");

        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        client.tls_exporter(b"EXPORTER-t", b"ctx", &mut a).unwrap();
        server.tls_exporter(b"EXPORTER-t", b"ctx", &mut b).unwrap();
        assert_eq!(a, b);
    }

    /// The exporter refuses until the handshake has completed: the server
    /// derives `exporter_master_secret` when it sends its flight, before
    /// the client's Finished is verified, and must not export then.
    #[test]
    fn tls_exporter_refused_before_handshake_complete() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"exp-early-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"exp-early-s", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        let mut out = [0u8; 32];
        assert_eq!(
            client.tls_exporter(b"EXPORTER-test", b"", &mut out),
            Err(crate::tls::Error::InappropriateState)
        );

        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        // Server flight sent: exporter secret exists, client Finished not
        // yet seen.
        assert!(server.exporter_master_secret().is_some());
        assert!(!server.is_handshake_complete());
        assert_eq!(
            server.tls_exporter(b"EXPORTER-test", b"", &mut out),
            Err(crate::tls::Error::InappropriateState)
        );

        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(client.is_handshake_complete());
        client
            .tls_exporter(b"EXPORTER-test", b"", &mut out)
            .unwrap();
        // Still refused server-side until the client's Finished arrives.
        assert_eq!(
            server.tls_exporter(b"EXPORTER-test", b"", &mut out),
            Err(crate::tls::Error::InappropriateState)
        );
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert!(server.is_handshake_complete());
        let mut s_out = [0u8; 32];
        server
            .tls_exporter(b"EXPORTER-test", b"", &mut s_out)
            .unwrap();
        assert_eq!(out, s_out);
    }

    /// After a successful handshake, both sides derive identical
    /// application-layer keying material for the same `(label, context)`.
    #[test]
    fn tls_exporter_agrees_both_sides() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"exp-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"exp-server", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        let mut c_out = [0u8; 64];
        let mut s_out = [0u8; 64];
        client
            .tls_exporter(b"EXPORTER-test", b"some context", &mut c_out)
            .unwrap();
        server
            .tls_exporter(b"EXPORTER-test", b"some context", &mut s_out)
            .unwrap();
        assert_eq!(c_out, s_out);

        // A different context yields a different output (sanity).
        let mut c_out2 = [0u8; 64];
        client
            .tls_exporter(b"EXPORTER-test", b"other context", &mut c_out2)
            .unwrap();
        assert_ne!(c_out, c_out2);
    }

    /// The client advertises `record_size_limit = 64`; the server's writes
    /// of a 500-byte payload fragment into multiple records (each ciphertext
    /// payload at most `64 + 16` bytes — content + tag).
    #[test]
    fn record_size_limit_fragments_writes() {
        use crate::tls::codec::{ParsedRecord, read_record};

        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"rsl-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rsl-server", b"nonce", &[]);
        let mut client = ClientConnection::new(
            client_config(roots).with_record_size_limit(64),
            "loopback.example",
            &mut crng,
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // Server writes 500 bytes; the client's record_size_limit caps each
        // server record's plaintext fragment at 63 (64 minus one byte for the
        // inner content type), so we should see ⌈500/63⌉ = 8 records.
        let payload: alloc::vec::Vec<u8> = (0..500u16).map(|i| i as u8).collect();
        server.send_application_data(&payload).unwrap();
        let s = server.write_tls();

        let mut consumed = 0;
        let mut records = 0;
        while consumed < s.len() {
            if let Some(ParsedRecord { fragment, len, .. }) = read_record(&s[consumed..]).unwrap() {
                // Ciphertext = content + 1 (type) + 16 (tag). Cap on content
                // is `limit - 1 = 63`, so fragment ≤ 80.
                assert!(
                    fragment.len() <= 64 + 16,
                    "fragment too large: {}",
                    fragment.len()
                );
                consumed += len;
                records += 1;
            } else {
                break;
            }
        }
        assert_eq!(records, 8, "expected 8 fragmented records, got {records}");

        // The client should still reassemble and receive the full payload.
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), payload);
    }

    /// ALPN: both sides negotiate `h2` when the server's preference also
    /// includes it.
    /// RFC 8449 §4: a client may advertise a `record_size_limit` above the
    /// TLS 1.3 maximum (a future extension could enable it) and "a server
    /// MUST NOT enforce this restriction". The server used to abort with
    /// `illegal_parameter`; it must clamp to 2^14 + 1 and carry on.
    #[test]
    fn server_clamps_record_size_limit_above_protocol_max() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"rsl-clamp-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rsl-clamp-server", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_record_size_limit(0xFFFF),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server
                    .process_new_packets()
                    .expect("an over-max record_size_limit must not abort the server");
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // The clamped limit still bounds the server's records at the
        // protocol maximum: 40,000 bytes must go out as several records of
        // at most 2^14 plaintext each and arrive intact.
        let big = alloc::vec![0x42u8; 40_000];
        server.send_application_data(&big).unwrap();
        let s = server.write_tls();
        let mut records = 0;
        let mut off = 0;
        while let Some(rec) = crate::tls::codec::read_record(&s[off..]).unwrap() {
            assert!(rec.fragment.len() <= (1 << 14) + 256);
            records += 1;
            off += rec.len;
        }
        assert!(records >= 3, "40,000 bytes need at least three records");
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), big);
    }

    /// Drives a TLS 1.3 loopback where the client advertises
    /// `record_size_limit = client_limit` and the server
    /// `record_size_limit = server_limit`.
    fn rsl_loopback(
        client_limit: Option<u16>,
        server_limit: Option<u16>,
        tag: &[u8],
    ) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
        let (mut server_config, cert_der) = rsa_server();
        if let Some(l) = server_limit {
            server_config = server_config.with_record_size_limit(l);
        }
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_config = client_config(roots);
        if let Some(l) = client_limit {
            client_config = client_config.with_record_size_limit(l);
        }
        let mut crng = HmacDrbg::<Sha256>::new(tag, b"client", &[]);
        let srng = HmacDrbg::<Sha256>::new(tag, b"server", &[]);
        let mut client =
            ClientConnection::new(client_config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    /// RFC 8449 §4: the client advertised `record_size_limit = 256`, so a
    /// server record whose TLSInnerPlaintext (content + type byte) exceeds
    /// 256 bytes MUST be rejected with `record_overflow`. 255 bytes of
    /// content (+1 type byte = 256) is exactly at the limit and passes;
    /// 300 bytes is refused.
    #[test]
    fn client_enforces_own_record_size_limit_on_receive() {
        let (mut client, mut server) = rsl_loopback(Some(256), Some(256), b"rsl-rx-client");

        let ok: alloc::vec::Vec<u8> = (0..255u16).map(|i| i as u8).collect();
        server.emit_unfragmented_application_data_for_test(&ok);
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), ok);

        let too_big = alloc::vec![0x5au8; 300];
        server.emit_unfragmented_application_data_for_test(&too_big);
        client.read_tls(&server.write_tls());
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");
        assert!(client.take_received_plaintext().is_empty());
        // The abort goes on the wire as a (protected) alert record.
        assert!(!client.write_tls().is_empty());
    }

    /// The mirror image: the server echoed `record_size_limit = 256`, so an
    /// over-limit client record is a `record_overflow` at the server.
    #[test]
    fn server_enforces_own_record_size_limit_on_receive() {
        let (mut client, mut server) = rsl_loopback(Some(256), Some(256), b"rsl-rx-server");

        let ok = alloc::vec![0x11u8; 255];
        client.emit_unfragmented_application_data_for_test(&ok);
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), ok);

        let too_big = alloc::vec![0x22u8; 256];
        client.emit_unfragmented_application_data_for_test(&too_big);
        server.read_tls(&client.write_tls());
        let err = server.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");
    }

    /// Without the extension negotiated (the server never sent its own
    /// value) nothing below the protocol maximum is refused — the client's
    /// advertisement alone imposes no limit on what it accepts.
    #[test]
    fn record_size_limit_not_enforced_unless_negotiated() {
        let (mut client, mut server) = rsl_loopback(Some(256), None, b"rsl-rx-unneg");
        let big = alloc::vec![0x33u8; 4000];
        server.emit_unfragmented_application_data_for_test(&big);
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), big);
    }

    #[test]
    fn alpn_negotiates_h2() {
        let (server_config, cert_der) = rsa_server();
        let server_config =
            server_config.with_alpn(alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"alpn-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"alpn-server", b"nonce", &[]);
        let mut client = ClientConnection::new(
            client_config(roots).with_alpn(alloc::vec![b"http/1.1".to_vec(), b"h2".to_vec()]),
            "loopback.example",
            &mut crng,
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));
        assert_eq!(server.alpn_protocol(), Some(&b"h2"[..]));
    }

    /// PSK session resumption end-to-end.
    ///
    /// Phase 1: a fresh handshake completes; the server emits one
    /// NewSessionTicket; the client takes the resulting `StoredSession`.
    ///
    /// Phase 2: a new client connection seeds itself with that session,
    /// presents `pre_shared_key`, and resumes — bypassing
    /// Certificate / CertificateVerify in the server flight.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn psk_resumption_two_phase() {
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config.with_ticket_key([0xa5u8; 32]);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        // Phase 1.
        let mut crng = HmacDrbg::<Sha256>::new(b"psk-client-1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"psk-server-1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(!server.psk_used(), "first handshake is fresh");
        assert!(!client.psk_accepted(), "first handshake is fresh");

        let session = client
            .take_session()
            .expect("server should have emitted a NewSessionTicket");
        assert_eq!(session.psk.len(), 32);
        assert_eq!(session.cipher_suite_hash, crate::tls::HashAlg::Sha256);

        // Phase 2: a new handshake using the stored session.
        let (server_config2, cert_der2) = rsa_server();
        let server_config2 = server_config2.with_ticket_key([0xa5u8; 32]);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der2).unwrap();

        let mut crng2 = HmacDrbg::<Sha256>::new(b"psk-client-2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"psk-server-2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots2).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(
            server2.psk_used(),
            "second handshake should be a resumption"
        );
        assert!(client2.psk_accepted(), "client should see PSK acceptance");

        // App data still flows in both directions under the resumed keys.
        client2.send_application_data(b"resumed-ping").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert_eq!(server2.take_received_plaintext(), b"resumed-ping");

        server2.send_application_data(b"resumed-pong").unwrap();
        let s = server2.write_tls();
        client2.read_tls(&s);
        client2.process_new_packets().unwrap();
        assert_eq!(client2.take_received_plaintext(), b"resumed-pong");
    }

    /// RFC 8446 §4.6.1 / RFC 6066 §3: a ticket issued for one server name
    /// does not resume a connection to another, even when the client
    /// presents it (here: a session whose name was rewritten) and the
    /// certificate covers both names. The server quietly runs a full
    /// handshake instead.
    #[cfg(feature = "std")]
    #[test]
    fn tls13_ticket_does_not_resume_under_another_sni() {
        let mut krng = HmacDrbg::<Sha256>::new(b"sni-bind-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut krng);
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &DistinguishedName::common_name("loopback.example"),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["loopback.example", "other.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();
        let run = |name: &str,
                   session: Option<super::StoredSession>,
                   seed: &[u8]|
         -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der.clone()).unwrap();
            let mut cfg = client_config(roots);
            if let Some(s) = session {
                cfg = cfg.with_session(s);
            }
            let server_config =
                ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key.clone())
                    .with_ticket_key([0xa6u8; 32]);
            let mut crng = HmacDrbg::<Sha256>::new(seed, b"c", &[]);
            let mut client = ClientConnection::new_with_offer(
                cfg,
                name,
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server =
                ServerConnection::new(server_config, HmacDrbg::<Sha256>::new(seed, b"s", &[]));
            for _ in 0..16 {
                let c = client.write_tls();
                if !c.is_empty() {
                    server.read_tls(&c);
                    server.process_new_packets().unwrap();
                }
                let s = server.write_tls();
                if !s.is_empty() {
                    client.read_tls(&s);
                    client.process_new_packets().unwrap();
                }
                if c.is_empty() && s.is_empty() {
                    break;
                }
            }
            assert!(client.is_handshake_complete() && server.is_handshake_complete());
            (client, server)
        };

        let (mut c1, _) = run("loopback.example", None, b"sni-bind-1");
        let session = c1.take_session().expect("ticket issued");
        // Same name: resumes.
        let (_, s2) = run("loopback.example", Some(session.clone()), b"sni-bind-2");
        assert!(s2.psk_used(), "same SNI must resume");
        // Another name: the ticket does not open, full handshake.
        let mut moved = session;
        moved.server_name = "other.example".into();
        let (_, s3) = run("other.example", Some(moved), b"sni-bind-3");
        assert!(!s3.psk_used(), "a ticket must not resume under another SNI");
    }

    /// mTLS happy path: server requires a client cert, client presents an
    /// Ed25519 chain signed by a root the server trusts, both sides reach
    /// `Connected` and exchange app data.
    #[test]
    fn mtls_required_round_trip() {
        use crate::tls::{ClientCertConfig, RootCertStore};

        let (server_config, server_cert_der) = rsa_server();

        // Build an Ed25519 client cert + the root that signed it (here the
        // leaf is self-signed, so the leaf IS the trust anchor).
        let mut crng_seed = HmacDrbg::<Sha256>::new(b"mtls-client-key", b"nonce", &[]);
        let client_key = Ed25519PrivateKey::generate(&mut crng_seed);
        let client_name = DistinguishedName::common_name("mtls-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&client_key),
            &client_name,
            &validity,
            1,
            false,
            &["mtls-client"],
        )
        .unwrap();
        let client_cert_der = client_cert.to_der().to_vec();

        // Server trusts the client's root (self-signed: leaf == root).
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time());

        // Client trusts the server's cert.
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = ClientCertConfig::with_ed25519(alloc::vec![client_cert_der], client_key);

        let mut crng = HmacDrbg::<Sha256>::new(b"mtls-client-rng", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls-server-rng", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_client_cert(cc),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // The server has the client's leaf cert in its peer-certificates view.
        assert_eq!(server.peer_certificates().len(), 1);

        // App data flows both ways.
        client.send_application_data(b"mtls-ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"mtls-ping");

        server.send_application_data(b"mtls-pong").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"mtls-pong");
    }

    /// The server reports the client's chain only once the client has proven
    /// it holds the key: not while its CertificateVerify and Finished are
    /// outstanding, and not after a handshake that failed on them.
    #[test]
    fn server_hides_client_chain_until_handshake_completes() {
        use crate::tls::ClientCertConfig;
        use crate::tls::codec::read_record;

        for tamper in [false, true] {
            let mut krng = HmacDrbg::<Sha256>::new(b"mtls-hide-key", b"nonce", &[]);
            let client_key = Ed25519PrivateKey::generate(&mut krng);
            let client_der = Certificate::self_signed_general(
                &CertSigner::Ed25519(&client_key),
                &DistinguishedName::common_name("mtls-client"),
                &Validity::new(
                    Time::utc(2024, 1, 1, 0, 0, 0),
                    Time::utc(2034, 1, 1, 0, 0, 0),
                ),
                1,
                false,
                &["mtls-client"],
            )
            .unwrap()
            .to_der()
            .to_vec();
            let (server_config, server_der) = rsa_server();
            let mut client_roots = RootCertStore::new();
            client_roots.add_der(client_der.clone()).unwrap();
            let mut roots = RootCertStore::new();
            roots.add_der(server_der).unwrap();
            let cc = ClientCertConfig::with_ed25519(alloc::vec![client_der.clone()], client_key);
            let mut crng = HmacDrbg::<Sha256>::new(b"mtls-hide-c", b"nonce", &[]);
            let mut client = ClientConnection::new(
                client_config(roots).with_client_cert(cc),
                "loopback.example",
                &mut crng,
            )
            .unwrap();
            let mut server = ServerConnection::new(
                server_config
                    .with_client_auth(client_roots, true)
                    .with_verification_time(fixture_time()),
                HmacDrbg::<Sha256>::new(b"mtls-hide-s", b"nonce", &[]),
            );

            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();

            // ChangeCipherSpec, Certificate, CertificateVerify and Finished,
            // a record each.
            let mut flight = client.write_tls();
            if tamper {
                *flight.last_mut().unwrap() ^= 1;
            }
            let mut off = 0;
            let mut ends = Vec::new();
            while let Some(rec) = read_record(&flight[off..]).unwrap() {
                off += rec.len;
                ends.push(off);
            }
            assert_eq!(ends.len(), 4);
            let mut start = 0;
            for &end in &ends[..3] {
                server.read_tls(&flight[start..end]);
                server.process_new_packets().unwrap();
                assert!(server.peer_certificates().is_empty(), "nothing proven yet");
                start = end;
            }
            server.read_tls(&flight[start..]);
            let res = server.process_new_packets();
            if tamper {
                assert!(res.is_err());
                assert!(server.peer_certificates().is_empty(), "handshake failed");
            } else {
                res.unwrap();
                assert_eq!(server.peer_certificates(), &[client_der][..]);
            }
        }
    }

    /// The client reports the server's chain only once its CertificateVerify
    /// has verified: a chain that validates is public data. A handshake that
    /// then fails on the Finished, or is refused by the application, reports
    /// none. An application can inspect the chain while it is asked for the
    /// signature of its own CertificateVerify, and a connection that was
    /// established keeps reporting it after it closes.
    #[test]
    fn client_hides_server_chain_until_it_is_proven() {
        use crate::tls::codec::{SignatureScheme, read_record};
        use crate::tls::{AlertDescription, ClientCertConfig};

        for case in ["tampered", "refused", "accepted"] {
            let (server_config, server_der) = rsa_server();
            let mut krng = HmacDrbg::<Sha256>::new(b"hide-server-key", b"nonce", &[]);
            let client_key = Ed25519PrivateKey::generate(&mut krng);
            let client_der = Certificate::self_signed_general(
                &CertSigner::Ed25519(&client_key),
                &DistinguishedName::common_name("mtls-client"),
                &Validity::new(
                    Time::utc(2024, 1, 1, 0, 0, 0),
                    Time::utc(2034, 1, 1, 0, 0, 0),
                ),
                1,
                false,
                &["mtls-client"],
            )
            .unwrap()
            .to_der()
            .to_vec();
            let mut client_roots = RootCertStore::new();
            client_roots.add_der(client_der.clone()).unwrap();
            let mut roots = RootCertStore::new();
            roots.add_der(server_der.clone()).unwrap();
            let cc = ClientCertConfig::with_external(
                alloc::vec![client_der],
                alloc::vec![SignatureScheme::ED25519.0],
            );
            let mut crng = HmacDrbg::<Sha256>::new(b"hide-server-c", b"nonce", &[]);
            let mut client = ClientConnection::new(
                client_config(roots).with_client_cert(cc),
                "loopback.example",
                &mut crng,
            )
            .unwrap();
            let mut server = ServerConnection::new(
                server_config
                    .with_client_auth(client_roots, true)
                    .with_verification_time(fixture_time()),
                HmacDrbg::<Sha256>::new(b"hide-server-s", b"nonce", &[]),
            );

            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            // ServerHello, ChangeCipherSpec, EncryptedExtensions,
            // CertificateRequest, Certificate, CertificateVerify and
            // Finished, a record each.
            let mut flight = server.write_tls();
            if case == "tampered" {
                *flight.last_mut().unwrap() ^= 1;
            }
            let mut off = 0;
            let mut ends = Vec::new();
            while let Some(rec) = read_record(&flight[off..]).unwrap() {
                off += rec.len;
                ends.push(off);
            }
            assert_eq!(ends.len(), 7);
            let mut start = 0;
            for (i, &end) in ends[..6].iter().enumerate() {
                client.read_tls(&flight[start..end]);
                client.process_new_packets().unwrap();
                assert_eq!(client.peer_certificates().len(), usize::from(i >= 5), "{i}");
                start = end;
            }
            client.read_tls(&flight[start..]);
            let res = client.process_new_packets();
            if case == "tampered" {
                assert!(res.is_err());
                assert!(client.peer_certificates().is_empty(), "handshake failed");
                continue;
            }
            res.unwrap();

            // Suspended for our signature, over a chain that is proven.
            let (_, content) = client.pending_signature().expect("a signature is wanted");
            assert!(!client.is_handshake_complete());
            assert_eq!(client.peer_certificates(), &[server_der.clone()][..]);
            if case == "refused" {
                client.abort(AlertDescription::UNKNOWN_CA);
                assert!(client.peer_certificates().is_empty(), "handshake refused");
                continue;
            }
            client
                .provide_signature(client_key.sign(&content).to_bytes().to_vec())
                .unwrap();
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            assert!(client.is_handshake_complete() && server.is_handshake_complete());
            server.send_close_notify();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();
            assert!(client.received_close_notify());
            assert_eq!(client.peer_certificates(), &[server_der][..]);
        }
    }

    /// mTLS with Ed448 on BOTH ends: an Ed448 server cert and an Ed448 client
    /// cert. Exercises the Ed448 CertificateVerify (0x0808) on both the server
    /// and client roles; a completed handshake proves both signatures were
    /// produced and verified.
    #[test]
    fn mtls_ed448_both_ends() {
        use crate::tls::{ClientCertConfig, RootCertStore};

        let (server_config, server_cert_der) = ed448_server();

        // An Ed448 client cert (self-signed leaf == trust anchor).
        let mut crng_seed = HmacDrbg::<Sha256>::new(b"mtls-ed448-client-key", b"nonce", &[]);
        let client_key = Ed448PrivateKey::generate(&mut crng_seed);
        let client_name = DistinguishedName::common_name("mtls-ed448-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert = Certificate::self_signed_general(
            &CertSigner::Ed448(&client_key),
            &client_name,
            &validity,
            1,
            false,
            &["mtls-ed448-client"],
        )
        .unwrap();
        let client_cert_der = client_cert.to_der().to_vec();

        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time());

        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = ClientCertConfig::with_ed448(alloc::vec![client_cert_der], client_key);

        let mut crng = HmacDrbg::<Sha256>::new(b"mtls-ed448-client-rng", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls-ed448-server-rng", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_client_cert(cc),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(server.peer_certificates().len(), 1);

        client.send_application_data(b"ed448-mtls-ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ed448-mtls-ping");
    }

    /// mTLS rejection: server requires a client cert from a SPECIFIC root,
    /// client presents one from a DIFFERENT root → server rejects with
    /// `BadCertificate`.
    #[test]
    fn mtls_rejects_untrusted_client() {
        use crate::tls::{ClientCertConfig, RootCertStore};

        let (server_config, server_cert_der) = rsa_server();

        // Trusted client root and an unrelated client cert.
        let mut tk = HmacDrbg::<Sha256>::new(b"mtls-trusted-root", b"nonce", &[]);
        let trusted_key = Ed25519PrivateKey::generate(&mut tk);
        let trusted_cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&trusted_key),
            &DistinguishedName::common_name("trusted-root"),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["trusted-root"],
        )
        .unwrap();
        let trusted_der = trusted_cert.to_der().to_vec();

        let mut uk = HmacDrbg::<Sha256>::new(b"mtls-untrusted", b"nonce", &[]);
        let untrusted_key = Ed25519PrivateKey::generate(&mut uk);
        let untrusted_cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&untrusted_key),
            &DistinguishedName::common_name("untrusted"),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["untrusted"],
        )
        .unwrap();
        let untrusted_der = untrusted_cert.to_der().to_vec();

        let mut server_roots = RootCertStore::new();
        server_roots.add_der(trusted_der).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time());

        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = ClientCertConfig::with_ed25519(alloc::vec![untrusted_der], untrusted_key);

        let mut crng = HmacDrbg::<Sha256>::new(b"mtls-bad-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls-bad-server", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_client_cert(cc),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        let mut server_err: Option<crate::tls::Error> = None;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                if let Err(e) = server.process_new_packets() {
                    server_err = Some(e);
                    break;
                }
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                let _ = client.process_new_packets();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            matches!(server_err, Some(crate::tls::Error::UnknownIssuer)),
            "expected UnknownIssuer from server, got {server_err:?}"
        );
    }

    /// mTLS optional: server's policy allows an empty client Certificate
    /// (no CertificateVerify required), the handshake still completes.
    #[test]
    fn mtls_optional_no_cert() {
        use crate::tls::RootCertStore;

        let (server_config, server_cert_der) = rsa_server();

        // Empty trust store; required = false.
        let server_roots = RootCertStore::new();
        let server_config = server_config.with_client_auth(server_roots, false);

        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"mtls-opt-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls-opt-server", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(server.peer_certificates().is_empty());
    }

    /// Server presents an ML-DSA-65 leaf and signs its `CertificateVerify`
    /// with the same key. Client validates the chain (under the default
    /// `modern()` policy, which permits ML-DSA) and reaches `Connected`.
    #[cfg(feature = "mldsa")]
    #[test]
    fn tls_mldsa_server_cert() {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-mldsa-server-key", b"nonce", &[]);
        let (sk, _pk) = crate::mldsa::MlDsa65PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("loopback.example");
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
            &["loopback.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();
        let server_config = ServerConfig::with_mldsa65(alloc::vec![cert_der.clone()], sk);

        run_with(
            (server_config, cert_der),
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    /// mTLS with an ML-DSA-65 client cert: server requires client auth, the
    /// client presents a self-signed ML-DSA-65 leaf, both sides reach
    /// `Connected`.
    #[cfg(feature = "mldsa")]
    #[test]
    fn tls_mtls_mldsa_client_cert() {
        use crate::tls::{ClientCertConfig, RootCertStore};

        let (server_config, server_cert_der) = rsa_server();

        // Build the client's ML-DSA-65 key and self-signed cert.
        let mut crng_seed = HmacDrbg::<Sha256>::new(b"tls-mtls-mldsa-client-key", b"nonce", &[]);
        let (client_sk, _client_pk) = crate::mldsa::MlDsa65PrivateKey::generate(&mut crng_seed);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert = Certificate::self_signed_general(
            &CertSigner::MlDsa65(&client_sk),
            &DistinguishedName::common_name("mtls-mldsa-client"),
            &validity,
            1,
            false,
            &["mtls-mldsa-client"],
        )
        .unwrap();
        let client_cert_der = client_cert.to_der().to_vec();

        // Server trusts the client's self-signed root (leaf == anchor).
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time());

        // Client trusts the server's cert.
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = ClientCertConfig::with_mldsa65(alloc::vec![client_cert_der], client_sk);

        let mut crng = HmacDrbg::<Sha256>::new(b"tls-mtls-mldsa-client-rng", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls-mtls-mldsa-server-rng", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_client_cert(cc),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(server.peer_certificates().len(), 1);

        // App data both ways to confirm the application secrets work.
        client.send_application_data(b"mldsa-ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"mldsa-ping");

        server.send_application_data(b"mldsa-pong").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"mldsa-pong");
    }

    /// 0-RTT round-trip: phase 1 establishes a ticket with
    /// `max_early_data_size > 0`; phase 2 writes early data which the server
    /// reads under the early traffic key, before the handshake completes.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_echo() {
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x33u8; 32])
            .with_max_early_data(16384);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        // Phase 1.
        let mut crng = HmacDrbg::<Sha256>::new(b"0rtt-client-1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"0rtt-server-1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let session = client.take_session().expect("ticket");
        assert_eq!(session.max_early_data_size, Some(16384));

        // Phase 2: send 0-RTT data right after CH.
        let (server_config2, cert_der2) = rsa_server();
        let server_config2 = server_config2
            .with_ticket_key([0x33u8; 32])
            .with_max_early_data(16384);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der2).unwrap();

        let mut crng2 = HmacDrbg::<Sha256>::new(b"0rtt-client-2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"0rtt-server-2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots2).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        // Write early data immediately.
        client2.write_early_data(b"hello-0rtt").unwrap();

        // Drive the handshake.
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(server2.early_data_accepted(), "server accepted 0-RTT");
        assert!(client2.early_data_accepted(), "client saw 0-RTT acceptance");

        // Replayable 0-RTT bytes arrive ONLY via `take_early_data`; the
        // regular receive path must never deliver them.
        assert_eq!(
            server2.take_received_plaintext(),
            b"",
            "0-RTT bytes must not leak into take_received_plaintext"
        );
        let received = server2.take_early_data();
        assert_eq!(received, b"hello-0rtt", "server received 0-RTT data");
        // Drained once; a second take is empty.
        assert!(server2.take_early_data().is_empty());

        // Post-handshake 1-RTT data still flows through the regular path
        // and stays out of the early-data buffer.
        client2.send_application_data(b"after-eoed").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert!(server2.take_early_data().is_empty());
        assert_eq!(server2.take_received_plaintext(), b"after-eoed");
    }

    /// A pinned `verification_time` is a clock that never advances, so the
    /// RFC 8446 §8.2 ticket-age check against it cannot bound replay: a
    /// captured 0-RTT flight would stay "fresh" forever. Such a server must
    /// refuse early data (with or without a `ReplayWindow`, whose entries
    /// only outlive the freshness horizon), must not advertise it in its own
    /// tickets, and must still resume over 1-RTT. The live-clock acceptance
    /// path is covered by `zero_rtt_echo`.
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_refused_under_pinned_verification_time() {
        fn drive(client: &mut ClientConnection, server: &mut ServerConnection<HmacDrbg<Sha256>>) {
            for _ in 0..16 {
                let c = client.write_tls();
                if !c.is_empty() {
                    server.read_tls(&c);
                    server.process_new_packets().unwrap();
                }
                let s = server.write_tls();
                if !s.is_empty() {
                    client.read_tls(&s);
                    client.process_new_packets().unwrap();
                }
                if c.is_empty() && s.is_empty() {
                    break;
                }
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
        }
        fn connect(
            server_config: ServerConfig,
            cert_der: Vec<u8>,
            session: Option<super::StoredSession>,
            early: Option<&[u8]>,
            label: &[u8],
        ) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut config = client_config(roots);
            if let Some(session) = session {
                config = config.with_session(session);
            }
            let mut crng = HmacDrbg::<Sha256>::new(label, b"client", &[]);
            let srng = HmacDrbg::<Sha256>::new(label, b"server", &[]);
            let mut client = ClientConnection::new_with_offer(
                config,
                "loopback.example",
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection::new(server_config, srng);
            if let Some(early) = early {
                client.write_early_data(early).unwrap();
            }
            drive(&mut client, &mut server);
            (client, server)
        }
        // The pinned time is the real "now", so a ticket the live-clock
        // server issues a moment earlier is in its lifetime *and* inside the
        // ±10 s age tolerance: before the fix this flight was accepted.
        let pinned_now = || {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            Time::from_unix(secs)
        };
        const KEY: [u8; 32] = [0x3au8; 32];

        for with_window in [false, true] {
            // A live-clock server hands out a ticket advertising 0-RTT.
            let (live, cert_der) = rsa_server();
            let live = live.with_ticket_key(KEY).with_max_early_data(16384);
            let (mut client, _server) = connect(live, cert_der, None, None, b"pinned-0rtt-issue");
            let session = client.take_session().expect("ticket");
            assert_eq!(session.max_early_data_size, Some(16384));

            // The same ticket + early data against a pinned-clock server.
            let (pinned, cert_der) = rsa_server();
            let mut pinned = pinned
                .with_ticket_key(KEY)
                .with_max_early_data(16384)
                .with_verification_time(pinned_now());
            if with_window {
                pinned = pinned.with_replay_window(super::ReplayWindow::new());
            }
            let (mut client, mut server) = connect(
                pinned,
                cert_der,
                Some(session),
                Some(b"replayable"),
                b"pinned-0rtt-offer",
            );
            assert!(server.early_data_offered());
            assert!(
                !server.early_data_accepted(),
                "pinned clock must refuse 0-RTT (replay window: {with_window})"
            );
            assert!(!client.early_data_accepted());
            assert!(server.take_early_data().is_empty());
            // ... but the handshake is a 1-RTT *resumption*, not a full one.
            assert!(server.psk_used(), "resumption must survive a pinned clock");
            assert!(client.psk_accepted());
            client.send_application_data(b"one-rtt").unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"one-rtt");
            assert!(server.take_early_data().is_empty());

            // The pinned server's own ticket does not invite early data,
            // and resumes.
            let session = client.take_session().expect("ticket from pinned server");
            assert!(
                !matches!(session.max_early_data_size, Some(n) if n > 0),
                "a server that never accepts 0-RTT must not advertise it"
            );
            let (pinned, cert_der) = rsa_server();
            let pinned = pinned
                .with_ticket_key(KEY)
                .with_max_early_data(16384)
                .with_verification_time(pinned_now());
            let (client, server) =
                connect(pinned, cert_der, Some(session), None, b"pinned-0rtt-resume");
            assert!(server.psk_used() && client.psk_accepted());
            assert!(!server.early_data_accepted());
        }
    }

    /// RFC 8446 §4.2.10: the server MUST refuse 0-RTT when the ALPN
    /// protocol selected on the new connection differs from the one in
    /// use on the connection that issued the ticket. The refusal is NOT
    /// an abort — the 1-RTT resumption handshake completes normally.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_rejected_on_alpn_mismatch() {
        // Phase 1: establish a ticket on a connection that negotiated "h2".
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x44u8; 32])
            .with_max_early_data(16384)
            .with_alpn(alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"alpn0rtt-client-1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"alpn0rtt-server-1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_alpn(alloc::vec![b"h2".to_vec()]),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let session = client.take_session().expect("ticket");
        assert_eq!(session.negotiated_alpn.as_deref(), Some(b"h2".as_slice()));
        assert_eq!(session.max_early_data_size, Some(16384));

        // Phase 2: resume offering ONLY "http/1.1". The session still
        // advertises 0-RTT capability, so the ClientHello carries the
        // early_data extension; the server must select "http/1.1", spot
        // the mismatch against the ticket's "h2", and refuse 0-RTT while
        // letting the PSK handshake complete.
        let (server_config2, cert_der2) = rsa_server();
        let server_config2 = server_config2
            .with_ticket_key([0x44u8; 32])
            .with_max_early_data(16384)
            .with_alpn(alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der2).unwrap();

        let mut crng2 = HmacDrbg::<Sha256>::new(b"alpn0rtt-client-2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"alpn0rtt-server-2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots2)
                .with_alpn(alloc::vec![b"http/1.1".to_vec()])
                .with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            !client2.is_handshaking() && !server2.is_handshaking(),
            "ALPN mismatch must refuse 0-RTT, not abort the handshake"
        );
        assert!(
            !server2.early_data_accepted(),
            "server must refuse 0-RTT when ALPN differs from the ticket's"
        );
        assert!(!client2.early_data_accepted());
        assert_eq!(server2.alpn_protocol(), Some(b"http/1.1".as_slice()));

        // 1-RTT application data still flows.
        client2.send_application_data(b"post-reject").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert_eq!(server2.take_received_plaintext(), b"post-reject");
    }

    /// RFC 8446 §8.2: the server compares the client's reported ticket age
    /// (de-obfuscated with the ticket's `ticket_age_add`) against its own
    /// expected age and refuses 0-RTT when they deviate beyond the window.
    /// Tampering with the session's `age_add` skews the reported age by
    /// ~60 s; 0-RTT must be refused while the resumption handshake itself
    /// completes.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_rejected_on_stale_ticket_age() {
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x55u8; 32])
            .with_max_early_data(16384);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        // Phase 1: establish a ticket.
        let mut crng = HmacDrbg::<Sha256>::new(b"age0rtt-client-1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"age0rtt-server-1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let mut session = client.take_session().expect("ticket");
        // Skew the obfuscator: the client now reports an age ~60 s larger
        // than the server's expected age, well outside the ~10 s window.
        session.age_add = session.age_add.wrapping_add(60_000);

        // Phase 2: resume with the skewed age. 0-RTT must be refused;
        // the PSK handshake completes.
        let (server_config2, cert_der2) = rsa_server();
        let server_config2 = server_config2
            .with_ticket_key([0x55u8; 32])
            .with_max_early_data(16384);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der2).unwrap();

        let mut crng2 = HmacDrbg::<Sha256>::new(b"age0rtt-client-2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"age0rtt-server-2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots2).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            !client2.is_handshaking() && !server2.is_handshaking(),
            "stale ticket age must refuse 0-RTT, not abort the handshake"
        );
        assert!(
            !server2.early_data_accepted(),
            "server must refuse 0-RTT when the reported ticket age is stale"
        );
        assert!(!client2.early_data_accepted());

        // 1-RTT application data still flows.
        client2.send_application_data(b"post-stale").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert_eq!(server2.take_received_plaintext(), b"post-stale");
    }

    /// 0-RTT replay detection: when a ReplayWindow is shared across two
    /// servers, a second connection presenting the same binder is refused
    /// 0-RTT (the handshake still completes via the regular PSK path, so
    /// the replayed early data is silently dropped).
    // `ReplayWindow` is a shared, locked set and so is `std`-only.
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_replay_detected() {
        use crate::tls::ReplayWindow;

        // Phase 1: establish a ticket with 0-RTT capability.
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0xb2u8; 32])
            .with_max_early_data(16384);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"rep-client-1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rep-server-1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let session = client.take_session().expect("ticket");

        // The shared replay window across the two phase-2 servers.
        let window = ReplayWindow::new();

        // Phase 2a: first resumption with 0-RTT — accepted.
        let mut server_a = {
            let (server_config_a, cert_der_a) = rsa_server();
            let _ = cert_der_a;
            let server_config_a = server_config_a
                .with_ticket_key([0xb2u8; 32])
                .with_max_early_data(16384)
                .with_replay_window(window.clone());
            let srng_a = HmacDrbg::<Sha256>::new(b"rep-server-2a", b"nonce", &[]);
            ServerConnection::new(server_config_a, srng_a)
        };
        let mut crng_a = HmacDrbg::<Sha256>::new(b"rep-client-2a", b"nonce", &[]);
        let mut client_a = ClientConnection::new_with_offer(
            client_config(RootCertStore::new()).with_session(session.clone()),
            "loopback.example",
            &mut crng_a,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        client_a.write_early_data(b"replay-bait").unwrap();
        let ch_records_a = client_a.write_tls();
        server_a.read_tls(&ch_records_a);
        server_a.process_new_packets().unwrap();
        assert!(
            server_a.early_data_accepted(),
            "first attempt accepts 0-RTT"
        );

        // Phase 2b: replay the SAME ClientHello + early-data records to a
        // fresh server that shares the replay window. The window blocks
        // the binder; 0-RTT is refused and the early data is dropped.
        let mut server_b = {
            let (server_config_b, cert_der_b) = rsa_server();
            let _ = cert_der_b;
            let server_config_b = server_config_b
                .with_ticket_key([0xb2u8; 32])
                .with_max_early_data(16384)
                .with_replay_window(window.clone());
            let srng_b = HmacDrbg::<Sha256>::new(b"rep-server-2b", b"nonce", &[]);
            ServerConnection::new(server_config_b, srng_b)
        };
        server_b.read_tls(&ch_records_a);
        // The server will fail to decrypt the early-data records (because
        // it never installed the early-read key) or — more cleanly — it
        // will continue without accepting them. Either way, 0-RTT is NOT
        // accepted.
        let _ = server_b.process_new_packets();
        assert!(
            !server_b.early_data_accepted(),
            "replayed binder must NOT accept 0-RTT"
        );
    }

    /// E-1 (HIGH #5) — RFC 8446 §4.2.10: a 0-RTT client that pushes more
    /// plaintext under the early-data key than the server's
    /// `max_early_data_size` budget MUST be terminated with
    /// `unexpected_message`. Regression guard for the byte-budget enforcement
    /// that lives in `process_new_packets`.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn server_rejects_excess_early_data() {
        // Phase 1: establish a session with a tight 0-RTT budget.
        const BUDGET: u32 = 100;
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x5au8; 32])
            .with_max_early_data(BUDGET);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"0rtt-budget-c1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"0rtt-budget-s1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let session = client.take_session().expect("ticket");
        assert_eq!(session.max_early_data_size, Some(BUDGET));

        // Phase 2: client offers 0-RTT and sends 200 bytes — over the
        // server's 100-byte limit. The server must terminate the
        // handshake with `unexpected_message`.
        let (server_config2, cert_der2) = rsa_server();
        let server_config2 = server_config2
            .with_ticket_key([0x5au8; 32])
            .with_max_early_data(BUDGET);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der2).unwrap();

        let mut crng2 = HmacDrbg::<Sha256>::new(b"0rtt-budget-c2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"0rtt-budget-s2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots2).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        // 200 bytes of 0-RTT data — 2x the server's budget. The client
        // packs this into a single ApplicationData record under the
        // early-data key (fits well below the 2^14 record cap).
        let payload = alloc::vec![0xCDu8; (BUDGET as usize) * 2];
        client2.write_early_data(&payload).unwrap();

        let bytes = client2.write_tls();
        server2.read_tls(&bytes);
        let err = server2.process_new_packets().unwrap_err();
        assert!(
            matches!(err, crate::tls::Error::UnexpectedMessage),
            "expected UnexpectedMessage on early-data budget overflow, got {err:?}"
        );
        // The server must have emitted a fatal alert.
        let alert_bytes = server2.write_tls();
        assert!(!alert_bytes.is_empty(), "server should emit a fatal alert");
    }

    /// E-1 negative control: when 0-RTT data is split into multiple records
    /// whose plaintexts sum to exactly the budget, the server still accepts
    /// them (boundary case — `consumed == remaining`).
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn server_accepts_early_data_exactly_at_budget() {
        const BUDGET: u32 = 64;
        // Phase 1.
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x77u8; 32])
            .with_max_early_data(BUDGET);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"0rtt-exact-c1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"0rtt-exact-s1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let session = client.take_session().expect("ticket");

        // Phase 2: send exactly BUDGET bytes.
        let (server_config2, cert_der2) = rsa_server();
        let _ = cert_der2;
        let server_config2 = server_config2
            .with_ticket_key([0x77u8; 32])
            .with_max_early_data(BUDGET);
        let mut crng2 = HmacDrbg::<Sha256>::new(b"0rtt-exact-c2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"0rtt-exact-s2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(RootCertStore::new()).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        let payload = alloc::vec![0x11u8; BUDGET as usize];
        client2.write_early_data(&payload).unwrap();
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(server2.early_data_accepted());
        assert!(server2.take_received_plaintext().is_empty());
        assert_eq!(server2.take_early_data(), payload);
        // A resumed 0-RTT handshake also leaves no early or handshake
        // traffic secret behind.
        assert!(!client2.holds_handshake_secrets() && !server2.holds_handshake_secrets());
    }

    /// After the client's `EndOfEarlyData` rotates the server onto the
    /// client-handshake read key (and zeroes the early-data budget), an
    /// `ApplicationData` record arriving in `WaitClientFinished` — i.e.
    /// before the client `Finished` is verified — MUST be rejected with
    /// `unexpected_message`, not buffered into the regular receive path.
    ///
    /// The pre-`Connected` accept gate keys off the *live* early-data
    /// condition (`early_data_remaining`), not the sticky `early_data_accepted`
    /// flag, so this window is closed once EOED is processed.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn server_rejects_app_data_after_eoed_before_finished() {
        use crate::tls::ContentType;
        use crate::tls::codec::read_record;
        use crate::tls::crypto::{AeadAlg, HashAlg, RecordCrypter, Secret};

        // Phase 1: establish a resumable session that permits 0-RTT.
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x9eu8; 32])
            .with_max_early_data(16384);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"eoed-gap-c1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"eoed-gap-s1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let session = client.take_session().expect("ticket");

        // Phase 2: resume with 0-RTT. Drive only until the client emits its
        // final flight (EndOfEarlyData + Finished) — do NOT hand that flight
        // to the server yet.
        let (server_config2, _cert2) = rsa_server();
        let server_config2 = server_config2
            .with_ticket_key([0x9eu8; 32])
            .with_max_early_data(16384);
        let mut crng2 = HmacDrbg::<Sha256>::new(b"eoed-gap-c2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"eoed-gap-s2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(RootCertStore::new()).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        client2.write_early_data(b"zero-rtt-bytes").unwrap();

        // CH + early data → server flight → client processes it and queues
        // its final flight.
        let ch = client2.write_tls();
        server2.read_tls(&ch);
        server2.process_new_packets().unwrap();
        let sflight = server2.write_tls();
        client2.read_tls(&sflight);
        client2.process_new_packets().unwrap();
        assert!(client2.early_data_accepted(), "0-RTT accepted");

        // The client's final flight: [EndOfEarlyData][Finished], each its own
        // ApplicationData record. Split it at record boundaries.
        let flight = client2.write_tls();
        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut rest = flight.as_slice();
        while let Some(rec) = read_record(rest).unwrap() {
            records.push(rest[..rec.len].to_vec());
            rest = &rest[rec.len..];
        }
        assert!(
            records.len() >= 2,
            "expected at least EOED + Finished records, got {}",
            records.len()
        );
        // Feed every record up to (but excluding) the LAST one — the last is
        // the client Finished. Everything before it (any middlebox CCS, then
        // EndOfEarlyData) is processed normally and rotates the server onto
        // the client-handshake read key with the early-data budget cleared.
        let finished_idx = records.len() - 1;

        // Forge an ApplicationData record encrypted under the SAME
        // client-handshake key the server will install on EOED, at seq 0 —
        // exactly where the server expects the client Finished. (Read from
        // the server: the client has completed and dropped its copy.)
        let chts = server2.client_hs_secret_bytes();
        assert!(!chts.is_empty(), "client handshake secret");
        let mut crypter =
            RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, 16, &Secret::new(&chts));
        let forged = crypter
            .encrypt(ContentType::ApplicationData, b"smuggled-1rtt")
            .expect("encrypt forged record");

        // Feed everything up to the client Finished (rotates the server's
        // read key and clears the early-data budget), then the forged
        // ApplicationData record. The server must reject it.
        for rec in &records[..finished_idx] {
            server2.read_tls(rec);
            server2.process_new_packets().unwrap();
        }
        server2.read_tls(&forged);
        let err = server2.process_new_packets().unwrap_err();
        assert!(
            matches!(err, crate::tls::Error::UnexpectedMessage),
            "app data after EOED before Finished must be rejected, got {err:?}"
        );
        // The connection is torn down: a fatal alert was emitted and the
        // handshake never reaches `Connected`, so the application never
        // obtains the smuggled plaintext through a usable connection.
        assert!(!server2.write_tls().is_empty(), "fatal alert emitted");
    }

    /// A PSK binder that's been tampered with: the server must reject with
    /// `decrypt_error` (RFC 8446 §4.2.11.2).
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn psk_binder_mismatch_rejected() {
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config.with_ticket_key([0x77u8; 32]);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        // Phase 1: get a real ticket.
        let mut crng = HmacDrbg::<Sha256>::new(b"badpsk-client-1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"badpsk-server-1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let session = client.take_session().expect("ticket");

        // Phase 2: build the resumption CH, then tamper with its trailing
        // binder byte before feeding it to a fresh server.
        let (server_config2, cert_der2) = rsa_server();
        let server_config2 = server_config2.with_ticket_key([0x77u8; 32]);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der2).unwrap();
        let mut crng2 = HmacDrbg::<Sha256>::new(b"badpsk-client-2", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"badpsk-server-2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots2).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(server_config2, srng2);

        // Pull the CH bytes, flip the last byte (which is part of the binder)
        // and feed the tampered record to the server.
        let ch_record = client2.write_tls();
        assert!(!ch_record.is_empty());
        let mut tampered = ch_record.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        server2.read_tls(&tampered);
        let err = server2.process_new_packets().unwrap_err();
        assert!(
            matches!(err, crate::tls::Error::DecryptError),
            "expected DecryptError, got {err:?}"
        );
    }

    /// ALPN: no overlap → server aborts with `no_application_protocol`.
    #[test]
    fn alpn_no_overlap_rejected() {
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config.with_alpn(alloc::vec![b"h3".to_vec()]);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"alpn-bad-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"alpn-bad-server", b"nonce", &[]);
        let mut client = ClientConnection::new(
            client_config(roots).with_alpn(alloc::vec![b"http/1.1".to_vec()]),
            "loopback.example",
            &mut crng,
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                let r = server.process_new_packets();
                if let Err(e) = r {
                    assert!(matches!(e, crate::tls::Error::NoApplicationProtocol));
                    return;
                }
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        panic!("server should have rejected with NoApplicationProtocol");
    }

    /// Builds a synthetic HelloRetryRequest record (handshake content type,
    /// plaintext): a `ServerHello` whose random is the HRR sentinel, carrying
    /// the given `selected_group` and the standard `supported_versions(TLS1.3)`.
    fn synthetic_hrr_record(suite: CipherSuite, selected_group: NamedGroup) -> Vec<u8> {
        use crate::tls::codec::{ExtensionType, ServerHello, hs_type, put_u16};
        // HRR magic random from RFC 8446 §4.1.3.
        let hrr_random: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];

        // key_share extension body: selected_group u16.
        let mut ks_body = Vec::new();
        put_u16(&mut ks_body, selected_group.0);

        // supported_versions extension body: 0x0304.
        let sv_body = alloc::vec![0x03, 0x04];

        let sh = ServerHello {
            random: hrr_random,
            session_id: Vec::new(),
            cipher_suite: suite,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, sv_body),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let body = sh.encode();
        assert_eq!(body[0], hs_type::SERVER_HELLO);

        // Wrap as a handshake-type plaintext record.
        let mut out = Vec::new();
        crate::tls::codec::write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &body,
        )
        .unwrap();
        out
    }

    /// The client processes a HelloRetryRequest: it rewrites its transcript,
    /// re-emits a ClientHello narrowed to the HRR-selected group, and is
    /// willing to continue.
    #[test]
    fn accepts_hello_retry_request_and_resends() {
        use crate::tls::codec::{ClientHello, ExtensionType, ReadCursor, read_handshake};

        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"hrr-client", b"nonce", &[]);
        // Offer X25519 and SECP256R1 but ship a share only for X25519; the
        // server will "demand" SECP256R1.
        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
            &[NamedGroup::X25519],
        );

        // Drop the initial ClientHello so we can inspect the retry independently.
        let _ch1 = client.write_tls();

        // Feed the synthetic HRR forcing SECP256R1.
        let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
        client.read_tls(&hrr);
        client.process_new_packets().unwrap();

        // The client must have emitted CH2. Pull it out and verify it carries
        // exactly one key_share entry for SECP256R1.
        let ch2_record = client.write_tls();
        assert!(!ch2_record.is_empty(), "client must emit CH2 after HRR");
        // The record is plaintext handshake; skip the 5-byte record header.
        let body = &ch2_record[5..];
        let mut c = ReadCursor::new(body);
        let (ty, hsbody) = read_handshake(&mut c).unwrap();
        assert_eq!(ty, crate::tls::codec::hs_type::CLIENT_HELLO);
        let ch2 = ClientHello::decode(hsbody).unwrap();
        // Locate the key_share extension and confirm its single entry is SECP256R1.
        let ks_ext = ch2
            .extensions
            .iter()
            .find(|(t, _)| *t == ExtensionType::KEY_SHARE)
            .expect("CH2 has key_share");
        let shares = crate::tls::codec::extension::parse_client_key_shares(&ks_ext.1).unwrap();
        assert_eq!(shares.len(), 1, "exactly one share in CH2");
        assert_eq!(shares[0].0, NamedGroup::SECP256R1);
    }

    /// A second HelloRetryRequest is rejected with `unexpected_message`
    /// (RFC 8446 §4.1.4).
    #[test]
    fn rejects_second_hello_retry_request() {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"hrr2-client", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
            &[NamedGroup::X25519],
        );
        let _ch1 = client.write_tls();

        // First HRR — accepted.
        let hrr1 = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
        client.read_tls(&hrr1);
        client.process_new_packets().unwrap();
        let _ch2 = client.write_tls();

        // Second HRR — must be rejected.
        let hrr2 = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::X25519);
        client.read_tls(&hrr2);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::UnexpectedMessage));
    }

    /// RFC 8446 §4.1.4: a HelloRetryRequest whose `legacy_session_id_echo`
    /// is not the verbatim echo of the ClientHello's `legacy_session_id`
    /// (empty for this client) is rejected with `illegal_parameter`, the
    /// same check the real-ServerHello path performs.
    #[test]
    fn rejects_hrr_nonempty_session_id_echo() {
        use crate::tls::codec::{ExtensionType, ServerHello, put_u16};

        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"hrr-sid-client", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
        );
        let _ch1 = client.write_tls();

        // Same shape as `synthetic_hrr_record`, but with a non-empty
        // legacy_session_id_echo.
        let hrr_random: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        let mut ks_body = Vec::new();
        put_u16(&mut ks_body, NamedGroup::SECP256R1.0);
        let sh = ServerHello {
            random: hrr_random,
            session_id: alloc::vec![0xAA; 32],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let body = sh.encode();
        let mut hrr = Vec::new();
        crate::tls::codec::write_record(
            &mut hrr,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &body,
        )
        .unwrap();

        client.read_tls(&hrr);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }

    /// A HRR pointing at a group we did NOT offer is rejected with
    /// `illegal_parameter`.
    #[test]
    fn rejects_hrr_unoffered_group() {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"hrr-bad-client", b"nonce", &[]);
        // Offer only X25519. The HRR will ask for SECP256R1.
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let _ch1 = client.write_tls();
        let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
        client.read_tls(&hrr);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }

    /// RFC 8446 §4.1.4: the ServerHello that follows a HelloRetryRequest
    /// MUST carry the same cipher_suite the HRR selected. A server that
    /// pins one suite's hash into the HRR transcript and then switches to
    /// a different (even legitimately offered) suite in SH is rejected
    /// with `illegal_parameter`.
    #[test]
    fn rejects_sh_suite_switch_after_hrr() {
        use crate::tls::codec::{ExtensionType, ServerHello};

        // Builds a plaintext record carrying a minimal (non-HRR)
        // ServerHello for `suite` with only `supported_versions`.
        fn synthetic_sh_record(suite: CipherSuite) -> Vec<u8> {
            let sh = ServerHello {
                random: [0xAB; 32], // not the HRR sentinel, no downgrade tail
                session_id: Vec::new(),
                cipher_suite: suite,
                extensions: alloc::vec![(
                    ExtensionType::SUPPORTED_VERSIONS,
                    alloc::vec![0x03, 0x04]
                ),],
            };
            let body = sh.encode();
            let mut out = Vec::new();
            crate::tls::codec::write_record(
                &mut out,
                crate::tls::ContentType::Handshake,
                crate::tls::ProtocolVersion::TLSv1_2,
                &body,
            )
            .unwrap();
            out
        }

        let fresh_client = |seed: &'static [u8]| {
            let (_server_config, cert_der) = rsa_server();
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
            ClientConnection::new_with_offer_partial_shares(
                client_config(roots),
                "loopback.example",
                &mut crng,
                &[
                    CipherSuite::AES_128_GCM_SHA256,
                    CipherSuite::AES_256_GCM_SHA384,
                ],
                &[NamedGroup::X25519, NamedGroup::SECP256R1],
                &[NamedGroup::X25519],
            )
        };

        // Suite switch after HRR: offered, but not the HRR-pinned suite.
        let mut client = fresh_client(b"hrr-suite-pin");
        let _ch1 = client.write_tls();
        let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
        client.read_tls(&hrr);
        client.process_new_packets().unwrap();
        let _ch2 = client.write_tls();
        client.read_tls(&synthetic_sh_record(CipherSuite::AES_256_GCM_SHA384));
        let err = client.process_new_packets().unwrap_err();
        assert!(
            matches!(err, crate::tls::Error::IllegalParameter),
            "suite switch after HRR must be illegal_parameter, got {err:?}"
        );

        // Control: the same flow with the HRR-pinned suite passes the pin
        // check and fails later for a different reason (the synthetic SH
        // has neither key_share nor pre_shared_key — no key exchange at
        // all, `missing_extension`), proving the rejection above is the pin.
        let mut client = fresh_client(b"hrr-suite-pin-ok");
        let _ch1 = client.write_tls();
        let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
        client.read_tls(&hrr);
        client.process_new_packets().unwrap();
        let _ch2 = client.write_tls();
        client.read_tls(&synthetic_sh_record(CipherSuite::AES_128_GCM_SHA256));
        let err = client.process_new_packets().unwrap_err();
        assert!(
            matches!(err, crate::tls::Error::MissingExtension),
            "matching suite must pass the pin (and fail on missing key_share), got {err:?}"
        );
    }

    /// A `KeyUpdate` body byte that is neither 0 nor 1 is rejected with
    /// `illegal_parameter` (RFC 8446 §4.6.3).
    #[test]
    fn rejects_illegal_key_update_byte() {
        use crate::tls::codec::hs_type;

        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"ku-bad-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ku-bad-server", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());

        // Hand-craft a KeyUpdate with body byte 0x02 (illegal).
        // Wire: type ‖ u24 length ‖ body.
        let msg = alloc::vec![hs_type::KEY_UPDATE, 0, 0, 1, 0x02];
        server.emit_post_handshake(msg);
        let s = server.write_tls();
        client.read_tls(&s);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }

    /// Duplicate extensions in a ServerHello are rejected per RFC 8446 §4.2.
    /// Inject a hand-crafted ServerHello with two `supported_versions` blocks
    /// and verify the client rejects with `illegal_parameter`.
    #[test]
    fn rejects_duplicate_extensions_in_server_hello() {
        use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};

        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"dup-ext-client", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let _ch1 = client.write_tls();

        // Build a ServerHello with two supported_versions extensions.
        let sv_body = alloc::vec![0x03, 0x04];
        let mut ks_body = Vec::new();
        put_u16(&mut ks_body, NamedGroup::X25519.0);
        let key_body: Vec<u8> = alloc::vec![0u8; 32];
        crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&key_body));
        let sh = ServerHello {
            random: [0x77; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, sv_body.clone()),
                (ExtensionType::SUPPORTED_VERSIONS, sv_body),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        client.read_tls(&out);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }

    /// RFC 8446 §4.1.3: a ServerHello selecting a cipher_suite the client did
    /// NOT offer MUST be aborted with `illegal_parameter`. Offer only
    /// AES_128_GCM_SHA256 but have the server pick AES_256_GCM_SHA384. The
    /// key_share names the offered group, so the cipher_suite is the only
    /// un-offered parameter.
    #[test]
    fn rejects_unoffered_cipher_suite_in_server_hello() {
        use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};

        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"unoffered-suite-client", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let _ch1 = client.write_tls();

        let sv_body = alloc::vec![0x03, 0x04];
        let mut ks_body = Vec::new();
        put_u16(&mut ks_body, NamedGroup::X25519.0);
        let key_body: Vec<u8> = alloc::vec![0u8; 32];
        crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&key_body));
        let sh = ServerHello {
            random: [0x22; 32],
            session_id: Vec::new(),
            // AES_256_GCM_SHA384 is supported by the library but was NOT offered.
            cipher_suite: CipherSuite::AES_256_GCM_SHA384,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, sv_body),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        client.read_tls(&out);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }

    /// RFC 8446 §4.1.3: a ServerHello whose key_share names a group the client
    /// did NOT offer MUST be aborted with `illegal_parameter`. Offer only
    /// X25519 but have the server's key_share name SECP256R1. The cipher_suite
    /// is offered, so the key_share group is the only un-offered parameter.
    #[test]
    fn rejects_unoffered_key_share_group_in_server_hello() {
        use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};

        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"unoffered-group-client", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let _ch1 = client.write_tls();

        let sv_body = alloc::vec![0x03, 0x04];
        // key_share for SECP256R1 (un-offered). The group is rejected before
        // the public key is ever used, so a placeholder body suffices.
        let mut ks_body = Vec::new();
        put_u16(&mut ks_body, NamedGroup::SECP256R1.0);
        let key_body: Vec<u8> = alloc::vec![0u8; 65];
        crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&key_body));
        let sh = ServerHello {
            random: [0x33; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, sv_body),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        client.read_tls(&out);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }

    /// A plaintext ServerHello record selecting TLS 1.3 with a `key_share`
    /// for `group` (placeholder public key of `key_len` bytes).
    fn synthetic_tls13_server_hello(group: NamedGroup, key_len: usize) -> Vec<u8> {
        use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};
        let mut ks_body = Vec::new();
        put_u16(&mut ks_body, group.0);
        crate::tls::codec::with_len_u16(&mut ks_body, |b| {
            b.extend_from_slice(&alloc::vec![0u8; key_len])
        });
        let sh = ServerHello {
            random: [0x44; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        out
    }

    /// RFC 8446 §4.2.8: without a HelloRetryRequest the server must select
    /// one of the `KeyShareEntry` values the client actually sent. The
    /// default client lists secp521r1 in `supported_groups` but ships no
    /// share for it (`DEFAULT_SHARE_GROUPS`); a ServerHello answering with a
    /// secp521r1 share is `illegal_parameter`, not a key agreement against a
    /// share we never offered. (The same group reached through an HRR is
    /// fine — see `hello_retry_request_preferred_group_loopback`.)
    #[test]
    fn rejects_server_hello_key_share_for_a_group_without_a_client_share() {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"no-share-group-client", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let _ch1 = client.write_tls();

        client.read_tls(&synthetic_tls13_server_hello(NamedGroup::SECP521R1, 133));
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }

    /// A HelloRetryRequest carrying only a `cookie` (RFC 8446 §4.2.2).
    fn synthetic_cookie_only_hrr_record(cookie: &[u8]) -> Vec<u8> {
        use crate::tls::codec::{ExtensionType, ServerHello, write_record};
        let hrr_random: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        let mut cookie_body = Vec::new();
        crate::tls::codec::with_len_u16(&mut cookie_body, |b| b.extend_from_slice(cookie));
        let sh = ServerHello {
            random: hrr_random,
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType(0x002c), cookie_body),
            ],
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        out
    }

    /// The `key_share` groups of a plaintext ClientHello record.
    fn client_hello_share_groups(record: &[u8]) -> Vec<NamedGroup> {
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType, ReadCursor, read_handshake};
        let mut c = ReadCursor::new(&record[5..]);
        let (ty, body) = read_handshake(&mut c).unwrap();
        assert_eq!(ty, crate::tls::codec::hs_type::CLIENT_HELLO);
        let ch = ClientHello::decode(body).unwrap();
        let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
        ext::parse_client_key_shares(ks)
            .unwrap()
            .into_iter()
            .map(|(g, _)| g)
            .collect()
    }

    /// RFC 8446 §4.1.2: after a cookie-only HelloRetryRequest the client may
    /// only add the cookie; its `key_share` list must be the one CH1
    /// carried. The default client ships shares for a subset of its offered
    /// groups, and CH2 used to grow to a share per offered group.
    #[test]
    fn cookie_only_hrr_keeps_ch1_key_shares() {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"cookie-hrr-client", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let ch1 = client.write_tls();
        let ch1_groups = client_hello_share_groups(&ch1);
        assert_eq!(
            ch1_groups.len(),
            super::client::DEFAULT_SHARE_GROUPS.len(),
            "CH1 carries the default shares only"
        );

        client.read_tls(&synthetic_cookie_only_hrr_record(b"stateless-cookie"));
        client.process_new_packets().unwrap();
        let ch2 = client.write_tls();
        assert!(!ch2.is_empty(), "client must emit CH2 after HRR");
        assert_eq!(client_hello_share_groups(&ch2), ch1_groups);
    }

    /// RFC 8446 §4.1.4: a HelloRetryRequest commits the server to TLS 1.3;
    /// a TLS 1.2 ServerHello after it is a version change the client MUST
    /// reject. A version-spanning client (`offer_tls12`) used to hand such a
    /// ServerHello to the TLS 1.2 engine as a legitimate downgrade.
    #[test]
    fn rejects_tls12_server_hello_after_hello_retry_request() {
        use crate::tls::codec::{ServerHello, write_record};

        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"hrr-then-12-client", b"nonce", &[]);
        let mut config = client_config(roots);
        config.offer_tls12 = true;
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let _ch1 = client.write_tls();

        client.read_tls(&synthetic_cookie_only_hrr_record(b"c"));
        client.process_new_packets().unwrap();
        let _ch2 = client.write_tls();

        // A TLS 1.2 ServerHello: no `supported_versions`, a 1.2 suite.
        let sh = ServerHello {
            random: [0x55; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            extensions: Vec::new(),
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        client.read_tls(&out);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
        assert!(!client.downgrade_requested());
    }

    /// RFC 10024 §4.2 / RFC 8446 §4.2.8.2: a hostile `key_share` for one of
    /// the RFC 10024 hybrids or secp521r1 aborts the handshake with
    /// `illegal_parameter` on whichever side receives it — the server on a
    /// tampered ClientHello share, the client on a tampered ServerHello
    /// share — never with a panic or a `decode_error`. The tampering
    /// flips one byte of the ECDH point (off the curve), truncates the
    /// share, or zeroes it (no `0x04` tag, all-zero encapsulation key).
    #[test]
    fn hostile_shares_for_the_nist_groups_are_illegal_parameters() {
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{
            ClientHello, ExtensionType, ServerHello, hs_type, put_u16, read_record, write_record,
        };
        use crate::tls::{ContentType, Error, ProtocolVersion};

        let tamperings: [fn(&mut Vec<u8>); 3] = [
            |share| share[40] ^= 1,
            |share| share.truncate(share.len() - 1),
            |share| share.fill(0),
        ];
        for group in [
            NamedGroup::SECP256R1MLKEM768,
            NamedGroup::SECP384R1MLKEM1024,
            NamedGroup::SECP521R1,
        ] {
            for tamper in tamperings {
                let (server_config, cert_der) = rsa_server();
                let mut roots = RootCertStore::new();
                roots.add_der(cert_der).unwrap();
                let mut crng = HmacDrbg::<Sha256>::new(b"hostile-share-c", b"nonce", &[]);
                let srng = HmacDrbg::<Sha256>::new(b"hostile-share-s", b"nonce", &[]);
                let mut client = ClientConnection::new_with_offer(
                    client_config(roots),
                    "loopback.example",
                    &mut crng,
                    &[CipherSuite::AES_128_GCM_SHA256],
                    &[group],
                );
                let mut server = ServerConnection::new(server_config, srng);

                // Server side: rewrite the client's share in place.
                let ch_rec = client.write_tls();
                let rec = read_record(&ch_rec).unwrap().unwrap();
                assert_eq!(rec.fragment[0], hs_type::CLIENT_HELLO);
                let mut ch = ClientHello::decode(&rec.fragment[4..]).unwrap();
                let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
                let mut shares = ext::parse_client_key_shares(ks).unwrap();
                assert_eq!(shares.len(), 1);
                assert_eq!(shares[0].0, group);
                let original = shares[0].1.clone();
                tamper(&mut shares[0].1);
                let hostile = ext::client_key_shares(&shares);
                ch.extensions
                    .retain(|(t, _)| *t != ExtensionType::KEY_SHARE);
                ch.extensions.push(hostile);
                let mut out = Vec::new();
                write_record(
                    &mut out,
                    ContentType::Handshake,
                    ProtocolVersion::TLSv1_2,
                    &ch.encode(),
                )
                .unwrap();
                server.read_tls(&out);
                let r = server.process_new_packets();
                assert!(
                    matches!(r, Err(Error::IllegalParameter)),
                    "{group:?}: server: {r:?}"
                );

                // Client side: a ServerHello whose share is a tampered copy
                // of the client's own (right group, wrong contents). An
                // untampered copy would pass the client's checks for
                // SecP384r1MLKEM1024, whose shares are the same size both
                // ways — a ciphertext cannot be validated, only decapsulated
                // (RFC 10024 §4.2) — so the tampering is what fails it.
                let mut share = original;
                tamper(&mut share);
                let mut ks_body = Vec::new();
                put_u16(&mut ks_body, group.0);
                crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&share));
                let sh = ServerHello {
                    random: [0x33; 32],
                    session_id: Vec::new(),
                    cipher_suite: CipherSuite::AES_128_GCM_SHA256,
                    extensions: alloc::vec![
                        (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                        (ExtensionType::KEY_SHARE, ks_body),
                    ],
                };
                let mut out = Vec::new();
                write_record(
                    &mut out,
                    ContentType::Handshake,
                    ProtocolVersion::TLSv1_2,
                    &sh.encode(),
                )
                .unwrap();
                client.read_tls(&out);
                let r = client.process_new_packets();
                assert!(
                    matches!(r, Err(Error::IllegalParameter)),
                    "{group:?}: client: {r:?}"
                );
            }
        }
    }

    /// A `ChangeCipherSpec` record after the handshake completes is rejected
    /// with `unexpected_message` per RFC 8446 §5.
    #[test]
    fn rejects_ccs_after_handshake() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"ccs-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ccs-server", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());

        // Inject a CCS record after the handshake.
        let mut bad = Vec::new();
        crate::tls::codec::write_record(
            &mut bad,
            crate::tls::ContentType::ChangeCipherSpec,
            crate::tls::ProtocolVersion::TLSv1_2,
            &[0x01],
        )
        .unwrap();
        client.read_tls(&bad);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::UnexpectedMessage));
    }

    /// A `ChangeCipherSpec` record carrying anything other than `[0x01]` is
    /// rejected with `unexpected_message`.
    #[test]
    fn rejects_ccs_with_bad_body() {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"badccs-client", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let _ch1 = client.write_tls();

        let mut bad = Vec::new();
        crate::tls::codec::write_record(
            &mut bad,
            crate::tls::ContentType::ChangeCipherSpec,
            crate::tls::ProtocolVersion::TLSv1_2,
            &[0x01, 0x02],
        )
        .unwrap();
        client.read_tls(&bad);
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::UnexpectedMessage));
    }

    /// A malformed `NewSessionTicket` (empty ticket field) is rejected with a
    /// decode error; the client closes the connection rather than papering over
    /// it.
    #[test]
    fn rejects_malformed_new_session_ticket() {
        use crate::tls::codec::hs_type;

        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"badnst-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"badnst-server", b"nonce", &[]);
        let mut client =
            ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());

        // Manually craft a NewSessionTicket message body with ticket length = 0,
        // which RFC 8446 §4.6.1 forbids (`ticket<1..2^16-1>`).
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&3600u32.to_be_bytes()); // ticket_lifetime
        body.extend_from_slice(&0u32.to_be_bytes()); // ticket_age_add
        body.push(0); // ticket_nonce<0..255> = empty
        body.extend_from_slice(&[0, 0]); // ticket<...> length = 0  (illegal)
        body.extend_from_slice(&[0, 0]); // extensions<...> length = 0

        // Wrap as a Handshake message: type ‖ u24 length ‖ body.
        let mut msg = alloc::vec::Vec::new();
        msg.push(hs_type::NEW_SESSION_TICKET);
        let blen = body.len() as u32;
        msg.extend_from_slice(&blen.to_be_bytes()[1..]);
        msg.extend_from_slice(&body);

        server.emit_post_handshake(msg);
        let s = server.write_tls();
        client.read_tls(&s);
        // The client must error out (no stored ticket).
        assert!(client.process_new_packets().is_err());
        assert!(client.last_session_ticket().is_none());
    }

    #[test]
    fn rejects_expired_certificate() {
        use crate::x509::Time;
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        // The cert is valid 2024–2034; verify as if it were 2020.
        let mut config = client_config(roots);
        config.verification_time = Some(Time::utc(2020, 1, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"expiry-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"expiry-server", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        assert_eq!(
            drive_until_client_error(&mut client, &mut server),
            crate::tls::Error::CertificateExpired
        );
    }

    /// Builds a CA-issued leaf chain (CA -> leaf) and returns
    /// (`server_config`, `root_der`, `leaf_serial_u64`). The CA is rsa_test_key_a,
    /// the leaf signed with the same CA key for simplicity (the leaf's key
    /// itself is irrelevant — TLS 1.3 uses the CA-signed cert + a
    /// CertificateVerify under the LEAF key, so we use a fresh Ed25519 leaf).
    #[allow(clippy::type_complexity)]
    fn ca_signed_ed25519_leaf() -> (ServerConfig, Vec<u8>, Vec<u8>, [u8; 32]) {
        use crate::x509::DistinguishedName;
        let ca_key = rsa_test_key_a();
        let ca_name = DistinguishedName::common_name("Stapling Test CA");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let root = Certificate::self_signed(&ca_key, &ca_name, &validity, 1, true).unwrap();

        // Leaf key (Ed25519) — small SPKI, fast verify.
        let mut rng = HmacDrbg::<Sha256>::new(b"stapling-leaf", b"nonce", &[]);
        let leaf_key = Ed25519PrivateKey::generate(&mut rng);
        let leaf_seed = [0u8; 32];
        let leaf = Certificate::issue_general(
            &CertSigner::Rsa(&BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap()),
            &ca_name,
            &DistinguishedName::common_name("loopback.example"),
            &crate::x509::AnyPublicKey::Ed25519(leaf_key.public_key()),
            &validity,
            7, // leaf serial = 7
            false,
            &["loopback.example"],
        )
        .unwrap();

        let chain = alloc::vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
        let cfg = ServerConfig::with_ed25519(chain, leaf_key);
        (
            cfg,
            root.to_der().to_vec(),
            leaf.to_der().to_vec(),
            leaf_seed,
        )
    }

    /// Server staples a CRL that does NOT revoke the leaf → handshake
    /// completes (the CRL is consulted but is_revoked returns false).
    #[test]
    fn stapled_crl_no_revocation() {
        use crate::x509::{CrlBuilder, DistinguishedName};
        let (mut server_config, root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
        let ca_name = DistinguishedName::common_name("Stapling Test CA");
        // Empty CRL.
        let signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let signer = CertSigner::Rsa(&signer_key);
        let crl = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .sign(&signer)
            .unwrap();
        server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();

        let mut config = client_config(roots);
        config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"staple-ok-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"staple-ok-server", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
    }

    /// Server staples a CRL that DOES revoke the leaf → client rejects
    /// the handshake with `BadCertificate`.
    #[test]
    fn stapled_crl_revokes_leaf() {
        use crate::x509::{CrlBuilder, DistinguishedName};
        let (mut server_config, root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
        let ca_name = DistinguishedName::common_name("Stapling Test CA");
        // Revoke the leaf's serial (7).
        let signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let signer = CertSigner::Rsa(&signer_key);
        let mut b = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
        b.revoke(&[7], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&signer).unwrap();
        server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();

        let mut config = client_config(roots);
        config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"staple-rev-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"staple-rev-server", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        assert_eq!(
            drive_until_client_error(&mut client, &mut server),
            crate::tls::Error::CertificateRevoked
        );
    }

    /// Without `with_stapled_crl` the server emits no extension and the
    /// handshake is identical to a non-CRL setup (regression guard).
    #[test]
    fn no_staple_handshake_unchanged() {
        let (server_config, root_der, _leaf, _seed) = ca_signed_ed25519_leaf();
        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut config = client_config(roots);
        config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));
        let mut crng = HmacDrbg::<Sha256>::new(b"staple-none-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"staple-none-s", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }

    /// Drives `client` and `server` to the end of the handshake and checks
    /// that application data flows both ways.
    #[cfg(feature = "cert-compression")]
    fn drive_cert_compression_loopback(
        client: &mut ClientConnection,
        server: &mut ServerConnection<HmacDrbg<Sha256>>,
    ) {
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        client.send_application_data(b"ping cc").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping cc");
        server.send_application_data(b"pong cc").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong cc");
    }

    /// RFC 8879 §4, server certificate: both ends opt into
    /// cert-compression with their defaults. The handshake must
    /// complete, the server must record the client's offer, both sides
    /// must report the algorithm used, and application data must flow
    /// both ways. This is the wiring smoke for the `CompressedCertificate`
    /// emission/reception path; the codec round-trips are covered by
    /// `tls::cert_compression::tests` and need not be re-asserted here.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn cert_compression_server_certificate_loopback() {
        use crate::tls::cert_compression;
        let (mut server_config, root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
        server_config =
            server_config.with_cert_compression_algorithms(cert_compression::default_algorithms());
        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut config = client_config(roots)
            .with_cert_compression_algorithms(cert_compression::default_algorithms());
        config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));
        let mut crng = HmacDrbg::<Sha256>::new(b"cc-zlib-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"cc-zlib-s", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        drive_cert_compression_loopback(&mut client, &mut server);
        // Server saw the client's full compress_certificate offer.
        assert_eq!(
            server.peer_cert_compression_algorithms(),
            cert_compression::default_algorithms().as_slice()
        );
        // The server's first preference (zstd) was used, and both sides
        // say so; nothing was requested of the client.
        assert_eq!(
            server.own_cert_compression(),
            Some(cert_compression::algorithm::ZSTD)
        );
        assert_eq!(
            client.peer_cert_compression(),
            Some(cert_compression::algorithm::ZSTD)
        );
        assert_eq!(client.own_cert_compression(), None);
        assert_eq!(server.peer_cert_compression(), None);
    }

    /// RFC 8879 §4: the sender picks by ITS preference among what the
    /// peer listed. Pin the server to each algorithm in turn (the client
    /// keeps its defaults); the chosen one must round-trip.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn cert_compression_each_algorithm_loopback() {
        use crate::tls::cert_compression;
        for alg in cert_compression::default_algorithms() {
            let (mut server_config, root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
            server_config = server_config.with_own_cert_compression_algorithms(alloc::vec![alg]);
            let mut roots = RootCertStore::new();
            roots.add_der(root_der).unwrap();
            let mut config = client_config(roots);
            config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));
            let mut crng = HmacDrbg::<Sha256>::new(b"cc-each-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"cc-each-s", b"nonce", &[]);
            let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection::new(server_config, srng);
            drive_cert_compression_loopback(&mut client, &mut server);
            assert_eq!(server.own_cert_compression(), Some(alg), "algorithm {alg}");
            assert_eq!(client.peer_cert_compression(), Some(alg), "algorithm {alg}");
        }
    }

    /// RFC 8879: when the server's send list is disjoint from the
    /// client's offer, the server falls back to the plain `Certificate`.
    /// The handshake still completes. Likewise when the client's accept
    /// list is empty: no extension goes out and nothing is compressed.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn cert_compression_falls_back_on_no_overlap() {
        use crate::tls::cert_compression;
        for (server_send, client_accept) in [
            // Server sends only with zstd; client accepts only zlib.
            (
                alloc::vec![cert_compression::algorithm::ZSTD],
                alloc::vec![cert_compression::algorithm::ZLIB],
            ),
            // Server sends only with a codepoint nobody implements.
            (alloc::vec![9000u16], cert_compression::default_algorithms()),
            // Client opted out entirely.
            (cert_compression::default_algorithms(), Vec::new()),
            // Client lists only codepoints the build cannot decode — as
            // good as opting out (nothing is advertised).
            (cert_compression::default_algorithms(), alloc::vec![9000u16]),
        ] {
            let (mut server_config, root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
            server_config = server_config.with_own_cert_compression_algorithms(server_send);
            let mut roots = RootCertStore::new();
            roots.add_der(root_der).unwrap();
            let mut config = client_config(roots).with_cert_compression_algorithms(client_accept);
            config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));
            let mut crng = HmacDrbg::<Sha256>::new(b"cc-fb-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"cc-fb-s", b"nonce", &[]);
            let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection::new(server_config, srng);
            drive_cert_compression_loopback(&mut client, &mut server);
            assert_eq!(server.own_cert_compression(), None);
            assert_eq!(client.peer_cert_compression(), None);
        }
    }

    /// An mTLS pair for the client-certificate direction: the server
    /// requires a client certificate and trusts the (self-signed) Ed25519
    /// client leaf; the client trusts the server's RSA certificate.
    #[cfg(feature = "cert-compression")]
    fn mtls_pair_for_cert_compression(
        server_accept: Vec<u16>,
        client_send: Vec<u16>,
    ) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
        use crate::tls::{ClientCertConfig, RootCertStore};
        let (server_config, server_cert_der) = rsa_server();
        let mut ckeygen = HmacDrbg::<Sha256>::new(b"cc-mtls-client-key", b"nonce", &[]);
        let client_key = Ed25519PrivateKey::generate(&mut ckeygen);
        let client_cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&client_key),
            &DistinguishedName::common_name("cc-mtls-client"),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["cc-mtls-client"],
        )
        .unwrap();
        let client_cert_der = client_cert.to_der().to_vec();
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time())
            .with_cert_compression_algorithms(server_accept);
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = ClientCertConfig::with_ed25519(alloc::vec![client_cert_der], client_key);
        let client_cfg = client_config(roots)
            .with_client_cert(cc)
            .with_own_cert_compression_algorithms(client_send);
        let mut crng = HmacDrbg::<Sha256>::new(b"cc-mtls-client-rng", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"cc-mtls-server-rng", b"nonce", &[]);
        let client = ClientConnection::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let server = ServerConnection::new(server_config, srng);
        (client, server)
    }

    /// RFC 8879 §3/§4, client certificate: the server advertises
    /// `compress_certificate` in its `CertificateRequest`, the client
    /// answers with a `CompressedCertificate` under its first preference
    /// the server listed, and the server authenticates it. Each algorithm
    /// in turn, plus the default lists.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn cert_compression_client_certificate_loopback() {
        use crate::tls::cert_compression;
        let mut cases: Vec<(Vec<u16>, Vec<u16>, u16)> = cert_compression::default_algorithms()
            .into_iter()
            .map(|alg| {
                (
                    cert_compression::default_algorithms(),
                    alloc::vec![alg],
                    alg,
                )
            })
            .collect();
        cases.push((
            cert_compression::default_algorithms(),
            cert_compression::default_algorithms(),
            cert_compression::algorithm::ZSTD,
        ));
        // The client's order decides, not the server's.
        cases.push((
            alloc::vec![
                cert_compression::algorithm::ZLIB,
                cert_compression::algorithm::ZSTD
            ],
            alloc::vec![
                cert_compression::algorithm::ZSTD,
                cert_compression::algorithm::ZLIB
            ],
            cert_compression::algorithm::ZSTD,
        ));
        for (server_accept, client_send, expected) in cases {
            let (mut client, mut server) =
                mtls_pair_for_cert_compression(server_accept.clone(), client_send.clone());
            drive_cert_compression_loopback(&mut client, &mut server);
            assert_eq!(
                client.cr_cert_compression_algorithms(),
                server_accept.as_slice()
            );
            assert_eq!(server.peer_certificates().len(), 1);
            assert_eq!(
                client.own_cert_compression(),
                Some(expected),
                "client send list {client_send:?}"
            );
            assert_eq!(
                server.peer_cert_compression(),
                Some(expected),
                "client send list {client_send:?}"
            );
            // The server's own certificate was compressed independently,
            // with the first of its own list (the client accepts the
            // defaults, which list every algorithm).
            assert_eq!(server.own_cert_compression(), Some(server_accept[0]));
        }
    }

    /// RFC 8879: with no `compress_certificate` in the CertificateRequest
    /// (server accept list empty) or nothing in common, the client sends
    /// its plain `Certificate`; mTLS still completes.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn cert_compression_client_certificate_falls_back() {
        use crate::tls::cert_compression;
        for (server_accept, client_send) in [
            (Vec::new(), cert_compression::default_algorithms()),
            (cert_compression::default_algorithms(), Vec::new()),
            (
                alloc::vec![cert_compression::algorithm::ZLIB],
                alloc::vec![cert_compression::algorithm::ZSTD],
            ),
        ] {
            let (mut client, mut server) =
                mtls_pair_for_cert_compression(server_accept.clone(), client_send);
            drive_cert_compression_loopback(&mut client, &mut server);
            assert_eq!(
                client.cr_cert_compression_algorithms(),
                server_accept.as_slice()
            );
            assert_eq!(server.peer_certificates().len(), 1);
            assert_eq!(client.own_cert_compression(), None);
            assert_eq!(server.peer_cert_compression(), None);
        }
    }

    /// With `verify_certificates = false` the stapled CRL is ignored
    /// (no enforcement). Even when the staple would revoke the leaf, the
    /// handshake completes.
    #[test]
    fn stapled_crl_skipped_when_verification_disabled() {
        use crate::x509::{CrlBuilder, DistinguishedName};
        let (mut server_config, _root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
        let ca_name = DistinguishedName::common_name("Stapling Test CA");
        let signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let signer = CertSigner::Rsa(&signer_key);
        let mut b = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
        b.revoke(&[7], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&signer).unwrap();
        server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

        let mut config = client_config(RootCertStore::new());
        config.verify_certificates = false;
        let mut crng = HmacDrbg::<Sha256>::new(b"staple-noverify-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"staple-noverify-s", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }

    /// Server staples a `good` OCSP response for the leaf's serial → handshake
    /// completes and the client surfaces the response via
    /// [`ClientConnection::peer_ocsp_response`].
    #[test]
    fn stapled_ocsp_good() {
        use crate::x509::OcspResponseBuilder;
        let (mut server_config, root_der, leaf_der, _seed) = ca_signed_ed25519_leaf();
        let ca_signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let ca_signer = CertSigner::Rsa(&ca_signer_key);
        let leaf = Certificate::from_der(leaf_der).unwrap();
        let root = Certificate::from_der(root_der.clone()).unwrap();
        let resp = OcspResponseBuilder::good(
            &leaf,
            &root,
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2026, 6, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(&ca_signer)
        .unwrap();
        let der = resp.to_der().to_vec();
        server_config = server_config.with_stapled_ocsp_response(der.clone());

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut config = client_config(roots);
        config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"ocsp-good-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ocsp-good-s", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
        assert_eq!(client.peer_ocsp_response().map(|v| v.to_vec()), Some(der));
    }

    /// Server staples a `revoked` OCSP response → client rejects with
    /// `CertificateRevoked`.
    #[test]
    fn stapled_ocsp_revoked() {
        use crate::x509::OcspResponseBuilder;
        let (mut server_config, root_der, leaf_der, _seed) = ca_signed_ed25519_leaf();
        let ca_signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let ca_signer = CertSigner::Rsa(&ca_signer_key);
        let leaf = Certificate::from_der(leaf_der).unwrap();
        let root = Certificate::from_der(root_der.clone()).unwrap();
        let resp = OcspResponseBuilder::revoked(
            &leaf,
            &root,
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2026, 6, 1, 0, 0, 0)),
            Time::utc(2026, 3, 15, 0, 0, 0),
            None,
        )
        .unwrap()
        .sign(&ca_signer)
        .unwrap();
        server_config = server_config.with_stapled_ocsp_response(resp.to_der().to_vec());

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut config = client_config(roots);
        config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"ocsp-rev-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ocsp-rev-s", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        assert_eq!(
            drive_until_client_error(&mut client, &mut server),
            crate::tls::Error::CertificateRevoked
        );
    }

    /// Server staples an OCSP response whose `nextUpdate` is in the past →
    /// client rejects with `OcspResponseInvalid`.
    #[test]
    fn stapled_ocsp_expired_rejected() {
        use crate::x509::OcspResponseBuilder;
        let (mut server_config, root_der, leaf_der, _seed) = ca_signed_ed25519_leaf();
        let ca_signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let ca_signer = CertSigner::Rsa(&ca_signer_key);
        let leaf = Certificate::from_der(leaf_der).unwrap();
        let root = Certificate::from_der(root_der.clone()).unwrap();
        // thisUpdate / nextUpdate well in the past relative to the client's
        // verification clock at 2026-05-01.
        let resp = OcspResponseBuilder::good(
            &leaf,
            &root,
            Time::utc(2025, 1, 1, 0, 0, 0),
            Some(Time::utc(2025, 2, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(&ca_signer)
        .unwrap();
        server_config = server_config.with_stapled_ocsp_response(resp.to_der().to_vec());

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut config = client_config(roots);
        config.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"ocsp-exp-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ocsp-exp-s", b"nonce", &[]);
        let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        assert_eq!(
            drive_until_client_error(&mut client, &mut server),
            crate::tls::Error::OcspResponseInvalid
        );
    }

    /// Wave 3b.3 end-to-end: a client with a real
    /// [`EchClient::from_config_list`] and a server with a matching
    /// [`EchServer`] complete a full handshake. After the SH lands,
    /// [`ClientConnection::ech_outcome`] must report
    /// [`EchOutcome::Accepted`] — proving the SH accept-confirmation
    /// signal verified and the client swapped its transcript from the
    /// outer CH to the inner CH. Application data also round-trips
    /// (the swap didn't destabilise the rest of the schedule).
    #[cfg(feature = "ech")]
    #[test]
    fn ech_real_loopback_accepts_and_round_trips() {
        use super::client::EchOutcome;
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};

        // Server identity. The cert covers the *inner* SNI the client
        // really targets — that's the name the client verifies against
        // after ECH is accepted. (The outer `public_name` is on the
        // wire but never drives client-side cert selection here.)
        let mut srvkey_rng = HmacDrbg::<Sha256>::new(b"ech-3b3-srvkey", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut srvkey_rng);
        let name = DistinguishedName::common_name("secret.example");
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
            &["secret.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        // Fresh ECH key. `public_name = "public.example"` is the SNI
        // the *outer* CH carries on the wire; the server's `ech_server`
        // ring will HPKE-decap the inner CH using this key.
        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-3b3-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x33,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = EchConfigList::new(alloc::vec![pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        // Server config: Ed25519 cert + ECH server keyring.
        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key)
            .with_ech_server(EchServer::new(ring, list.clone()));

        // Client config: trusts the server cert, opts into real ECH
        // against the same `ECHConfigList`.
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_cfg = client_config(roots);
        client_cfg.ech = Some(EchClient::from_config_list(list));

        let mut crng = HmacDrbg::<Sha256>::new(b"ech-3b3-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ech-3b3-server", b"nonce", &[]);

        let mut client = ClientConnection::new(client_cfg, "secret.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
        assert_eq!(client.ech_outcome(), Some(EchOutcome::Accepted));

        // Both directions of app data flow under the inner-transcript
        // session keys.
        client.send_application_data(b"ping ech").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping ech");

        server.send_application_data(b"pong ech").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong ech");
    }

    /// Wave 3b.4 + draft §6.1.6: when the server cannot decap the inner
    /// CH (here: the client sealed against `config_id = 0x33` but the
    /// server's keyring only holds `config_id = 0x44`), the server
    /// completes the outer handshake under the `public_name` certificate
    /// and EE carries `encrypted_client_hello` with the server's fresh
    /// `retry_configs`. The client must NOT surface those bytes at EE
    /// time (EE is not certificate-bound): it continues the handshake,
    /// authenticates the certificate against `ECHConfig.public_name`
    /// (the cert below covers ONLY `public.example` — not the inner SNI
    /// `secret.example` — proving the public-name verification path is
    /// used), and surfaces `Error::EchRejected` with the wire-form
    /// `ECHConfigList` only after the server's Finished verifies.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_real_loopback_rejects_with_retry_configs() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};

        // Self-signed Ed25519 server cert covering ONLY the public_name:
        // on rejection the outer handshake authenticates against
        // `public.example`, never against the inner SNI.
        let mut srvkey_rng = HmacDrbg::<Sha256>::new(b"ech-3b4-srvkey", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut srvkey_rng);
        let name = DistinguishedName::common_name("public.example");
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
            &["public.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];

        // Client-side ECH key (the one the client seals against).
        let mut client_keygen_rng = HmacDrbg::<Sha256>::new(b"ech-3b4-client-key", b"nonce", &[]);
        let client_side_pair = EchKeyPair::generate(
            &mut client_keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x33,
            b"public.example",
            64,
            suites.clone(),
        )
        .expect("client-side ech keygen");
        let client_list = EchConfigList::new(alloc::vec![client_side_pair.config().clone()]);

        // Server-side ECH key with a DIFFERENT `config_id` so the
        // server's keyring lookup misses on the seal's identifier.
        let mut server_keygen_rng = HmacDrbg::<Sha256>::new(b"ech-3b4-server-key", b"nonce", &[]);
        let server_side_pair = EchKeyPair::generate(
            &mut server_keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x44,
            b"public.example",
            64,
            suites,
        )
        .expect("server-side ech keygen");
        let server_list = EchConfigList::new(alloc::vec![server_side_pair.config().clone()]);
        let server_ring = EchKeyRing::from_pairs(alloc::vec![server_side_pair]);

        // Server config: real Ed25519 cert + ECH server with the
        // FRESH server-side `ECHConfigList` to publish on rejection.
        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key)
            .with_ech_server(EchServer::new(server_ring, server_list.clone()));

        // Client config: trust the server cert; seal against the
        // STALE client-side `ECHConfigList` (config_id 0x33).
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_cfg = client_config(roots);
        client_cfg.ech = Some(EchClient::from_config_list(client_list));

        let mut crng = HmacDrbg::<Sha256>::new(b"ech-3b4-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ech-3b4-server", b"nonce", &[]);

        // The client targets the REAL (inner) name; the cert does not
        // cover it. On rejection the outer handshake authenticates
        // against the ECHConfig's `public.example` instead.
        let mut client = ClientConnection::new(client_cfg, "secret.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        // Drive: the client must process the server's FULL flight
        // (EE..Finished) and only then surface `EchRejected` — the
        // retry_configs are not trusted before CertificateVerify +
        // Finished authenticate the public_name identity.
        let mut surfaced: Option<crate::tls::Error> = None;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                if let Err(e) = client.process_new_packets() {
                    surfaced = Some(e);
                    break;
                }
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let err = surfaced.expect("client must surface EchRejected");
        let bytes = match err {
            crate::tls::Error::EchRejected(b) => b,
            other => panic!("unexpected error: {other:?}"),
        };
        // The rejected connection must never become usable for app data.
        assert!(client.is_handshaking() || client.send_application_data(b"x").is_err());
        // The teardown alert on the wire is `ech_required` (121,
        // draft §11.2) — observe it from the server's side.
        let alert = client.write_tls();
        assert!(!alert.is_empty(), "client must emit a fatal alert");
        server.read_tls(&alert);
        match server.process_new_packets() {
            Err(crate::tls::Error::AlertReceived(d)) => assert_eq!(d.as_u8(), 121),
            other => panic!("server should see the ech_required alert, got {other:?}"),
        }

        // The surfaced bytes must round-trip back through
        // `EchConfigList::decode` and yield the SAME list the server
        // installed as `retry_configs` — i.e. config_id 0x44.
        let parsed = crate::tls::ech::EchConfigList::decode(&bytes).expect("decode retry_configs");
        let first = parsed
            .first_supported()
            .expect("retry_configs has a supported entry");
        let contents = first
            .contents
            .as_ref()
            .expect("retry_configs entry has contents");
        assert_eq!(contents.key_config.config_id, 0x44);
        assert_eq!(contents.public_name, b"public.example");
    }

    /// draft-ietf-tls-esni-22 §6.1.6 negative control: on ECH rejection
    /// the `retry_configs` are only trustworthy once the server has
    /// authenticated as the `public_name`. Here the server triggers a
    /// rejection (keyring `config_id` mismatch) and ships retry_configs
    /// in EE, but its certificate does NOT cover `public.example` — an
    /// unauthenticated (MITM-shaped) server. The client must fail
    /// certificate verification and surface that failure WITHOUT the
    /// attacker-observable `EchRejected(retry_configs)` carrier.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_rejection_retry_configs_suppressed_when_server_auth_fails() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};

        // Server cert for an unrelated name: chain-trusts fine (the
        // client is given it as a root) but hostname verification
        // against the ECHConfig's `public.example` must fail.
        let mut srvkey_rng = HmacDrbg::<Sha256>::new(b"ech-noauth-srvkey", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut srvkey_rng);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &DistinguishedName::common_name("mitm.example"),
            &validity,
            1,
            false,
            &["mitm.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];

        // Client seals against config_id 0x33; the server only holds
        // 0x44, so ECH is rejected and retry_configs ride in EE.
        let mut client_keygen_rng = HmacDrbg::<Sha256>::new(b"ech-noauth-ckey", b"nonce", &[]);
        let client_side_pair = EchKeyPair::generate(
            &mut client_keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x33,
            b"public.example",
            64,
            suites.clone(),
        )
        .expect("client-side ech keygen");
        let client_list = EchConfigList::new(alloc::vec![client_side_pair.config().clone()]);

        let mut server_keygen_rng = HmacDrbg::<Sha256>::new(b"ech-noauth-skey", b"nonce", &[]);
        let server_side_pair = EchKeyPair::generate(
            &mut server_keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x44,
            b"public.example",
            64,
            suites,
        )
        .expect("server-side ech keygen");
        let server_list = EchConfigList::new(alloc::vec![server_side_pair.config().clone()]);
        let server_ring = EchKeyRing::from_pairs(alloc::vec![server_side_pair]);

        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key)
            .with_ech_server(EchServer::new(server_ring, server_list));

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_cfg = client_config(roots);
        client_cfg.ech = Some(EchClient::from_config_list(client_list));

        let mut crng = HmacDrbg::<Sha256>::new(b"ech-noauth-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ech-noauth-server", b"nonce", &[]);
        let mut client = ClientConnection::new(client_cfg, "secret.example", &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);

        let mut surfaced: Option<crate::tls::Error> = None;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                let _ = server.process_new_packets();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                if let Err(e) = client.process_new_packets() {
                    surfaced = Some(e);
                    break;
                }
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let err = surfaced.expect("client must abort on failed server auth");
        assert!(
            !matches!(err, crate::tls::Error::EchRejected(_)),
            "retry_configs must NOT be surfaced when server auth fails, got {err:?}"
        );
        assert!(
            matches!(err, crate::tls::Error::BadCertificate),
            "expected BadCertificate from public_name hostname mismatch, got {err:?}"
        );
    }

    /// End-to-end HelloRetryRequest combined with real ECH
    /// (draft-ietf-tls-esni-22 §7.2.1): server has both
    /// `preferred_key_exchange_group = SECP384R1` and an ECH key, the
    /// client both ships only an X25519 share AND configures real ECH.
    /// The server emits an HRR carrying the `hrr_accept_confirmation`
    /// signal in the trailing `encrypted_client_hello` extension; the
    /// client verifies it, re-seals CH2-inner under the retained
    /// `SenderContext` (HPKE `seq` advances to 1), and the inner-SNI
    /// handshake completes. `ech_outcome()` reports
    /// [`EchOutcome::Accepted`] across the round-trip and application
    /// data flows in both directions.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_real_hrr_loopback_accepts_and_round_trips() {
        use super::client::EchOutcome;
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};

        // Self-signed Ed25519 cert covering the inner SNI the client
        // really targets ("secret.example") — that's the name the
        // client verifies against after the ECH accept swap. We do not
        // cover the outer `public_name` here: on accept, the outer
        // certificate is never validated against, only the inner.
        let mut srvkey_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-srvkey", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut srvkey_rng);
        let name = DistinguishedName::common_name("secret.example");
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
            &["secret.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        // One ECH key shared by both sides (the "happy" path: client's
        // configured list matches the server's published one).
        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x55,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = EchConfigList::new(alloc::vec![pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        // Server: Ed25519 cert + ECH server + a preferred group that
        // forces HRR (client below ships only X25519 share).
        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key)
            .with_ech_server(EchServer::new(ring, list.clone()))
            .with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp384r1);

        // Client: trusts the server cert; configures real ECH against
        // the matching list; advertises both X25519 and SECP384R1 but
        // ships a key_share only for X25519 — exactly the deployment
        // shape the preferred-group HRR pre-check exists for.
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_cfg = client_config(roots);
        client_cfg.ech = Some(EchClient::from_config_list(list));

        let mut crng = HmacDrbg::<Sha256>::new(b"ech-hrr-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ech-hrr-server", b"nonce", &[]);

        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_cfg,
            "secret.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP384R1],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        // HRR adds one extra CH/SH round-trip; cap at 24.
        for _ in 0..24 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            !client.is_handshaking(),
            "client did not finish after HRR+ECH"
        );
        assert!(
            !server.is_handshaking(),
            "server did not finish after HRR+ECH"
        );
        assert_eq!(
            client.ech_outcome(),
            Some(EchOutcome::Accepted),
            "ECH must remain accepted across HRR",
        );

        // Inner-transcript app data round-trips after the HRR retry.
        client.send_application_data(b"hrr+ech ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"hrr+ech ping");

        server.send_application_data(b"hrr+ech pong").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"hrr+ech pong");
    }

    /// RFC 9849 §6.1.5: once a HelloRetryRequest has confirmed ECH
    /// acceptance, a ServerHello whose confirmation does not match is an
    /// `illegal_parameter` abort — the client must not quietly downgrade to
    /// "rejected" and carry on with the outer handshake.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_hrr_accepted_then_sh_unconfirmed_is_illegal_parameter() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};

        let mut srvkey_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-sh-srvkey", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut srvkey_rng);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &DistinguishedName::common_name("secret.example"),
            &validity,
            1,
            false,
            &["secret.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();
        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-sh-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x77,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = EchConfigList::new(alloc::vec![pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);
        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key)
            .with_ech_server(EchServer::new(ring, list.clone()))
            .with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp384r1);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_cfg = client_config(roots);
        client_cfg.ech = Some(EchClient::from_config_list(list));
        let mut crng = HmacDrbg::<Sha256>::new(b"ech-hrr-sh-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ech-hrr-sh-s", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_cfg,
            "secret.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP384R1],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        // CH1 -> HRR (accepting) -> CH2.
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let mut flight = server.write_tls();

        // Flip a bit of the ServerHello's random[24..32] (the ECH
        // confirmation): handshake bytes 30..38 of the SH record.
        let mut p = 0;
        let mut patched = false;
        while p + 5 <= flight.len() {
            let frag_len = ((flight[p + 3] as usize) << 8) | (flight[p + 4] as usize);
            if flight[p] == 0x16 && flight[p + 5] == 0x02 {
                flight[p + 5 + 30] ^= 0x01;
                patched = true;
                break;
            }
            p += 5 + frag_len;
        }
        assert!(patched, "no ServerHello record found");
        client.read_tls(&flight);
        assert_eq!(
            client.process_new_packets(),
            Err(crate::tls::Error::IllegalParameter)
        );
    }

    /// Negative ECH HRR signal: a man-in-the-middle (modeled here by
    /// flipping a byte of the HRR's `encrypted_client_hello` payload
    /// on the wire between server and client) breaks the
    /// `hrr_accept_confirmation` HKDF chain. Per RFC 9849 §6.1.4 that is
    /// an ECH *rejection*: the client continues the outer handshake
    /// (CH2 for `public_name`) and must NOT report
    /// [`Error::EchRejected`] — that error promises a server
    /// authenticated for the public name, and nothing has authenticated
    /// the sender of a plaintext HelloRetryRequest.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_real_hrr_signal_corruption_continues_outer_handshake() {
        use super::client::EchOutcome;
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};

        let mut srvkey_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-tamper-srvkey", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut srvkey_rng);
        let name = DistinguishedName::common_name("secret.example");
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
            &["secret.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-tamper-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x66,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = EchConfigList::new(alloc::vec![pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key)
            .with_ech_server(EchServer::new(ring, list.clone()))
            .with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp384r1);

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_cfg = client_config(roots);
        client_cfg.ech = Some(EchClient::from_config_list(list));

        let mut crng = HmacDrbg::<Sha256>::new(b"ech-hrr-tamper-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ech-hrr-tamper-s", b"nonce", &[]);

        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_cfg,
            "secret.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP384R1],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        // Drive CH1 → HRR.
        let ch1 = client.write_tls();
        server.read_tls(&ch1);
        server.process_new_packets().unwrap();
        let mut hrr_record = server.write_tls();
        assert!(!hrr_record.is_empty(), "server must emit HRR");

        // The server typically emits the HRR record together with a
        // CCS record (TLS 1.3 middlebox compat); pick out the
        // handshake-content-type record that carries the HRR.
        // TLS record header: ContentType(1) ‖ ProtocolVersion(2) ‖ Length(2).
        let (hrr_rec_start, hrr_rec_end) = {
            let mut p = 0;
            let mut found = None;
            while p + 5 <= hrr_record.len() {
                let ct = hrr_record[p];
                let frag_len = ((hrr_record[p + 3] as usize) << 8) | (hrr_record[p + 4] as usize);
                let end = p + 5 + frag_len;
                assert!(end <= hrr_record.len(), "truncated record");
                if ct == 0x16 /* Handshake */ && frag_len > 4 && hrr_record[p + 5] == 0x02 {
                    found = Some((p, end));
                    break;
                }
                p = end;
            }
            found.expect("no HRR handshake record found")
        };
        let off_in_hs = crate::tls::ech::accept_signal::locate_hrr_ech_signal_payload(
            &hrr_record[hrr_rec_start + 5..hrr_rec_end],
        )
        .expect("HRR carries the HRR signal extension");
        // Flip a bit inside the wire HRR record, in place.
        hrr_record[hrr_rec_start + 5 + off_in_hs] ^= 0x01;

        // Hand the tampered HRR to the client: ECH is rejected, which is
        // not an error at this point — the retry ClientHello goes out
        // under the outer identity, without the real name in cleartext.
        client.read_tls(&hrr_record);
        client
            .process_new_packets()
            .expect("a mismatching HRR confirmation must not abort the handshake");
        assert_eq!(client.ech_outcome(), Some(EchOutcome::Rejected));
        let ch2 = client.write_tls();
        assert!(!ch2.is_empty(), "client must send the retry ClientHello");
        assert!(
            !ch2.windows(b"secret.example".len())
                .any(|w| w == b"secret.example"),
            "CH2 leaks the real (inner) server_name in cleartext"
        );

        // The server (which did accept ECH) is on the inner transcript,
        // the client on the outer one, so this handshake cannot complete.
        // However it fails, it is never with the "authenticated rejection"
        // error: no server Finished has verified.
        server.read_tls(&ch2);
        let _ = server.process_new_packets();
        let flight = server.write_tls();
        assert!(!flight.is_empty(), "server must answer CH2");
        client.read_tls(&flight);
        let err = client
            .process_new_packets()
            .expect_err("the two transcripts have diverged");
        assert!(
            !matches!(err, crate::tls::Error::EchRejected(_)),
            "EchRejected surfaced before the server authenticated: {err:?}",
        );
        assert!(!client.is_handshake_complete());
    }

    /// draft-ietf-tls-esni-22 §6.1.4: the `encrypted_client_hello`
    /// extension in a HelloRetryRequest carries exactly
    /// `opaque confirmation[8]`. Any other length is a malformed message
    /// that "MUST abort the handshake with a `decode_error` alert" — not
    /// `illegal_parameter`, and not an ECH rejection.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_hrr_extension_with_wrong_length_is_decode_error() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};

        let mut srvkey_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-len-srvkey", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut srvkey_rng);
        let name = DistinguishedName::common_name("secret.example");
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
            &["secret.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-len-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x66,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = EchConfigList::new(alloc::vec![pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key)
            .with_ech_server(EchServer::new(ring, list.clone()))
            .with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp384r1);

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut client_cfg = client_config(roots);
        client_cfg.ech = Some(EchClient::from_config_list(list));

        let mut crng = HmacDrbg::<Sha256>::new(b"ech-hrr-len-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ech-hrr-len-s", b"nonce", &[]);

        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_cfg,
            "secret.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP384R1],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        // Drive CH1 → HRR.
        let ch1 = client.write_tls();
        server.read_tls(&ch1);
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        assert!(!flight.is_empty(), "server must emit HRR");

        // Pick out the handshake record carrying the HRR (the flight may
        // also hold a middlebox-compat CCS record).
        let (rec_start, rec_end) = {
            let mut p = 0;
            let mut found = None;
            while p + 5 <= flight.len() {
                let ct = flight[p];
                let frag_len = ((flight[p + 3] as usize) << 8) | (flight[p + 4] as usize);
                let end = p + 5 + frag_len;
                assert!(end <= flight.len(), "truncated record");
                if ct == 0x16 /* Handshake */ && frag_len > 4 && flight[p + 5] == 0x02 {
                    found = Some((p, end));
                    break;
                }
                p = end;
            }
            found.expect("no HRR handshake record found")
        };
        let mut hs = flight[rec_start + 5..rec_end].to_vec();
        let payload_off = crate::tls::ech::accept_signal::locate_hrr_ech_signal_payload(&hs)
            .expect("HRR carries the HRR signal extension");
        // Extension layout: type(2) ‖ len(2) ‖ payload(8). Drop the last
        // payload byte and shrink every enclosing length: the extension's
        // own, the ServerHello extensions block, the handshake body and
        // (below) the record.
        assert_eq!(&hs[payload_off - 2..payload_off], &[0, 8]);
        hs.remove(payload_off + 7);
        hs[payload_off - 1] = 7;
        // ServerHello: version(2) ‖ random(32) ‖ session_id<u8> ‖
        // cipher_suite(2) ‖ compression(1) ‖ extensions<u16>, after the
        // 4-byte handshake header.
        let sid_len = hs[4 + 2 + 32] as usize;
        let ext_len_off = 4 + 2 + 32 + 1 + sid_len + 2 + 1;
        let ext_len = u16::from_be_bytes([hs[ext_len_off], hs[ext_len_off + 1]]) - 1;
        hs[ext_len_off..ext_len_off + 2].copy_from_slice(&ext_len.to_be_bytes());
        let body_len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&body_len.to_be_bytes()[1..]);

        let mut tampered = flight[..rec_start].to_vec();
        tampered.push(0x16);
        tampered.extend_from_slice(&flight[rec_start + 1..rec_start + 3]);
        tampered.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tampered.extend_from_slice(&hs);
        tampered.extend_from_slice(&flight[rec_end..]);

        client.read_tls(&tampered);
        let err = client.process_new_packets().unwrap_err();
        assert!(
            matches!(err, crate::tls::Error::Decode),
            "a 7-byte HRR ECH extension must be a decode_error, got {err:?}",
        );
        // And the alert on the wire is `decode_error` (50), fatal.
        let out = client.write_tls();
        assert_eq!(
            &out[out.len() - 2..],
            &[2, crate::tls::AlertDescription::DecodeError.as_u8()],
            "fatal decode_error alert"
        );
    }

    /// End-to-end HelloRetryRequest: server with
    /// `preferred_key_exchange_group = SECP384R1` and client advertising
    /// `[X25519, SECP384R1]` but only shipping a share for X25519. The
    /// server should send HRR, the client should retry with a SECP384R1
    /// share, and the handshake should complete with bidirectional app
    /// data flowing.
    #[test]
    fn hello_retry_request_preferred_group_loopback() {
        let (mut server_config, cert_der) = rsa_server();
        server_config =
            server_config.with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp384r1);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"hrr-loop-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"hrr-loop-server", b"nonce", &[]);

        // Advertise X25519 and SECP384R1, ship a key_share only for X25519.
        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP384R1],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        // Drive the I/O loop. A successful HRR exchange adds an extra
        // CH/SH round-trip, so 24 iterations is the practical ceiling.
        for _ in 0..24 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }

        assert!(!client.is_handshaking(), "client did not finish after HRR");
        assert!(!server.is_handshaking(), "server did not finish after HRR");

        client.send_application_data(b"hrr ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"hrr ping");

        server.send_application_data(b"hrr pong").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"hrr pong");
    }

    /// Negative: a CH2 that flips its `signature_algorithms` is rejected
    /// with `illegal_parameter` (RFC 8446 §4.1.4 immutability).
    #[test]
    fn hello_retry_request_immutability_violation() {
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType, ReadCursor, read_handshake};

        let (mut server_config, _cert_der) = rsa_server();
        server_config =
            server_config.with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp384r1);
        let srng = HmacDrbg::<Sha256>::new(b"hrr-imm-server", b"nonce", &[]);
        let mut server = ServerConnection::new(server_config, srng);

        // Build an honest client just to harvest a valid CH1.
        let mut crng = HmacDrbg::<Sha256>::new(b"hrr-imm-client", b"nonce", &[]);
        let mut roots = RootCertStore::new();
        roots.add_der(_cert_der).unwrap();
        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP384R1],
            &[NamedGroup::X25519],
        );

        // Hand CH1 to the server; pull HRR back.
        let ch1 = client.write_tls();
        server.read_tls(&ch1);
        server.process_new_packets().unwrap();
        let hrr = server.write_tls();
        assert!(!hrr.is_empty(), "server must emit HRR");

        // Deliver HRR to the client so it builds CH2 honestly.
        client.read_tls(&hrr);
        client.process_new_packets().unwrap();
        let ch2_record = client.write_tls();
        assert!(!ch2_record.is_empty(), "client must emit CH2");

        // Surgery on CH2: rewrite the `signature_algorithms` body to a
        // single ED25519 entry so it differs from CH1 (which advertises
        // the default broader set). u16 list_len(2) ‖ u16 ED25519(0x0807).
        let body = &ch2_record[5..];
        let mut c = ReadCursor::new(body);
        let (_ty, hsbody) = read_handshake(&mut c).unwrap();
        let mut ch2 = ClientHello::decode(hsbody).unwrap();
        let _ = ext::find; // keep import live across cfg combos
        for (t, b) in ch2.extensions.iter_mut() {
            if *t == ExtensionType::SIGNATURE_ALGORITHMS {
                *b = alloc::vec![0x00, 0x02, 0x08, 0x07];
            }
        }
        let new_body = ch2.encode();
        let mut new_record = Vec::new();
        crate::tls::codec::write_record(
            &mut new_record,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &new_body,
        )
        .unwrap();

        server.read_tls(&new_record);
        let err = server.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::IllegalParameter));
    }
}

#[cfg(test)]
mod tests_reneg;

#[cfg(test)]
mod tls12_loopback_tests {
    //! End-to-end loopback for the TLS 1.2 client + server: drive a full
    //! handshake in-process across every AEAD-ECDHE suite × cert combination
    //! and confirm application data flows in both directions.

    use super::test_fixtures::{client_config12, fixture_time};
    use super::{ClientConnection12, ServerConfig12, ServerConnection12};
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::test_util::rsa_test_key_a;
    use crate::tls::RootCertStore;
    use crate::tls::codec::{CipherSuite, NamedGroup};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::vec::Vec;

    /// An RSA self-signed server config plus its certificate DER (for the
    /// client's trust store).
    fn rsa_server12() -> (ServerConfig12, Vec<u8>) {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        // `self_signed` uses the raw RsaPrivateKey path, which auto-includes a
        // dNSName matching the CN — exactly what the TLS-1.2 client expects
        // when verifying "loopback.example".
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        (
            ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
            der,
        )
    }

    /// An RSA self-signed server config whose certificate is padded past
    /// 2^14 bytes with a large non-critical private extension (RFC 5280
    /// §4.2: unrecognised non-critical extensions are ignored), so the
    /// server's `Certificate` cannot fit one record. Plus the DER.
    fn oversized_rsa_server12() -> (ServerConfig12, Vec<u8>) {
        use crate::x509::{Extension, GeneralName, extension};
        let key = rsa_test_key_a();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        // 20 000 bytes of padding as a DER OCTET STRING under a private
        // enterprise arc.
        let padding = alloc::vec![0x5au8; 20_000];
        let mut value = alloc::vec![0x04, 0x82];
        value.extend_from_slice(&(padding.len() as u16).to_be_bytes());
        value.extend_from_slice(&padding);
        let exts = [
            extension::basic_constraints(false, None),
            extension::subject_alt_name(&[GeneralName::Dns("loopback.example".into())]),
            Extension {
                oid: alloc::vec![1, 3, 6, 1, 4, 1, 99999, 1],
                critical: false,
                value,
            },
        ];
        let cert = Certificate::self_signed_with_extensions(
            &CertSigner::Rsa(&boxed),
            &name,
            &validity,
            1,
            &exts,
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        assert!(
            der.len() > (1 << 14),
            "the certificate must exceed one record"
        );
        (
            ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
            der,
        )
    }

    /// Finding: the TLS 1.2 server framed each handshake message as one
    /// plaintext record with the length cast to `u16`, so a `Certificate`
    /// past 2^14 bytes was either refused by the peer as `record_overflow`
    /// or, past 65535 bytes, framed with a truncated length. RFC 5246
    /// §6.2.1 requires the sender to fragment; the client reassembles.
    #[test]
    fn certificate_past_one_record_spans_records_12() {
        run_with(
            oversized_rsa_server12(),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    /// A P-256 ECDSA self-signed server config plus its certificate DER.
    fn ecdsa_server12() -> (ServerConfig12, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-ec12-key", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("loopback.example");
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
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        (
            ServerConfig12::with_ecdsa(alloc::vec![der.clone()], key),
            der,
        )
    }

    /// RFC 8734 §2: the Brainpool signature schemes are TLS 1.3 only, and
    /// secp256k1 / SM2 have no scheme at all, so a TLS 1.2 server configured
    /// with such a key refuses the ClientHello with a clear
    /// `UnsupportedKeyType` instead of signing `ServerKeyExchange` under a
    /// NIST code point the client would reject. The 1.2 client also never
    /// offers the Brainpool code points.
    #[test]
    fn server12_refuses_keys_without_a_tls12_signature_scheme() {
        use crate::tls::Error;
        use crate::tls::codec::SignatureScheme;
        use crate::tls::codec::extension as ext;
        let tls12 = ext::parse_signature_algorithms(&ext::signature_algorithms_tls12().1).unwrap();
        let tls13 = ext::parse_signature_algorithms(&ext::signature_algorithms().1).unwrap();
        assert!(!tls12.iter().any(|s| s.is_brainpool_tls13()));
        assert!(tls13.iter().any(|s| s.is_brainpool_tls13()));
        // The 1.2 list is the 1.3 one's 1.2-defined subset, plus the RFC
        // 5246 PKCS#1 v1.5 pairs a 1.2 server may sign with (and which the
        // 1.3 list must not carry: RFC 8446 §4.4.3).
        assert!(tls12.iter().all(|s| tls13.contains(s) != s.is_rsa_pkcs1()));
        assert!(tls12.contains(&SignatureScheme::RSA_PKCS1_SHA256));
        assert!(!tls13.iter().any(|s| s.is_rsa_pkcs1()));
        // Both RSA-PSS families are offered with all three digests, on both
        // versions (RFC 8446 §4.2.3 defines them for TLS 1.2 as well), and
        // every offered scheme is one the registry can verify under the
        // default policy — an offer the receiver would then refuse is
        // pointless, and a permitted scheme left out of the offer turns a
        // peer away for no reason.
        for scheme in [
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            SignatureScheme::RSA_PSS_RSAE_SHA384,
            SignatureScheme::RSA_PSS_RSAE_SHA512,
            SignatureScheme::RSA_PSS_PSS_SHA256,
            SignatureScheme::RSA_PSS_PSS_SHA384,
            SignatureScheme::RSA_PSS_PSS_SHA512,
        ] {
            assert!(
                tls12.contains(&scheme),
                "{scheme:?} missing from the 1.2 offer"
            );
            assert!(
                tls13.contains(&scheme),
                "{scheme:?} missing from the 1.3 offer"
            );
        }
        let policy = crate::signature_registry::SignaturePolicy::modern();
        for scheme in &tls13 {
            let algo = crate::signature_registry::find_by_tls_scheme(scheme.0)
                .unwrap_or_else(|| panic!("{scheme:?} offered but unknown to the registry"));
            assert!(
                policy.permits(algo, &[]),
                "{scheme:?} offered but not permitted by SignaturePolicy::modern()"
            );
        }
        for curve in [
            CurveId::BrainpoolP256r1,
            CurveId::BrainpoolP384r1,
            CurveId::BrainpoolP512r1,
            CurveId::Secp256k1,
        ] {
            let mut rng = HmacDrbg::<Sha256>::new(b"loopback-ec12-nokey", b"nonce", &[]);
            let key = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
            let name = DistinguishedName::common_name("loopback.example");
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
                &["loopback.example"],
            )
            .unwrap();
            let der = cert.to_der().to_vec();
            let server_config = ServerConfig12::with_ecdsa(alloc::vec![der.clone()], key);
            let mut roots = RootCertStore::new();
            roots.add_der(der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-client", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"loopback12-server", b"nonce", &[]);
            let mut client = ClientConnection12::new_with_offer(
                client_config12(roots),
                "loopback.example",
                &mut crng,
                &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection12::new(server_config, srng);
            let ch = client.write_tls();
            server.read_tls(&ch);
            assert!(
                matches!(server.process_new_packets(), Err(Error::UnsupportedKeyType)),
                "{curve:?}"
            );
        }
    }

    /// RFC 8446 §4.2.3 defines the `rsa_pss_pss_*` code points for TLS 1.2
    /// as well: a TLS 1.2 server whose leaf carries an `id-RSASSA-PSS` SPKI
    /// (pinned to SHA-384 here) signs its `ServerKeyExchange` under
    /// `rsa_pss_pss_sha384`, which the client offers and verifies under the
    /// PSS-form key — an `rsa_pss_rsae_*` signature would be refused there.
    #[test]
    fn rsa_pss_spki_server12_signs_rsa_pss_pss() {
        use crate::x509::PssHash;
        let key = rsa_test_key_a();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::RsaPss(&boxed, PssHash::Sha384),
            &name,
            &validity,
            1,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        run_with(
            (
                ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
                der,
            ),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    /// Runs a full in-process TLS 1.2 handshake against `(server_config, cert)`
    /// using the given offered suites/groups, then exchanges application data
    /// in both directions.
    fn run_with(server: (ServerConfig12, Vec<u8>), suites: &[CipherSuite], groups: &[NamedGroup]) {
        let (server_config, cert_der) = server;
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback12-server", b"nonce", &[]);

        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            suites,
            groups,
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }

        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");

        // Suite agreement.
        assert_eq!(
            client.negotiated_cipher_suite(),
            server.negotiated_cipher_suite(),
            "client and server disagree on cipher suite",
        );

        // Application data, client -> server.
        client.send_application_data(b"ping from client").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping from client");

        // Application data, server -> client.
        server.send_application_data(b"pong from server").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong from server");
    }

    /// Pumps a TLS 1.2 pair until both sides finish or one of them fails,
    /// surfacing the first error. The RFC 7250 raw-public-key tests below
    /// exercise refusals as well as completions.
    fn drive12(
        client: &mut ClientConnection12,
        server: &mut ServerConnection12<HmacDrbg<Sha256>>,
    ) -> Result<(), crate::tls::Error> {
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets()?;
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets()?;
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            !client.is_handshaking() && !server.is_handshaking(),
            "handshake stalled"
        );
        Ok(())
    }

    /// A P-256 server identity for the RFC 7250 tests, accepting `prefs` as
    /// its `server_certificate_type` set: the config (a self-signed leaf is
    /// attached so the X.509 path stays available) and the bare SPKI it
    /// presents as a raw public key.
    fn rpk_server12(prefs: Vec<u8>) -> (ServerConfig12, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-rpk12-key", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let spki = crate::x509::AnyPublicKey::Ecdsa(key.public_key()).to_spki_der();
        let name = DistinguishedName::common_name("loopback.example");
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
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        let config = ServerConfig12::with_ecdsa(alloc::vec![der], key)
            .with_raw_public_key_spki(spki.clone())
            .with_server_cert_type_preference(prefs);
        (config, spki)
    }

    /// RFC 7250 on TLS 1.2: the server's `Certificate` carries its bare SPKI
    /// (§3 — no chain at all), the client authenticates it against its
    /// allowlist with an empty trust store and verification on, the
    /// `ServerKeyExchange` verifies under that key, and application data
    /// round-trips both ways.
    #[test]
    fn tls12_server_raw_public_key_loopback() {
        use crate::tls::codec::cert_type;
        let (server_config, spki) =
            rpk_server12(alloc::vec![cert_type::RAW_PUBLIC_KEY, cert_type::X509]);
        let client_cfg = client_config12(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![
                cert_type::RAW_PUBLIC_KEY,
                cert_type::X509,
            ])
            .add_expected_raw_public_key(spki.clone());
        let mut crng = HmacDrbg::<Sha256>::new(b"rpk12-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk12-server", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        drive12(&mut client, &mut server).unwrap();
        assert_eq!(client.peer_certificates(), core::slice::from_ref(&spki));

        client.send_application_data(b"ping rpk12").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping rpk12");
        server.send_application_data(b"pong rpk12").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong rpk12");
    }

    /// A pinned key that does not match the server's SPKI is refused with
    /// `bad_certificate` — with verification on and, since a configured pin
    /// is the out-of-band authentication that mode defers to, with it off.
    /// Verification on with no pin at all is refused the same way: there is
    /// nothing to establish trust against.
    #[test]
    fn tls12_wrong_pinned_raw_public_key_is_refused() {
        use crate::tls::Error;
        use crate::tls::codec::cert_type;
        fn attempt(verify: bool, pin: Option<Vec<u8>>) -> Result<(), Error> {
            let (server_config, _spki) =
                rpk_server12(alloc::vec![cert_type::RAW_PUBLIC_KEY, cert_type::X509]);
            let mut client_cfg = client_config12(RootCertStore::new())
                .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY]);
            if let Some(pin) = pin {
                client_cfg = client_cfg.add_expected_raw_public_key(pin);
            }
            client_cfg.verify_certificates = verify;
            let mut crng = HmacDrbg::<Sha256>::new(b"rpk12-wrong-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"rpk12-wrong-s", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            drive12(&mut client, &mut server)
        }
        let (_, spki) = rpk_server12(alloc::vec![cert_type::RAW_PUBLIC_KEY]);
        let mut wrong = spki.clone();
        let last = wrong.len() - 1;
        wrong[last] ^= 0x01;
        assert!(matches!(
            attempt(true, Some(wrong.clone())),
            Err(Error::BadCertificate)
        ));
        assert!(matches!(
            attempt(false, Some(wrong)),
            Err(Error::BadCertificate)
        ));
        assert!(matches!(attempt(true, None), Err(Error::BadCertificate)));
        // The matching pin succeeds in either mode (control).
        attempt(true, Some(spki.clone())).unwrap();
        attempt(false, Some(spki)).unwrap();
    }

    /// RFC 7250 §4.4 on TLS 1.2 (mTLS): the server requires a client
    /// certificate and accepts `RawPublicKey`; the client presents its bare
    /// SPKI (no chain) and signs `CertificateVerify` with the matching key.
    /// The raw key is authenticated only against the server's allowlist: a
    /// key not on it is `bad_certificate`, and with no allowlist at all the
    /// server never selects `RawPublicKey` — X.509 is assumed, the client
    /// has no chain to send, and `required` makes that `certificate_required`.
    #[test]
    fn tls12_client_raw_public_key_mtls_loopback() {
        use crate::tls::Error;
        use crate::tls::codec::cert_type;
        use crate::tls::conn::ClientCertConfig;
        #[derive(Clone, Copy)]
        enum Allow {
            Client,
            Other,
            Nobody,
        }
        fn attempt(allow: Allow) -> Result<Vec<Vec<u8>>, Error> {
            let (server_config, server_der) = ecdsa_server12();
            let mut ckeygen = HmacDrbg::<Sha256>::new(b"crpk12-key", b"nonce", &[]);
            let client_key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut ckeygen);
            let client_spki =
                crate::x509::AnyPublicKey::Ecdsa(client_key.public_key()).to_spki_der();
            let mut server_config = server_config
                .with_client_auth(RootCertStore::new(), true)
                .with_client_cert_type_preference(alloc::vec![
                    cert_type::RAW_PUBLIC_KEY,
                    cert_type::X509,
                ]);
            match allow {
                Allow::Client => {
                    server_config =
                        server_config.add_expected_client_raw_public_key(client_spki.clone());
                }
                Allow::Other => {
                    let mut okeygen = HmacDrbg::<Sha256>::new(b"crpk12-other", b"nonce", &[]);
                    let other = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut okeygen);
                    server_config = server_config.add_expected_client_raw_public_key(
                        crate::x509::AnyPublicKey::Ecdsa(other.public_key()).to_spki_der(),
                    );
                }
                Allow::Nobody => {}
            }
            let mut roots = RootCertStore::new();
            roots.add_der(server_der).unwrap();
            let client_cfg = client_config12(roots)
                .with_client_cert(ClientCertConfig::with_ecdsa(Vec::new(), client_key))
                .with_client_cert_type_preference(alloc::vec![
                    cert_type::RAW_PUBLIC_KEY,
                    cert_type::X509,
                ])
                .with_client_raw_public_key_spki(client_spki);
            let mut crng = HmacDrbg::<Sha256>::new(b"crpk12-client", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"crpk12-server", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            drive12(&mut client, &mut server)?;
            client.send_application_data(b"crpk12").unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets()?;
            assert_eq!(server.take_received_plaintext(), b"crpk12");
            Ok(server.peer_certificates().to_vec())
        }
        let mut ckeygen = HmacDrbg::<Sha256>::new(b"crpk12-key", b"nonce", &[]);
        let client_key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut ckeygen);
        let client_spki = crate::x509::AnyPublicKey::Ecdsa(client_key.public_key()).to_spki_der();
        assert_eq!(attempt(Allow::Client).unwrap(), alloc::vec![client_spki]);
        assert!(matches!(attempt(Allow::Other), Err(Error::BadCertificate)));
        assert!(matches!(
            attempt(Allow::Nobody),
            Err(Error::CertificateRequired)
        ));
    }

    /// RFC 7250 §4.2 fail-closed on the server: a client that only accepts a
    /// raw public key gets `handshake_failure` from a server that has none
    /// to offer — whether X.509-only by configuration or willing but without
    /// an SPKI — instead of an X.509 chain it would not verify. The same
    /// willing-but-keyless server does complete with a client whose offer
    /// also lists X.509: it selects (and echoes) X.509 and the chain is
    /// verified as usual.
    #[test]
    fn tls12_server_without_a_raw_public_key_refuses_a_raw_key_only_client() {
        use crate::tls::Error;
        use crate::tls::codec::cert_type;
        fn attempt(server_prefs: Vec<u8>, client_prefs: Vec<u8>) -> Result<Vec<Vec<u8>>, Error> {
            let (server_config, der) = ecdsa_server12();
            let server_config = server_config.with_server_cert_type_preference(server_prefs);
            let mut roots = RootCertStore::new();
            roots.add_der(der.clone()).unwrap();
            let client_cfg = client_config12(roots)
                .with_server_cert_type_preference(client_prefs)
                .add_expected_raw_public_key(alloc::vec![0x30, 0x00]);
            let mut crng = HmacDrbg::<Sha256>::new(b"rpk12-x509-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"rpk12-x509-s", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            drive12(&mut client, &mut server)?;
            assert_eq!(client.peer_certificates(), &[der][..]);
            Ok(client.peer_certificates().to_vec())
        }
        let x509_only = alloc::vec![cert_type::X509];
        let rpk_first = alloc::vec![cert_type::RAW_PUBLIC_KEY, cert_type::X509];
        let rpk_only = alloc::vec![cert_type::RAW_PUBLIC_KEY];
        assert!(matches!(
            attempt(x509_only.clone(), rpk_only.clone()),
            Err(Error::HandshakeFailure)
        ));
        assert!(matches!(
            attempt(rpk_first.clone(), rpk_only),
            Err(Error::HandshakeFailure)
        ));
        assert_eq!(attempt(rpk_first, rpk_first_client()).unwrap().len(), 1);
        assert_eq!(attempt(x509_only, rpk_first_client()).unwrap().len(), 1);

        fn rpk_first_client() -> Vec<u8> {
            alloc::vec![cert_type::RAW_PUBLIC_KEY, cert_type::X509]
        }
    }

    /// Issue #30 — `received_close_notify()` on the TLS 1.2 engines:
    /// false until the peer's close_notify is processed (transport EOF
    /// there means truncation), true after.
    #[test]
    fn close_notify_sets_received_flag_12() {
        let (server_config, cert_der) = ecdsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-cn-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback12-cn-server", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        assert!(!client.received_close_notify());
        assert!(!server.received_close_notify());

        server.send_close_notify();
        let s = server.write_tls();
        assert!(!s.is_empty());
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert!(client.received_close_notify());
        assert!(!server.received_close_notify());

        client.send_close_notify();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert!(server.received_close_notify());
    }

    /// Drives a full TLS 1.0/1.1 legacy CBC handshake (client capped at
    /// `version`, server floor at TLS 1.0) and exchanges app data both ways.
    #[cfg(feature = "tls-legacy")]
    fn run_legacy(suite: CipherSuite, version: crate::tls::ProtocolVersion) {
        let (server_config, cert_der) = rsa_server12();
        // SSL 3.0 has no extended master secret, so the default `require_ems`
        // refuses it: SSL 3.0 runs opt out on both sides. TLS 1.0/1.1 run
        // with the default and must negotiate EMS.
        let ssl3 = version == crate::tls::ProtocolVersion::SSLv3;
        // Floor the server at SSL 3.0 so it accepts every legacy version under
        // test (SSLv3 .. TLS 1.1).
        let server_config = server_config
            .with_min_version(crate::tls::ProtocolVersion::SSLv3)
            .with_require_ems(!ssl3);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-legacy-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback12-legacy-s", b"nonce", &[]);

        let cfg = client_config12(roots)
            .with_min_version(version)
            .with_max_version(version)
            .with_require_ems(!ssl3);
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[suite],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }

        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
        assert_eq!(client.negotiated_cipher_suite(), Some(suite.0));
        assert_eq!(server.negotiated_cipher_suite(), Some(suite.0));
        assert_eq!(client.ems_negotiated(), !ssl3);
        assert_eq!(server.ems_negotiated(), !ssl3);

        client.send_application_data(b"ping from client").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping from client");

        server.send_application_data(b"pong from server").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong from server");
    }

    /// A connected TLS 1.1 CBC pair (`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`),
    /// handshake done, no application data exchanged yet.
    #[cfg(feature = "tls-legacy")]
    fn legacy_cbc_connected_pair(
        seed: &[u8],
    ) -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
        use crate::tls::ProtocolVersion;
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config.with_min_version(ProtocolVersion::TLSv1_1);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(seed, b"cbc-client", &[]);
        let srng = HmacDrbg::<Sha256>::new(seed, b"cbc-server", &[]);
        let cfg = client_config12(roots)
            .with_min_version(ProtocolVersion::TLSv1_1)
            .with_max_version(ProtocolVersion::TLSv1_1);
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    /// Drives a client offering TLS 1.0..=`client_max` (AEAD + CBC suites)
    /// against a server floored at TLS 1.0 and capped at `server_max`.
    /// Returns the pair after the handshake loop, or the first error.
    #[cfg(feature = "tls-legacy")]
    fn run_capped_server(
        client_max: crate::tls::ProtocolVersion,
        client_min: crate::tls::ProtocolVersion,
        server_max: crate::tls::ProtocolVersion,
        suites: &[CipherSuite],
        accept_sentinel: bool,
    ) -> Result<(ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>), crate::tls::Error> {
        use crate::tls::ProtocolVersion;
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config
            .with_min_version(ProtocolVersion::TLSv1_0)
            .with_max_version(server_max);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"capped-server-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"capped-server-s", b"nonce", &[]);
        let cfg = client_config12(roots)
            .with_min_version(client_min)
            .with_max_version(client_max)
            .with_accept_downgrade_sentinel(accept_sentinel);
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            suites,
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets()?;
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets()?;
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        Ok((client, server))
    }

    /// Issue #81: a server capped at TLS 1.1/1.0 answers a client that offers
    /// TLS 1.2 with its own maximum (picking a CBC suite) instead of TLS 1.2.
    /// It does not support 1.2, so it sets no `DOWNGRD` sentinel: a client
    /// that refuses sentinels still completes. Static RSA covers the
    /// premaster rollback check, which must compare against the version the
    /// client offered (1.2), not the one negotiated.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls12_server_honours_max_version_below_1_2() {
        use crate::tls::ProtocolVersion;
        for (server_max, name) in [
            (ProtocolVersion::TLSv1_1, "TLSv1.1"),
            (ProtocolVersion::TLSv1_0, "TLSv1.0"),
        ] {
            for suite in [
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            ] {
                let suites = [CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, suite];
                let (mut client, mut server) = run_capped_server(
                    ProtocolVersion::TLSv1_2,
                    ProtocolVersion::TLSv1_0,
                    server_max,
                    &suites,
                    false,
                )
                .unwrap();
                assert!(!client.is_handshaking() && !server.is_handshaking());
                assert_eq!(server.protocol_version(), Some(name));
                assert_eq!(client.protocol_version(), Some(name));
                assert_eq!(server.negotiated_cipher_suite(), Some(suite.0));

                client.send_application_data(b"ping").unwrap();
                let c = client.write_tls();
                server.read_tls(&c);
                server.process_new_packets().unwrap();
                assert_eq!(server.take_received_plaintext(), b"ping");
            }
        }
    }

    /// Issue #81: a client that only speaks TLS 1.2 is refused by a server
    /// capped at TLS 1.1 (the negotiated version would fall below the
    /// client's floor; the server answers TLS 1.1 and the client aborts).
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls12_only_client_is_refused_by_a_tls11_capped_server() {
        use crate::tls::ProtocolVersion;
        let r = run_capped_server(
            ProtocolVersion::TLSv1_2,
            ProtocolVersion::TLSv1_2,
            ProtocolVersion::TLSv1_1,
            &[
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            ],
            true,
        );
        assert!(matches!(r, Err(crate::tls::Error::UnsupportedVersion)));
    }

    /// The `DOWNGRD\x00` sentinel is still set when the server does support
    /// TLS 1.2 and negotiates lower because the client asked for it.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls12_capable_server_still_marks_a_legacy_downgrade() {
        use crate::tls::ProtocolVersion;
        let r = run_capped_server(
            ProtocolVersion::TLSv1_1,
            ProtocolVersion::TLSv1_0,
            ProtocolVersion::TLSv1_2,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA],
            false,
        );
        assert!(matches!(r, Err(crate::tls::Error::IllegalParameter)));
    }

    /// A record header claiming a `len`-byte fragment, with no body.
    fn bare_record_header(len: usize) -> Vec<u8> {
        let mut h = alloc::vec![ContentType::ApplicationData.as_u8(), 0x03, 0x03];
        h.extend_from_slice(&(len as u16).to_be_bytes());
        h
    }

    /// RFC 5246 §6.2.3: a block-cipher `TLSCiphertext` may run to
    /// `2^14 + 2048` bytes — a full 2^14 fragment plus IV, MAC and up to
    /// 256 bytes of padding (GnuTLS, for one, randomises padding lengths).
    /// The record layer used to cap every record at the AEAD / TLS 1.3
    /// figure of `2^14 + 256`, so such records failed with
    /// `record_overflow`. Under a CBC suite both TLS 1.2 engines now admit
    /// the larger bound — and still refuse a plaintext over 2^14.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls12_cbc_records_may_exceed_the_aead_bound() {
        use crate::tls::codec::{MAX_FRAGMENT, MAX_FRAGMENT_BLOCK, read_record_with_max};

        let (mut client, mut server) = legacy_cbc_connected_pair(b"cbc-big-record");

        // A real full-size record padded to the maximum: 16 (IV) + 16384 +
        // 20 (HMAC-SHA1) + 252 (padding) = 2^14 + 288, past the AEAD bound.
        let payload = alloc::vec![0x42u8; 1 << 14];
        server
            .test_emit_encrypted_max_padding(ContentType::ApplicationData, &payload)
            .unwrap();
        let big = server.write_tls();
        let rec = read_record_with_max(&big, MAX_FRAGMENT_BLOCK)
            .unwrap()
            .unwrap();
        assert!(
            rec.fragment.len() > MAX_FRAGMENT,
            "fixture must exceed the AEAD bound: {}",
            rec.fragment.len()
        );
        assert_eq!(rec.len, big.len());
        client.read_tls(&big);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), payload);

        // Oversized *content* is still refused once the MAC checks out
        // (RFC 5246 §6.2.1: TLSPlaintext.length <= 2^14).
        let too_long = alloc::vec![0x43u8; (1 << 14) + 1];
        server
            .test_emit_encrypted_max_padding(ContentType::ApplicationData, &too_long)
            .unwrap();
        let bad = server.write_tls();
        assert!(
            bad.len() - 5 <= MAX_FRAGMENT_BLOCK,
            "still within the record bound"
        );
        client.read_tls(&bad);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::RecordOverflow)
        ));

        // Header-only checks of the bound itself, on the server side (the
        // client above is closed by the failure): exactly 2^14 + 2048 is
        // waited for, one more is `record_overflow`.
        let (_, mut server) = legacy_cbc_connected_pair(b"cbc-bound-server");
        server.read_tls(&bare_record_header(MAX_FRAGMENT_BLOCK));
        server.process_new_packets().unwrap();
        server.read_tls(&[]);
        assert!(!server.is_handshaking(), "an incomplete record just waits");
        let (_, mut server) = legacy_cbc_connected_pair(b"cbc-bound-server-2");
        server.read_tls(&bare_record_header(MAX_FRAGMENT_BLOCK + 1));
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::RecordOverflow)
        ));
        // And the client side of the bound.
        let (mut client, _) = legacy_cbc_connected_pair(b"cbc-bound-client");
        client.read_tls(&bare_record_header(MAX_FRAGMENT_BLOCK));
        client.process_new_packets().unwrap();
        let (mut client, _) = legacy_cbc_connected_pair(b"cbc-bound-client-2");
        client.read_tls(&bare_record_header(MAX_FRAGMENT_BLOCK + 1));
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::RecordOverflow)
        ));
    }

    /// The companion of `tls12_cbc_records_may_exceed_the_aead_bound`: under
    /// an AEAD suite the TLS 1.2 engines keep the `2^14 + 256` ceiling
    /// (RFC 5288 expansion is 24 bytes, so anything larger is garbage), on
    /// both sides.
    #[test]
    fn tls12_aead_records_keep_the_tight_bound() {
        use crate::tls::codec::MAX_FRAGMENT;

        fn aead_pair(seed: &[u8]) -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
            let (server_config, cert_der) = rsa_server12();
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(seed, b"aead-client", &[]);
            let srng = HmacDrbg::<Sha256>::new(seed, b"aead-server", &[]);
            let mut client = ClientConnection12::new_with_offer(
                client_config12(roots),
                "loopback.example",
                &mut crng,
                &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection12::new(server_config, srng);
            for _ in 0..16 {
                let c = client.write_tls();
                if !c.is_empty() {
                    server.read_tls(&c);
                    server.process_new_packets().unwrap();
                }
                let s = server.write_tls();
                if !s.is_empty() {
                    client.read_tls(&s);
                    client.process_new_packets().unwrap();
                }
                if c.is_empty() && s.is_empty() {
                    break;
                }
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
            (client, server)
        }

        let (mut client, mut server) = aead_pair(b"aead-bound");
        client.read_tls(&bare_record_header(MAX_FRAGMENT));
        client.process_new_packets().unwrap();
        server.read_tls(&bare_record_header(MAX_FRAGMENT));
        server.process_new_packets().unwrap();
        let (mut client, mut server) = aead_pair(b"aead-bound-2");
        client.read_tls(&bare_record_header(MAX_FRAGMENT + 1));
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::RecordOverflow)
        ));
        server.read_tls(&bare_record_header(MAX_FRAGMENT + 1));
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::RecordOverflow)
        ));
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_ecdhe_rsa_aes128_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_ecdhe_rsa_aes256_cbc_sha256() {
        run_legacy(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_rsa_aes128_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_rsa_3des_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_ecdhe_rsa_aes128_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_0,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_rsa_aes256_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_0,
        );
    }

    /// Legacy mutual-auth: TLS 1.0 + static-RSA + AES-CBC-SHA with a client
    /// certificate (the lockdownd / libimobiledevice pairing shape). Exercises
    /// the legacy CertificateRequest -> client Certificate + RSA-CKE +
    /// CertificateVerify -> server cert-verify path on both ends.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_static_rsa_mutual_auth() {
        use super::ClientCertConfig;
        use crate::test_util::rsa_test_key_b;

        let (server_config, server_cert_der) = rsa_server12();
        let server_config = server_config.with_min_version(crate::tls::ProtocolVersion::TLSv1_0);
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        // Self-signed RSA client cert (no EKU => valid for client auth).
        let client_key = rsa_test_key_b();
        let name = DistinguishedName::common_name("legacy-mtls-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert =
            Certificate::self_signed(&client_key, &name, &validity, 1, false).unwrap();
        let client_cert_der = client_cert.to_der().to_vec();
        let boxed_client = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();

        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time());

        let cc = ClientCertConfig::with_rsa(alloc::vec![client_cert_der], boxed_client);
        let client_cfg = client_config12(roots)
            .with_min_version(crate::tls::ProtocolVersion::TLSv1_0)
            .with_max_version(crate::tls::ProtocolVersion::TLSv1_0)
            .with_client_cert(cc);

        let mut crng = HmacDrbg::<Sha256>::new(b"legacy-mtls-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"legacy-mtls-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
        // The server authenticated the client certificate.
        assert_eq!(server.peer_certificates().len(), 1);
        assert_eq!(
            client.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA.0)
        );

        client
            .send_application_data(b"hello over mutual-auth tls1.0")
            .unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(
            server.take_received_plaintext(),
            b"hello over mutual-auth tls1.0"
        );
    }

    /// T12-F1 — RFC 6101 §5.6.8: SSL 3.0's `CertificateVerify` is the
    /// master-keyed MD5/SHA-1 cascade (the Finished construction without the
    /// Sender tag), not TLS 1.0's plain `MD5 ‖ SHA-1`. Both engines used the
    /// TLS 1.0 form under SSL 3.0 and only agreed with each other. Mutual
    /// auth over static RSA at SSL 3.0 must complete, and the signature on
    /// the wire must be over the §5.6.8 digest — checked by re-verifying it
    /// against the server's master secret.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn ssl3_static_rsa_mutual_auth_uses_the_keyed_certificate_verify() {
        use super::ClientCertConfig;
        use crate::test_util::rsa_test_key_b;
        use crate::tls::codec::{ReadCursor, hs_type, read_record};

        let (server_config, server_cert_der) = rsa_server12();
        let server_config = server_config
            .with_min_version(crate::tls::ProtocolVersion::SSLv3)
            .with_require_ems(false);
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        let client_key = rsa_test_key_b();
        let name = DistinguishedName::common_name("ssl3-mtls-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert =
            Certificate::self_signed(&client_key, &name, &validity, 1, false).unwrap();
        let client_cert_der = client_cert.to_der().to_vec();
        let boxed_client = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();
        let client_pub = boxed_client.public_key();

        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time());

        let cc = ClientCertConfig::with_rsa(alloc::vec![client_cert_der], boxed_client);
        let client_cfg = client_config12(roots)
            .with_min_version(crate::tls::ProtocolVersion::SSLv3)
            .with_max_version(crate::tls::ProtocolVersion::SSLv3)
            .with_require_ems(false)
            .with_client_cert(cc);

        let mut crng = HmacDrbg::<Sha256>::new(b"ssl3-mtls-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ssl3-mtls-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        // Collect every plaintext handshake message of both flights, in wire
        // order, so the transcript through ClientKeyExchange can be rebuilt
        // and the CertificateVerify signature re-checked independently.
        fn collect(wire: &[u8], into: &mut Vec<(u8, Vec<u8>)>) {
            let mut rest = wire;
            while let Some(rec) = read_record(rest).unwrap() {
                if rec.content_type == crate::tls::ContentType::ChangeCipherSpec {
                    return; // everything after is encrypted
                }
                if rec.content_type == crate::tls::ContentType::Handshake {
                    let mut cur = ReadCursor::new(rec.fragment);
                    while let Ok((ty, body)) = crate::tls::codec::read_handshake(&mut cur) {
                        into.push((ty, body.to_vec()));
                    }
                }
                rest = &rest[rec.len..];
            }
        }
        let mut hs: Vec<(u8, Vec<u8>)> = Vec::new();
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                collect(&c, &mut hs);
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                collect(&s, &mut hs);
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
        assert_eq!(
            client.negotiated_protocol_version(),
            Some(crate::tls::ProtocolVersion::SSLv3)
        );
        assert_eq!(server.peer_certificates().len(), 1);
        assert_eq!(client.master_secret(), server.master_secret());

        // Transcript through ClientKeyExchange (handshake headers included,
        // as the engines hash it) and the CertificateVerify that follows.
        let cv_at = hs
            .iter()
            .position(|(ty, _)| *ty == hs_type::CERTIFICATE_VERIFY)
            .expect("client sent CertificateVerify");
        assert_eq!(hs[cv_at - 1].0, hs_type::CLIENT_KEY_EXCHANGE);
        let mut transcript = Vec::new();
        for (ty, body) in &hs[..cv_at] {
            transcript.push(*ty);
            transcript.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            transcript.extend_from_slice(body);
        }
        let mut c = ReadCursor::new(&hs[cv_at].1);
        let signature = c.vec_u16().unwrap().to_vec();
        c.expect_empty().unwrap();

        let master = server.master_secret().unwrap();
        let keyed = crate::tls::crypto::ssl3::ssl3_certificate_verify(&transcript, &master);
        client_pub
            .verify_pkcs1v15_prehashed(&keyed, &signature)
            .expect("CertificateVerify signs the RFC 6101 §5.6.8 digest");
        // And not the TLS 1.0 construction over the same transcript.
        use crate::hash::Digest as _;
        let mut tls10 = Vec::with_capacity(36);
        tls10.extend_from_slice(crate::hash::Md5::digest(&transcript).as_ref());
        tls10.extend_from_slice(crate::hash::Sha1::digest(&transcript).as_ref());
        assert!(
            client_pub
                .verify_pkcs1v15_prehashed(&tls10, &signature)
                .is_err()
        );
    }

    /// BEAST (CVE-2011-3389) applies to every chained-IV CBC version, SSL
    /// 3.0 included: both engines must send application data with the 1/n-1
    /// record split there, exactly as they do for TLS 1.0. Counts the
    /// records each side emits for a multi-byte write.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn ssl3_application_data_uses_the_one_n_minus_one_split() {
        use crate::tls::codec::read_record;
        fn count_records(mut bytes: &[u8]) -> usize {
            let mut n = 0;
            while let Some(rec) = read_record(bytes).unwrap() {
                bytes = &bytes[rec.len..];
                n += 1;
            }
            n
        }
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config
            .with_min_version(crate::tls::ProtocolVersion::SSLv3)
            .with_require_ems(false);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"ssl3-beast-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ssl3-beast-s", b"nonce", &[]);
        let cfg = client_config12(roots)
            .with_min_version(crate::tls::ProtocolVersion::SSLv3)
            .with_max_version(crate::tls::ProtocolVersion::SSLv3)
            .with_require_ems(false);
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        client.send_application_data(b"ping from client").unwrap();
        let c = client.write_tls();
        assert_eq!(count_records(&c), 2, "client must 1/n-1 split on SSL 3.0");
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping from client");

        server.send_application_data(b"pong from server").unwrap();
        let s = server.write_tls();
        assert_eq!(count_records(&s), 2, "server must 1/n-1 split on SSL 3.0");
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"pong from server");
    }

    /// Drives a TLS 1.0/1.1 legacy handshake with deterministic RNGs and
    /// returns both peers' master secrets. `ems` selects whether the server
    /// supports the extension (`false` pretends it predates RFC 7627, and
    /// the client opts out of requiring it).
    #[cfg(feature = "tls-legacy")]
    fn legacy_master_secrets(
        suite: CipherSuite,
        version: crate::tls::ProtocolVersion,
        ems: bool,
    ) -> ([u8; 48], [u8; 48]) {
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config.with_min_version(crate::tls::ProtocolVersion::TLSv1_0);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"legacy-ems-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"legacy-ems-s", b"nonce", &[]);
        let cfg = client_config12(roots)
            .with_min_version(version)
            .with_max_version(version)
            .with_require_ems(ems);
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[suite],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        server.test_force_no_ems = !ems;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(client.negotiated_protocol_version(), Some(version));
        assert_eq!(client.ems_negotiated(), ems);
        assert_eq!(server.ems_negotiated(), ems);
        (
            client.master_secret_for_test().unwrap(),
            server.master_secret_for_test().unwrap(),
        )
    }

    /// RFC 7627 on TLS 1.0/1.1: both peers negotiate the extended master
    /// secret by default, agree on it (both `Finished` verify and data
    /// flows), and the result differs from the RFC 2246 §8.1 derivation the
    /// same deterministic handshake produces without the extension.
    #[cfg(feature = "tls-legacy")]
    fn check_legacy_ems(suite: CipherSuite, version: crate::tls::ProtocolVersion) {
        let (c_ems, s_ems) = legacy_master_secrets(suite, version, true);
        assert_eq!(c_ems, s_ems, "EMS master secrets must agree");
        let (c_plain, s_plain) = legacy_master_secrets(suite, version, false);
        assert_eq!(c_plain, s_plain, "legacy master secrets must agree");
        assert_ne!(
            c_ems, c_plain,
            "the extended master secret must differ from the legacy derivation"
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_extended_master_secret_static_rsa() {
        check_legacy_ems(
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_0,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_extended_master_secret_ecdhe_rsa() {
        check_legacy_ems(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_0,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_extended_master_secret_static_rsa() {
        check_legacy_ems(
            CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_extended_master_secret_ecdhe_rsa() {
        check_legacy_ems(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    /// RFC 7627 §5.3 on the legacy path: a client with the default
    /// `require_ems` refuses a TLS 1.0 server that does not echo the
    /// extension with `handshake_failure`.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_client_requires_ems_by_default() {
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config.with_min_version(crate::tls::ProtocolVersion::TLSv1_0);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"legacy-reqems-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"legacy-reqems-s", b"nonce", &[]);
        let cfg = client_config12(roots)
            .with_min_version(crate::tls::ProtocolVersion::TLSv1_0)
            .with_max_version(crate::tls::ProtocolVersion::TLSv1_0);
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        server.test_force_no_ems = true;
        let err = drive_until_client_error_12(&mut client, &mut server);
        assert!(
            matches!(err, crate::tls::Error::HandshakeFailure),
            "{err:?}"
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn ssl3_rsa_aes128_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::SSLv3,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn ssl3_rsa_3des_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
            crate::tls::ProtocolVersion::SSLv3,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn ssl3_ecdhe_rsa_aes128_cbc_sha() {
        run_legacy(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::SSLv3,
        );
    }

    /// Issue #23: a `ClientConfig12::cipher_suites` restriction is honoured —
    /// the client offers only the listed suite, so the server negotiates it
    /// instead of its top default. Driven through `new()` (not `new_with_offer`)
    /// so the config-level filter is exercised.
    #[test]
    fn tls12_cipher_suite_restriction_is_honoured() {
        let (server_config, cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"suite-restrict-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"suite-restrict-s", b"nonce", &[]);

        // Restrict to AES-256-GCM only; the server's default top pick would be
        // AES-128-GCM, so seeing 0xC030 proves the restriction took effect.
        let mut cfg = client_config12(roots);
        cfg.cipher_suites = Some(alloc::vec![
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.0
        ]);
        let mut client = ClientConnection12::new(cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert_eq!(
            client.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.0),
        );
    }

    #[test]
    fn tls12_ecdhe_rsa_aes128gcm_x25519() {
        run_with(
            rsa_server12(),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
    }

    #[test]
    fn tls12_ecdhe_rsa_aes256gcm_x25519() {
        run_with(
            rsa_server12(),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384],
            &[NamedGroup::X25519],
        );
    }

    #[test]
    fn tls12_ecdhe_rsa_chacha20_x25519() {
        run_with(
            rsa_server12(),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256],
            &[NamedGroup::X25519],
        );
    }

    #[test]
    fn tls12_ecdhe_ecdsa_aes128gcm_secp256r1() {
        run_with(
            ecdsa_server12(),
            &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::SECP256R1],
        );
    }

    #[test]
    fn tls12_ecdhe_ecdsa_chacha20_x25519() {
        run_with(
            ecdsa_server12(),
            &[CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256],
            &[NamedGroup::X25519],
        );
    }

    #[test]
    fn tls12_secp256r1_with_rsa_cert() {
        run_with(
            rsa_server12(),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::SECP256R1],
        );
    }

    #[test]
    fn tls12_secp384r1_with_rsa_cert() {
        // Pin SECP384R1: both sides resolve to the P-384 arm of `ecdhe`
        // and `send_server_key_exchange` end-to-end.
        run_with(
            rsa_server12(),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::SECP384R1],
        );
    }

    #[test]
    fn tls12_secp521r1_with_rsa_cert() {
        // RFC 8422 §5.1.1 secp521r1 (0x0019): the P-521 arm of `ecdhe` and
        // `send_server_key_exchange`, 133-byte points both ways.
        run_with(
            rsa_server12(),
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384],
            &[NamedGroup::SECP521R1],
        );
    }

    /// Larger payload to exercise both record fragmentation (write side) and
    /// reassembly (read side) of application data.
    #[test]
    fn tls12_application_data_both_directions() {
        let (server_config, cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-app-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback12-app-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // Send two messages each way to exercise sequence-number progression.
        for msg in [b"hello-1".as_ref(), b"hello-2".as_ref()] {
            client.send_application_data(msg).unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), msg);
        }
        for msg in [b"world-1".as_ref(), b"world-2".as_ref()] {
            server.send_application_data(msg).unwrap();
            let s = server.write_tls();
            client.read_tls(&s);
            client.process_new_packets().unwrap();
            assert_eq!(client.take_received_plaintext(), msg);
        }
    }

    /// RFC 5705 §4 — TLS 1.2 client and server derive identical keying
    /// material for the same `(label, context)` after a fresh handshake,
    /// and the `None` vs `Some(&[])` branches diverge as the RFC requires.
    #[test]
    fn tls12_exporter_agrees_both_sides() {
        let (server_config, cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-exp-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback12-exp-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // Both sides agree on the no-context branch.
        let mut c_out = [0u8; 48];
        let mut s_out = [0u8; 48];
        client
            .tls_exporter(b"EXPERIMENTAL-test", None, &mut c_out)
            .unwrap();
        server
            .tls_exporter(b"EXPERIMENTAL-test", None, &mut s_out)
            .unwrap();
        assert_eq!(c_out, s_out);

        // Both sides agree on the with-context branch.
        let mut c_ctx = [0u8; 48];
        let mut s_ctx = [0u8; 48];
        client
            .tls_exporter(b"EXPERIMENTAL-test", Some(b"binding"), &mut c_ctx)
            .unwrap();
        server
            .tls_exporter(b"EXPERIMENTAL-test", Some(b"binding"), &mut s_ctx)
            .unwrap();
        assert_eq!(c_ctx, s_ctx);

        // RFC 5705 §4 — `None` vs `Some(&[])` MUST differ.
        let mut c_empty = [0u8; 48];
        client
            .tls_exporter(b"EXPERIMENTAL-test", Some(&[]), &mut c_empty)
            .unwrap();
        assert_ne!(c_out, c_empty);

        // T12-F4 — the context carries a uint16 length: 65 535 bytes is the
        // largest encodable context, one more is refused on both sides
        // rather than silently truncated to a 0-length prefix.
        let max_ctx = alloc::vec![0x5au8; u16::MAX as usize];
        let mut c_max = [0u8; 48];
        let mut s_max = [0u8; 48];
        client
            .tls_exporter(b"EXPERIMENTAL-test", Some(&max_ctx), &mut c_max)
            .unwrap();
        server
            .tls_exporter(b"EXPERIMENTAL-test", Some(&max_ctx), &mut s_max)
            .unwrap();
        assert_eq!(c_max, s_max);
        let too_long = alloc::vec![0x5au8; u16::MAX as usize + 1];
        assert!(matches!(
            client.tls_exporter(b"EXPERIMENTAL-test", Some(&too_long), &mut c_max),
            Err(crate::tls::Error::IllegalParameter)
        ));
        assert!(matches!(
            server.tls_exporter(b"EXPERIMENTAL-test", Some(&too_long), &mut s_max),
            Err(crate::tls::Error::IllegalParameter)
        ));
    }

    /// TLS 1.2 twin of `tls_exporter_refused_before_handshake_complete`:
    /// the master secret exists on the server from the ClientKeyExchange
    /// and on the client from the ServerHelloDone, but neither side exports
    /// before the peer's Finished has verified — nor after the handshake
    /// failed in that window.
    #[test]
    fn tls12_exporter_refused_before_handshake_complete() {
        let pair = |seed: &[u8]| {
            let (server_config, cert_der) = rsa_server12();
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(seed, b"c", &[]);
            let srng = HmacDrbg::<Sha256>::new(seed, b"s", &[]);
            let client = ClientConnection12::new_with_offer(
                client_config12(roots),
                "loopback.example",
                &mut crng,
                &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            (client, ServerConnection12::new(server_config, srng))
        };
        let refused = |r: Result<(), crate::tls::Error>| {
            assert_eq!(r, Err(crate::tls::Error::InappropriateState));
        };
        let mut out = [0u8; 32];

        let (mut client, mut server) = pair(b"exp12-early");
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        // The client has sent its Finished and waits for the server's.
        assert!(client.master_secret().is_some());
        assert!(!client.is_handshake_complete());
        refused(client.tls_exporter(b"EXPORTER-test", None, &mut out));

        // The ClientKeyExchange alone gives the server the master secret.
        let flight = client.write_tls();
        let cke_len = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
        server.read_tls(&flight[..cke_len]);
        server.process_new_packets().unwrap();
        assert!(server.master_secret().is_some());
        assert!(!server.is_handshake_complete());
        refused(server.tls_exporter(b"EXPORTER-test", None, &mut out));

        server.read_tls(&flight[cke_len..]);
        server.process_new_packets().unwrap();
        assert!(server.is_handshake_complete());
        server
            .tls_exporter(b"EXPORTER-test", None, &mut out)
            .unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(client.is_handshake_complete());
        let mut c_out = [0u8; 32];
        client
            .tls_exporter(b"EXPORTER-test", None, &mut c_out)
            .unwrap();
        assert_eq!(out, c_out);

        // A forged Finished: the engine holds a master secret for good, and
        // never exports from it.
        let (mut client, mut server) = pair(b"exp12-failed");
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        let mut forged = client.write_tls();
        *forged.last_mut().unwrap() ^= 1;
        server.read_tls(&forged);
        assert!(server.process_new_packets().is_err());
        assert!(server.master_secret().is_some());
        refused(server.tls_exporter(b"EXPORTER-test", None, &mut out));
        client.read_tls(&server.write_tls());
        assert!(client.process_new_packets().is_err());
        refused(client.tls_exporter(b"EXPORTER-test", None, &mut out));
    }

    /// A client offering only an unknown cipher suite is rejected with
    /// `HandshakeFailure`.
    #[test]
    fn tls12_rejects_client_with_no_overlap_suite() {
        let (server_config, _cert_der) = rsa_server12();
        let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-bad-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback12-bad-s", b"nonce", &[]);

        // The client offers TLS 1.2 suites, but they're all in the ECDSA half
        // (no RSA match for an RSA-keyed server). The server picks none →
        // HandshakeFailure.
        let mut client = ClientConnection12::new_with_offer(
            client_config12(RootCertStore::new()),
            "loopback.example",
            &mut crng,
            &[
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        let c = client.write_tls();
        server.read_tls(&c);
        assert!(matches!(
            server.process_new_packets(),
            Err(crate::tls::Error::HandshakeFailure)
        ));
    }

    // ----- mTLS (commit 5) -----

    /// Full mTLS round-trip: server demands a client cert (`required = true`),
    /// client presents one, the handshake completes and app data flows both
    /// ways.
    #[test]
    fn tls12_mtls_required_roundtrip() {
        use super::ClientCertConfig;
        use crate::ec::Ed25519PrivateKey;
        use crate::x509::CertSigner;

        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        // Build a self-signed Ed25519 client cert.
        let mut crng_seed = HmacDrbg::<Sha256>::new(b"mtls12-client-key", b"nonce", &[]);
        let client_key = Ed25519PrivateKey::generate(&mut crng_seed);
        let client_name = DistinguishedName::common_name("mtls12-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&client_key),
            &client_name,
            &validity,
            1,
            false,
            &["mtls12-client"],
        )
        .unwrap();
        let client_cert_der = client_cert.to_der().to_vec();

        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_verification_time(fixture_time());

        let cc = ClientCertConfig::with_ed25519(alloc::vec![client_cert_der], client_key);
        let client_cfg = client_config12(roots).with_client_cert(cc);

        let mut crng = HmacDrbg::<Sha256>::new(b"mtls12-client-rng", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls12-server-rng", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        // Server learned the client's leaf cert.
        assert_eq!(server.peer_certificates().len(), 1);

        // App data both ways under mTLS.
        client.send_application_data(b"mtls12-ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"mtls12-ping");

        server.send_application_data(b"mtls12-pong").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"mtls12-pong");
    }

    /// An EdDSA self-signed server config (`ed448 = false`: Ed25519) plus
    /// its certificate DER.
    fn eddsa_server12(ed448: bool) -> (ServerConfig12, Vec<u8>) {
        use crate::ec::{Ed448PrivateKey, Ed25519PrivateKey};
        let mut rng = HmacDrbg::<Sha256>::new(b"loopback-eddsa12-key", b"nonce", &[]);
        let name = DistinguishedName::common_name("loopback.example");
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
                &["loopback.example"],
            )
            .unwrap()
            .to_der()
            .to_vec()
        };
        if ed448 {
            let key = Ed448PrivateKey::generate(&mut rng);
            let der = issue(&CertSigner::Ed448(&key));
            (
                ServerConfig12::with_ed448(alloc::vec![der.clone()], key),
                der,
            )
        } else {
            let key = Ed25519PrivateKey::generate(&mut rng);
            let der = issue(&CertSigner::Ed25519(&key));
            (
                ServerConfig12::with_ed25519(alloc::vec![der.clone()], key),
                der,
            )
        }
    }

    /// Drives `client` and `server` to completion, `tamper` seeing every
    /// flight before it is delivered (`true`: the flight is from the
    /// server). The first error either side reports ends the exchange, as
    /// `(client_side, error)`.
    fn pump12_with(
        client: &mut ClientConnection12,
        server: &mut ServerConnection12<HmacDrbg<Sha256>>,
        mut tamper: impl FnMut(bool, &mut Vec<u8>),
    ) -> Result<(), (bool, crate::tls::Error)> {
        for _ in 0..16 {
            let mut c = client.write_tls();
            if !c.is_empty() {
                tamper(false, &mut c);
                server.read_tls(&c);
                server.process_new_packets().map_err(|e| (false, e))?;
            }
            let mut s = server.write_tls();
            if !s.is_empty() {
                tamper(true, &mut s);
                client.read_tls(&s);
                client.process_new_packets().map_err(|e| (true, e))?;
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Rewrites the `SignatureAndHashAlgorithm` of the first handshake
    /// message of type `msg_type` in a plaintext flight — `ServerKeyExchange`
    /// (12) or `CertificateVerify` (15) — to `scheme`, and flips a bit in
    /// the middle of the signature when `tamper_sig`. One handshake message
    /// per record, as the engines write them. `false` when no such message
    /// is in the flight.
    fn patch_signature(flight: &mut [u8], msg_type: u8, scheme: u16, tamper_sig: bool) -> bool {
        let mut i = 0;
        while i + 5 <= flight.len() {
            let len = usize::from(u16::from_be_bytes([flight[i + 3], flight[i + 4]]));
            let rec = i + 5;
            if flight[i] == 22 && flight[rec] == msg_type {
                let body = rec + 4;
                let off = if msg_type == 12 {
                    // ECParameters (3) + point<1..2^8-1>, then the scheme.
                    body + 4 + usize::from(flight[body + 3])
                } else {
                    body
                };
                flight[off..off + 2].copy_from_slice(&scheme.to_be_bytes());
                if tamper_sig {
                    flight[off + 4 + 40] ^= 1;
                }
                return true;
            }
            i = rec + len;
        }
        false
    }

    /// RFC 8422 §2.2 / §5.4: an Ed25519 or Ed448 server identity
    /// authenticates the `ECDHE_ECDSA` suites, its `ServerKeyExchange`
    /// signed PureEdDSA under `ed25519` / `ed448`; under mTLS an EdDSA
    /// client identity signs its `CertificateVerify` the same way (§5.8),
    /// requested by `ecdsa_sign` (§5.5). Both directions exchange data.
    #[test]
    fn tls12_eddsa_identities_both_ends() {
        use super::ClientCertConfig;
        use crate::ec::{Ed448PrivateKey, Ed25519PrivateKey};
        use crate::tls::codec::SignatureScheme;

        for server_ed448 in [false, true] {
            let (server_config, server_cert_der) = eddsa_server12(server_ed448);
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();

            // The client identity is the other EdDSA variant.
            let mut crng_seed = HmacDrbg::<Sha256>::new(b"eddsa12-client-key", b"nonce", &[]);
            let client_name = DistinguishedName::common_name("eddsa12-client");
            let validity = Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            );
            let (cc, client_cert_der, client_scheme) = if server_ed448 {
                let key = Ed25519PrivateKey::generate(&mut crng_seed);
                let der = Certificate::self_signed_general(
                    &CertSigner::Ed25519(&key),
                    &client_name,
                    &validity,
                    1,
                    false,
                    &["eddsa12-client"],
                )
                .unwrap()
                .to_der()
                .to_vec();
                (
                    ClientCertConfig::with_ed25519(alloc::vec![der.clone()], key),
                    der,
                    SignatureScheme::ED25519,
                )
            } else {
                let key = Ed448PrivateKey::generate(&mut crng_seed);
                let der = Certificate::self_signed_general(
                    &CertSigner::Ed448(&key),
                    &client_name,
                    &validity,
                    1,
                    false,
                    &["eddsa12-client"],
                )
                .unwrap()
                .to_der()
                .to_vec();
                (
                    ClientCertConfig::with_ed448(alloc::vec![der.clone()], key),
                    der,
                    SignatureScheme::ED448,
                )
            };
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(client_cert_der).unwrap();
            let server_config = server_config
                .with_client_auth(server_roots, true)
                .with_verification_time(fixture_time());
            let client_cfg = client_config12(roots).with_client_cert(cc);

            let mut crng = HmacDrbg::<Sha256>::new(b"eddsa12-client-rng", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"eddsa12-server-rng", b"nonce", &[]);
            // Every suite offered: the server must land on an ECDSA one.
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            pump12_with(&mut client, &mut server, |_, _| {}).unwrap();
            assert!(!client.is_handshaking() && !server.is_handshaking());
            assert_eq!(
                client.negotiated_cipher_suite(),
                Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.0)
            );
            let server_scheme = if server_ed448 {
                SignatureScheme::ED448
            } else {
                SignatureScheme::ED25519
            };
            assert_eq!(client.peer_signature_scheme(), Some(server_scheme.0));
            assert_eq!(server.peer_signature_scheme(), Some(client_scheme.0));
            assert_eq!(server.peer_certificates().len(), 1);

            client.send_application_data(b"eddsa12-ping").unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"eddsa12-ping");
            server.send_application_data(b"eddsa12-pong").unwrap();
            let s = server.write_tls();
            client.read_tls(&s);
            client.process_new_packets().unwrap();
            assert_eq!(client.take_received_plaintext(), b"eddsa12-pong");
        }
    }

    /// The client holds the server to RFC 5246 §7.4.3 and RFC 8422 §5.9:
    /// a `ServerKeyExchange` signed under a scheme the ClientHello did not
    /// offer (`rsa_pkcs1_sha512`; ML-DSA-65 and the RFC 8734 Brainpool code
    /// points, which the 1.2 list leaves out as TLS 1.2 does not define
    /// them) or one that does not fit the key (an ECDSA pair over an
    /// Ed25519 key; `ed25519` over a P-256 key) is refused with
    /// `illegal_parameter`, and a signature that does not verify with
    /// `decrypt_error` — before any key exchange is done.
    #[test]
    fn tls12_client_polices_the_server_key_exchange_scheme() {
        use crate::tls::Error;

        let cases: [(bool, u16, bool, Error); 7] = [
            // (server is Ed25519, scheme, tamper signature, expected)
            // rsa_pkcs1_sha512: a TLS 1.2 pair, but not one we offer.
            (true, 0x0601, false, Error::IllegalParameter),
            (true, 0x0905, false, Error::IllegalParameter),
            (true, 0x081a, false, Error::IllegalParameter),
            (true, 0x0403, false, Error::PeerMisbehaved),
            (false, 0x0807, false, Error::PeerMisbehaved),
            (true, 0x0807, true, Error::DecryptError),
            (false, 0x0403, true, Error::DecryptError),
        ];
        for (eddsa, scheme, tamper, expected) in cases {
            let (server_config, server_cert_der) = if eddsa {
                eddsa_server12(false)
            } else {
                ecdsa_server12()
            };
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(b"ske-scheme-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"ske-scheme-s", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_config12(roots), "loopback.example", &mut crng)
                    .unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            let mut patched = false;
            let r = pump12_with(&mut client, &mut server, |from_server, flight| {
                if from_server && !patched {
                    patched = patch_signature(flight, 12, scheme, tamper);
                }
            });
            assert!(patched);
            match r {
                Err((true, e)) => assert_eq!(e, expected, "scheme {scheme:#06x}"),
                other => panic!("scheme {scheme:#06x}: {other:?}"),
            }
            assert!(!client.is_handshake_complete());
        }
    }

    /// The server holds the client to RFC 5246 §7.4.8: a `CertificateVerify`
    /// under a scheme its `CertificateRequest` did not list (ML-DSA-65 —
    /// never listed, TLS 1.2 does not define it) is `illegal_parameter`; one
    /// listed but not fitting the key (an ECDSA pair over the Ed25519
    /// client key) likewise; a listed, fitting scheme whose signature does
    /// not verify is `decrypt_error`.
    #[test]
    fn tls12_server_polices_the_certificate_verify_scheme() {
        use super::ClientCertConfig;
        use crate::ec::Ed25519PrivateKey;
        use crate::tls::Error;

        let cases: [(u16, bool, Error); 3] = [
            (0x0905, false, Error::IllegalParameter),
            (0x0403, false, Error::PeerMisbehaved),
            (0x0807, true, Error::DecryptError),
        ];
        for (scheme, tamper, expected) in cases {
            let (server_config, server_cert_der) = ecdsa_server12();
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            let mut crng_seed = HmacDrbg::<Sha256>::new(b"cv-scheme-client-key", b"nonce", &[]);
            let client_key = Ed25519PrivateKey::generate(&mut crng_seed);
            let client_cert_der = Certificate::self_signed_general(
                &CertSigner::Ed25519(&client_key),
                &DistinguishedName::common_name("cv-scheme-client"),
                &Validity::new(
                    Time::utc(2024, 1, 1, 0, 0, 0),
                    Time::utc(2034, 1, 1, 0, 0, 0),
                ),
                1,
                false,
                &["cv-scheme-client"],
            )
            .unwrap()
            .to_der()
            .to_vec();
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            let server_config = server_config
                .with_client_auth(server_roots, true)
                .with_verification_time(fixture_time());
            let cc = ClientCertConfig::with_ed25519(alloc::vec![client_cert_der], client_key);
            let client_cfg = client_config12(roots).with_client_cert(cc);
            let mut crng = HmacDrbg::<Sha256>::new(b"cv-scheme-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"cv-scheme-s", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            let mut patched = false;
            let r = pump12_with(&mut client, &mut server, |from_server, flight| {
                if !from_server && !patched {
                    patched = patch_signature(flight, 15, scheme, tamper);
                }
            });
            assert!(patched);
            match r {
                Err((false, e)) => assert_eq!(e, expected, "scheme {scheme:#06x}"),
                other => panic!("scheme {scheme:#06x}: {other:?}"),
            }
            assert!(!server.is_handshake_complete());
            assert_eq!(server.peer_signature_scheme(), None);
        }
    }

    /// A client identity the server's `CertificateRequest` does not admit —
    /// here an Ed25519 key while the server's policy permits no EdDSA, so
    /// its list carries neither `ed25519` nor `ed448` — is not "suitable"
    /// (RFC 5246 §7.4.6): the client sends an empty `Certificate`, which the
    /// server refuses with `certificate_required` when it requires one and
    /// accepts otherwise. An ML-DSA identity has no TLS 1.2 scheme at all
    /// and is a configuration error (`UnsupportedKeyType`) instead.
    #[test]
    fn tls12_client_presents_no_certificate_the_request_does_not_admit() {
        use super::ClientCertConfig;
        use crate::ec::Ed25519PrivateKey;
        use crate::signature_registry::SignaturePolicy;
        use crate::tls::Error;

        let no_eddsa = || {
            SignaturePolicy::empty()
                .permit("ecdsa-with-sha256")
                .permit("ecdsa-secp256r1-sha256")
                .permit("rsa-pss-rsae-sha256")
        };
        let mut crng_seed = HmacDrbg::<Sha256>::new(b"unsuitable-client-key", b"nonce", &[]);
        let client_key = Ed25519PrivateKey::generate(&mut crng_seed);
        let client_cert_der = Certificate::self_signed_general(
            &CertSigner::Ed25519(&client_key),
            &DistinguishedName::common_name("unsuitable-client"),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["unsuitable-client"],
        )
        .unwrap()
        .to_der()
        .to_vec();

        for required in [true, false] {
            let (server_config, server_cert_der) = ecdsa_server12();
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            let server_config = server_config
                .with_client_auth(server_roots, required)
                .with_signature_policy(no_eddsa())
                .with_verification_time(fixture_time());
            let cc = ClientCertConfig::with_ed25519(
                alloc::vec![client_cert_der.clone()],
                client_key.clone(),
            );
            let client_cfg = client_config12(roots).with_client_cert(cc);
            let mut crng = HmacDrbg::<Sha256>::new(b"unsuitable-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"unsuitable-s", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            let r = pump12_with(&mut client, &mut server, |_, _| {});
            if required {
                assert!(
                    matches!(r, Err((false, Error::CertificateRequired))),
                    "{r:?}"
                );
            } else {
                r.unwrap();
                assert!(!client.is_handshaking() && !server.is_handshaking());
                assert!(server.peer_certificates().is_empty());
                assert_eq!(server.peer_signature_scheme(), None);
            }
        }

        #[cfg(feature = "mldsa")]
        {
            let mut rng = HmacDrbg::<Sha256>::new(b"mldsa-client-key-12", b"nonce", &[]);
            let (key, _) = crate::mldsa::MlDsa65PrivateKey::generate(&mut rng);
            let der = Certificate::self_signed_general(
                &CertSigner::MlDsa65(&key),
                &DistinguishedName::common_name("mldsa-client"),
                &Validity::new(
                    Time::utc(2024, 1, 1, 0, 0, 0),
                    Time::utc(2034, 1, 1, 0, 0, 0),
                ),
                1,
                false,
                &["mldsa-client"],
            )
            .unwrap()
            .to_der()
            .to_vec();
            let (server_config, server_cert_der) = ecdsa_server12();
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(der.clone()).unwrap();
            let server_config = server_config
                .with_client_auth(server_roots, false)
                .with_verification_time(fixture_time());
            let cc = ClientCertConfig::with_mldsa65(alloc::vec![der], key);
            let client_cfg = client_config12(roots).with_client_cert(cc);
            let mut crng = HmacDrbg::<Sha256>::new(b"mldsa-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"mldsa-s", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            let r = pump12_with(&mut client, &mut server, |_, _| {});
            assert!(matches!(r, Err((true, Error::UnsupportedKeyType))), "{r:?}");
        }
    }

    /// A TLS 1.2 client that offers no RSA-PSS scheme — Mbed TLS's lists
    /// only ECDSA and `rsa_pkcs1_*` for 1.2 — is served by an RSA identity
    /// under `rsa_pkcs1_sha256` (RFC 5246 §7.4.1.4.1; RFC 8446 forbids
    /// PKCS#1 v1.5 only in TLS 1.3 handshake signatures), where the server
    /// used to sign RSA-PSS regardless; one offering both gets RSA-PSS; one
    /// offering no RSA scheme at all is refused with `handshake_failure`.
    #[test]
    fn tls12_rsa_server_falls_back_to_pkcs1() {
        use crate::tls::Error;
        use crate::tls::codec::SignatureScheme;
        let cases: [(&[u16], Option<u16>); 3] = [
            (&[0x0403, 0x0401, 0x0501], Some(0x0401)),
            (&[0x0401, 0x0804], Some(0x0804)),
            (&[0x0403, 0x0807], None),
        ];
        for (offer, expected) in cases {
            let (server_config, server_cert_der) = rsa_server12();
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            let mut client_cfg = client_config12(roots);
            client_cfg.test_signature_algorithms =
                Some(offer.iter().map(|&c| SignatureScheme(c)).collect());
            let mut crng = HmacDrbg::<Sha256>::new(b"pkcs1-fallback-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"pkcs1-fallback-s", b"nonce", &[]);
            let mut client =
                ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            let r = pump12_with(&mut client, &mut server, |_, _| {});
            match expected {
                Some(scheme) => {
                    r.unwrap();
                    assert!(!client.is_handshaking() && !server.is_handshaking());
                    assert_eq!(client.peer_signature_scheme(), Some(scheme));
                    client.send_application_data(b"pkcs1-ping").unwrap();
                    let c = client.write_tls();
                    server.read_tls(&c);
                    server.process_new_packets().unwrap();
                    assert_eq!(server.take_received_plaintext(), b"pkcs1-ping");
                }
                None => {
                    assert!(matches!(r, Err((false, Error::HandshakeFailure))), "{r:?}");
                }
            }
        }
    }

    /// Under mTLS, a TLS 1.2 server whose `CertificateRequest` lists no
    /// RSA-PSS scheme (its policy admits RSA only as PKCS#1 v1.5) gets the
    /// RSA client's `CertificateVerify` under `rsa_pkcs1_sha256`, and
    /// verifies it; the client used to answer with RSA-PSS, which such a
    /// server does not accept.
    #[test]
    fn tls12_rsa_client_certificate_verify_falls_back_to_pkcs1() {
        use super::ClientCertConfig;
        use crate::signature_registry::SignaturePolicy;
        use crate::test_util::rsa_test_key_b;

        let (server_config, server_cert_der) = ecdsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let client_key = rsa_test_key_b();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert_der = Certificate::self_signed(
            &client_key,
            &DistinguishedName::common_name("pkcs1-client"),
            &validity,
            1,
            false,
        )
        .unwrap()
        .to_der()
        .to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let no_pss = SignaturePolicy::empty()
            .permit("rsa-pkcs1-sha256")
            .permit("rsa-pkcs1-sha384")
            .permit("ecdsa-with-sha256")
            .permit("ecdsa-secp256r1-sha256");
        let server_config = server_config
            .with_client_auth(server_roots, true)
            .with_signature_policy(no_pss)
            .with_verification_time(fixture_time());
        let cc = ClientCertConfig::with_rsa(alloc::vec![client_cert_der], boxed);
        let client_cfg = client_config12(roots).with_client_cert(cc);
        let mut crng = HmacDrbg::<Sha256>::new(b"pkcs1-cv-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"pkcs1-cv-s", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        pump12_with(&mut client, &mut server, |_, _| {}).unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(server.peer_signature_scheme(), Some(0x0401));
        assert_eq!(server.peer_certificates().len(), 1);
    }

    /// `signature_algorithms` does not exist before TLS 1.2, and RFC 8422
    /// gives EdDSA no pre-1.2 encoding: a legacy (TLS 1.0) client meets an
    /// Ed25519 server with `handshake_failure` — the legacy suites are all
    /// RSA-authenticated — instead of some improvised signature.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_versions_get_no_eddsa() {
        use crate::tls::{Error, ProtocolVersion};
        let (server_config, server_cert_der) = eddsa_server12(false);
        let server_config = server_config.with_min_version(ProtocolVersion::TLSv1_0);
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let client_cfg = client_config12(roots)
            .with_min_version(ProtocolVersion::TLSv1_0)
            .with_max_version(ProtocolVersion::TLSv1_0);
        let mut crng = HmacDrbg::<Sha256>::new(b"legacy-eddsa-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"legacy-eddsa-s", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        let r = pump12_with(&mut client, &mut server, |_, _| {});
        assert!(matches!(r, Err((false, Error::HandshakeFailure))), "{r:?}");
    }

    /// mTLS with `required = false`: client has a cert and presents it — same
    /// path as the required case, both sides finish.
    #[test]
    fn tls12_mtls_optional_with_cert() {
        use super::ClientCertConfig;
        use crate::ec::Ed25519PrivateKey;
        use crate::x509::CertSigner;

        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        let mut crng_seed = HmacDrbg::<Sha256>::new(b"mtls12-opt-c-key", b"nonce", &[]);
        let client_key = Ed25519PrivateKey::generate(&mut crng_seed);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let client_cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&client_key),
            &DistinguishedName::common_name("mtls12-opt"),
            &validity,
            1,
            false,
            &["mtls12-opt"],
        )
        .unwrap();
        let client_cert_der = client_cert.to_der().to_vec();

        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .with_client_auth(server_roots, false)
            .with_verification_time(fixture_time());

        let cc = ClientCertConfig::with_ed25519(alloc::vec![client_cert_der], client_key);
        let mut crng = HmacDrbg::<Sha256>::new(b"mtls12-opt-c-rng", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls12-opt-s-rng", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots).with_client_cert(cc),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(server.peer_certificates().len(), 1);
    }

    /// mTLS with `required = false` and a client that has no cert: the client
    /// sends an empty Certificate, skips CertVerify, and the handshake still
    /// completes.
    #[test]
    fn tls12_mtls_optional_without_cert() {
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        let server_roots = RootCertStore::new();
        let server_config = server_config.with_client_auth(server_roots, false);

        let mut crng = HmacDrbg::<Sha256>::new(b"mtls12-empty-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls12-empty-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots), // no client_cert
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(server.peer_certificates().is_empty());
    }

    /// mTLS with `required = true`: client has no cert, sends an empty
    /// Certificate, server rejects with `certificate_required`.
    #[test]
    fn tls12_mtls_required_no_cert_rejected() {
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        let server_roots = RootCertStore::new();
        let server_config = server_config.with_client_auth(server_roots, true);

        let mut crng = HmacDrbg::<Sha256>::new(b"mtls12-req-no-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"mtls12-req-no-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        let mut server_err: Option<crate::tls::Error> = None;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                if let Err(e) = server.process_new_packets() {
                    server_err = Some(e);
                    break;
                }
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                let _ = client.process_new_packets();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            matches!(server_err, Some(crate::tls::Error::CertificateRequired)),
            "expected CertificateRequired, got {server_err:?}",
        );
    }

    // ----- RFC 5077 session tickets (commit 5) -----

    /// Two-phase resumption: a fresh handshake yields a session, a second
    /// connection resumes via the abbreviated flow.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_resumption_round_trip() {
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der.clone()).unwrap();

        let ticket_key = [0x77u8; 32];
        let server_config = server_config.with_ticket_key(ticket_key);

        // Phase 1: fresh handshake — server issues a NST.
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-resume-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-resume-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(!client.did_resume(), "first handshake must be fresh");
        let session = client
            .take_session()
            .expect("client must have received a ticket");

        // Phase 2: resume. We need a fresh server config (and a fresh client
        // root store, since RootCertStore isn't Clone) sharing the same
        // ticket_key and same cert chain.
        let (server_config2, _) = rsa_server12();
        let server_config2 = server_config2.with_ticket_key(ticket_key);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(server_cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-resume-2c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-resume-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2).with_session(session),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng);

        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(client2.did_resume(), "second handshake must resume");
        assert!(server2.did_resume(), "server must see this as a resume");
        // No key exchange: the ephemerals behind the offer went unused.
        assert!(!client2.test_holds_ephemeral_keys());

        // App data both ways on the resumed session.
        client2.send_application_data(b"resumed-ping").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert_eq!(server2.take_received_plaintext(), b"resumed-ping");
    }

    /// A tampered ticket falls back to a fresh full handshake (the server's
    /// AEAD decrypt fails and it ignores the ticket).
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_resumption_falls_back_on_bad_ticket() {
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der.clone()).unwrap();
        let ticket_key = [0x77u8; 32];
        let server_config = server_config.with_ticket_key(ticket_key);

        // Phase 1: get a ticket.
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-bad-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-bad-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let mut session = client.take_session().expect("ticket issued");
        // Tamper a byte in the middle of the ticket.
        let i = session.ticket.len() / 2;
        session.ticket[i] ^= 0x01;

        // Phase 2: tampered ticket -> server falls back to fresh handshake.
        let (server_config2, _) = rsa_server12();
        let server_config2 = server_config2.with_ticket_key(ticket_key);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(server_cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-bad-2c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-bad-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2).with_session(session),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng);

        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        // Tampered ticket: client offered it, server rejected and ran a
        // fresh handshake. Both `did_resume()` calls must report false.
        assert!(
            !server2.did_resume(),
            "server must have fallen back to a fresh handshake",
        );
        assert!(!client2.did_resume(), "client must see a fresh handshake");
    }

    /// RFC 5077 §3.4: a client holding a session must not assume the server
    /// resumed just because the ServerHello lacks the `session_ticket`
    /// extension — a server without ticket support omits it too. Resumption
    /// is signalled by the server echoing the `session_id` the client sent
    /// with the ticket; without that echo the client runs the full handshake.
    // Session tickets need a wall clock: without `std` no ticket is issued.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_stale_session_falls_back_when_server_has_no_tickets() {
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der.clone()).unwrap();
        let server_config = server_config.with_ticket_key([0x77u8; 32]);

        // Phase 1: obtain a ticket from a ticket-enabled server.
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-notk-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-notk-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let session = client.take_session().expect("ticket issued");

        // Phase 2: the same session against a server with NO ticket key. It
        // neither resumes nor echoes `session_ticket` in its ServerHello.
        let (server_config2, _) = rsa_server12();
        let mut roots2 = RootCertStore::new();
        roots2.add_der(server_cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-notk-2c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-notk-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2).with_session(session),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng);
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            !client2.is_handshaking() && !server2.is_handshaking(),
            "client must complete a full handshake against a ticket-less server"
        );
        assert!(!client2.did_resume());
        assert!(!server2.did_resume());
        client2.send_application_data(b"full-ping").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert_eq!(server2.take_received_plaintext(), b"full-ping");
    }

    /// RFC 5077 §3.4: the client sends a non-empty `session_id` with its
    /// ticket and a resuming server MUST echo it in the ServerHello (a full
    /// handshake echoes nothing — the server keeps no session-id cache).
    // Session tickets need a wall clock: without `std` no ticket is issued.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_resumption_echoes_the_client_session_id() {
        use crate::tls::codec::{ClientHello, ReadCursor, ServerHello, hs_type, read_record};
        fn hello_session_id(record: &[u8], expect_type: u8) -> Vec<u8> {
            let rec = read_record(record).unwrap().unwrap();
            let mut cur = ReadCursor::new(rec.fragment);
            assert_eq!(cur.u8().unwrap(), expect_type);
            let body = cur.vec_u24().unwrap();
            if expect_type == hs_type::CLIENT_HELLO {
                ClientHello::decode(body).unwrap().session_id
            } else {
                ServerHello::decode(body).unwrap().session_id
            }
        }

        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der.clone()).unwrap();
        let ticket_key = [0x77u8; 32];
        let server_config = server_config.with_ticket_key(ticket_key);

        // Phase 1: fresh handshake. No ticket offered → empty id, no echo.
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-sid-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-sid-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        let ch = client.write_tls();
        assert!(hello_session_id(&ch, hs_type::CLIENT_HELLO).is_empty());
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        assert!(hello_session_id(&flight, hs_type::SERVER_HELLO).is_empty());
        client.read_tls(&flight);
        client.process_new_packets().unwrap();
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let session = client.take_session().expect("ticket issued");

        // Phase 2: ticket presented → random 32-byte id, echoed verbatim.
        let (server_config2, _) = rsa_server12();
        let server_config2 = server_config2.with_ticket_key(ticket_key);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(server_cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-sid-2c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-sid-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2).with_session(session),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng);
        let ch = client2.write_tls();
        let sid = hello_session_id(&ch, hs_type::CLIENT_HELLO);
        assert_eq!(sid.len(), 32);
        server2.read_tls(&ch);
        server2.process_new_packets().unwrap();
        let flight = server2.write_tls();
        assert_eq!(
            hello_session_id(&flight, hs_type::SERVER_HELLO),
            sid,
            "a resuming server must echo the client's session_id"
        );
        client2.read_tls(&flight);
        client2.process_new_packets().unwrap();
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(client2.did_resume() && server2.did_resume());
    }

    // -------- Commit 6: hostile-peer hardening --------

    use crate::rng::RngCore;
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::handshake12::HelloRequest;
    use crate::tls::codec::{
        ClientHello, ReadCursor, ServerHello, hs_type, read_handshake, read_record,
    };
    use crate::tls::{ContentType, Error, ProtocolVersion};

    /// A TLS-1.3-capable deployment that negotiates TLS 1.2 (its 1.2 engine is
    /// marked `supports_tls13`) MUST overwrite the last 8 bytes of
    /// `server_random` with the RFC 8446 §4.1.3 downgrade sentinel. (A pinned
    /// 1.2-only server, `supports_tls13 == false`, must NOT — covered by
    /// `server12::tests::server12_downgrade_sentinel_gated_on_tls13_support`.)
    #[test]
    fn tls12_server_writes_downgrade_sentinel() {
        let (server_config, _cert_der) = rsa_server12();
        let server_config = server_config.with_supports_tls13(true);
        let srng = HmacDrbg::<Sha256>::new(b"dg-sentinel-s", b"nonce", &[]);
        let mut server = ServerConnection12::new(server_config, srng);

        // Hand-craft a CH that also carries `supported_versions = [0x0304]`
        // (mimicking a TLS 1.3-capable client that fell back to 1.2 on the
        // record-version field).
        let mut crng = HmacDrbg::<Sha256>::new(b"dg-sentinel-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::server_name("loopback.example"),
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
                ext::renegotiation_info_empty(),
                ext::client_supported_versions(),
            ],
        }
        .encode();
        let mut rec: Vec<u8> = Vec::new();
        super::super::codec::write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        server.read_tls(&rec);
        server.process_new_packets().unwrap();

        // Parse the first emitted record — it should be the SH. Its body's
        // `random` last 8 bytes must equal `DOWNGRD\x01`.
        let out = server.write_tls();
        let parsed = read_record(&out).unwrap().unwrap();
        let mut cur = ReadCursor::new(parsed.fragment);
        let (ty, body) = read_handshake(&mut cur).unwrap();
        assert_eq!(ty, hs_type::SERVER_HELLO);
        let sh = ServerHello::decode(body).unwrap();
        assert_eq!(
            &sh.random[24..],
            &[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01],
            "server must embed the RFC 8446 §4.1.3 downgrade sentinel",
        );
    }

    /// RFC 5746 §3.6: a client that signals secure renegotiation with the
    /// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` pseudo-suite alone — no
    /// `renegotiation_info` extension, as OpenSSL clients before 3.2 do on
    /// an initial handshake — must still get an empty `renegotiation_info`
    /// back in the ServerHello; such a client otherwise aborts with "unsafe
    /// legacy renegotiation disabled".
    #[test]
    fn tls12_server_echoes_renegotiation_info_for_the_scsv() {
        let (server_config, _cert_der) = rsa_server12();
        let srng = HmacDrbg::<Sha256>::new(b"scsv-echo-s", b"nonce", &[]);
        let mut server = ServerConnection12::new(server_config, srng);

        let mut crng = HmacDrbg::<Sha256>::new(b"scsv-echo-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite(0x00ff),
            ],
            extensions: alloc::vec![
                ext::server_name("loopback.example"),
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
            ],
        }
        .encode();
        let mut rec: Vec<u8> = Vec::new();
        super::super::codec::write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        server.read_tls(&rec);
        server.process_new_packets().unwrap();

        let out = server.write_tls();
        let parsed = read_record(&out).unwrap().unwrap();
        let mut cur = ReadCursor::new(parsed.fragment);
        let (ty, body) = read_handshake(&mut cur).unwrap();
        assert_eq!(ty, hs_type::SERVER_HELLO);
        let sh = ServerHello::decode(body).unwrap();
        let reneg = ext::find(
            &sh.extensions,
            crate::tls::codec::ExtensionType::RENEGOTIATION_INFO,
        )
        .expect("renegotiation_info echoed for the SCSV");
        assert_eq!(reneg, &[0u8], "empty renegotiated_connection");
    }

    /// A TLS 1.2 client opted into the strict policy (via
    /// `with_accept_downgrade_sentinel(false)`) MUST abort with
    /// `IllegalParameter` when the `server_random` tail is the RFC 8446
    /// §4.1.3 downgrade sentinel. (The default policy here is permissive
    /// because this is a pure TLS 1.2 client and the sentinel is only
    /// meaningful inside a higher-version fallback chain.)
    #[test]
    fn tls12_client_rejects_downgrade_sentinel() {
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"sentinel-rej-c", b"nonce", &[]);
        let cfg = client_config12(roots).with_accept_downgrade_sentinel(false);
        let mut client = ClientConnection12::new(cfg, "loopback.example", &mut crng).unwrap();
        // Drain the CH so the client is in `WaitServerHello`.
        let _ch_bytes = client.write_tls();

        // Hand-craft an SH whose server_random ends with the 1.3-↓-1.2
        // sentinel. We don't need to drive a real server: the sentinel check
        // fires before suite/extension validation paths that would touch
        // crypto state.
        let mut sr = [0xAAu8; 32];
        sr[24..].copy_from_slice(&[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01]);
        let sh = ServerHello {
            random: sr,
            session_id: Vec::new(),
            cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            extensions: alloc::vec![ext::renegotiation_info_empty()],
        }
        .encode();
        let _ = server_config; // suppress unused warning; we just needed the cert.
        let mut rec: Vec<u8> = Vec::new();
        super::super::codec::write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &sh,
        )
        .unwrap();
        client.read_tls(&rec);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::IllegalParameter)
        ));
    }

    /// A `HelloRequest` (RFC 5246 §7.4.1.1) is a renegotiation prompt. The
    /// TLS 1.2 client refuses renegotiation entirely: mid-handshake it is a
    /// fatal `UnexpectedMessage`; after `Connected` it is ignored and
    /// answered with a warning-level `no_renegotiation` alert (RFC 5746
    /// §4.2), the connection staying open.
    #[test]
    fn tls12_client_rejects_hello_request_post_handshake() {
        // ---- Phase 1: mid-handshake plaintext HR ----
        let (server_config1, server_cert_der1) = rsa_server12();
        let mut roots1 = RootCertStore::new();
        roots1.add_der(server_cert_der1).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"hr-mid-c", b"nonce", &[]);
        let mut client1 = ClientConnection12::new_with_offer(
            client_config12(roots1),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let _ = server_config1; // we don't drive the server in this phase
        let _ = client1.write_tls(); // drain CH
        let hr = HelloRequest.encode();
        let mut rec: Vec<u8> = Vec::new();
        super::super::codec::write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &hr,
        )
        .unwrap();
        client1.read_tls(&rec);
        assert!(matches!(
            client1.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));

        // ---- Phase 2: post-Connected encrypted HR ----
        let (server_config2, server_cert_der2) = rsa_server12();
        let mut roots2 = RootCertStore::new();
        roots2.add_der(server_cert_der2).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"hr-post-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"hr-post-s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng);
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        // Have the server emit an AEAD-encrypted HelloRequest under its
        // outbound crypter. The client ignores it (RFC 5246 §7.4.1.1 "MAY
        // ignore") and answers with a warning `no_renegotiation` alert
        // (RFC 5746 §4.2) instead of failing the connection.
        let hr = HelloRequest.encode();
        server2
            .test_emit_encrypted(ContentType::Handshake, &hr)
            .unwrap();
        let s = server2.write_tls();
        client2.read_tls(&s);
        client2.process_new_packets().unwrap();
        assert!(!client2.is_handshaking(), "the connection stays open");
        assert!(!client2.received_close_notify());

        // Exactly one alert record went out: content type `alert`, carrying
        // a 2-byte body under AES-128-GCM (8-byte explicit nonce + 2 + 16-byte
        // tag = 26).
        let reply = client2.write_tls();
        let rec = super::super::codec::read_record(&reply).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Alert);
        assert_eq!(rec.fragment.len(), 8 + 2 + 16);
        assert_eq!(rec.len, reply.len(), "a single record");
        // The server accepts it as a benign warning (RFC 5246 §7.2.1) — a
        // fatal-level alert would have closed it — and the session keeps
        // carrying data both ways.
        server2.read_tls(&reply);
        server2.process_new_packets().unwrap();
        assert!(!server2.received_close_notify());
        server2.send_application_data(b"still here").unwrap();
        client2.read_tls(&server2.write_tls());
        client2.process_new_packets().unwrap();
        assert_eq!(client2.take_received_plaintext(), b"still here");
        client2.send_application_data(b"and back").unwrap();
        server2.read_tls(&client2.write_tls());
        server2.process_new_packets().unwrap();
        assert_eq!(server2.take_received_plaintext(), b"and back");

        // Further prompts are ignored silently: one warning per connection.
        for _ in 0..3 {
            server2
                .test_emit_encrypted(ContentType::Handshake, &hr)
                .unwrap();
        }
        client2.read_tls(&server2.write_tls());
        client2.process_new_packets().unwrap();
        assert!(
            client2.write_tls().is_empty(),
            "repeated HelloRequests must not queue more alerts"
        );

        // A HelloRequest with a body is malformed (`struct { }`), even
        // post-handshake.
        server2
            .test_emit_encrypted(ContentType::Handshake, &[0u8, 0, 0, 1, 0xAA])
            .unwrap();
        client2.read_tls(&server2.write_tls());
        assert!(matches!(client2.process_new_packets(), Err(Error::Decode)));
    }

    /// RFC 5246 §7.2.1: after sending `close_notify` the sender MUST NOT
    /// send any more data. Both TLS 1.2 engines refuse
    /// `send_application_data` with `InappropriateState` once their own
    /// `close_notify` is queued, keep reading (half-close), and treat a
    /// second `send_close_notify` as a no-op.
    #[test]
    fn tls12_send_after_own_close_notify_is_refused() {
        let (server_config, cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"close12-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"close12-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        client.send_close_notify();
        assert!(matches!(
            client.send_application_data(b"too late"),
            Err(Error::InappropriateState)
        ));
        let flight = client.write_tls();
        let rec = super::super::codec::read_record(&flight).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Alert);
        assert_eq!(
            rec.len,
            flight.len(),
            "exactly one record: the close_notify"
        );
        // Half-close: the client still reads what the server sends first.
        server.send_application_data(b"last words").unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"last words");
        server.read_tls(&flight);
        server.process_new_packets().unwrap();
        assert!(server.received_close_notify());

        server.send_close_notify();
        assert!(matches!(
            server.send_application_data(b"too late"),
            Err(Error::InappropriateState)
        ));
        let _ = server.write_tls();
        server.send_close_notify();
        assert!(
            server.write_tls().is_empty(),
            "second close_notify is a no-op"
        );
    }

    /// Records whose `legacy_version` field is below 0x0301 (SSL 3.0 or
    /// earlier) MUST be rejected at the record layer by both client and
    /// server.
    #[test]
    fn tls12_rejects_pre_tls12_record_version() {
        // ---- Server side ----
        let (server_config, _cert) = rsa_server12();
        let srng = HmacDrbg::<Sha256>::new(b"badver-s", b"nonce", &[]);
        let mut server = ServerConnection12::new(server_config, srng);
        // Feed a record with legacy_version = 0x0300 (SSL 3.0).
        let body = [0u8; 8];
        let mut rec: Vec<u8> = Vec::new();
        rec.push(ContentType::Handshake.as_u8());
        rec.extend_from_slice(&[0x02, 0x00]); // SSL 2.0 (always rejected)
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        server.read_tls(&rec);
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::UnsupportedVersion)
        ));

        // ---- Client side ----
        let mut roots = RootCertStore::new();
        let (_cfg, der) = rsa_server12();
        roots.add_der(der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"badver-c", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_config12(roots), "loopback.example", &mut crng).unwrap();
        let _ = client.write_tls(); // drain CH
        let mut rec: Vec<u8> = Vec::new();
        rec.push(ContentType::Handshake.as_u8());
        rec.extend_from_slice(&[0x02, 0x00]); // SSL 2.0 (always rejected)
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        client.read_tls(&rec);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// RFC 5246 §7.1: exactly one ChangeCipherSpec per direction. A second
    /// one — even with the legal `[0x01]` body — must be rejected with
    /// `UnexpectedMessage`.
    #[test]
    fn tls12_rejects_duplicate_ccs() {
        // Complete a handshake first.
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"dupccs-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"dupccs-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());

        // Post-Connected, the CCS window is closed — any CCS arriving now
        // (legitimate or duplicate) is rejected. This covers the
        // "second CCS" case.
        let mut rec: Vec<u8> = Vec::new();
        super::super::codec::write_record(
            &mut rec,
            ContentType::ChangeCipherSpec,
            ProtocolVersion::TLSv1_2,
            &[0x01],
        )
        .unwrap();
        client.read_tls(&rec);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
    }

    /// RFC 5246 §7.1: a ChangeCipherSpec arriving BEFORE
    /// `ClientKeyExchange` (i.e. before the pending read crypter has been
    /// built) is out-of-order and must be rejected with `UnexpectedMessage`.
    #[test]
    fn tls12_rejects_ccs_before_cke() {
        let (server_config, _cert_der) = rsa_server12();
        let srng = HmacDrbg::<Sha256>::new(b"earlyccs-s", b"nonce", &[]);
        let mut server = ServerConnection12::new(server_config, srng);

        // Drive a normal CH so the server emits the server flight and is
        // now in `WaitClientKeyExchange`.
        let mut crng = HmacDrbg::<Sha256>::new(b"earlyccs-c", b"nonce", &[]);
        let mut roots = RootCertStore::new();
        let (_cfg, der) = rsa_server12();
        roots.add_der(der).unwrap();
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        // Drain the server's flight so the next inbound record is processed
        // afresh.
        let _ = server.write_tls();

        // Now inject a stray CCS — before the client's CKE arrives.
        let mut rec: Vec<u8> = Vec::new();
        super::super::codec::write_record(
            &mut rec,
            ContentType::ChangeCipherSpec,
            ProtocolVersion::TLSv1_2,
            &[0x01],
        )
        .unwrap();
        server.read_tls(&rec);
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
    }

    /// RFC 7507 §4: a fresh TLS 1.2 client does NOT emit `TLS_FALLBACK_SCSV`
    /// (`0x5600`) by default. Opting in via `with_fallback_scsv(true)`
    /// prepends it to the offered suite list. Our 1.2-only server ignores it
    /// (it would only matter to a server that also speaks 1.3).
    #[test]
    fn tls12_fallback_scsv_default_off_and_opt_in() {
        // Default: SCSV is absent from the CH suite list.
        let mut crng = HmacDrbg::<Sha256>::new(b"scsv-off", b"nonce", &[]);
        let cfg = client_config12(RootCertStore::new());
        let mut client = ClientConnection12::new(cfg, "example.com", &mut crng).unwrap();
        let bytes = client.write_tls();
        let rec = read_record(&bytes).unwrap().unwrap();
        let mut cur = ReadCursor::new(rec.fragment);
        let (_ty, body) = read_handshake(&mut cur).unwrap();
        let ch = ClientHello::decode(body).unwrap();
        assert!(
            !ch.cipher_suites.iter().any(|s| s.0 == 0x5600),
            "default client must NOT advertise TLS_FALLBACK_SCSV",
        );

        // Opted in: 0x5600 is the FIRST suite on the wire.
        let mut crng = HmacDrbg::<Sha256>::new(b"scsv-on", b"nonce", &[]);
        let cfg = client_config12(RootCertStore::new()).with_fallback_scsv(true);
        let mut client = ClientConnection12::new(cfg, "example.com", &mut crng).unwrap();
        let bytes = client.write_tls();
        let rec = read_record(&bytes).unwrap().unwrap();
        let mut cur = ReadCursor::new(rec.fragment);
        let (_ty, body) = read_handshake(&mut cur).unwrap();
        let ch = ClientHello::decode(body).unwrap();
        assert_eq!(
            ch.cipher_suites.first().map(|s| s.0),
            Some(0x5600),
            "with_fallback_scsv(true) must prepend TLS_FALLBACK_SCSV",
        );

        // The server still accepts an SCSV-bearing CH (we are at our cap).
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"scsv-full-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"scsv-full-s", b"nonce", &[]);
        let mut client = ClientConnection12::new(
            client_config12(roots).with_fallback_scsv(true),
            "loopback.example",
            &mut crng,
        )
        .unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
    }

    // ----- RFC 7627 Extended Master Secret (HIGH #6) -----

    /// Drives a fresh loopback handshake (with the server unmodified) and
    /// returns the connected client/server pair. Panics on any handshake
    /// error.
    fn drive_ems_handshake() -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
        let (server_config, cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"ems-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ems-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    /// EMS happy path: a fresh loopback handshake negotiates EMS on both
    /// sides and the derived master_secret bytes agree.
    #[test]
    fn tls12_ems_handshake_negotiates_extension() {
        let (client, server) = drive_ems_handshake();
        assert!(client.ems_negotiated(), "client must see EMS echoed");
        assert!(server.ems_negotiated(), "server must have echoed EMS");
        let cm = client.master_secret().expect("client master");
        let sm = server.master_secret().expect("server master");
        assert_eq!(cm, sm, "EMS-derived master must agree across peers");
    }

    /// When both peers offer EMS, the handshake completes under the EMS
    /// derivation. This is essentially `tls12_ems_handshake_negotiates_extension`
    /// retained as a separate guard against regressions in the "both sides
    /// agree on a key block under EMS" path.
    #[test]
    fn tls12_ems_required_when_offered_by_both() {
        let (client, server) = drive_ems_handshake();
        assert!(client.ems_negotiated());
        assert!(server.ems_negotiated());
        // Application data flows under the EMS-derived keys.
        let mut c = client;
        let mut s = server;
        c.send_application_data(b"ems-ping").unwrap();
        let out = c.write_tls();
        s.read_tls(&out);
        s.process_new_packets().unwrap();
        assert_eq!(s.take_received_plaintext(), b"ems-ping");
    }

    /// Drives a TLS 1.2 loopback with `record_size_limit` advertised by the
    /// client (`client_limit`) and configured on the server (`server_limit`).
    fn rsl_loopback_12(
        client_limit: Option<u16>,
        server_limit: Option<u16>,
        tag: &[u8],
    ) -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
        let (mut server_config, cert_der) = rsa_server12();
        if let Some(l) = server_limit {
            server_config = server_config.with_record_size_limit(l);
        }
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut cfg = client_config12(roots);
        if let Some(l) = client_limit {
            cfg = cfg.with_record_size_limit(l);
        }
        let mut crng = HmacDrbg::<Sha256>::new(tag, b"client", &[]);
        let srng = HmacDrbg::<Sha256>::new(tag, b"server", &[]);
        let mut client = ClientConnection12::new(cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    /// RFC 8449 §4 on TLS 1.2: the limit is the plaintext fragment length.
    /// With `record_size_limit = 256` negotiated, a 256-byte server record
    /// passes and a 300-byte one is refused with `record_overflow`; the
    /// server's own writes are fragmented to the client's limit.
    #[test]
    fn tls12_record_size_limit_enforced_on_receive_and_honoured_on_send() {
        use crate::tls::codec::read_record;
        let (mut client, mut server) = rsl_loopback_12(Some(256), Some(256), b"rsl12-rx");

        let ok = alloc::vec![0x44u8; 256];
        server
            .emit_unfragmented_application_data_for_test(&ok)
            .unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), ok);

        // A regular write of 700 bytes is split into ⌈700/256⌉ = 3 records.
        let payload = alloc::vec![0x55u8; 700];
        server.send_application_data(&payload).unwrap();
        let s = server.write_tls();
        let (mut off, mut records) = (0, 0);
        while let Some(rec) = read_record(&s[off..]).unwrap() {
            records += 1;
            off += rec.len;
        }
        assert_eq!(records, 3);
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), payload);

        let too_big = alloc::vec![0x66u8; 300];
        server
            .emit_unfragmented_application_data_for_test(&too_big)
            .unwrap();
        client.read_tls(&server.write_tls());
        let err = client.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");

        // And the server enforces the limit it echoed on the client's records.
        let (mut client, mut server) = rsl_loopback_12(Some(256), Some(256), b"rsl12-rx-s");
        client
            .emit_unfragmented_application_data_for_test(&too_big)
            .unwrap();
        server.read_tls(&client.write_tls());
        let err = server.process_new_packets().unwrap_err();
        assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");
    }

    /// TLS 1.2: a server without a configured limit never echoes the
    /// extension, so the client's advertisement imposes no receive-side
    /// limit.
    #[test]
    fn tls12_record_size_limit_not_enforced_unless_negotiated() {
        let (mut client, mut server) = rsl_loopback_12(Some(256), None, b"rsl12-unneg");
        let big = alloc::vec![0x77u8; 4000];
        server
            .emit_unfragmented_application_data_for_test(&big)
            .unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), big);
    }

    /// Legacy fallback: the server is pinned NOT to echo EMS. The client
    /// offers EMS but completes the handshake under the legacy
    /// (randoms-only) derivation. Documents the "preserve existing
    /// behaviour" policy; a future commit may enforce EMS.
    #[test]
    fn tls12_legacy_fallback_when_server_omits_ems() {
        let (server_config, cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"ems-fallback-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ems-fallback-s", b"nonce", &[]);
        // Both peers opt out of the EMS requirement so the legacy
        // randoms-only PRF path can complete (test documents that path).
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots).with_require_ems(false),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let server_config = server_config.with_require_ems(false);
        let mut server = ServerConnection12::new(server_config, srng);
        // Server pretends it doesn't support EMS — silently skips the echo.
        server.test_force_no_ems = true;

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(!client.ems_negotiated());
        assert!(!server.ems_negotiated());
        // The master_secrets still agree — both peers used the same legacy
        // PRF inputs.
        assert_eq!(client.master_secret(), server.master_secret());
    }

    /// RFC 7627 §5.3 happy path: an EMS-bound session resumes under EMS.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_resumption_ems_to_ems() {
        let ticket_key = [0x77u8; 32];

        // Phase 1: fresh EMS handshake; harvest a session ticket.
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config.with_ticket_key(ticket_key);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"ems-rt-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ems-rt-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(client.ems_negotiated() && server.ems_negotiated());
        let session = client.take_session().expect("ticket issued");
        assert!(session.ems_used, "stored session must record EMS");

        // Phase 2: resume.
        let (server_config2, _) = rsa_server12();
        let server_config2 = server_config2.with_ticket_key(ticket_key);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der).unwrap();
        let mut crng2 = HmacDrbg::<Sha256>::new(b"ems-rt-2c", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"ems-rt-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng2);
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(client2.did_resume() && server2.did_resume());
        assert!(client2.ems_negotiated() && server2.ems_negotiated());
    }

    /// RFC 7627 §5.3: an EMS-bound session that resumes against a server
    /// stripping the EMS echo MUST abort with `IllegalParameter`. This is
    /// the cross-EMS-resumption guard.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_resumption_cross_ems_aborts() {
        let ticket_key = [0x77u8; 32];

        // Phase 1: fresh EMS handshake.
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config.with_ticket_key(ticket_key);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"cross-ems-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"cross-ems-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        let session = client.take_session().expect("ticket");
        assert!(session.ems_used);

        // Phase 2: server NOW pretends to not support EMS. The client
        // presents an EMS-bound ticket; the server's stripping flips the
        // expected EMS bit, the gate fires, and the handshake aborts.
        let (server_config2, _) = rsa_server12();
        let server_config2 = server_config2.with_ticket_key(ticket_key);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der).unwrap();
        let mut crng2 = HmacDrbg::<Sha256>::new(b"cross-ems-2c", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"cross-ems-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng2);
        server2.test_force_no_ems = true;

        // Drive until either side errors.
        let mut client_err: Option<crate::tls::Error> = None;
        let mut server_err: Option<crate::tls::Error> = None;
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                if let Err(e) = server2.process_new_packets() {
                    server_err = Some(e);
                    break;
                }
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                if let Err(e) = client2.process_new_packets() {
                    client_err = Some(e);
                    break;
                }
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        // The client detects the mismatch first (server's SH is the message
        // that omits EMS, and the client's `on_server_hello` runs the gate).
        assert!(
            matches!(client_err, Some(crate::tls::Error::IllegalParameter))
                || matches!(server_err, Some(crate::tls::Error::IllegalParameter)),
            "expected IllegalParameter, got client={client_err:?} server={server_err:?}",
        );
    }

    /// RFC 7627 §5.3: a legacy session (no EMS) resumes under legacy
    /// derivation; the EMS bit stays `false` on both sides.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_resumption_legacy_to_legacy() {
        let ticket_key = [0x77u8; 32];

        // Phase 1: both peers opt out of the EMS requirement; server
        // also forces NO EMS so the fresh handshake stays legacy. The
        // client still offers EMS, but the server doesn't echo.
        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config
            .with_ticket_key(ticket_key)
            .with_require_ems(false);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"legacy-rt-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"legacy-rt-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots).with_require_ems(false),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        server.test_force_no_ems = true;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.ems_negotiated() && !server.ems_negotiated());
        let session = client.take_session().expect("ticket");
        assert!(!session.ems_used, "legacy session ticket records ems=false");

        // Phase 2: again forcing no EMS — legacy resume. Both peers
        // again opt out of the EMS requirement.
        let (server_config2, _) = rsa_server12();
        let server_config2 = server_config2
            .with_ticket_key(ticket_key)
            .with_require_ems(false);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der).unwrap();
        let mut crng2 = HmacDrbg::<Sha256>::new(b"legacy-rt-2c", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"legacy-rt-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2)
                .with_session(session)
                .with_require_ems(false),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng2);
        server2.test_force_no_ems = true;
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2.process_new_packets().unwrap();
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(client2.did_resume() && server2.did_resume());
        assert!(!client2.ems_negotiated() && !server2.ems_negotiated());
    }

    /// T12-F2 — RFC 7627 §5.3: a legacy (no-EMS) ticket presented by a
    /// ClientHello that offers EMS "MUST NOT" be resumed, but the server
    /// "SHOULD fall back to a full handshake" rather than abort — the client
    /// upgraded, which is not an attack (the attack direction, an EMS ticket
    /// with the extension stripped, still aborts: see
    /// `tls12_resumption_cross_ems_aborts`). The server used to send
    /// `illegal_parameter` here. Phase 1 issues a legacy ticket (server
    /// forced not to echo EMS); phase 2 presents it to a server that does
    /// echo EMS: a full EMS handshake completes and nothing resumed.
    // Session tickets need a wall clock (see `tls12_resumption_legacy_to_legacy`).
    #[cfg(feature = "std")]
    #[test]
    fn tls12_legacy_ticket_with_ems_hello_falls_back_to_full_handshake() {
        let ticket_key = [0x77u8; 32];

        let (server_config, cert_der) = rsa_server12();
        let server_config = server_config
            .with_ticket_key(ticket_key)
            .with_require_ems(false);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"legacy-up-1c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"legacy-up-1s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots).with_require_ems(false),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        server.test_force_no_ems = true;
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.ems_negotiated() && !server.ems_negotiated());
        let session = client.take_session().expect("ticket");
        assert!(!session.ems_used);

        // Phase 2: the server now supports EMS (no forcing) and the client
        // offers it as always.
        let (server_config2, _) = rsa_server12();
        let server_config2 = server_config2
            .with_ticket_key(ticket_key)
            .with_require_ems(false);
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der).unwrap();
        let mut crng2 = HmacDrbg::<Sha256>::new(b"legacy-up-2c", b"nonce", &[]);
        let srng2 = HmacDrbg::<Sha256>::new(b"legacy-up-2s", b"nonce", &[]);
        let mut client2 = ClientConnection12::new_with_offer(
            client_config12(roots2)
                .with_session(session)
                .with_require_ems(false),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection12::new(server_config2, srng2);
        for _ in 0..16 {
            let c = client2.write_tls();
            if !c.is_empty() {
                server2.read_tls(&c);
                server2
                    .process_new_packets()
                    .expect("legacy ticket + EMS hello must not abort");
            }
            let s = server2.write_tls();
            if !s.is_empty() {
                client2.read_tls(&s);
                client2.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client2.is_handshaking() && !server2.is_handshaking());
        assert!(
            !client2.did_resume() && !server2.did_resume(),
            "a no-EMS session must not resume under EMS"
        );
        assert!(client2.ems_negotiated() && server2.ems_negotiated());
        assert_eq!(client2.master_secret(), server2.master_secret());
    }

    /// An RSA-CA-signed P-256 leaf, returning the server config (chain
    /// already installed), the root DER (for the client's trust store), and
    /// the leaf DER. Used to drive the OCSP-staple tests below, which
    /// require a real two-cert chain so the validator has a separate issuer
    /// to recover.
    #[allow(clippy::type_complexity)]
    fn ca_signed_ecdsa_leaf_12() -> (ServerConfig12, Vec<u8>, Vec<u8>) {
        let ca_key = rsa_test_key_a();
        let ca_name = DistinguishedName::common_name("Stapling12 Test CA");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let root = Certificate::self_signed(&ca_key, &ca_name, &validity, 1, true).unwrap();

        let mut rng = HmacDrbg::<Sha256>::new(b"stapling12-leaf", b"nonce", &[]);
        let leaf_key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let leaf = Certificate::issue_general(
            &CertSigner::Rsa(&BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap()),
            &ca_name,
            &DistinguishedName::common_name("loopback.example"),
            &crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity,
            7,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
        let cfg = ServerConfig12::with_ecdsa(chain, leaf_key);
        (cfg, root.to_der().to_vec(), leaf.to_der().to_vec())
    }

    fn drive_until_client_error_12(
        client: &mut ClientConnection12,
        server: &mut ServerConnection12<HmacDrbg<Sha256>>,
    ) -> crate::tls::Error {
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                let _ = server.process_new_packets();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                if let Err(e) = client.process_new_packets() {
                    return e;
                }
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        panic!("client did not error");
    }

    /// TLS 1.2: server staples a `good` OCSP response — handshake completes
    /// and the client surfaces the response via `peer_ocsp_response`.
    #[test]
    fn tls12_stapled_ocsp_good() {
        use crate::x509::OcspResponseBuilder;
        let (mut server_config, root_der, leaf_der) = ca_signed_ecdsa_leaf_12();
        let ca_signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let ca_signer = CertSigner::Rsa(&ca_signer_key);
        let leaf = Certificate::from_der(leaf_der).unwrap();
        let root = Certificate::from_der(root_der.clone()).unwrap();
        let resp = OcspResponseBuilder::good(
            &leaf,
            &root,
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2026, 6, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(&ca_signer)
        .unwrap();
        let der = resp.to_der().to_vec();
        server_config = server_config.with_stapled_ocsp_response(der.clone());

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut cfg = client_config12(roots);
        cfg.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-good-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-good-s", b"nonce", &[]);
        let mut client = ClientConnection12::new(cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
        assert_eq!(client.peer_ocsp_response().map(|v| v.to_vec()), Some(der));
    }

    /// An RSA CA (`rsa_test_key_a`) signing an RSA leaf (`rsa_test_key_b`)
    /// for `loopback.example`, plus the root and leaf DER. The legacy CBC
    /// suites are all RSA-authenticated, so the ECDSA stapling fixture above
    /// cannot drive them.
    #[cfg(feature = "tls-legacy")]
    fn ca_signed_rsa_leaf_12() -> (ServerConfig12, Vec<u8>, Vec<u8>) {
        let ca_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let ca_name = DistinguishedName::common_name("Legacy Stapling Test CA");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let root = Certificate::self_signed_general(
            &CertSigner::Rsa(&ca_key),
            &ca_name,
            &validity,
            1,
            true,
            &[],
        )
        .unwrap();
        let leaf_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&crate::test_util::rsa_test_key_b().to_pkcs1_der())
                .unwrap();
        let leaf = Certificate::issue_general(
            &CertSigner::Rsa(&ca_key),
            &ca_name,
            &DistinguishedName::common_name("loopback.example"),
            &crate::x509::AnyPublicKey::Rsa(leaf_key.public_key()),
            &validity,
            9,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
        let cfg = ServerConfig12::with_rsa(chain, leaf_key);
        (cfg, root.to_der().to_vec(), leaf.to_der().to_vec())
    }

    /// TLS 1.0/1.1 (`tls-legacy`): the server staples a `good` OCSP response
    /// on the legacy path — the client accepts the `CertificateStatus`
    /// between `Certificate` and `ServerKeyExchange` / `ServerHelloDone`
    /// (RFC 6066 §8) and surfaces the response. Before this the legacy
    /// client aborted with `unexpected_message`.
    #[cfg(feature = "tls-legacy")]
    fn run_legacy_stapled(suite: CipherSuite, version: crate::tls::ProtocolVersion) {
        use crate::x509::OcspResponseBuilder;
        let (mut server_config, root_der, leaf_der) = ca_signed_rsa_leaf_12();
        let ca_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let leaf = Certificate::from_der(leaf_der).unwrap();
        let root = Certificate::from_der(root_der.clone()).unwrap();
        let resp = OcspResponseBuilder::good(
            &leaf,
            &root,
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2026, 6, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(&CertSigner::Rsa(&ca_key))
        .unwrap();
        let der = resp.to_der().to_vec();
        server_config = server_config
            .with_stapled_ocsp_response(der.clone())
            .with_min_version(crate::tls::ProtocolVersion::TLSv1_0);

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut cfg = client_config12(roots)
            .with_min_version(version)
            .with_max_version(version);
        cfg.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"legacy-ocsp-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"legacy-ocsp-s", b"nonce", &[]);
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[suite],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client did not finish");
        assert!(!server.is_handshaking(), "server did not finish");
        assert_eq!(client.negotiated_protocol_version(), Some(version));
        assert_eq!(client.peer_ocsp_response().map(|v| v.to_vec()), Some(der));

        client.send_application_data(b"stapled ping").unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"stapled ping");
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_stapled_ocsp_ecdhe_rsa() {
        run_legacy_stapled(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_0,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls10_stapled_ocsp_static_rsa() {
        run_legacy_stapled(
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_0,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_stapled_ocsp_ecdhe_rsa() {
        run_legacy_stapled(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls11_stapled_ocsp_static_rsa() {
        run_legacy_stapled(
            CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
            crate::tls::ProtocolVersion::TLSv1_1,
        );
    }

    /// TLS 1.2: server staples a `revoked` OCSP response → client rejects
    /// with `CertificateRevoked`.
    #[test]
    fn tls12_stapled_ocsp_revoked() {
        use crate::x509::OcspResponseBuilder;
        let (mut server_config, root_der, leaf_der) = ca_signed_ecdsa_leaf_12();
        let ca_signer_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let ca_signer = CertSigner::Rsa(&ca_signer_key);
        let leaf = Certificate::from_der(leaf_der).unwrap();
        let root = Certificate::from_der(root_der.clone()).unwrap();
        let resp = OcspResponseBuilder::revoked(
            &leaf,
            &root,
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2026, 6, 1, 0, 0, 0)),
            Time::utc(2026, 3, 15, 0, 0, 0),
            None,
        )
        .unwrap()
        .sign(&ca_signer)
        .unwrap();
        server_config = server_config.with_stapled_ocsp_response(resp.to_der().to_vec());

        let mut roots = RootCertStore::new();
        roots.add_der(root_der).unwrap();
        let mut cfg = client_config12(roots);
        cfg.verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

        let mut crng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-rev-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-rev-s", b"nonce", &[]);
        let mut client = ClientConnection12::new(cfg, "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        assert_eq!(
            drive_until_client_error_12(&mut client, &mut server),
            crate::tls::Error::CertificateRevoked
        );
    }
}

// `WriterKeyLog` writes through `std::io::Write`.
#[cfg(all(test, feature = "std"))]
mod keylog_loopback_tests {
    //! Loopback tests for the SSLKEYLOGFILE plumbing on TLS 1.2 and TLS 1.3.

    use super::{
        ClientConfig, ClientConfig12, ClientConnection, ClientConnection12, ServerConfig,
        ServerConfig12, ServerConnection, ServerConnection12,
    };
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::test_util::rsa_test_key_a;
    use crate::tls::RootCertStore;
    use crate::tls::codec::{CipherSuite, NamedGroup};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::vec::Vec;

    fn rsa_server() -> (ServerConfig, Vec<u8>) {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        (ServerConfig::with_rsa(alloc::vec![der.clone()], boxed), der)
    }

    /// SSLKEYLOGFILE plumbing for TLS 1.3: a client + server pair share a
    /// `Vec<u8>`-backed [`crate::tls::WriterKeyLog`] and the buffer ends up
    /// containing every standard label twice (once from each peer), with
    /// matching secret bytes on each pair of lines.
    #[test]
    fn keylog_tls13_loopback_agrees() {
        use crate::tls::WriterKeyLog;
        use alloc::collections::BTreeMap;
        use alloc::string::ToString;
        use alloc::sync::Arc;

        let (mut server_config, cert_der) = rsa_server();
        let buf: Vec<u8> = Vec::new();
        let sink = Arc::new(WriterKeyLog::new(buf));
        // Inject the same sink on both sides.
        server_config.key_log = Some(sink.clone());

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"kl-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"kl-server", b"nonce", &[]);
        let mut client_config = ClientConfig::new(roots);
        client_config.key_log = Some(sink.clone());
        let mut client = ClientConnection::new_with_offer(
            client_config,
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // Drain the shared buffer. We have to dance with `Arc::try_unwrap`:
        // both endpoints hold a clone, so two refs remain even after we
        // drop the connections. Drop them first.
        drop(client);
        drop(server);
        let log_text: alloc::string::String = {
            // One Arc<WriterKeyLog<Vec<u8>>> remains here (the test owns
            // it), so we can lock and read.
            let buf = sink.writer_lock_for_test();
            core::str::from_utf8(&buf).unwrap().to_string()
        };

        // We expect each label to appear exactly twice, and the (label,
        // secret) pair to agree between the two appearances.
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
            // <label> <cr_hex> <secret_hex>
            assert_eq!(parts[1].len(), 64, "client_random hex len wrong: {line}");
            per_label.entry(parts[0]).or_default().push(parts[2]);
        }
        for label in want_labels {
            let entries = per_label
                .get(label)
                .unwrap_or_else(|| panic!("missing label {label} in keylog:\n{log_text}"));
            assert_eq!(
                entries.len(),
                2,
                "expected {label} to appear twice, got {}",
                entries.len()
            );
            assert_eq!(
                entries[0], entries[1],
                "client/server disagree on {label}: {} vs {}",
                entries[0], entries[1]
            );
        }
    }

    /// SSLKEYLOGFILE plumbing for TLS 1.2: client + server pair share a
    /// sink; the buffer contains exactly two `CLIENT_RANDOM <cr> <master>`
    /// lines (one per peer) whose master secrets match.
    #[test]
    fn keylog_tls12_loopback_agrees() {
        use crate::tls::WriterKeyLog;
        use alloc::sync::Arc;

        let mut crng = HmacDrbg::<Sha256>::new(b"kl12-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"kl12-server", b"nonce", &[]);

        // Generate an ECDSA P-256 server cert.
        let mut keyrng = HmacDrbg::<Sha256>::new(b"kl12-key", b"nonce", &[]);
        let key = crate::ec::BoxedEcdsaPrivateKey::generate(crate::ec::CurveId::P256, &mut keyrng);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("kl12.example"),
            &validity,
            1,
            false,
            &["kl12.example"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let buf: Vec<u8> = Vec::new();
        let sink = Arc::new(WriterKeyLog::new(buf));

        let mut server_config = ServerConfig12::with_ecdsa(alloc::vec![cert_der.clone()], key);
        server_config.key_log = Some(sink.clone());

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();

        let mut client_config = ClientConfig12::new(roots);
        client_config.key_log = Some(sink.clone());

        let mut client = ClientConnection12::new(client_config, "kl12.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);

        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        drop(client);
        drop(server);
        let log_text: alloc::string::String = {
            let buf = sink.writer_lock_for_test();
            core::str::from_utf8(&buf).unwrap().into()
        };

        let lines: Vec<&str> = log_text.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "expected 2 CLIENT_RANDOM lines, got {lines:?}"
        );
        for line in &lines {
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            assert_eq!(parts.len(), 3, "malformed CLIENT_RANDOM line: {line}");
            assert_eq!(parts[0], "CLIENT_RANDOM");
            assert_eq!(parts[1].len(), 64);
            assert_eq!(parts[2].len(), 96); // 48-byte master_secret
        }
        // Both peers must report the same master.
        let secret0 = lines[0].split_ascii_whitespace().nth(2).unwrap();
        let secret1 = lines[1].split_ascii_whitespace().nth(2).unwrap();
        assert_eq!(
            secret0, secret1,
            "client/server disagree on TLS 1.2 master_secret"
        );
    }
}

/// A plaintext HelloRetryRequest record (AES_128_GCM_SHA256, TLS 1.3) whose
/// `key_share` selects `selected_group`. Shared by the audit regression tests.
#[cfg(test)]
fn synthetic_hrr_record_for_audit(selected_group: crate::tls::codec::NamedGroup) -> Vec<u8> {
    use crate::tls::codec::{CipherSuite, ExtensionType, ServerHello, put_u16, write_record};
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, selected_group.0);
    let sh = ServerHello {
        random: crate::tls::codec::HRR_RANDOM,
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::KEY_SHARE, ks_body),
        ],
    };
    let body = sh.encode();
    let mut out = Vec::new();
    write_record(
        &mut out,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &body,
    )
    .unwrap();
    out
}

/// Regression tests for the TLS-engine security audit findings.
#[cfg(test)]
mod audit_regression_tests {
    use super::test_fixtures::{client_config, client_config12};
    use super::{ClientConnection, ServerConfig, ServerConnection};
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::test_util::rsa_test_key_a;
    use crate::tls::codec::{CipherSuite, NamedGroup};
    use crate::tls::{Error, RootCertStore};
    use crate::x509::{Certificate, DistinguishedName, Time, Validity};
    use alloc::vec::Vec;

    fn rsa_server() -> (ServerConfig, Vec<u8>) {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        (ServerConfig::with_rsa(alloc::vec![der.clone()], boxed), der)
    }

    /// Drives both engines to the end of the handshake.
    fn pump(client: &mut ClientConnection, server: &mut ServerConnection<HmacDrbg<Sha256>>) {
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets().unwrap();
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets().unwrap();
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
    }

    fn connected_pair(
        server_config: ServerConfig,
        cert_der: Vec<u8>,
        tag: &[u8],
    ) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
        let srng = HmacDrbg::<Sha256>::new(tag, b"s", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        pump(&mut client, &mut server);
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    /// RFC 8446 §4.4.3: a client `CertificateVerify` MUST use a scheme the
    /// server offered in its `CertificateRequest`. The server used to run
    /// straight into signature verification for any scheme, so an unoffered
    /// one must be refused with `illegal_parameter` before any verification
    /// work. The forgery names `ecdsa_sha1` (0x0203): well-formed, never
    /// offered, and outside the `rsa_pkcs1_*` family that a separate gate
    /// refuses — every scheme the registry can verify is now in the default
    /// offer, so an offered-list gap cannot be staged with a registered
    /// scheme. (The client engine never produces such a message itself, so
    /// the CertificateVerify is forged at the server.)
    #[cfg(feature = "std")]
    #[test]
    fn server_rejects_client_cert_verify_scheme_it_did_not_offer() {
        use crate::tls::ClientCertConfig;
        const ECDSA_SHA1: u16 = 0x0203;

        let (server_config, server_cert_der) = rsa_server();
        let (client_cert_der, _client_key) = ed25519_client_cert(b"cv-scheme");
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config.with_client_auth(server_roots, true);
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        // An external client key: the client emits its Certificate and then
        // suspends for the signature, leaving the server exactly at
        // `WaitClientCertVerify`.
        let cc = ClientCertConfig::with_external(
            alloc::vec![client_cert_der],
            alloc::vec![crate::tls::codec::SignatureScheme::ED25519.0],
        );
        let mut crng = HmacDrbg::<Sha256>::new(b"cv-scheme-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"cv-scheme-s", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_client_cert(cc),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        let ch = client.write_tls();
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(
            client.pending_signature().is_some(),
            "client must be suspended for its CertificateVerify"
        );
        let cert_flight = client.write_tls();
        server.read_tls(&cert_flight);
        server.process_new_packets().unwrap();

        // A CertificateVerify under an unoffered scheme, with a signature
        // that would never verify: the scheme gate must fire first.
        let mut forged = alloc::vec![crate::tls::codec::hs_type::CERTIFICATE_VERIFY, 0, 0, 68];
        forged.extend_from_slice(&ECDSA_SHA1.to_be_bytes());
        forged.extend_from_slice(&64u16.to_be_bytes());
        forged.extend_from_slice(&[0x5au8; 64]);
        let err = server.handle_handshake_for_test(forged).unwrap_err();
        assert!(
            matches!(err, Error::IllegalParameter),
            "an unoffered CertificateVerify scheme must be illegal_parameter, got {err:?}"
        );
    }

    /// RFC 8446 §4.2.3 ties `rsa_pss_rsae_*` to an `rsaEncryption` SPKI and
    /// `rsa_pss_pss_*` to an `id-RSASSA-PSS` one. Both families are offered
    /// in the CertificateRequest, so a client `CertificateVerify` under the
    /// wrong family for its leaf passes the offered-scheme gate and must be
    /// refused as a key/scheme mismatch (`PeerMisbehaved`) before any
    /// signature is checked — in both directions. (The client engine never
    /// produces such a message, so it is forged at the server.)
    #[cfg(feature = "std")]
    #[test]
    fn server_rejects_client_cert_verify_under_the_wrong_rsa_pss_family() {
        use crate::tls::ClientCertConfig;
        use crate::tls::codec::SignatureScheme;
        use crate::x509::{CertSigner, PssHash};

        let client_key = crate::test_util::rsa_test_key_b();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("pss-family-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let rsae_cert = Certificate::self_signed(&client_key, &name, &validity, 1, false)
            .unwrap()
            .to_der()
            .to_vec();
        let pss_cert = Certificate::self_signed_general(
            &CertSigner::RsaPss(&boxed, PssHash::Sha256),
            &name,
            &validity,
            2,
            false,
            &[],
        )
        .unwrap()
        .to_der()
        .to_vec();
        // (client leaf, scheme the external key advertises, forged scheme).
        let cases = [
            (
                rsae_cert,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_PSS_SHA256,
            ),
            (
                pss_cert,
                SignatureScheme::RSA_PSS_PSS_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
            ),
        ];
        for (client_cert_der, honest, forged_scheme) in cases {
            let (server_config, server_cert_der) = rsa_server();
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            let server_config = server_config.with_client_auth(server_roots, true);
            let mut roots = RootCertStore::new();
            roots.add_der(server_cert_der).unwrap();
            // An external client key: the client emits its Certificate and
            // suspends for the signature, leaving the server at
            // `WaitClientCertVerify`.
            let cc = ClientCertConfig::with_external(
                alloc::vec![client_cert_der],
                alloc::vec![honest.0],
            );
            let mut crng = HmacDrbg::<Sha256>::new(b"pss-family-c", b"nonce", &[]);
            let srng = HmacDrbg::<Sha256>::new(b"pss-family-s", b"nonce", &[]);
            let mut client = ClientConnection::new_with_offer(
                client_config(roots).with_client_cert(cc),
                "loopback.example",
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection::new(server_config, srng);
            let ch = client.write_tls();
            server.read_tls(&ch);
            server.process_new_packets().unwrap();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();
            assert!(client.pending_signature().is_some());
            let cert_flight = client.write_tls();
            server.read_tls(&cert_flight);
            server.process_new_packets().unwrap();

            // The wrong family for the leaf: refused as a mismatch, not as a
            // bad signature (the garbage signature is never examined).
            let mut forged = alloc::vec![crate::tls::codec::hs_type::CERTIFICATE_VERIFY, 0, 1, 4];
            forged.extend_from_slice(&forged_scheme.0.to_be_bytes());
            forged.extend_from_slice(&256u16.to_be_bytes());
            forged.extend_from_slice(&[0x5au8; 256]);
            let err = server.handle_handshake_for_test(forged).unwrap_err();
            assert!(
                matches!(err, Error::PeerMisbehaved),
                "{forged_scheme:?} under this leaf must be PeerMisbehaved, got {err:?}"
            );
        }
    }

    /// RFC 8446 §4.4.4: "Recipients of Finished messages MUST verify that
    /// the contents are correct and if incorrect MUST terminate the
    /// connection with a decrypt_error alert." The engines answered a bad
    /// `verify_data` with `handshake_failure`.
    #[cfg(feature = "std")]
    #[test]
    fn finished_mismatch_is_decrypt_error() {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"fin-mismatch-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"fin-mismatch-s", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        let ch = client.write_tls();
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        let _flight = server.write_tls();

        // The server now awaits the client Finished: hand it one whose
        // verify_data is garbage (well-formed, wrong MAC).
        let mut forged = alloc::vec![crate::tls::codec::hs_type::FINISHED, 0, 0, 32];
        forged.extend_from_slice(&[0u8; 32]);
        let err = server.handle_handshake_for_test(forged).unwrap_err();
        assert!(
            matches!(err, Error::DecryptError),
            "a bad Finished must be decrypt_error, got {err:?}"
        );
    }

    /// RFC 8446 §6.1: "Any data received after a closure alert has been
    /// received MUST be ignored." Records coalesced behind the peer's
    /// `close_notify` — or fed after it — used to be decrypted and handed to
    /// the application, and a handshake message there even produced an
    /// alert.
    #[test]
    fn data_after_close_notify_is_ignored() {
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"after-close");

        // Server: close_notify, then (illegally) more application data and
        // a KeyUpdate, all in one flight. `send_application_data` itself
        // refuses after close_notify (RFC 8446 §6.1), so the illegal record
        // is forced out through the raw test hook.
        server.send_close_notify();
        server.emit_unfragmented_application_data_for_test(b"after close");
        server.request_key_update().unwrap();
        let flight = server.write_tls();
        client.read_tls(&flight);
        client.process_new_packets().unwrap();
        assert!(client.received_close_notify());
        assert!(
            client.take_received_plaintext().is_empty(),
            "data behind close_notify must not reach the application"
        );
        assert!(
            client.write_tls().is_empty(),
            "nothing behind close_notify may be answered (no KeyUpdate reply, no alert)"
        );

        // Later bytes are ignored just the same.
        server.emit_unfragmented_application_data_for_test(b"still after close");
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(client.take_received_plaintext().is_empty());
        assert!(client.write_tls().is_empty());

        // And symmetrically on the server.
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"after-close-s");
        client.send_close_notify();
        client.emit_unfragmented_application_data_for_test(b"after close");
        client.read_tls(&[]);
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert!(server.received_close_notify());
        assert!(server.take_received_plaintext().is_empty());
        assert!(server.write_tls().is_empty());
    }

    /// RFC 8446 §6.1 / RFC 5246 §7.2.1: after sending `close_notify` the
    /// sender MUST NOT send any more data. `send_application_data` refuses
    /// with `InappropriateState` on every engine once our own `close_notify`
    /// is queued, while the read side stays open (half-close): data the peer
    /// sends before its own `close_notify` is still delivered.
    #[test]
    fn send_after_own_close_notify_is_refused() {
        // ---- TLS 1.3, both roles ----
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"close-then-send");
        client.send_close_notify();
        assert!(matches!(
            client.send_application_data(b"too late"),
            Err(Error::InappropriateState)
        ));
        // Only the close_notify went out.
        let flight = client.write_tls();
        let rec = super::super::codec::read_record(&flight).unwrap().unwrap();
        assert_eq!(
            rec.len,
            flight.len(),
            "exactly one record: the close_notify"
        );
        // Half-close: the client still reads what the server sends.
        server.send_application_data(b"last words").unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"last words");
        server.read_tls(&flight);
        server.process_new_packets().unwrap();
        assert!(server.received_close_notify());
        server.send_close_notify();
        assert!(matches!(
            server.send_application_data(b"too late"),
            Err(Error::InappropriateState)
        ));
        // Idempotent: a second close_notify queues nothing further.
        let _ = server.write_tls();
        server.send_close_notify();
        assert!(server.write_tls().is_empty());
    }

    /// MEDIUM 2(b) — the transcript must stop growing once the handshake is
    /// done. Post-handshake `KeyUpdate` / `NewSessionTicket` bytes are not an
    /// input to any transcript hash, so buffering them let a peer grow our
    /// heap five bytes at a time for the life of the connection, with no
    /// ceiling and nothing ever reclaimed.
    #[test]
    fn post_handshake_messages_do_not_grow_the_transcript() {
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"ku-transcript");

        assert_eq!(
            server.transcript_len_for_test(),
            0,
            "the transcript buffer is released at the Connected transition"
        );
        assert_eq!(client.transcript_len_for_test(), 0);

        for _ in 0..8 {
            client.request_key_update().unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            server.process_new_packets().unwrap();
            let s = server.write_tls();
            client.read_tls(&s);
            client.process_new_packets().unwrap();
        }
        assert_eq!(server.transcript_len_for_test(), 0);
        assert_eq!(client.transcript_len_for_test(), 0);
    }

    /// MEDIUM 2(a) — an unbounded `KeyUpdate` flood is amplification: each
    /// inbound `update_requested` makes us derive two secrets, run an AEAD
    /// key schedule and queue a reply the peer never has to read. Past a
    /// small bound the connection must fail rather than keep answering.
    #[test]
    fn key_update_flood_is_rate_limited() {
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"ku-flood");

        let mut err = None;
        for _ in 0..200 {
            client.request_key_update().unwrap();
            let c = client.write_tls();
            server.read_tls(&c);
            if let Err(e) = server.process_new_packets() {
                err = Some(e);
                break;
            }
            // Keep the client's read key in step with the server's replies.
            let s = server.write_tls();
            client.read_tls(&s);
            if client.process_new_packets().is_err() {
                break;
            }
        }
        assert!(
            matches!(err, Some(Error::PeerMisbehaved)),
            "a KeyUpdate flood must be refused, got {err:?}"
        );
    }

    /// The mirror of `key_update_flood_is_rate_limited`: a server streaming
    /// `KeyUpdate`s at the client, with nothing else under any of the keys,
    /// is cut off by the client after `MAX_CONSECUTIVE_KEY_UPDATES` in a
    /// row.
    #[test]
    fn key_update_flood_is_rate_limited_on_the_client_too() {
        use super::client::MAX_CONSECUTIVE_KEY_UPDATES;
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"ku-flood-c");

        for i in 0..MAX_CONSECUTIVE_KEY_UPDATES {
            server.request_key_update().unwrap();
            client.read_tls(&server.write_tls());
            client
                .process_new_packets()
                .unwrap_or_else(|e| panic!("update {i} within the run must be accepted: {e:?}"));
            // Keep the server's read key in step with the client's replies.
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
        }
        server.request_key_update().unwrap();
        client.read_tls(&server.write_tls());
        assert!(
            matches!(client.process_new_packets(), Err(Error::PeerMisbehaved)),
            "the {}th back-to-back KeyUpdate must be refused",
            MAX_CONSECUTIVE_KEY_UPDATES + 1
        );
    }

    /// The flood guard bounds a *run* of back-to-back updates, not the
    /// lifetime count: a peer that rekeys on a timer over a live connection
    /// — application data under every key — may do so indefinitely. Both
    /// directions, three times the cap.
    #[test]
    fn timer_style_key_updates_with_traffic_are_unlimited() {
        use super::client::MAX_CONSECUTIVE_KEY_UPDATES;
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"ku-timer");

        // Client-initiated rekeys, each preceded by a record under the key
        // it retires; the server answers with data of its own before its
        // next reply, so the client sees traffic under every key too.
        for _ in 0..MAX_CONSECUTIVE_KEY_UPDATES * 3 {
            client.send_application_data(b"tick").unwrap();
            client.request_key_update().unwrap();
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"tick");
            server.send_application_data(b"tock").unwrap();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();
            assert_eq!(client.take_received_plaintext(), b"tock");
        }
        // Server-initiated rekeys, same shape.
        for _ in 0..MAX_CONSECUTIVE_KEY_UPDATES * 3 {
            server.send_application_data(b"tick").unwrap();
            server.request_key_update().unwrap();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();
            assert_eq!(client.take_received_plaintext(), b"tick");
            client.send_application_data(b"tock").unwrap();
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            assert_eq!(server.take_received_plaintext(), b"tock");
        }
        // And the connection is still fully usable afterwards.
        client.send_application_data(b"done").unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"done");
    }

    /// Traffic resets the run even after it has nearly reached the cap: a
    /// single application-data record under a key lets a fresh run of
    /// back-to-back updates begin.
    #[test]
    fn key_update_run_is_reset_by_traffic() {
        use super::client::MAX_CONSECUTIVE_KEY_UPDATES;
        let (server_config, cert_der) = rsa_server();
        let (mut client, mut server) = connected_pair(server_config, cert_der, b"ku-reset");

        // A run of exactly the cap: every update (and every reply) is the
        // only record under the key it retires, on both sides.
        fn burst(client: &mut ClientConnection, server: &mut ServerConnection<HmacDrbg<Sha256>>) {
            for _ in 0..MAX_CONSECUTIVE_KEY_UPDATES {
                client.request_key_update().unwrap();
                server.read_tls(&client.write_tls());
                server.process_new_packets().unwrap();
                client.read_tls(&server.write_tls());
                client.process_new_packets().unwrap();
            }
        }
        burst(&mut client, &mut server);
        // One record under the current key in each direction, then a full
        // run is allowed again.
        client.send_application_data(b"breather").unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"breather");
        server.send_application_data(b"breather").unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"breather");
        burst(&mut client, &mut server);
        // Without a breather the next one tips the run over the cap.
        client.request_key_update().unwrap();
        server.read_tls(&client.write_tls());
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::PeerMisbehaved)
        ));
    }

    /// MEDIUM 4 — the write side used to drop records silently once the
    /// per-key sequence cap was hit. It must now rekey itself before that
    /// point (RFC 8446 §5.5) so a long-lived connection keeps transmitting.
    #[test]
    fn write_side_rekeys_before_the_per_key_record_cap() {
        let (server_config, cert_der) = rsa_server();
        let (client, mut server) = connected_pair(server_config, cert_der, b"auto-rekey");

        let _ = &client;
        let _ = server.write_tls();
        // Park the server's write counter on the soft threshold.
        server.set_write_seq_for_test(crate::tls::crypto::KEY_UPDATE_SOFT_LIMIT);
        server.send_application_data(b"after the rekey").unwrap();
        assert!(
            server.write_seq_for_test().is_some_and(|s| s < 4),
            "the automatic KeyUpdate must have reset the write sequence"
        );

        // Two records went out: the `KeyUpdate` under the old key, then the
        // application data under the new one. (The peer's read counter is not
        // fast-forwarded here, so the records are counted rather than fed
        // back to the client engine.)
        let out = server.write_tls();
        let mut off = 0usize;
        let mut records = 0usize;
        while let Some(rec) = crate::tls::codec::read_record(&out[off..]).unwrap() {
            off += rec.len;
            records += 1;
        }
        assert_eq!(off, out.len());
        assert_eq!(records, 2, "expected KeyUpdate + application data");
    }

    /// MEDIUM 4 — with rekeying impossible (the cap already reached), a send
    /// must report the failure instead of returning `Ok(())` for bytes that
    /// never left the process.
    #[test]
    fn write_past_the_cap_reports_instead_of_dropping() {
        let (server_config, cert_der) = rsa_server();
        let (_client, mut server) = connected_pair(server_config, cert_der, b"cap-report");

        // Past the cap outright: `next_nonce` refuses, so even the automatic
        // KeyUpdate cannot be emitted.
        server.set_write_seq_for_test(1u64 << 23);
        let r = server.send_application_data(b"never reaches the wire");
        assert!(
            matches!(r, Err(Error::TooManyRecords)),
            "a record we could not protect must not report success, got {r:?}"
        );
    }

    /// MEDIUM 3 — RFC 8446 §4.2.10: a server that declines a 0-RTT offer must
    /// skip past the early-data records (they cannot be deprotected under the
    /// handshake key) and complete a normal 1-RTT handshake. Before the fix
    /// the first `bad_record_mac` was fatal, so every intended fallback —
    /// stale ticket, rotated ticket key, replay-window hit, load-balanced
    /// pool — was a hard connection failure.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn rejected_early_data_falls_back_to_one_rtt() {
        // Phase 1: a server that grants 0-RTT issues a ticket.
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0xc3u8; 32])
            .with_max_early_data(16384);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"skip-ed-c1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"skip-ed-s1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots.clone()),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        pump(&mut client, &mut server);
        let session = client.take_session().expect("ticket");

        // Phase 2: the same ticket, but this server does NOT grant early
        // data (the ticket key still matches, so PSK resumption works). The
        // client sends 0-RTT records the server has no key for.
        let (server_config2, _) = rsa_server();
        let server_config2 = server_config2.with_ticket_key([0xc3u8; 32]);
        let srng2 = HmacDrbg::<Sha256>::new(b"skip-ed-s2", b"nonce", &[]);
        let mut server2 = ServerConnection::new(server_config2, srng2);
        let mut crng2 = HmacDrbg::<Sha256>::new(b"skip-ed-c2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        client2
            .write_early_data(b"0-RTT payload the server cannot read")
            .unwrap();
        pump(&mut client2, &mut server2);

        assert!(
            !server2.early_data_accepted(),
            "this server does not grant early data"
        );
        assert!(
            !client2.is_handshaking() && !server2.is_handshaking(),
            "rejected 0-RTT must fall back to 1-RTT, not kill the connection"
        );
        assert!(
            server2.take_early_data().is_empty(),
            "the skipped records must never surface as early data"
        );

        // 1-RTT traffic flows normally in both directions afterwards.
        client2.send_application_data(b"one-rtt ping").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert_eq!(server2.take_received_plaintext(), b"one-rtt ping");
    }

    /// LOW 9 — RFC 8446 §4.5: when the server accepted early data the client
    /// MUST send `EndOfEarlyData` before its `Finished`. It was treated as
    /// optional, and taking the Finished straight off the early key left the
    /// 0-RTT routing armed, so the client's authenticated 1-RTT stream landed
    /// in the replayable early-data quarantine. The gate must fire before the
    /// Finished MAC is even considered.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn server_requires_end_of_early_data_before_finished() {
        // Phase 1: obtain a 0-RTT-capable ticket.
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0xe5u8; 32])
            .with_max_early_data(16384);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"eoed-req-c1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"eoed-req-s1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots.clone()),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        pump(&mut client, &mut server);
        let session = client.take_session().expect("ticket");

        // Phase 2: 0-RTT is accepted, so the server sits in
        // `WaitClientFinished` expecting EndOfEarlyData.
        let (server_config2, _) = rsa_server();
        let server_config2 = server_config2
            .with_ticket_key([0xe5u8; 32])
            .with_max_early_data(16384);
        let srng2 = HmacDrbg::<Sha256>::new(b"eoed-req-s2", b"nonce", &[]);
        let mut server2 = ServerConnection::new(server_config2, srng2);
        let mut crng2 = HmacDrbg::<Sha256>::new(b"eoed-req-c2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        client2.write_early_data(b"replayable").unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert!(server2.early_data_accepted());

        // A `Finished` that skips EndOfEarlyData is `unexpected_message` —
        // and specifically NOT `handshake_failure`, which would mean the gate
        // never ran and the MAC check rejected it instead.
        let mut finished = alloc::vec![20u8, 0, 0, 32];
        finished.extend_from_slice(&[0u8; 32]);
        assert!(
            matches!(
                server2.handle_handshake_for_test(finished),
                Err(Error::UnexpectedMessage)
            ),
            "Finished without EndOfEarlyData must be refused"
        );
    }

    /// LOW 6 — RFC 5246 §7.4.4 permits exactly one `CertificateRequest`. The
    /// TLS 1.2 client used to accept repeats without a state transition,
    /// appending each to a transcript that buffers forever with no total cap:
    /// a server could grow the client's heap 1:1 with what it sent,
    /// indefinitely.
    #[test]
    fn tls12_client_refuses_a_second_certificate_request() {
        use crate::tls::codec::{CertificateRequest12, SignatureScheme, write_record};
        use crate::tls::conn::{ClientConnection12, ServerConfig12, ServerConnection12};
        use crate::tls::{ContentType, ProtocolVersion};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"cr12-dup-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"cr12-dup-s", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_config12(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);

        // Server flight: SH, Certificate, ServerKeyExchange, ServerHelloDone,
        // all in plaintext handshake records.
        let ch = client.write_tls();
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        let flight = server.write_tls();

        // Split off the trailing ServerHelloDone record so the client stops
        // in `WaitServerHelloDone`.
        let mut boundaries = alloc::vec![0usize];
        let mut off = 0usize;
        while let Some(rec) = crate::tls::codec::read_record(&flight[off..]).unwrap() {
            off += rec.len;
            boundaries.push(off);
        }
        assert_eq!(off, flight.len());
        let cut = boundaries[boundaries.len() - 2];
        client.read_tls(&flight[..cut]);
        client.process_new_packets().unwrap();

        // One CertificateRequest is legal.
        let cr = CertificateRequest12 {
            cert_types: alloc::vec![1u8], // rsa_sign
            sig_schemes: alloc::vec![SignatureScheme::RSA_PSS_RSAE_SHA256],
            cas: Vec::new(),
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &cr,
        )
        .unwrap();
        client.read_tls(&rec);
        client.process_new_packets().unwrap();

        // A second one must be refused, not appended to the transcript.
        client.read_tls(&rec);
        assert!(
            matches!(client.process_new_packets(), Err(Error::UnexpectedMessage)),
            "a repeated CertificateRequest must be rejected"
        );
    }

    /// TLS-CORE-1 — RFC 5077 §3.3 permits exactly one `NewSessionTicket`
    /// per handshake. The TLS 1.2 client used to accept repeats in
    /// `WaitServerFinished` with no once-only flag, appending each to the
    /// uncapped transcript buffer: an on-path peer could stream 60 KiB
    /// tickets and grow the client's heap 1:1 with what it sent, forever.
    #[test]
    fn tls12_client_refuses_a_second_new_session_ticket() {
        use crate::tls::codec::{NewSessionTicket12, write_record};
        use crate::tls::conn::{ClientConnection12, ServerConfig12, ServerConnection12};
        use crate::tls::{ContentType, ProtocolVersion};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"nst12-dup-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"nst12-dup-s", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_config12(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);

        // Full server flight; the client answers with CKE+CCS+Finished and
        // parks in `WaitServerFinished`.
        let ch = client.write_tls();
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        client.read_tls(&flight);
        client.process_new_packets().unwrap();
        assert!(!client.write_tls().is_empty(), "client flight expected");

        // One plaintext NewSessionTicket is legal here.
        let nst = NewSessionTicket12 {
            lifetime: 7200,
            ticket: alloc::vec![0x41u8; 60_000],
        }
        .encode();
        let mut rec = Vec::new();
        for chunk in nst.chunks(16 * 1024) {
            write_record(
                &mut rec,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                chunk,
            )
            .unwrap();
        }
        client.read_tls(&rec);
        client.process_new_packets().unwrap();
        assert!(client.is_handshaking());

        // A second one must be refused, not appended to the transcript.
        client.read_tls(&rec);
        assert!(
            matches!(client.process_new_packets(), Err(Error::UnexpectedMessage)),
            "a repeated NewSessionTicket must be rejected"
        );
        assert!(!client.is_handshaking(), "the connection must be dead");
    }

    /// TLS-CORE-3 — a received fatal alert returned `AlertReceived` from the
    /// TLS 1.2 engines without parking them in `Closed`, so they kept
    /// processing records and reporting `is_handshaking()`. The 1.3 core
    /// closes; the 1.2 client must too.
    #[test]
    fn tls12_client_closes_on_fatal_alert() {
        use crate::tls::codec::write_record;
        use crate::tls::conn::ClientConnection12;
        use crate::tls::{AlertDescription, ContentType, ProtocolVersion};

        let mut crng = HmacDrbg::<Sha256>::new(b"alert12-c", b"nonce", &[]);
        let mut client = ClientConnection12::new(
            client_config12(RootCertStore::new()),
            "loopback.example",
            &mut crng,
        )
        .unwrap();
        let _ch = client.write_tls();

        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Alert,
            ProtocolVersion::TLSv1_2,
            &[2, AlertDescription::HandshakeFailure.as_u8()],
        )
        .unwrap();
        client.read_tls(&rec);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
        ));
        assert!(!client.is_handshaking(), "a fatal alert ends the handshake");
        assert!(matches!(
            client.send_application_data(b"x"),
            Err(Error::InappropriateState)
        ));

        // Nothing further is processed: even a well-formed handshake record
        // is refused now that the engine is closed.
        let mut hs = Vec::new();
        write_record(
            &mut hs,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &[0u8, 0, 0, 0], // HelloRequest
        )
        .unwrap();
        client.read_tls(&hs);
        assert!(client.process_new_packets().is_err());
    }

    /// TLS-CORE-3 — server-side twin of `tls12_client_closes_on_fatal_alert`.
    #[test]
    fn tls12_server_closes_on_fatal_alert() {
        use crate::tls::codec::write_record;
        use crate::tls::conn::{ServerConfig12, ServerConnection12};
        use crate::tls::{AlertDescription, ContentType, ProtocolVersion};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let server_config = ServerConfig12::with_rsa(alloc::vec![der], boxed);
        let srng = HmacDrbg::<Sha256>::new(b"alert12-s", b"nonce", &[]);
        let mut server = ServerConnection12::new(server_config, srng);

        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Alert,
            ProtocolVersion::TLSv1_2,
            &[2, AlertDescription::InternalError.as_u8()],
        )
        .unwrap();
        server.read_tls(&rec);
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::AlertReceived(AlertDescription::InternalError))
        ));
        assert!(!server.is_handshaking());
        assert!(matches!(
            server.send_application_data(b"x"),
            Err(Error::InappropriateState)
        ));

        // A ClientHello arriving afterwards must not start a handshake.
        let mut crng = HmacDrbg::<Sha256>::new(b"alert12-c2", b"nonce", &[]);
        let mut client = crate::tls::conn::ClientConnection12::new(
            crate::tls::conn::ClientConfig12::new(RootCertStore::new()),
            "loopback.example",
            &mut crng,
        )
        .unwrap();
        server.read_tls(&client.write_tls());
        assert!(server.process_new_packets().is_err());
        assert!(server.write_tls().is_empty() || !server.is_handshaking());
    }

    /// A plaintext TLS 1.3 ServerHello record for `client`'s X25519 offer,
    /// with `trailing` appended INSIDE the same record.
    fn synthetic_sh_record_with_trailing(trailing: &[u8]) -> Vec<u8> {
        use crate::tls::codec::{ExtensionType, ServerHello, write_record};
        use crate::tls::{ContentType, ProtocolVersion};
        // key_share: group x25519 ‖ vec_u16(32-byte u-coordinate). The
        // curve base point is a perfectly good peer share.
        let mut ks = Vec::new();
        ks.extend_from_slice(&NamedGroup::X25519.0.to_be_bytes());
        ks.extend_from_slice(&32u16.to_be_bytes());
        ks.push(9);
        ks.extend_from_slice(&[0u8; 31]);
        let sh = ServerHello {
            random: [0xAB; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType::KEY_SHARE, ks),
            ],
        };
        let mut payload = sh.encode();
        payload.extend_from_slice(trailing);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &payload,
        )
        .unwrap();
        rec
    }

    fn x25519_client(tag: &[u8]) -> ClientConnection {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(tag, b"nonce", &[]);
        ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        )
    }

    /// TLS-CORE-2 — RFC 8446 §5.1: handshake messages MUST NOT span a key
    /// change. The reassembly buffer was never checked when a read key was
    /// installed, so plaintext bytes coalesced behind the ServerHello in
    /// the same record were consumed as if they had been protected under
    /// the freshly installed handshake key. Here a plaintext
    /// EncryptedExtensions rides behind the SH and used to advance the
    /// client to `WaitCertificate` without a single protected byte.
    #[test]
    fn client_rejects_plaintext_bytes_coalesced_behind_server_hello() {
        // Control: the same ServerHello alone is fine.
        let mut ok = x25519_client(b"sh-coalesce-ok");
        let _ = ok.write_tls();
        ok.read_tls(&synthetic_sh_record_with_trailing(&[]));
        ok.process_new_packets().unwrap();
        assert!(ok.is_handshaking());

        // [ServerHello ‖ EncryptedExtensions] in ONE plaintext record.
        let ee = [8u8, 0, 0, 2, 0, 0];
        let mut client = x25519_client(b"sh-coalesce-bad");
        let _ = client.write_tls();
        client.read_tls(&synthetic_sh_record_with_trailing(&ee));
        assert!(
            matches!(client.process_new_packets(), Err(Error::UnexpectedMessage)),
            "plaintext bytes after the key change must be refused"
        );
        assert!(!client.is_handshaking());
    }

    /// TLS-CORE-2 — server analogue: bytes coalesced behind the ClientHello
    /// in the same plaintext record were carried across the install of the
    /// client-handshake read key. A partial message is used so the old
    /// behaviour (silently buffer it and wait for "more") is distinguishable
    /// from the fix (`unexpected_message`).
    #[test]
    fn server_rejects_plaintext_bytes_coalesced_behind_client_hello() {
        use crate::tls::codec::{read_record, write_record};
        use crate::tls::{ContentType, ProtocolVersion};

        let (server_config, _cert_der) = rsa_server();
        let mut client = x25519_client(b"ch-coalesce-c");
        let ch_rec = client.write_tls();
        let rec = read_record(&ch_rec).unwrap().unwrap();
        assert_eq!(rec.len, ch_rec.len());
        let mut payload = rec.fragment.to_vec();
        payload.extend_from_slice(&[0x0b, 0x00]); // start of a Certificate
        let mut coalesced = Vec::new();
        write_record(
            &mut coalesced,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &payload,
        )
        .unwrap();

        let srng = HmacDrbg::<Sha256>::new(b"ch-coalesce-s", b"nonce", &[]);
        let mut server = ServerConnection::new(server_config, srng);
        server.read_tls(&coalesced);
        assert!(
            matches!(server.process_new_packets(), Err(Error::UnexpectedMessage)),
            "plaintext bytes after the key change must be refused"
        );
        assert!(!server.is_handshaking());
    }

    /// Re-encrypts a captured TLS 1.3 server flight under `shts` so the
    /// protected handshake messages can be regrouped into records. Returns
    /// `(plaintext SH record ‖ CCS record, [EE, Certificate,
    /// CertificateVerify, Finished] plaintexts)`.
    fn split_server_flight(flight: &[u8], shts: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        use crate::tls::ContentType;
        use crate::tls::codec::read_record;
        use crate::tls::crypto::{AeadAlg, HashAlg, RecordCrypter, Secret};

        let mut reader =
            RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, 16, &Secret::new(shts));
        let mut prefix = Vec::new();
        let mut messages = Vec::new();
        let mut off = 0usize;
        while let Some(rec) = read_record(&flight[off..]).unwrap() {
            match rec.content_type {
                ContentType::Handshake | ContentType::ChangeCipherSpec => {
                    prefix.extend_from_slice(&flight[off..off + rec.len]);
                }
                ContentType::ApplicationData => {
                    let mut header = [0u8; 5];
                    header.copy_from_slice(&flight[off..off + 5]);
                    let (ct, plain) = reader.decrypt(&header, rec.fragment).unwrap();
                    assert_eq!(ct, ContentType::Handshake);
                    messages.push(plain);
                }
                _ => panic!("unexpected record in the server flight"),
            }
            off += rec.len;
        }
        assert_eq!(off, flight.len());
        assert_eq!(
            messages.len(),
            4,
            "EE, Certificate, CertificateVerify, Finished"
        );
        (prefix, messages)
    }

    /// TLS-CORE-2 — bytes trailing the server's `Finished` inside the same
    /// handshake-key record were carried across the switch to the
    /// application read key and processed as post-handshake messages. A
    /// NewSessionTicket riding behind Finished must be refused; the same
    /// flight with Finished alone in its record still completes (control).
    #[test]
    fn client_rejects_handshake_bytes_trailing_finished_across_key_change() {
        use crate::tls::ContentType;
        use crate::tls::codec::NewSessionTicket;
        use crate::tls::crypto::{AeadAlg, HashAlg, RecordCrypter, Secret};

        let run = |tag: &[u8], trailing: &[u8]| -> (ClientConnection, Result<(), Error>) {
            let (server_config, cert_der) = rsa_server();
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
            let srng = HmacDrbg::<Sha256>::new(tag, b"s", &[]);
            let mut client = ClientConnection::new_with_offer(
                client_config(roots),
                "loopback.example",
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection::new(server_config, srng);
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            let flight = server.write_tls();
            let shts = server.server_hs_secret_bytes();
            let (prefix, messages) = split_server_flight(&flight, &shts);

            // Regroup: EE, Cert, CV each in their own record; Finished
            // shares a record with `trailing`.
            let mut writer =
                RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, 16, &Secret::new(&shts));
            let mut wire = prefix;
            for m in &messages[..3] {
                wire.extend_from_slice(&writer.encrypt(ContentType::Handshake, m).unwrap());
            }
            let mut last = messages[3].clone();
            last.extend_from_slice(trailing);
            wire.extend_from_slice(&writer.encrypt(ContentType::Handshake, &last).unwrap());

            client.read_tls(&wire);
            let r = client.process_new_packets();
            (client, r)
        };

        // Control: the regrouped flight is a valid handshake.
        let (client, r) = run(b"fin-trail-ok", &[]);
        r.unwrap();
        assert!(!client.is_handshaking());

        let nst = NewSessionTicket {
            ticket_lifetime: 7200,
            ticket_age_add: 0,
            ticket_nonce: alloc::vec![0u8; 4],
            ticket: alloc::vec![0x41u8; 32],
            extensions: Vec::new(),
        }
        .encode();
        let (mut client, r) = run(b"fin-trail-bad", &nst);
        assert!(
            matches!(r, Err(Error::UnexpectedMessage)),
            "a NewSessionTicket riding behind Finished spans the key change"
        );
        assert!(!client.is_handshaking());
        assert!(
            client.take_session().is_none(),
            "the smuggled ticket must not have been consumed"
        );
    }

    /// TLS-CORE-2 — TLS 1.2 twin (RFC 5246 §6.2.1: handshake messages
    /// MUST NOT span a change of cipher spec). A partial plaintext message
    /// sitting in the reassembly buffer when the server's CCS arrives used
    /// to be completed with bytes decrypted under the new key.
    #[test]
    fn tls12_client_rejects_handshake_fragment_spanning_ccs() {
        use crate::tls::codec::write_record;
        use crate::tls::conn::{ClientConnection12, ServerConfig12, ServerConnection12};
        use crate::tls::{ContentType, ProtocolVersion};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"ccs-span-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"ccs-span-s", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_config12(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        let _client_flight = client.write_tls();

        // A partial NewSessionTicket header, then the server's CCS.
        let mut wire = Vec::new();
        write_record(
            &mut wire,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &[0x04, 0x00],
        )
        .unwrap();
        write_record(
            &mut wire,
            ContentType::ChangeCipherSpec,
            ProtocolVersion::TLSv1_2,
            &[0x01],
        )
        .unwrap();
        client.read_tls(&wire);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
    }

    /// TLS-CORE-7(a) — RFC 8446 §4.1.2: a TLS 1.3 ClientHello's
    /// `legacy_compression_methods` MUST be exactly `[0]`; the server MUST
    /// abort with `illegal_parameter` otherwise. The list was decoded and
    /// discarded.
    #[test]
    fn tls13_server_rejects_non_null_compression_methods() {
        use crate::tls::codec::{read_record, write_record};
        use crate::tls::{ContentType, ProtocolVersion};

        let (server_config, _cert_der) = rsa_server();
        let mut client = x25519_client(b"compress-c");
        let ch_rec = client.write_tls();
        let rec = read_record(&ch_rec).unwrap().unwrap();
        let mut msg = rec.fragment.to_vec();
        // msg = type(1) ‖ len(3) ‖ version(2) ‖ random(32) ‖ sid_len(1)=0 ‖
        //       cs_len(2) ‖ suites ‖ comp_len(1) ‖ comp ‖ …
        assert_eq!(msg[38], 0, "this client offers an empty session id");
        let cs_len = u16::from_be_bytes([msg[39], msg[40]]) as usize;
        let comp_off = 41 + cs_len;
        assert_eq!(&msg[comp_off..comp_off + 2], &[1, 0]);
        // Offer null AND deflate: [0, 1].
        msg[comp_off] = 2;
        msg.insert(comp_off + 2, 1);
        let body_len = msg.len() - 4;
        msg[1..4].copy_from_slice(&[
            (body_len >> 16) as u8,
            (body_len >> 8) as u8,
            body_len as u8,
        ]);
        let mut wire = Vec::new();
        write_record(
            &mut wire,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &msg,
        )
        .unwrap();

        let srng = HmacDrbg::<Sha256>::new(b"compress-s", b"nonce", &[]);
        let mut server = ServerConnection::new(server_config, srng);
        server.read_tls(&wire);
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::IllegalParameter)
        ));
    }

    /// TLS-CORE-7(c) — RFC 8446 §4.1.4: a HelloRetryRequest MUST NOT select
    /// a group the ClientHello already carried a `key_share` for; the client
    /// MUST abort with `illegal_parameter` instead of re-sending a share the
    /// server already had.
    #[test]
    fn client_rejects_hrr_selecting_an_already_shared_group() {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"hrr-shared-c", b"nonce", &[]);
        // Shares for BOTH offered groups.
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
        );
        let _ch1 = client.write_tls();
        let hrr = super::synthetic_hrr_record_for_audit(NamedGroup::SECP256R1);
        client.read_tls(&hrr);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::IllegalParameter)
        ));
        // Only the fatal alert goes out — no CH2.
        let out = client.write_tls();
        assert_eq!(out.first(), Some(&crate::tls::ContentType::Alert.as_u8()));
        assert_eq!(out.len(), 5 + 2, "exactly one alert record, no CH2");
    }

    /// TLS-CORE-7(d) — RFC 8446 §4.6.1: `ticket_lifetime == 0` means the
    /// ticket must be discarded immediately. It was cached and offered on
    /// the next connection like any other.
    #[test]
    fn client_does_not_cache_a_zero_lifetime_ticket() {
        use crate::tls::codec::NewSessionTicket;

        let (server_config, cert_der) = rsa_server();
        let (mut client, _server) = connected_pair(server_config, cert_der, b"nst-zero");
        assert!(client.take_session().is_none(), "no ticket key configured");

        let nst = |lifetime: u32| {
            NewSessionTicket {
                ticket_lifetime: lifetime,
                ticket_age_add: 7,
                ticket_nonce: alloc::vec![0u8; 4],
                ticket: alloc::vec![0x41u8; 32],
                extensions: Vec::new(),
            }
            .encode()
        };
        client.handle_handshake_for_test(nst(0)).unwrap();
        assert!(
            client.take_session().is_none(),
            "a zero-lifetime ticket must not be cached"
        );
        // Control: a positive lifetime is cached as before.
        client.handle_handshake_for_test(nst(3600)).unwrap();
        assert!(client.take_session().is_some());
    }

    /// TLS-CORE-7(e) — the resumption secrets must not leak through
    /// `Debug` (log lines, panic messages, `{:?}` in error paths).
    #[test]
    fn stored_sessions_redact_secrets_in_debug() {
        use crate::tls::conn::{StoredSession, StoredSession12};
        use crate::tls::crypto::HashAlg;
        use crate::x509::Time;

        let s = StoredSession {
            server_name: "h".into(),
            ticket: alloc::vec![0xAB; 16],
            psk: crate::zeroize::Zeroizing::new(alloc::vec![0xCD; 32]),
            age_add: 0,
            lifetime_seconds: 60,
            received_at: Time::from_unix(0),
            max_early_data_size: None,
            negotiated_alpn: None,
            verify_certificates: true,
            cipher_suite_hash: HashAlg::Sha256,
            cipher_suite: CipherSuite::AES_128_GCM_SHA256.0,
        };
        let d = alloc::format!("{s:?}");
        assert!(d.contains("redacted"), "{d}");
        assert!(!d.contains("205") && !d.contains("cd"), "psk leaked: {d}");
        assert!(
            !d.contains("171") && !d.contains("ab"),
            "ticket leaked: {d}"
        );

        let s12 = StoredSession12 {
            ticket: alloc::vec![0xAB; 16],
            master_secret: [0xEE; 48],
            cipher_suite: 0xC02F,
            alpn: None,
            received_at: None,
            ems_used: true,
            server_name: alloc::string::String::from("example.com"),
            verify_certificates: true,
            lifetime_seconds: 0,
            server_leaf_sha256: None,
        };
        let d = alloc::format!("{s12:?}");
        assert!(d.contains("redacted"), "{d}");
        assert!(
            !d.contains("238") && !d.contains("ee"),
            "master secret leaked: {d}"
        );
        assert!(!d.contains("171"), "ticket leaked: {d}");
    }

    /// TLS-CORE-7(f) — the TLS 1.2 client buffered decrypted application
    /// data into its receive buffer *before* checking the handshake had
    /// completed, so bytes the unauthenticated server sent between its CCS
    /// and its Finished were readable via `take_received_plaintext()` on
    /// the error path. Mirrors `app_data_allowed` on the 1.3 core.
    // Captures the master secret through a `Mutex`-backed `KeyLog`.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_client_drops_application_data_received_before_finished() {
        use crate::tls::codec::{read_record, write_record};
        use crate::tls::conn::{
            ClientConnection12, ServerConfig12, ServerConnection12, lookup_suite_12,
        };
        use crate::tls::crypto::aead12::RecordCrypter12;
        use crate::tls::keylog::KeyLog;
        use crate::tls::{ContentType, ProtocolVersion};
        use std::sync::Mutex;

        // Capture the master secret so the test can play the server's
        // record layer itself.
        struct Capture(Mutex<Option<[u8; 48]>>);
        impl KeyLog for Capture {
            fn log(&self, label: &str, _client_random: &[u8; 32], secret: &[u8]) {
                if label == "CLIENT_RANDOM" {
                    let mut m = [0u8; 48];
                    m.copy_from_slice(secret);
                    *self.0.lock().unwrap() = Some(m);
                }
            }
        }
        let capture = alloc::sync::Arc::new(Capture(Mutex::new(None)));

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let mut server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
        server_config.key_log = Some(capture.clone());
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();

        let mut crng = HmacDrbg::<Sha256>::new(b"appdata12-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"appdata12-s", b"nonce", &[]);
        let mut client =
            ClientConnection12::new(client_config12(roots), "loopback.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);

        let ch = client.write_tls();
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        client.read_tls(&flight);
        client.process_new_packets().unwrap();
        assert!(
            client.is_handshaking(),
            "client waits for the server Finished"
        );
        // Let the server derive (and log) the master secret from the
        // client's ClientKeyExchange; its own flight is discarded — the
        // test plays the server's record layer from here on.
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let _server_flight = server.write_tls();

        // Randoms + negotiated suite from the wire; master from the key log.
        let ch_body = &read_record(&ch).unwrap().unwrap().fragment[4..];
        let sh_body = &read_record(&flight).unwrap().unwrap().fragment[4..];
        let mut cr = [0u8; 32];
        cr.copy_from_slice(&ch_body[2..34]);
        let mut sr = [0u8; 32];
        sr.copy_from_slice(&sh_body[2..34]);
        let sid_len = sh_body[34] as usize;
        let suite = CipherSuite(u16::from_be_bytes([
            sh_body[35 + sid_len],
            sh_body[36 + sid_len],
        ]));
        let suite = lookup_suite_12(suite).expect("negotiated suite");
        let master = capture.0.lock().unwrap().expect("master secret logged");

        // Server write crypter, then an application record at seq 0 — the
        // position the server's Finished would normally occupy.
        let (_client_writer, mut server_writer) =
            RecordCrypter12::derive_pair(suite.hash, suite.aead, suite.key_len, &master, &sr, &cr);
        // `encrypt` yields the fragment; the record header is framed here,
        // as the engine would.
        let app = server_writer
            .encrypt(ContentType::ApplicationData, b"unauthenticated bytes")
            .unwrap();

        let mut wire = Vec::new();
        write_record(
            &mut wire,
            ContentType::ChangeCipherSpec,
            ProtocolVersion::TLSv1_2,
            &[0x01],
        )
        .unwrap();
        write_record(
            &mut wire,
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &app,
        )
        .unwrap();
        client.read_tls(&wire);
        let r = client.process_new_packets();
        assert!(matches!(r, Err(Error::UnexpectedMessage)), "got {r:?}");
        assert!(
            client.take_received_plaintext().is_empty(),
            "application data sent before Finished must never surface"
        );
    }

    // ----- TLS-CORE-4: ticket domain separation + client-auth binding -----

    /// A self-signed Ed25519 client certificate (DER) and its key.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn ed25519_client_cert(seed: &[u8]) -> (Vec<u8>, crate::ec::Ed25519PrivateKey) {
        use crate::x509::CertSigner;
        let mut rng = HmacDrbg::<Sha256>::new(seed, b"client-key", &[]);
        let key = crate::ec::Ed25519PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("audit-client");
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
            &["audit-client"],
        )
        .unwrap();
        (cert.to_der().to_vec(), key)
    }

    /// Drives a TLS 1.3 pair, surfacing the first engine error.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn pump_result(
        client: &mut ClientConnection,
        server: &mut ServerConnection<HmacDrbg<Sha256>>,
    ) -> Result<(), Error> {
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets()?;
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets()?;
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Drives a TLS 1.2 pair, surfacing the first engine error.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn pump_result12(
        client: &mut crate::tls::conn::ClientConnection12,
        server: &mut crate::tls::conn::ServerConnection12<HmacDrbg<Sha256>>,
    ) -> Result<(), Error> {
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                server.process_new_packets()?;
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                client.process_new_packets()?;
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// TLS-CORE-4(c) — TLS 1.3: a ticket minted by a listener that did not
    /// authenticate the client used to resume on an mTLS-required listener
    /// sharing the ticket key, skipping `CertificateRequest` entirely. The
    /// ticket now records the client-auth status; an mTLS-required listener
    /// ignores a no-auth ticket and runs a full handshake, which still
    /// demands (and validates) the client certificate.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls13_no_auth_ticket_does_not_resume_on_mtls_required_listener() {
        use crate::tls::ClientCertConfig;

        let ticket_key = [0x4au8; 32];
        let (client_cert_der, client_key) = ed25519_client_cert(b"core4-13");

        // Phase 1: a no-auth listener issues a ticket.
        let (server_config, cert_der) = rsa_server();
        let (mut client, server) = connected_pair(
            server_config.with_ticket_key(ticket_key),
            cert_der.clone(),
            b"c4-13-1",
        );
        assert!(server.peer_certificates().is_empty());
        let session = client.take_session().expect("ticket issued");

        let mtls_server = |tag: &[u8]| {
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            let (cfg, _) = rsa_server();
            let cfg = cfg
                .with_ticket_key(ticket_key)
                .with_client_auth(server_roots, true);
            ServerConnection::new(cfg, HmacDrbg::<Sha256>::new(tag, b"s", &[]))
        };
        let client_with = |tag: &[u8], cc: Option<ClientCertConfig>| {
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der.clone()).unwrap();
            let mut cfg = client_config(roots).with_session(session.clone());
            if let Some(cc) = cc {
                cfg = cfg.with_client_cert(cc);
            }
            let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
            ClientConnection::new_with_offer(
                cfg,
                "loopback.example",
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            )
        };

        // Phase 2a: the ticket on an mTLS-required listener, client has no
        // certificate → the server ignores the ticket, asks for one, and
        // refuses the empty Certificate.
        let mut server2 = mtls_server(b"c4-13-2");
        let mut client2 = client_with(b"c4-13-2", None);
        assert!(matches!(
            pump_result(&mut client2, &mut server2),
            Err(Error::CertificateRequired)
        ));
        assert!(!server2.psk_used(), "the no-auth ticket must not resume");

        // Phase 2b: same ticket, client does hold a certificate → a full,
        // client-authenticated handshake (not a resumption).
        let mut server3 = mtls_server(b"c4-13-3");
        let cc = ClientCertConfig::with_ed25519(alloc::vec![client_cert_der.clone()], client_key);
        let mut client3 = client_with(b"c4-13-3", Some(cc));
        pump_result(&mut client3, &mut server3).unwrap();
        assert!(!client3.is_handshaking() && !server3.is_handshaking());
        assert!(!server3.psk_used() && !client3.psk_accepted());
        assert_eq!(server3.peer_certificates(), &[client_cert_der.clone()][..]);
    }

    /// TLS-CORE-4(c) — TLS 1.3: a ticket from a client-authenticated
    /// handshake resumes on an mTLS-required listener and restores the
    /// client leaf into `peer_certificates()`.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls13_mtls_ticket_resumes_and_restores_peer_certificates() {
        use crate::tls::ClientCertConfig;

        let ticket_key = [0x4bu8; 32];
        // `ed25519_client_cert` is deterministic: the same seed yields the
        // same cert + key, so each connection gets its own config.
        let (client_cert_der, _) = ed25519_client_cert(b"core4-13m");
        let cc = || {
            let (der, key) = ed25519_client_cert(b"core4-13m");
            ClientCertConfig::with_ed25519(alloc::vec![der], key)
        };
        let (server_cfg, cert_der) = rsa_server();

        let mtls_cfg = |cfg: ServerConfig| {
            let mut server_roots = RootCertStore::new();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            cfg.with_ticket_key(ticket_key)
                .with_client_auth(server_roots, true)
        };
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();

        // Phase 1: mTLS handshake, ticket issued.
        let mut crng = HmacDrbg::<Sha256>::new(b"c4-13m-1", b"c", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_client_cert(cc()),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(
            mtls_cfg(server_cfg),
            HmacDrbg::<Sha256>::new(b"c4-13m-1", b"s", &[]),
        );
        pump_result(&mut client, &mut server).unwrap();
        assert_eq!(server.peer_certificates(), &[client_cert_der.clone()][..]);
        let session = client.take_session().expect("ticket issued");

        // Phase 2: resume on another mTLS-required listener.
        let (server_cfg2, _) = rsa_server();
        let mut roots2 = RootCertStore::new();
        roots2.add_der(cert_der).unwrap();
        let mut crng2 = HmacDrbg::<Sha256>::new(b"c4-13m-2", b"c", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots2)
                .with_client_cert(cc())
                .with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server2 = ServerConnection::new(
            mtls_cfg(server_cfg2),
            HmacDrbg::<Sha256>::new(b"c4-13m-2", b"s", &[]),
        );
        // The ClientHello alone (which could be a replay) does not yet
        // establish the ticket's identity.
        server2.read_tls(&client2.write_tls());
        server2.process_new_packets().unwrap();
        assert!(server2.psk_used() && server2.peer_certificates().is_empty());
        pump_result(&mut client2, &mut server2).unwrap();
        assert!(server2.psk_used() && client2.psk_accepted(), "must resume");
        assert_eq!(
            server2.peer_certificates(),
            &[client_cert_der][..],
            "the issuing handshake's client identity is restored"
        );
    }

    /// TLS 1.2 server config (RSA) with a ticket key, optionally
    /// mTLS-required against `client_root`.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn server12_cfg(
        ticket_key: [u8; 32],
        client_root: Option<&[u8]>,
    ) -> (crate::tls::conn::ServerConfig12, Vec<u8>) {
        use crate::tls::conn::ServerConfig12;
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let der = cert.to_der().to_vec();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let mut cfg =
            ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed).with_ticket_key(ticket_key);
        if let Some(root) = client_root {
            let mut roots = RootCertStore::new();
            roots.add_der(root.to_vec()).unwrap();
            cfg = cfg.with_client_auth(roots, true);
        }
        (cfg, der)
    }

    /// TLS-CORE-4(c) — TLS 1.2 twin of
    /// `tls13_no_auth_ticket_does_not_resume_on_mtls_required_listener`.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_no_auth_ticket_does_not_resume_on_mtls_required_listener() {
        use crate::tls::conn::{ClientCertConfig, ClientConnection12, ServerConnection12};

        let ticket_key = [0x4cu8; 32];
        let (client_cert_der, client_key) = ed25519_client_cert(b"core4-12");

        // Phase 1: no-auth listener issues a ticket.
        let (cfg, server_der) = server12_cfg(ticket_key, None);
        let mut roots = RootCertStore::new();
        roots.add_der(server_der.clone()).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"c4-12-1", b"c", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server =
            ServerConnection12::new(cfg, HmacDrbg::<Sha256>::new(b"c4-12-1", b"s", &[]));
        pump_result12(&mut client, &mut server).unwrap();
        let session = client.take_session().expect("ticket issued");

        let client_with = |tag: &[u8], cc: Option<ClientCertConfig>| {
            let mut roots = RootCertStore::new();
            roots.add_der(server_der.clone()).unwrap();
            let mut cfg = client_config12(roots).with_session(session.clone());
            if let Some(cc) = cc {
                cfg = cfg.with_client_cert(cc);
            }
            let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
            ClientConnection12::new_with_offer(
                cfg,
                "loopback.example",
                &mut crng,
                &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            )
        };

        // Phase 2a: mTLS-required listener, client without a certificate.
        let (cfg2, _) = server12_cfg(ticket_key, Some(&client_cert_der));
        let mut server2 =
            ServerConnection12::new(cfg2, HmacDrbg::<Sha256>::new(b"c4-12-2", b"s", &[]));
        let mut client2 = client_with(b"c4-12-2", None);
        assert!(matches!(
            pump_result12(&mut client2, &mut server2),
            Err(Error::CertificateRequired)
        ));
        assert!(!server2.did_resume(), "the no-auth ticket must not resume");

        // Phase 2b: same ticket, client holds a certificate → full mTLS
        // handshake, not a resumption.
        let (cfg3, _) = server12_cfg(ticket_key, Some(&client_cert_der));
        let mut server3 =
            ServerConnection12::new(cfg3, HmacDrbg::<Sha256>::new(b"c4-12-3", b"s", &[]));
        let cc = ClientCertConfig::with_ed25519(alloc::vec![client_cert_der.clone()], client_key);
        let mut client3 = client_with(b"c4-12-3", Some(cc));
        pump_result12(&mut client3, &mut server3).unwrap();
        assert!(!server3.did_resume() && !client3.did_resume());
        assert_eq!(server3.peer_certificates(), &[client_cert_der][..]);
    }

    /// TLS-CORE-4(c) — TLS 1.2 twin of
    /// `tls13_mtls_ticket_resumes_and_restores_peer_certificates`.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_mtls_ticket_resumes_and_restores_peer_certificates() {
        use crate::tls::conn::{ClientCertConfig, ClientConnection12, ServerConnection12};

        let ticket_key = [0x4du8; 32];
        let (client_cert_der, _) = ed25519_client_cert(b"core4-12m");

        let run = |tag: &[u8], session: Option<crate::tls::conn::StoredSession12>| {
            let (cfg, server_der) = server12_cfg(ticket_key, Some(&client_cert_der));
            let mut roots = RootCertStore::new();
            roots.add_der(server_der).unwrap();
            // Deterministic: same seed → same cert + key as `client_cert_der`.
            let (der, key) = ed25519_client_cert(b"core4-12m");
            let cc = ClientCertConfig::with_ed25519(alloc::vec![der], key);
            let mut ccfg = client_config12(roots).with_client_cert(cc);
            if let Some(s) = session {
                ccfg = ccfg.with_session(s);
            }
            let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
            let mut client = ClientConnection12::new_with_offer(
                ccfg,
                "loopback.example",
                &mut crng,
                &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let mut server = ServerConnection12::new(cfg, HmacDrbg::<Sha256>::new(tag, b"s", &[]));
            pump_result12(&mut client, &mut server).unwrap();
            (client, server)
        };

        let (mut client, server) = run(b"c4-12m-1", None);
        assert!(!server.did_resume());
        assert_eq!(server.peer_certificates(), &[client_cert_der.clone()][..]);
        let session = client.take_session().expect("ticket issued");

        let (client2, server2) = run(b"c4-12m-2", Some(session));
        assert!(server2.did_resume() && client2.did_resume(), "must resume");
        assert_eq!(
            server2.peer_certificates(),
            &[client_cert_der][..],
            "the issuing handshake's client identity is restored"
        );
    }

    /// The TLS 1.2 engines name a peer only once it has proven who it is. A
    /// certificate chain and a ticket are both replayable by anyone who saw
    /// them on the wire, so neither a `Certificate` without its proof of
    /// possession (CertificateVerify, ServerKeyExchange signature) nor a
    /// resuming ClientHello without a Finished says who is at the other end
    /// — and a handshake that failed never did.
    // Session tickets need a wall clock (see the test above).
    #[cfg(feature = "std")]
    #[test]
    fn tls12_unproven_peer_identity_is_not_exposed() {
        use crate::tls::conn::{
            ClientCertConfig, ClientConnection12, ServerConnection12, StoredSession12,
        };

        fn records(mut wire: &[u8]) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            while !wire.is_empty() {
                let len = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
                out.push(wire[..len].to_vec());
                wire = &wire[len..];
            }
            out
        }

        let (client_cert_der, _) = ed25519_client_cert(b"unproven-12");
        let (_, server_der) = server12_cfg([0x4eu8; 32], None);
        let pair = |tag: &[u8], session: Option<StoredSession12>| {
            let (cfg, server_der) = server12_cfg([0x4eu8; 32], Some(&client_cert_der));
            let mut roots = RootCertStore::new();
            roots.add_der(server_der).unwrap();
            let (der, key) = ed25519_client_cert(b"unproven-12");
            let cc = ClientCertConfig::with_ed25519(alloc::vec![der], key);
            let mut ccfg = client_config12(roots).with_client_cert(cc);
            if let Some(s) = session {
                ccfg = ccfg.with_session(s);
            }
            let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
            let client = ClientConnection12::new_with_offer(
                ccfg,
                "loopback.example",
                &mut crng,
                &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            let server = ServerConnection12::new(cfg, HmacDrbg::<Sha256>::new(tag, b"s", &[]));
            (client, server)
        };

        // Full handshake, record by record.
        let (mut client, mut server) = pair(b"unproven-12-1", None);
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        // ServerHello, Certificate, ServerKeyExchange, CertificateRequest,
        // ServerHelloDone.
        let flight = records(&server.write_tls());
        assert_eq!(flight.len(), 5);
        for (i, record) in flight.iter().enumerate() {
            client.read_tls(record);
            client.process_new_packets().unwrap();
            assert_eq!(client.peer_certificates().len(), usize::from(i >= 2));
        }
        // Certificate, ClientKeyExchange, CertificateVerify, CCS, Finished.
        let flight = records(&client.write_tls());
        assert_eq!(flight.len(), 5);
        for (i, record) in flight.iter().enumerate() {
            server.read_tls(record);
            server.process_new_packets().unwrap();
            assert_eq!(server.peer_certificates().len(), usize::from(i >= 2));
        }
        assert!(server.is_handshake_complete());
        assert_eq!(server.peer_certificates(), &[client_cert_der.clone()][..]);
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.peer_certificates(), &[server_der][..]);
        let session = client.take_session().expect("ticket issued");

        // The chain alone, followed by anything but the proof of possession;
        // and a Finished that does not verify. The client never sees the
        // server's Finished either.
        for (good, bad) in [(1, 4), (4, 4)] {
            let (mut client, mut server) = pair(b"unproven-12-2", None);
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();
            let mut flight = records(&client.write_tls());
            *flight[bad].last_mut().unwrap() ^= 1;
            for record in &flight[..good] {
                server.read_tls(record);
                server.process_new_packets().unwrap();
            }
            server.read_tls(&flight[bad]);
            assert!(server.process_new_packets().is_err());
            assert!(server.peer_certificates().is_empty());
            client.read_tls(&server.write_tls());
            assert!(client.process_new_packets().is_err());
            assert!(client.peer_certificates().is_empty());
        }

        // A replayed resuming ClientHello: the server has answered with its
        // own Finished, and still knows nothing about the sender.
        let (mut client, mut server) = pair(b"unproven-12-3", Some(session));
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert!(server.master_secret().is_some(), "the ticket was accepted");
        assert!(!server.did_resume());
        assert!(server.peer_certificates().is_empty());
        let mut out = [0u8; 32];
        assert_eq!(
            server.tls_exporter(b"EXPORTER-test", None, &mut out),
            Err(Error::InappropriateState)
        );
        // CCS, then a Finished made up without the master secret.
        server.read_tls(&[20, 3, 3, 0, 1, 1]);
        let mut forged = alloc::vec![22u8, 3, 3, 0, 40];
        forged.extend_from_slice(&[0u8; 40]);
        server.read_tls(&forged);
        assert!(server.process_new_packets().is_err());
        assert!(!server.did_resume());
        assert!(server.peer_certificates().is_empty());
    }

    /// LOW 9 — after the client's `Finished`, 1-RTT application data must
    /// land in the regular receive buffer. Leaving the 0-RTT routing armed
    /// diverted fully-authenticated bytes into the replayable early-data
    /// quarantine: `recv()` returned nothing while `take_early_data()`
    /// returned 1-RTT data mislabelled as replayable.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn accepted_early_data_does_not_capture_the_one_rtt_stream() {
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0xd4u8; 32])
            .with_max_early_data(16384);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"eoed-c1", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"eoed-s1", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots.clone()),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        pump(&mut client, &mut server);
        let session = client.take_session().expect("ticket");

        let (server_config2, _) = rsa_server();
        let server_config2 = server_config2
            .with_ticket_key([0xd4u8; 32])
            .with_max_early_data(16384);
        let srng2 = HmacDrbg::<Sha256>::new(b"eoed-s2", b"nonce", &[]);
        let mut server2 = ServerConnection::new(server_config2, srng2);
        let mut crng2 = HmacDrbg::<Sha256>::new(b"eoed-c2", b"nonce", &[]);
        let mut client2 = ClientConnection::new_with_offer(
            client_config(roots).with_session(session),
            "loopback.example",
            &mut crng2,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        client2.write_early_data(b"replayable").unwrap();
        pump(&mut client2, &mut server2);
        assert!(server2.early_data_accepted(), "0-RTT should be accepted");
        assert_eq!(server2.take_early_data(), b"replayable");

        client2
            .send_application_data(b"authenticated 1-RTT")
            .unwrap();
        let c = client2.write_tls();
        server2.read_tls(&c);
        server2.process_new_packets().unwrap();
        assert!(
            server2.take_early_data().is_empty(),
            "1-RTT bytes must not be quarantined as replayable early data"
        );
        assert_eq!(server2.take_received_plaintext(), b"authenticated 1-RTT");
    }
    // ---- TLS-CORE-7 leftovers: PSK resumption across a HelloRetryRequest ----

    /// Phase 1 of the HRR+PSK tests: a plain handshake that mints a ticket.
    /// `max_early_data` > 0 makes the ticket 0-RTT capable.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn hrr_psk_session(seed: &[u8], max_early_data: u32) -> (super::StoredSession, Vec<u8>) {
        let (server_config, cert_der) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x7cu8; 32])
            .with_max_early_data(max_early_data);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(seed, b"c1", &[]);
        let srng = HmacDrbg::<Sha256>::new(seed, b"s1", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        pump_result(&mut client, &mut server).unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let session = client.take_session().expect("ticket issued");
        (session, cert_der)
    }

    /// Phase 2 setup: a server that insists on SECP256R1 (so the client's
    /// X25519-only share triggers an HRR) and a resuming client that
    /// advertises both groups but ships a share only for X25519.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn hrr_psk_pair(
        seed: &[u8],
        session: super::StoredSession,
        cert_der: Vec<u8>,
        max_early_data: u32,
    ) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
        let (server_config, _) = rsa_server();
        let server_config = server_config
            .with_ticket_key([0x7cu8; 32])
            .with_max_early_data(max_early_data)
            .with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp256r1);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(seed, b"c2", &[]);
        let srng = HmacDrbg::<Sha256>::new(seed, b"s2", &[]);
        let client = ClientConnection::new_with_offer_partial_shares(
            client_config(roots).with_session(session),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
            &[NamedGroup::X25519],
        );
        let server = ServerConnection::new(server_config, srng);
        (client, server)
    }

    /// A plaintext handshake record carrying one ServerHello-shaped message:
    /// true iff its `random` is the HelloRetryRequest sentinel.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn is_hrr_record(rec: &[u8]) -> bool {
        // record header (5) + handshake header (4) + legacy_version (2).
        rec.len() >= 5 + 4 + 2 + 32
            && rec[0] == 0x16
            && rec[5] == crate::tls::codec::hs_type::SERVER_HELLO
            && rec[11..43] == crate::tls::codec::HRR_RANDOM
    }

    /// Decodes the ClientHello inside a plaintext handshake record.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn decode_ch_record(rec: &[u8]) -> crate::tls::codec::ClientHello {
        use crate::tls::codec::{ClientHello, ReadCursor, read_handshake};
        assert_eq!(rec[0], 0x16, "CH2 must be a plaintext handshake record");
        let mut c = ReadCursor::new(&rec[5..]);
        let (ty, body) = read_handshake(&mut c).unwrap();
        assert_eq!(ty, crate::tls::codec::hs_type::CLIENT_HELLO);
        ClientHello::decode(body).unwrap()
    }

    /// Drives CH1 → HRR → CH2 by hand and returns the CH2 record, leaving
    /// the server just before it consumes CH2.
    // Only the `std`-gated resumption cases use this.
    #[cfg(feature = "std")]
    fn hrr_psk_ch2(
        client: &mut ClientConnection,
        server: &mut ServerConnection<HmacDrbg<Sha256>>,
    ) -> Vec<u8> {
        let ch1 = client.write_tls();
        server.read_tls(&ch1);
        server.process_new_packets().unwrap();
        let hrr = server.write_tls();
        assert!(is_hrr_record(&hrr), "server must answer CH1 with an HRR");
        client.read_tls(&hrr);
        client.process_new_packets().unwrap();
        let ch2 = client.write_tls();
        assert!(!ch2.is_empty(), "client must emit CH2");
        ch2
    }

    /// RFC 8446 §4.2.11.2 / §4.1.4: resumption survives a HelloRetryRequest.
    /// The CH2 binder is computed over `message_hash(CH1) ‖ HRR ‖ truncated
    /// CH2` on the client and verified over the same transcript on the
    /// server; the PSK is selected in CH2 and the handshake completes as a
    /// resumption.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn psk_resumption_survives_hello_retry_request() {
        use crate::tls::codec::{ExtensionType, extension as ext};

        let (session, cert_der) = hrr_psk_session(b"hrr-psk", 0);
        let (mut client, mut server) = hrr_psk_pair(b"hrr-psk", session, cert_der, 0);
        let ch2_rec = hrr_psk_ch2(&mut client, &mut server);

        let ch2 = decode_ch_record(&ch2_rec);
        assert!(
            ext::find(&ch2.extensions, ExtensionType::PRE_SHARED_KEY).is_some(),
            "CH2 must still offer the PSK"
        );
        let shares = ext::parse_client_key_shares(
            ext::find(&ch2.extensions, ExtensionType::KEY_SHARE).unwrap(),
        )
        .unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].0, NamedGroup::SECP256R1);

        server.read_tls(&ch2_rec);
        server
            .process_new_packets()
            .expect("server must accept the HRR-transcript-bound CH2 binder");
        pump_result(&mut client, &mut server).unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(server.psk_used(), "server must resume in CH2");
        assert!(client.psk_accepted(), "client must see PSK acceptance");

        client.send_application_data(b"hrr-resumed").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"hrr-resumed");
        server.send_application_data(b"ack").unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"ack");
    }

    /// The pre-fix client computed the CH2 binder over `Hash(truncated CH2)`
    /// alone. Rebuild that binder by hand into the real CH2 and confirm the
    /// server rejects it with `decrypt_error` — the binder must be bound to
    /// the HRR-inclusive transcript.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn hrr_ch2_with_ch2_only_binder_is_rejected() {
        use crate::hash::Hmac;
        use crate::tls::crypto::{HashAlg, KeySchedule, binder_finished_key};

        let (session, cert_der) = hrr_psk_session(b"hrr-psk-old", 0);
        let psk = session.psk.clone();
        assert_eq!(session.cipher_suite_hash, HashAlg::Sha256);
        let (mut client, mut server) = hrr_psk_pair(b"hrr-psk-old", session, cert_der, 0);
        let mut ch2_rec = hrr_psk_ch2(&mut client, &mut server);

        // One identity, SHA-256 binder: the trailer is
        // `u16 binders_len ‖ u8 binder_len ‖ binder(32)` = 35 bytes.
        let msg_start = 5;
        let truncated_len = ch2_rec.len() - 35;
        let ks = KeySchedule::with_psk(HashAlg::Sha256, &psk);
        let fk = binder_finished_key(HashAlg::Sha256, &ks.binder_key(b"res binder"));
        let th = HashAlg::Sha256.hash(&ch2_rec[msg_start..truncated_len]);
        let old_binder = Hmac::<Sha256>::mac(fk.as_slice(), th.as_slice());
        let n = ch2_rec.len();
        assert_ne!(
            &ch2_rec[n - 32..],
            old_binder.as_ref(),
            "the fixed client must not produce the CH2-only binder"
        );
        ch2_rec[n - 32..].copy_from_slice(old_binder.as_ref());

        server.read_tls(&ch2_rec);
        assert!(
            matches!(server.process_new_packets(), Err(Error::DecryptError)),
            "a binder over the truncated CH2 alone must be rejected"
        );
    }

    /// RFC 8446 §4.2.11: `ServerHello.pre_shared_key.selected_identity` is
    /// the index of the identity the server actually resumed. The server used
    /// to echo `0` whichever identity's ticket decrypted, so a client offering
    /// several PSKs with an unusable one first would seed its key schedule
    /// from the wrong PSK and fail at Finished.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn server_echoes_the_index_of_the_selected_psk_identity() {
        use crate::hash::Hmac;
        use crate::tls::codec::{
            ExtensionType, ReadCursor, ServerHello, extension as ext, read_handshake, read_record,
        };
        use crate::tls::crypto::{HashAlg, KeySchedule, binder_finished_key};

        let (session, cert_der) = hrr_psk_session(b"psk-idx", 0);
        let psk = session.psk.clone();
        assert_eq!(session.cipher_suite_hash, HashAlg::Sha256);
        let (server_config, _) = rsa_server();
        let server_config = server_config.with_ticket_key([0x7cu8; 32]);
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"psk-idx", b"c2", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"psk-idx", b"s2", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).with_session(session),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);

        // Rebuild the client's hello with two identities — junk first, the
        // real ticket second — and the real binder recomputed over the new
        // truncated hello (the junk binder is never checked: its ticket does
        // not decrypt).
        let ch1_rec = client.write_tls();
        let mut ch = decode_ch_record(&ch1_rec);
        let (ty, body) = ch.extensions.pop().expect("pre_shared_key is last");
        assert_eq!(ty, ExtensionType::PRE_SHARED_KEY);
        let (identities, _) = ext::parse_client_pre_shared_key(&body).unwrap();
        let (real_ticket, age) = identities[0].clone();
        let junk = alloc::vec![0x5au8; real_ticket.len()];
        let (psk_ext, binders_len) =
            ext::client_pre_shared_key_placeholder(&[(junk, 0, 32), (real_ticket, age, 32)])
                .unwrap();
        ch.extensions.push(psk_ext);
        let mut msg = ch.encode();
        let truncated_len = msg.len() - binders_len;
        let ks = KeySchedule::with_psk(HashAlg::Sha256, &psk);
        let fk = binder_finished_key(HashAlg::Sha256, &ks.binder_key(b"res binder"));
        let th = HashAlg::Sha256.hash(&msg[..truncated_len]);
        let binder = Hmac::<Sha256>::mac(fk.as_slice(), th.as_slice());
        let n = msg.len();
        msg[n - 32..].copy_from_slice(binder.as_ref());
        let mut rec = alloc::vec![0x16u8, 0x03, 0x03];
        rec.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        rec.extend_from_slice(&msg);

        server.read_tls(&rec);
        server
            .process_new_packets()
            .expect("the second identity must resume");
        assert!(server.psk_used());
        let flight = server.write_tls();
        let sh_rec = read_record(&flight).unwrap().unwrap();
        let mut c = ReadCursor::new(sh_rec.fragment);
        let (ty, body) = read_handshake(&mut c).unwrap();
        assert_eq!(ty, crate::tls::codec::hs_type::SERVER_HELLO);
        let sh = ServerHello::decode(body).unwrap();
        let selected = ext::parse_server_pre_shared_key(
            ext::find(&sh.extensions, ExtensionType::PRE_SHARED_KEY).expect("PSK accepted"),
        )
        .unwrap();
        assert_eq!(
            selected, 1,
            "selected_identity must name the identity whose ticket resumed"
        );
    }

    /// RFC 8446 §4.2.10: a 0-RTT offer that meets a HelloRetryRequest. The
    /// early-data records already on the wire are skipped by the server, CH2
    /// carries no `early_data` extension and goes out in plaintext, further
    /// early writes are refused, and the handshake still resumes (1-RTT).
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn zero_rtt_offer_then_hello_retry_request_resumes_without_early_data() {
        use crate::tls::codec::{ExtensionType, extension as ext};

        let (session, cert_der) = hrr_psk_session(b"hrr-0rtt", 16384);
        assert_eq!(session.max_early_data_size, Some(16384));
        let (mut client, mut server) = hrr_psk_pair(b"hrr-0rtt", session, cert_der, 16384);

        // Early data rides right behind CH1 — before the HRR can arrive.
        client.write_early_data(b"replayable-0rtt").unwrap();
        let ch2_rec = hrr_psk_ch2(&mut client, &mut server);

        let ch2 = decode_ch_record(&ch2_rec);
        assert!(
            ext::find(&ch2.extensions, ExtensionType::EARLY_DATA).is_none(),
            "CH2 MUST NOT carry early_data after an HRR"
        );
        assert!(
            ext::find(&ch2.extensions, ExtensionType::PRE_SHARED_KEY).is_some(),
            "CH2 must still offer the PSK"
        );
        assert!(
            matches!(
                client.write_early_data(b"late"),
                Err(Error::InappropriateState)
            ),
            "no early data may be written after an HRR"
        );

        server.read_tls(&ch2_rec);
        server.process_new_packets().unwrap();
        pump_result(&mut client, &mut server).unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert!(server.psk_used() && client.psk_accepted(), "must resume");
        assert!(!server.early_data_accepted(), "0-RTT is refused after HRR");
        assert!(!client.early_data_accepted(), "0-RTT is refused after HRR");
        assert!(server.take_early_data().is_empty());

        client.send_application_data(b"1-rtt").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"1-rtt");
    }
}
