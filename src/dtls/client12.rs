// Private module, re-exported only as `pub(crate)`, so its `pub` items are
// crate-internal: allow `unreachable_pub` module-wide. `dead_code` is not
// suppressed (the module is fully used).
#![allow(unreachable_pub)]

//! DTLS 1.2 client state machine (RFC 6347).
//!
//! Mirrors the TLS 1.2 client handshake flow over the six AEAD-ECDHE suites
//! (ECDHE-{ECDSA,RSA} × {AES-128-GCM, ChaCha20-Poly1305, AES-256-GCM-SHA384})
//! and the X25519 / P-256 groups, wrapped in a DTLS-aware record layer with:
//!
//! - 13-byte DTLS record header (`epoch ‖ 48-bit seq`)
//! - 12-byte DTLS handshake header (`type ‖ length ‖ message_seq ‖
//!   fragment_offset ‖ fragment_length`)
//! - HelloVerifyRequest cookie handshake (RFC 6347 §4.2.1)
//! - Anti-replay sliding window after CCS
//! - Sans-I/O retransmit machine driven by `next_timeout`/`on_timeout`
//! - Client certificates (mutual authentication): a `CertificateRequest`
//!   is answered with the configured identity's `Certificate` and
//!   `CertificateVerify` (RFC 5246 §7.4.6 / §7.4.8), signed in-process —
//!   an external key is refused at construction, as on TLS 1.2
//!
//! RFC 5077 session tickets: the client always sends the `session_ticket`
//! extension — empty to ask for a ticket, or carrying a stored session's
//! ticket with a fresh random session ID to resume it. A server that
//! accepts echoes that session ID and answers with the abbreviated flight
//! (ServerHello, optionally NewSessionTicket, ChangeCipherSpec, Finished); the
//! client's ChangeCipherSpec + Finished is then the final flight of the
//! handshake, kept and re-sent when the server retransmits its Finished
//! (RFC 6347 §4.2.4, figure 2). A `NewSessionTicket` is only accepted in
//! its RFC 5077 §3.3 slot, right before the server's ChangeCipherSpec, and
//! the session built from it is only released once the server's Finished
//! — which covers it — has verified.
//!
//! Post-handshake handshake messages are fatal (`UnexpectedMessage`), as
//! they are in the TLS 1.2 engine: DTLS 1.2 has no KeyUpdate.
//! Renegotiation (`HelloRequest`) is likewise unsupported.
//!
//! The state machine intentionally re-implements the TLS 1.2 client logic
//! rather than wrapping `ClientConnection12` because DTLS's transcript rules
//! (RFC 6347 §4.2.1 — drop the first CH + HVR; second CH carries cookie
//! field that's part of the transcript) clash with how the TLS 1.2 state
//! machine accumulates its transcript.

use crate::ec::x25519::X25519PrivateKey;
use crate::ec::{BoxedEcdhPrivateKey, CurveId};
use crate::rng::RngCore;
use crate::signature_registry::SignaturePolicy;
use crate::tls::codec::extension as ext;
use crate::tls::codec::handshake12::{
    CertificateRequest12, ClientKeyExchange, NewSessionTicket12, ServerKeyExchange, signed_message,
};
use crate::tls::codec::{
    CipherSuite, NamedGroup, Random, ReadCursor, ServerHello, SignatureScheme, hs_type,
    with_len_u8, with_len_u16, with_len_u24,
};
use crate::tls::conn::{
    ClientCertConfig, SUITES_12, StoredSession12, SuiteParams12, check_client_names,
    lookup_suite_12,
};
use crate::tls::crypto::aead12::RecordCrypter12;
use crate::tls::crypto::prf::{
    extended_master_secret, finished_verify_data, master_secret, tls12_exporter,
};
use crate::tls::crypto::{Transcript, verify_signature_tls12};
use crate::tls::keylog::KeyLog;
use crate::tls::pki::{CrlStore, RootCertStore, verify_chain_with_crls, verify_hostname};
use crate::tls::{AlertDescription, ContentType, Error, ProtocolVersion};
use crate::x509::{AnyPublicKey, Certificate, Time};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;

use super::cid::{CidState, connection_id_extension, negotiate_client};
use super::reassembly::{
    HandshakeFragment, Reassembler, read_fragment, transcript_message, write_fragments,
};
use super::record::{self, ParsedDtlsRecord};
use super::reliability::{Flight, FlightRecord, Retransmit};
use super::replay::AntiReplayWindow;
use super::system_now;
use super::ticket::MAX_DTLS_SESSION_TICKET_LEN;

/// Cap on re-sends of the resumed handshake's final flight (our CCS +
/// Finished) in answer to a retransmitted server Finished (RFC 6347
/// §4.2.4), bounding what a replayed record can make us send.
const MAX_FINAL_FLIGHT_RESENDS: u32 = 6;

#[allow(unused_imports)]
use crate::ct::ConstantTimeEq;

/// HelloVerifyRequest handshake type code (RFC 6347 §4.2.1).
const HS_HELLO_VERIFY_REQUEST: u8 = 3;

/// Default fragment size for outgoing handshake messages — sized so the
/// final UDP datagram (13-byte DTLS record header + 12-byte handshake
/// header + fragment body) stays well under 1500 byte MTU.
const DEFAULT_MAX_FRAGMENT: usize = 1100;

/// Configuration for a DTLS 1.2 client connection.
///
/// The shape mirrors [`crate::tls::ClientConfig12`] (TLS 1.2) but is its
/// own type to keep the DTLS path independent.
pub(crate) struct ClientConfig12Internal {
    /// Trust anchors used to authenticate the server certificate chain.
    pub roots: RootCertStore,
    /// When `false`, the certificate chain is not validated. Intended for
    /// pinned-key and test scenarios.
    pub verify_certificates: bool,
    /// Verification clock. `None` uses the system clock under `std`.
    pub verification_time: Option<Time>,
    /// Hostname to verify in the server's leaf certificate.
    pub server_name: String,
    /// Allowed signature algorithms in the chain + SKE signature.
    pub signature_policy: SignaturePolicy,
    /// CRLs consulted during chain validation. Empty by default.
    pub crls: CrlStore,
    /// Optional [`KeyLog`] sink (NSS `SSLKEYLOGFILE` format).
    pub key_log: Option<Arc<dyn KeyLog>>,
    /// Cipher suites advertised in the ClientHello, in descending preference
    /// order. Defaults to all six entries of `SUITES_12` (in
    /// `crate::tls::conn`) — the same surface the TLS 1.2 client offers
    /// (ECDHE-{ECDSA,RSA} × {AES-128-GCM, ChaCha20-Poly1305,
    /// AES-256-GCM-SHA384}). Callers may narrow this list (e.g. to force a
    /// specific suite for tests). Unknown codepoints are accepted on the
    /// wire but the server's echo is validated against `lookup_suite_12`.
    pub cipher_suites: Vec<CipherSuite>,
    /// RFC 7627 §5.3 — when `true` (the default), the server MUST echo the
    /// `extended_master_secret` offer or the handshake aborts with
    /// `handshake_failure`; without EMS the master secret is not bound to
    /// the transcript (the triple-handshake family). `false` only for
    /// legacy peers that predate RFC 7627. Forwarded from
    /// [`crate::tls::Config::require_extended_master_secret`].
    pub require_ems: bool,
    /// ALPN protocols to offer (RFC 7301), in preference order. Empty (the
    /// default) sends no `application_layer_protocol_negotiation`
    /// extension. Forwarded from [`crate::tls::Config::alpn_protocols`].
    pub alpn_protocols: Vec<Vec<u8>>,
    /// ECDHE groups advertised in the `supported_groups` extension, in
    /// descending preference order. Defaults to `[X25519, SECP256R1]`. The
    /// server picks the first match against its own preference; the client
    /// derives a key share for whichever group the server selected in its
    /// `ServerKeyExchange`.
    pub groups: Vec<NamedGroup>,
    /// The connection ID this client wants to receive (RFC 9146 §3),
    /// offered in the `connection_id` extension; `None` does not offer the
    /// extension. An empty value asks the server to send without a CID
    /// while this client will send with the server's. At most
    /// [`super::cid::MAX_LOCAL_CID_LEN`] bytes.
    pub connection_id: Option<Vec<u8>>,
    /// Client certificate + signing key presented when the server sends a
    /// `CertificateRequest` (RFC 5246 §7.4.4). `None` answers such a
    /// request with an empty `Certificate`; a server that requires one
    /// then aborts the handshake. Forwarded from
    /// [`crate::tls::Config::identity`].
    pub client_cert: Option<ClientCertConfig>,
    /// A session captured off a previous DTLS 1.2 connection
    /// ([`DtlsClientConnection12::take_session`]) to resume by RFC 5077
    /// ticket. Dropped (full handshake) unless issued by this `server_name`
    /// under a verification context at least as strict, unexpired, and
    /// small enough to fit a ClientHello. A TLS or DTLS 1.3 session never
    /// reaches this field: the protocol is bound into
    /// [`crate::tls::ResumptionSession`].
    pub session: Option<StoredSession12>,
}

impl ClientConfig12Internal {
    /// New configuration trusting `roots`, verifying certificates against
    /// `server_name`.
    pub fn new(roots: RootCertStore, server_name: &str) -> Self {
        Self {
            roots,
            verify_certificates: true,
            verification_time: None,
            server_name: String::from(server_name),
            signature_policy: SignaturePolicy::modern(),
            crls: CrlStore::new(),
            key_log: None,
            cipher_suites: SUITES_12.iter().map(|p| p.suite).collect(),
            require_ems: true,
            alpn_protocols: Vec::new(),
            groups: crate::tls::conn::GROUPS_12.to_vec(),
            connection_id: None,
            client_cert: None,
            session: None,
        }
    }

    /// Sets the client identity presented under mutual authentication
    /// (see [`Self::client_cert`]).
    pub fn with_client_cert(mut self, cert: ClientCertConfig) -> Self {
        self.client_cert = Some(cert);
        self
    }

    /// Sets whether the server must echo Extended Master Secret (see
    /// [`Self::require_ems`]). Default `true`.
    pub fn with_require_ems(mut self, required: bool) -> Self {
        self.require_ems = required;
        self
    }

    /// Offers the given ALPN protocols, in preference order (see
    /// [`Self::alpn_protocols`]).
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Installs a [`CrlStore`] consulted during chain validation.
    pub fn with_crls(mut self, crls: CrlStore) -> Self {
        self.crls = crls;
        self
    }

    /// Sets the verification clock (use on `no_std` targets).
    pub fn with_verification_time(mut self, t: Time) -> Self {
        self.verification_time = Some(t);
        self
    }

    /// Disables certificate-chain verification (for tests / pinned keys).
    pub fn without_certificate_verification(mut self) -> Self {
        self.verify_certificates = false;
        self
    }

    /// Replaces the signature-algorithm policy.
    pub fn with_signature_policy(mut self, p: SignaturePolicy) -> Self {
        self.signature_policy = p;
        self
    }
}

/// Handshake progress.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
enum State {
    /// Sent CH (empty cookie), awaiting HelloVerifyRequest *or* ServerHello.
    WaitServerHelloOrHvr,
    /// Sent CH with cookie, awaiting ServerHello.
    WaitServerHello,
    WaitCertificate,
    WaitServerKeyExchange,
    WaitServerHelloDone,
    WaitServerFinished,
    Connected,
    Closed,
}

/// A DTLS 1.2 client connection.
pub struct DtlsClientConnection12 {
    config: ClientConfig12Internal,
    /// Caller-supplied peer-address bytes — opaque to us, used only by the
    /// server's cookie generator (we just echo the cookie we receive).
    #[allow(dead_code)]
    peer_addr: Vec<u8>,

    state: State,

    /// DTLS handshake message counter (RFC 6347 §4.2.2). Incremented per
    /// outbound handshake message; starts at 0 (first CH).
    out_msg_seq: u16,
    /// Reassembler for inbound handshake messages.
    reassembler: Reassembler,

    /// Outbound UDP datagrams.
    out_dgrams: Vec<Vec<u8>>,
    /// Decrypted application data ready for the consumer.
    app_in: Vec<u8>,
    /// Receive scratch: a protected record is opened here (see
    /// `open_record`) and kept across records, so the receive path
    /// allocates nothing in steady state.
    rx_scratch: Vec<u8>,

    /// Record-layer sequence numbers. One counter per epoch / direction.
    write_epoch: u16,
    write_seq_in_epoch: u64,
    /// Record sequence counter for epoch-0 (plaintext) records — kept
    /// separate from `write_seq_in_epoch` so the ClientKeyExchange and
    /// ChangeCipherSpec of the final flight can be re-framed after the
    /// write epoch moved to 1 (RFC 6347 §4.1: one counter per epoch).
    plain_write_seq: u64,
    read_epoch: u16,

    /// Anti-replay window for the current encrypted read epoch.
    replay: AntiReplayWindow,

    /// Ephemeral X25519 key share. Pre-generated regardless of which group
    /// the server picks; unused when the server selects P-256 / P-384.
    x25519: X25519PrivateKey,
    /// Ephemeral P-256 key, generated in advance to keep RNG out of the
    /// hot-path handlers.
    p256: BoxedEcdhPrivateKey,
    /// Ephemeral P-384 key, generated in advance for the same reason.
    p384: BoxedEcdhPrivateKey,
    /// Ephemeral P-521 ECDH private key (used when the server picks SECP521R1).
    p521: BoxedEcdhPrivateKey,

    client_random: Random,
    server_random: Option<Random>,

    /// Currently held cookie (empty on the first CH, populated after HVR).
    cookie: Vec<u8>,
    /// `true` once a genuine HelloVerifyRequest has been consumed. The HVR
    /// path is unauthenticated (epoch-0, plaintext) and mutates the
    /// transcript/state/reassembler, so a second or duplicate HVR — which
    /// could be off-path spoofed — must be ignored rather than re-applied.
    hvr_consumed: bool,

    /// Transcript: per RFC 6347 §4.2.1, only the second CH (with cookie) and
    /// onward are in the transcript. We use a single Transcript object;
    /// we reset it on HVR. The hash isn't pinned until ServerHello (the
    /// negotiated suite picks SHA-256 or SHA-384); `Transcript` buffers raw
    /// bytes until then.
    transcript: Transcript,

    /// Negotiated cipher-suite parameters, pinned on ServerHello.
    suite: Option<SuiteParams12>,

    /// Peer cert chain (leaf first).
    cert_chain: Vec<Vec<u8>>,
    /// Peer leaf public key (verified or extracted).
    leaf_key: Option<AnyPublicKey>,
    /// The server's `ServerKeyExchange` signature has verified under
    /// `leaf_key`, i.e. it holds the key of the chain it presented.
    server_cert_verified: bool,
    /// The server's Finished has verified. Stays set when the connection
    /// closes, unlike `State::Connected`.
    handshake_completed: bool,
    /// A datagram was a fatal error before `handshake_completed`.
    handshake_failed: bool,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under, for the negotiated-parameter report. `None` until
    /// then.
    peer_signature_scheme: Option<SignatureScheme>,
    /// Negotiated group from SKE.
    peer_group: Option<NamedGroup>,
    /// Peer's ECDHE public share.
    peer_point: Option<Vec<u8>>,
    /// The peer's `close_notify` was authenticated.
    close_notify_received: bool,
    /// Our `close_notify` went out; no more application data may follow.
    close_notify_sent: bool,

    /// 48-byte master secret.
    master: Option<[u8; 48]>,
    /// Read crypter for epoch 1 (after server CCS).
    read_crypter: Option<RecordCrypter12>,
    /// Write crypter for epoch 1 (after our CCS).
    write_crypter: Option<RecordCrypter12>,

    /// `true` once we've installed the read crypter (i.e. after server CCS).
    ccs_received: bool,

    /// Retransmit machine.
    retransmit: Retransmit,
    /// Current logical time as the caller has reported via `on_timeout`. We
    /// only need this to seed `set_flight` after building each flight.
    last_now: Duration,

    /// RFC 7627 §3 — we always offer `extended_master_secret` in the DTLS
    /// 1.2 ClientHello.
    #[allow(dead_code)]
    ems_offered: bool,
    /// RFC 7627 §3 — set when the server echoed EMS in its ServerHello.
    ems_negotiated: bool,
    /// The ALPN protocol the server selected in its ServerHello (RFC 7301),
    /// if any.
    alpn_negotiated: Option<Vec<u8>>,
    /// Connection-ID state once the extension is negotiated (RFC 9146 §3);
    /// `None` when no CIDs are in use.
    cid: Option<CidState>,
    /// The `supported_signature_algorithms` of the server's
    /// `CertificateRequest` (RFC 5246 §7.4.4), once received: our final
    /// flight then opens with a `Certificate`, and our `CertificateVerify`
    /// scheme is chosen from this list (§7.4.8).
    cert_request: Option<Vec<SignatureScheme>>,
    /// RFC 5077 §3.4: the session ID sent alongside a stored ticket; a
    /// server that resumes echoes it. `None` when no ticket is offered.
    resume_session_id: Option<Vec<u8>>,
    /// The handshake resumed the stored session (abbreviated flights).
    resumed: bool,
    /// The ticket (and lifetime hint) of the server's NewSessionTicket,
    /// held until its Finished verifies (see [`Self::take_session`]).
    received_ticket: Option<(Vec<u8>, u32)>,
    /// On a resumed handshake, our final flight (CCS + Finished), kept to
    /// re-send while the server retransmits its Finished (RFC 6347
    /// §4.2.4); released at the first authenticated record that shows the
    /// server holds it (application data or an alert).
    final_flight: Option<Flight>,
    final_flight_resends: u32,
    /// The server Finished `verify_data` of a resumed handshake, to
    /// recognise its retransmission.
    server_finished: Option<[u8; 12]>,
}

// The DTLS 1.2 master secret lives for the whole connection (exporters,
// Finished verification) — scrub it on drop so it does not linger in freed
// memory, same as the TLS 1.2 engine.
impl Drop for DtlsClientConnection12 {
    fn drop(&mut self) {
        if let Some(m) = self.master.as_mut() {
            crate::tls::conn::wipe(m);
        }
    }
}

impl DtlsClientConnection12 {
    /// Test shorthand for [`Self::try_new`] that panics on error.
    #[cfg(test)]
    pub(crate) fn new<R: RngCore>(
        config: ClientConfig12Internal,
        peer_addr: Vec<u8>,
        rng: &mut R,
    ) -> Self {
        Self::try_new(config, peer_addr, rng).expect("ClientHello encodes")
    }

    /// Creates a fresh client and emits the first ClientHello (with empty
    /// cookie). The RNG supplies the ephemeral key material and client
    /// random.
    ///
    /// Errors with [`Error::IllegalParameter`] when the server name or an
    /// ALPN protocol cannot be encoded (see `check_client_names`), and with
    /// [`Error::HandshakeFailure`] when the ClientHello as a whole cannot.
    pub(crate) fn try_new<R: RngCore>(
        config: ClientConfig12Internal,
        peer_addr: Vec<u8>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        check_client_names(&config.server_name, &config.alpn_protocols)?;
        let x25519 = X25519PrivateKey::generate(rng);
        let p256 = BoxedEcdhPrivateKey::generate(CurveId::P256, rng);
        let p384 = BoxedEcdhPrivateKey::generate(CurveId::P384, rng);
        let p521 = BoxedEcdhPrivateKey::generate(CurveId::P521, rng);
        let mut client_random: Random = [0u8; 32];
        rng.fill_bytes(&mut client_random);

        // RFC 5077 / RFC 5246 §7.4.1.2 scoping: an abbreviated handshake
        // carries no certificate, so a stored session is only offered to
        // the name that authenticated it, under a verification context at
        // least as strict, before it expires — and only when its ticket
        // fits a ClientHello the server can reassemble before it holds any
        // state.
        let mut config = config;
        let now = config.verification_time.clone().or_else(system_now);
        if config.session.as_ref().is_some_and(|s| {
            s.ticket.len() > MAX_DTLS_SESSION_TICKET_LEN
                || !s.usable_for(&config.server_name, config.verify_certificates, now.clone())
        }) {
            config.session = None;
        }
        // RFC 5077 §3.4: a ticket goes with a fresh random session ID, whose
        // echo tells us the server resumed.
        let resume_session_id = config.session.as_ref().map(|_| {
            let mut sid = alloc::vec![0u8; 32];
            rng.fill_bytes(&mut sid);
            sid
        });

        let mut conn = DtlsClientConnection12 {
            config,
            peer_addr,
            state: State::WaitServerHelloOrHvr,
            out_msg_seq: 0,
            // The server's flight arrives in plaintext: what it may claim
            // is capped, per message and in total (see
            // `DTLS12_MAX_MESSAGE_LEN`, `DTLS12_MAX_BUFFERED`).
            reassembler: Reassembler::dtls12_client(),
            out_dgrams: Vec::new(),
            app_in: Vec::new(),
            rx_scratch: Vec::new(),
            write_epoch: 0,
            write_seq_in_epoch: 0,
            plain_write_seq: 0,
            read_epoch: 0,
            replay: AntiReplayWindow::new(),
            x25519,
            p256,
            p384,
            p521,
            client_random,
            server_random: None,
            cookie: Vec::new(),
            hvr_consumed: false,
            transcript: Transcript::new(),
            suite: None,
            cert_chain: Vec::new(),
            leaf_key: None,
            server_cert_verified: false,
            handshake_completed: false,
            handshake_failed: false,
            peer_signature_scheme: None,
            peer_group: None,
            peer_point: None,
            close_notify_received: false,
            close_notify_sent: false,
            master: None,
            read_crypter: None,
            write_crypter: None,
            ccs_received: false,
            retransmit: Retransmit::new(),
            last_now: Duration::from_secs(0),
            ems_offered: true,
            ems_negotiated: false,
            alpn_negotiated: None,
            cid: None,
            cert_request: None,
            resume_session_id,
            resumed: false,
            received_ticket: None,
            final_flight: None,
            final_flight_resends: 0,
            server_finished: None,
        };
        // We don't include the first CH in the transcript: per RFC 6347 §4.2.1,
        // "the initial ClientHello and HelloVerifyRequest are not included in
        // the calculation of the handshake_messages". We'll reset and update on
        // the second CH (which is exactly the same encoder path, plus the
        // cookie field). The transcript hash isn't pinned yet — the negotiated
        // suite (received in ServerHello) decides between SHA-256 and SHA-384,
        // so we buffer raw bytes and call `set_alg` later.
        let flight = conn.build_client_hello_flight()?;
        conn.send_flight(flight)?;
        Ok(conn)
    }

    /// Returns true once the handshake completes.
    pub fn is_handshake_complete(&self) -> bool {
        self.state == State::Connected
    }

    /// IANA cipher-suite identifier of the negotiated suite, or `None`
    /// until ServerHello has been processed. Drawn from the 6-entry
    /// `SUITES_12` matrix (ECDHE-{ECDSA,RSA} × {AES-128-GCM,
    /// ChaCha20-Poly1305, AES-256-GCM-SHA384}).
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        self.suite.map(|s| s.suite.0)
    }

    /// The ALPN protocol the server selected, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_negotiated.as_deref()
    }

    /// The server's certificate chain (leaf first), once the signature of
    /// its `ServerKeyExchange` has verified: a chain that merely validates is
    /// public data, and does not say that the server holds the leaf's key.
    /// Empty on a resumed handshake, which carries no certificate, and after
    /// a handshake that failed.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        let proven =
            self.server_cert_verified && !self.handshake_failed && self.state != State::Closed;
        if proven || self.handshake_completed {
            &self.cert_chain
        } else {
            &[]
        }
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature — its `ServerKeyExchange` — once verified.
    pub fn peer_signature_scheme(&self) -> Option<u16> {
        self.peer_signature_scheme.map(|s| s.0)
    }

    /// `true` when the handshake resumed a stored session (RFC 5077 §3.4).
    /// `false` until the server's Finished has verified: the ServerHello
    /// that announces it is plaintext, and echoes what our hello said.
    pub fn did_resume(&self) -> bool {
        self.handshake_completed && self.resumed
    }

    /// Moves out the session built from the server's NewSessionTicket, for
    /// RFC 5077 resumption on a later connection to the same server. Only
    /// after the handshake completed: the ticket arrives before the
    /// server's Finished, which is what authenticates it, so a ticket an
    /// attacker slipped in is never handed out. `None` when the server
    /// issued none.
    pub fn take_session(&mut self) -> Option<StoredSession12> {
        if self.state != State::Connected {
            return None;
        }
        let (ticket, lifetime_seconds) = self.received_ticket.take()?;
        let suite = self.suite?;
        Some(StoredSession12 {
            ticket,
            master_secret: self.master?,
            cipher_suite: suite.suite.0,
            alpn: self.alpn_negotiated.clone(),
            received_at: self.config.verification_time.clone().or_else(system_now),
            ems_used: self.ems_negotiated,
            server_name: self.config.server_name.clone(),
            verify_certificates: self.config.verify_certificates,
            lifetime_seconds,
            // DTLS 1.2 does not renegotiate; the pin is a TLS-only input.
            server_leaf_sha256: None,
        })
    }

    /// RFC 5705 §4 — DTLS 1.2 application-layer Exporter. Computes
    /// `PRF(master_secret, label, client_random ‖ server_random
    /// [‖ uint16(len(context)) ‖ context])`, matching TLS 1.2's exporter
    /// — DTLS 1.2 explicitly reuses RFC 5705 by reference. `context = None`
    /// omits the length-prefixed context block (the "no-context" branch);
    /// `context = Some(&[])` emits a zero-length context — the two outputs
    /// MUST differ per RFC 5705 §4. Returns `Err(InappropriateState)`
    /// until the handshake has completed (the peer's Finished verified),
    /// and `Err(IllegalParameter)` for a context longer than 65535 bytes.
    pub fn tls_exporter(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        // RFC 5705 §4: the context is length-prefixed as a uint16 inside the
        // PRF seed; a longer one cannot be encoded (and would be silently
        // truncated to its low 16 bits of length).
        if context.is_some_and(|c| c.len() > u16::MAX as usize) {
            return Err(Error::IllegalParameter);
        }
        // The key material exists before the peer's Finished has been
        // verified; exporting it then would hand the application keys bound
        // to a handshake that may still fail (or be a forgery).
        if !self.is_handshake_complete() {
            return Err(Error::InappropriateState);
        }
        let master = self.master.as_ref().ok_or(Error::InappropriateState)?;
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let sr = self.server_random.ok_or(Error::InappropriateState)?;
        tls12_exporter(
            suite.hash,
            master,
            label,
            &self.client_random,
            &sr,
            context,
            out,
        );
        Ok(())
    }

    /// Drains pending UDP datagrams to send.
    pub fn pop_outbound_datagrams(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.out_dgrams)
    }

    /// [`Self::pop_outbound_datagrams`] moving the datagrams into `out`
    /// instead: the engine's queue keeps its capacity across drains.
    pub fn pop_outbound_into(&mut self, out: &mut impl Extend<Vec<u8>>) {
        out.extend(self.out_dgrams.drain(..));
    }

    /// `true` while a flight this side sent awaits the server's answer
    /// (RFC 6347 §4.2.4). After a full handshake the client completes on
    /// the server's Finished, which answers its own final flight, so this
    /// is `false` from [`Self::is_handshake_complete`] on: nothing is left
    /// to retransmit, and the connection may be closed at once.
    ///
    /// On a resumed handshake the client's CCS + Finished is the final
    /// flight instead (RFC 6347 §4.2.4, figure 2): this stays `true` until
    /// the server shows it holds it — its first application data or alert
    /// — so the caller keeps answering its retransmitted Finished.
    pub fn handshake_flight_pending(&self) -> bool {
        // (A closed connection waits for nothing.)
        self.state != State::Closed
            && (self.retransmit.flight_pending()
                || (self.state == State::Connected && self.final_flight.is_some()))
    }

    /// Advances the connection's monotonic clock to `now` (the same clock
    /// [`Self::on_timeout`] is driven with). A flight queued by
    /// [`Self::feed_datagram`] arms its retransmission timer relative to
    /// the engine's notion of the current time, which otherwise only moves
    /// when a timer fires: call this before feeding a datagram so that
    /// timer starts from the real time. Older times are ignored.
    pub fn set_now(&mut self, now: Duration) {
        if now > self.last_now {
            self.last_now = now;
        }
    }

    /// Returns the next absolute monotonic time at which the caller should
    /// invoke `on_timeout`: for a retransmission or, while the server's
    /// flight is arriving, for the deadline of the unfinished handshake.
    /// That deadline is the retransmission budget of our last flight, which
    /// nothing unauthenticated lifts: a handshake the server abandons closes
    /// the connection about two minutes later. `None` from then on, and once
    /// the handshake is complete.
    pub fn next_timeout(&self) -> Option<Duration> {
        self.retransmit.next_timeout()
    }

    /// Drives the retransmit machine. Any retransmitted datagrams land in
    /// `pop_outbound_datagrams`.
    pub fn on_timeout(&mut self, now: Duration) {
        self.last_now = now;
        match self.retransmit.on_timeout(now) {
            super::reliability::Action::Retransmit => {
                // Re-frame (and re-encrypt) every record under a fresh
                // sequence number: the peer's replay window would reject a
                // verbatim copy of a record it already saw (DTLS-L3).
                let records = self.retransmit.flight_records().to_vec();
                for rec in &records {
                    if let Ok(dg) = self.encode_flight_record(rec) {
                        self.out_dgrams.push(dg);
                    }
                }
                // If nothing of the peer's flight arrived since the last
                // timer fire, drop the half-assembled inbound messages —
                // evicting any poisoned reassembly candidate seeded by a
                // spoofed epoch-0 fragment, which otherwise has no expiry.
                // Partials that grew since then are kept: a fragmented
                // Certificate must assemble across retransmissions under
                // loss. Established connections keep their partials.
                if self.state != State::Connected {
                    self.reassembler.clear_if_stalled();
                }
            }
            super::reliability::Action::GiveUp => {
                if self.state == State::Connected {
                    // Defensive: a fully established connection must never
                    // self-close on a retransmit cap. (The client clears its
                    // flight at Connected, so this should be unreachable.)
                    self.retransmit.on_peer_response();
                } else {
                    self.state = State::Closed;
                    self.reassembler.shut();
                }
            }
            super::reliability::Action::Idle => {}
        }
    }

    /// Drains decrypted application data.
    pub fn take_received(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_in)
    }

    /// [`Self::take_received`] appending to `out` instead. Both `out` and
    /// the engine's buffer keep their capacity, so a caller that reuses
    /// `out` reads records without allocating.
    pub fn take_received_into(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.app_in);
    }

    /// The ECDHE group of the server's `ServerKeyExchange`, once received.
    pub(crate) fn negotiated_group(&self) -> Option<NamedGroup> {
        self.peer_group
    }

    /// `true` once the peer's `close_notify` has been authenticated
    /// (RFC 5246 §7.2.1).
    pub fn received_close_notify(&self) -> bool {
        self.close_notify_received
    }

    /// The connection ID the server puts in records to this client
    /// (RFC 9146 §3): `Some(&[])` when CIDs were negotiated but this side
    /// receives none, `None` when they were not negotiated (or not yet).
    pub fn local_connection_id(&self) -> Option<&[u8]> {
        self.cid.as_ref().map(CidState::local)
    }

    /// The connection ID this client puts in records to the server;
    /// `Some(&[])` when the server receives none, `None` when CIDs were
    /// not negotiated. Fixed for the connection's life: DTLS 1.2 has no
    /// way to change CIDs mid-session (RFC 9146 §3).
    pub fn peer_connection_id(&self) -> Option<&[u8]> {
        self.cid.as_ref().map(CidState::peer)
    }

    /// `true` when the datagram most recently fed contained a record that
    /// carried a connection ID, authenticated, and was newer (epoch, then
    /// sequence number) than every record received before it — the two
    /// record-layer conditions RFC 9146 §6 sets for moving the peer's
    /// transport address to that datagram's source. The third, a
    /// reachability test of the new address, is the caller's: RFC 9146 §6
    /// / §9 warn that an on-path attacker who rewrites source addresses can
    /// otherwise turn this side into a reflector towards a third party, so
    /// an application that answers with more than it received must
    /// exchange a ping-pong (or a return-routability check) with the new
    /// address before sending it anything else. A datagram that fails this
    /// test is still a valid datagram; only the address must not move.
    pub fn datagram_allows_peer_address_update(&self) -> bool {
        self.cid.as_ref().is_some_and(CidState::address_update_ok)
    }

    /// Ends the session: queues a `close_notify` alert under the current
    /// write keys (RFC 6347 §4.1 / RFC 5246 §7.2.1). No application data
    /// can be sent afterwards, but records from the peer — its own
    /// `close_notify` in particular — are still read. Idempotent; an error
    /// before the handshake completes.
    pub fn send_close_notify(&mut self) -> Result<(), Error> {
        // Allowed while connected and, since the peer's close_notify must be
        // answered in kind (RFC 8446 §6.1), after one has closed the session.
        if !(self.state == State::Connected || self.close_notify_received)
            || self.write_crypter.is_none()
        {
            return Err(Error::InappropriateState);
        }
        if self.close_notify_sent {
            return Ok(());
        }
        // RFC 5246 §7.2: `close_notify` is a warning-level (1) alert.
        let dg = self.encrypt_record_dtls(
            ContentType::Alert,
            &[1, AlertDescription::CloseNotify.as_u8()],
        )?;
        self.out_dgrams.push(dg);
        self.close_notify_sent = true;
        Ok(())
    }

    /// Queues application plaintext for transmission (must be after the
    /// handshake completes).
    pub fn send(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        if self.state != State::Connected || self.close_notify_sent {
            return Err(Error::InappropriateState);
        }
        let dg = self.encrypt_record_dtls(ContentType::ApplicationData, plaintext)?;
        self.out_dgrams.push(dg);
        Ok(())
    }

    /// Feeds an incoming UDP datagram.
    pub fn feed_datagram(&mut self, datagram: &[u8]) -> Result<(), Error> {
        let result = self.process_datagram(datagram);
        if result.is_err() && !self.handshake_completed {
            self.handshake_failed = true;
        }
        result
    }

    fn process_datagram(&mut self, datagram: &[u8]) -> Result<(), Error> {
        if let Some(cid) = self.cid.as_mut() {
            cid.start_datagram();
        }
        // A `tls12_cid` record is framed with the CID length this side
        // receives (RFC 9146 §4: the length is not on the wire).
        let cid_len = self.cid.as_ref().map_or(0, CidState::local_len);
        let mut off = 0usize;
        while off < datagram.len() {
            // Truncated trailing record, or a header whose declared length
            // is bogus (RecordOverflow): record framing is lost for the
            // rest of the datagram. RFC 6347 §4.1.2.7 requires invalid
            // records to be silently discarded — a single spoofed datagram
            // must never be fatal.
            let rec = match record::read_record_cid(&datagram[off..], cid_len) {
                Ok(Some(rec)) => rec,
                Ok(None) | Err(_) => return Ok(()),
            };
            off += rec.len;
            self.process_record(rec)?;
        }
        Ok(())
    }

    /// Processes one DTLS record.
    ///
    /// Per RFC 6347 §4.1.2.7, records that fail record-layer sanity checks
    /// (bad version, wrong epoch, failed AEAD, unexpected content type) are
    /// SILENTLY discarded — they are trivially spoofable by an off-path
    /// attacker and must never be connection-fatal.
    fn process_record(&mut self, rec: ParsedDtlsRecord<'_>) -> Result<(), Error> {
        // Version check: accept DTLS 1.2 + DTLS 1.0. Anything else is
        // silently dropped.
        if rec.version != ProtocolVersion::DTLSv1_2 && rec.version != ProtocolVersion::DTLSv1_0 {
            return Ok(());
        }

        // The server's final flight is `[NewSessionTicket]` at epoch 0
        // (RFC 5077 §3.3), then its CCS and, at epoch 1, its Finished. The
        // CCS is plaintext: datagrams reorder, and an off-path spoofer who
        // knows the 4-tuple can forge one (`20 fe fd 00 00 00 00 00 00 00
        // 7f 00 01 01`) — our read keys exist from the moment our own
        // flight leaves, so it would be honoured. Were epoch 0 retired the
        // moment the CCS lands, a NewSessionTicket arriving after it would
        // be dropped — and so would every retransmission, which carries the
        // same epoch — wedging the handshake for good while the Finished
        // sat in the reassembler waiting for it. So while we wait for the
        // server's Finished, epoch-0 handshake records stay readable after
        // the CCS: they are exactly as unauthenticated as before it, pass
        // through the same reassembler `message_seq` filter and silent-drop
        // policy, and the Finished, which covers the whole transcript,
        // still has the last word. Once the handshake is over the epoch
        // gate below closes epoch 0 for good.
        if rec.epoch == 0
            && self.read_epoch == 1
            && rec.content_type == ContentType::Handshake
            && rec.cid.is_none()
            && self.state == State::WaitServerFinished
        {
            return self.process_handshake_record(rec.fragment, false);
        }
        // Otherwise the epoch must be the current read epoch: the server's
        // CCS moves it to 1, and anything else is silently dropped.
        if rec.epoch != self.read_epoch {
            return Ok(());
        }

        // Anti-replay pre-check — only meaningful at epoch ≥ 1. We
        // deliberately DO NOT advance the window here: an off-path attacker
        // who can guess wire seq numbers could otherwise burn slots with
        // packets that pass the cheap seq filter but fail AEAD, which would
        // drop legitimate retransmits. The window is `mark`-ed only after
        // AEAD verification succeeds (below).
        if self.read_epoch >= 1 && !self.replay.check(rec.seq) {
            return Ok(());
        }

        // RFC 9146 §3: once this side receives a CID, only `tls12_cid`
        // records under one of its CIDs are valid at epoch ≥ 1 — a record
        // without a CID, one with a CID it did not issue, and a CID record
        // when none was negotiated (or at epoch 0, where nothing is
        // protected) are all invalid, i.e. silently discarded (RFC 6347
        // §4.1.2.7). The real content type is inside the envelope (§4).
        let expects_cid = self.cid.as_ref().is_some_and(|c| c.local_len() > 0);
        if let Some(cid) = rec.cid {
            if self.read_epoch < 1 || !expects_cid {
                return Ok(());
            }
            if !self.cid.as_ref().is_some_and(|s| s.accepts(cid)) {
                return Ok(());
            }
            // The real content type is inside the envelope, so a record the
            // replay window already holds could only be let through above
            // as a possible Finished retransmission (RFC 6347 §4.2.4): once
            // decrypted, anything else that is a duplicate is a replay.
            let duplicate = !self.replay.check(rec.seq);
            let Some((real_type, plain)) = self.open_cid_record(rec.seq, cid, rec.fragment) else {
                // No read key yet, or an AEAD failure: silent drop, window
                // not advanced.
                return Ok(());
            };
            if duplicate && real_type != ContentType::Handshake {
                self.rx_scratch = plain;
                return Ok(());
            }
            // AEAD verified: commit to the window only now.
            self.replay.mark(rec.seq);
            self.note_authenticated(rec.seq, true);
            return self.on_authenticated_record(real_type, plain);
        }
        if self.read_epoch >= 1 && expects_cid {
            return Ok(());
        }

        match rec.content_type {
            ContentType::ChangeCipherSpec => {
                // RFC 6347 §4.1: the only legal CCS body is `[0x01]`. CCS is
                // at epoch 0 (still plaintext, spoofable); installing the
                // read crypter bumps read_epoch to 1. Every rejection here
                // is a silent drop.
                if rec.fragment != [0x01] {
                    return Ok(());
                }
                if self.ccs_received {
                    // Drop duplicates.
                    return Ok(());
                }
                if self.read_crypter.is_none() {
                    // CCS before the read keys exist (spoofed, or badly
                    // reordered): ignore — a real server retransmits.
                    return Ok(());
                }
                self.ccs_received = true;
                self.read_epoch = 1;
                self.replay = AntiReplayWindow::new();
                Ok(())
            }
            ContentType::Handshake => {
                if self.read_epoch < 1 {
                    return self.process_handshake_record(rec.fragment, false);
                }
                let Some(plain) = self.open_record(rec.seq, ContentType::Handshake, rec.fragment)
                else {
                    // No read key yet, or an AEAD failure: silent drop
                    // (RFC 6347 §4.1.2.7) — a spoofed datagram must not
                    // kill the connection. The replay window was
                    // deliberately not advanced.
                    return Ok(());
                };
                // AEAD verified: commit to the window only now.
                self.replay.mark(rec.seq);
                self.note_authenticated(rec.seq, false);
                self.on_authenticated_record(ContentType::Handshake, plain)
            }
            ContentType::ApplicationData => {
                if self.read_epoch < 1 {
                    // Plaintext application data is spoofable: silent drop.
                    return Ok(());
                }
                let Some(plain) =
                    self.open_record(rec.seq, ContentType::ApplicationData, rec.fragment)
                else {
                    // No read key yet, or an AEAD failure: silent drop,
                    // window not advanced.
                    return Ok(());
                };
                // AEAD verified: commit to the window only now.
                self.replay.mark(rec.seq);
                self.note_authenticated(rec.seq, false);
                self.on_authenticated_record(ContentType::ApplicationData, plain)
            }
            ContentType::Alert => {
                if self.read_epoch < 1 {
                    // Epoch-0 alerts travel in plaintext and are therefore
                    // trivially spoofable by any off-path attacker who can
                    // guess the 4-tuple: honouring one would hand out a
                    // one-datagram handshake teardown. Silent drop
                    // (RFC 6347 §4.1.2.7), matching the DTLS 1.3 engine.
                    return Ok(());
                }
                let Some(plain) = self.open_record(rec.seq, ContentType::Alert, rec.fragment)
                else {
                    // No read key yet, or an AEAD failure: silent drop,
                    // window not advanced.
                    return Ok(());
                };
                // AEAD verified: commit to the window only now.
                self.replay.mark(rec.seq);
                self.note_authenticated(rec.seq, false);
                self.on_authenticated_record(ContentType::Alert, plain)
            }
            // Unknown / unexpected content type: silent discard.
            _ => Ok(()),
        }
    }

    /// RFC 9146 §6 bookkeeping for an authenticated record at the current
    /// read epoch (see [`Self::datagram_allows_peer_address_update`]).
    fn note_authenticated(&mut self, seq: u64, with_cid: bool) {
        if let Some(cid) = self.cid.as_mut() {
            cid.note_authenticated(self.read_epoch, seq, with_cid);
        }
    }

    /// Dispatches the content of an AEAD-authenticated record by its real
    /// content type — the header's for an RFC 6347 record, the one from
    /// inside the envelope for a `tls12_cid` record (RFC 9146 §4). Past
    /// this point protocol violations come from the genuine peer and are
    /// fatal.
    fn on_authenticated_record(&mut self, ct: ContentType, plain: Vec<u8>) -> Result<(), Error> {
        let result = self.dispatch_authenticated(ct, &plain);
        // The scratch goes back for the next record (`open_record`).
        self.rx_scratch = plain;
        result
    }

    /// Opens an RFC 6347 record's fragment (`ct` from its header) under the
    /// read crypter into the retained receive scratch, which the caller
    /// hands back through `on_authenticated_record` or `rx_scratch`. `None`
    /// — a silent drop — when there is no read key yet or the AEAD fails.
    fn open_record(&mut self, seq: u64, ct: ContentType, fragment: &[u8]) -> Option<Vec<u8>> {
        let crypter = self.read_crypter.as_ref()?;
        let combined = ((self.read_epoch as u64) << 48) | seq;
        let mut plain = core::mem::take(&mut self.rx_scratch);
        plain.clear();
        if crypter
            .decrypt_dtls_into(combined, ct, fragment, &mut plain)
            .is_err()
        {
            self.rx_scratch = plain;
            return None;
        }
        Some(plain)
    }

    /// [`Self::open_record`] for a `tls12_cid` record (RFC 9146 §4): the
    /// real content type comes from inside the envelope.
    fn open_cid_record(
        &mut self,
        seq: u64,
        cid: &[u8],
        fragment: &[u8],
    ) -> Option<(ContentType, Vec<u8>)> {
        let crypter = self.read_crypter.as_ref()?;
        let combined = ((self.read_epoch as u64) << 48) | seq;
        let mut plain = core::mem::take(&mut self.rx_scratch);
        plain.clear();
        match crypter.decrypt_dtls_cid_into(combined, cid, fragment, &mut plain) {
            Ok(real_type) => Some((real_type, plain)),
            Err(_) => {
                self.rx_scratch = plain;
                None
            }
        }
    }

    fn dispatch_authenticated(&mut self, ct: ContentType, plain: &[u8]) -> Result<(), Error> {
        match ct {
            ContentType::Handshake => self.process_handshake_record(plain, true),
            ContentType::ApplicationData => match self.state {
                State::Connected => {
                    // The server sends application data only once it
                    // holds our Finished.
                    self.final_flight = None;
                    self.app_in.extend_from_slice(plain);
                    Ok(())
                }
                // The peer's close_notify ended the connection; data
                // after it is a genuine (authenticated) peer fault —
                // surface it instead of quietly delivering it, as the
                // DTLS 1.3 engine does (DTLS-I4).
                State::Closed => Err(Error::UnexpectedMessage),
                // Read keys exist but the handshake has not finished:
                // the client never sends application data before it
                // is Connected, so this can only be an early
                // (reordered ahead of the server's Finished) record —
                // benign under UDP, so drop it rather than abort.
                _ => Ok(()),
            },
            ContentType::Alert => {
                // Authenticated, so a malformed alert is a genuine peer
                // fault (RFC 5246 §7.2: an alert is exactly two bytes).
                if plain.len() != 2 {
                    return Err(Error::Decode);
                }
                let desc = AlertDescription::from_u8(plain[1]);
                self.state = State::Closed;
                self.final_flight = None;
                if desc == AlertDescription::CloseNotify {
                    self.close_notify_received = true;
                    Ok(())
                } else {
                    Err(Error::AlertReceived(desc))
                }
            }
            // A `DTLSInnerPlaintext` naming any other type (a CCS is
            // never encrypted) is a protocol violation.
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Processes the handshake fragments in one record body.
    ///
    /// `authenticated` is true when the bytes came out of a successfully
    /// AEAD-verified record (epoch ≥ 1). Framing errors in unauthenticated
    /// (plaintext, epoch-0) records are attacker-spoofable and dropped
    /// silently; the same errors in authenticated records are genuine peer
    /// faults and stay fatal.
    fn process_handshake_record(&mut self, plain: &[u8], authenticated: bool) -> Result<(), Error> {
        let mut off = 0;
        while off < plain.len() {
            let frag = match read_fragment(&plain[off..]) {
                Ok(f) => f,
                Err(e) => {
                    if authenticated {
                        return Err(e);
                    }
                    // Silently drop the rest of this spoofable record.
                    return Ok(());
                }
            };
            let consumed = frag.len;
            // A Finished is only ever valid under the new epoch's keys
            // (RFC 6347 §4.1 / RFC 5246 §7.4.9: the first message after
            // ChangeCipherSpec). On the unauthenticated epoch-0 path — which
            // stays open after the CCS while the server's flight is collected
            // — a plaintext Finished is therefore never genuine: drop it
            // silently before it reaches the reassembler or the handshake.
            if !authenticated && frag.msg_type == hs_type::FINISHED {
                off += consumed;
                continue;
            }
            // Special-case HelloVerifyRequest: it has the unusual property
            // of NOT incrementing the client's reassembler message_seq
            // counter consistently across implementations. RFC 6347 §4.2.2
            // says message_seq for HVR is 0 and the second CH is 1. Our
            // reassembler treats messages as a strict 0,1,2,… queue. To
            // accommodate HVR while the reassembler still expects msg_seq=0
            // (server hasn't sent a real "first" handshake message yet),
            // we route HVR fragments directly without going through the
            // reassembler.
            if frag.msg_type == HS_HELLO_VERIFY_REQUEST {
                // The HVR is routed around the reassembler and is
                // attacker-spoofable on the epoch-0 plaintext path: it
                // carries no AEAD. A malformed/unexpected HVR (and any
                // duplicate after the first one has been consumed) must be a
                // silent drop rather than tearing down or derailing a
                // legitimate in-flight handshake. We capture every HVR-typed
                // fragment here so a spoofed one can never enter the
                // reassembler. `handle_hello_verify_request` ignores any HVR
                // once one has been consumed, and only acts in the
                // WaitServerHelloOrHvr state. Convert its parse faults into a
                // silent drop when this record was not authenticated.
                let r = if self.hvr_consumed || !matches!(self.state, State::WaitServerHelloOrHvr) {
                    // Already consumed, or arrived in a state where HVR is not
                    // expected: ignore without mutating state.
                    Ok(())
                } else {
                    self.handle_hello_verify_request(&frag)
                };
                match r {
                    Ok(()) => {}
                    Err(e) => {
                        if authenticated {
                            return Err(e);
                        }
                        // Spoofable HVR: drop the rest of this record.
                        return Ok(());
                    }
                }
                off += consumed;
                continue;
            }
            if self.state == State::Connected
                && authenticated
                && self.on_retransmitted_server_finished(&frag)
            {
                off += consumed;
                continue;
            }
            // Owned copy of fragment so we can hand a 'static-lifetime
            // tuple to the reassembler.
            let frag = HandshakeFragment {
                msg_type: frag.msg_type,
                total_length: frag.total_length,
                message_seq: frag.message_seq,
                fragment_offset: frag.fragment_offset,
                fragment: frag.fragment,
                len: frag.len,
            };
            off += consumed;
            // On the unauthenticated (epoch-0, plaintext) path a single
            // spoofed handshake message must never abort OR derail the
            // handshake. The whole DTLS 1.2 server flight — ServerHello,
            // Certificate, ServerKeyExchange, ServerHelloDone — travels in
            // plaintext, so every one of those messages is forgeable by an
            // off-path attacker who can guess the 4-tuple; a fatal error
            // there was a one-datagram handshake kill (mirroring the
            // already-silent epoch-0 alert and HelloVerifyRequest paths).
            // All four are therefore dropped silently, keeping only our own
            // `InappropriateState` misconfiguration fatal. The handlers
            // commit no state (transcript included) before validating, so a
            // dropped message leaves nothing behind and the genuine
            // retransmit is processed normally. A genuine fault (an
            // untrusted certificate, a bad ServerKeyExchange signature)
            // keeps failing on every retransmit and the handshake fails
            // closed when the retransmit budget runs out — no error is
            // reported early, but none is ever bypassed. The authenticated
            // (epoch ≥ 1) path, i.e. the server Finished, always stays
            // fatal.
            // `feed`/`pop_ready` advance `expected_msg_seq` BEFORE dispatch, so
            // on a silent drop we also rewind the reassembler: otherwise a
            // spoofed ServerHello would pin `expected_msg_seq` past the genuine
            // SH (same message_seq), which would then be rejected as stale.
            let spoofable = !authenticated && self.plaintext_flight_state();
            let snapshot = self.reassembler.expected_msg_seq();
            if let Some((msg_type, body)) = self.reassembler.feed(frag) {
                match self.dispatch_one(msg_type, snapshot, &body) {
                    Ok(()) => {}
                    Err(e) if !spoofable || matches!(e, Error::InappropriateState) => {
                        return Err(e);
                    }
                    Err(_) => {
                        self.reassembler.rewind_expected_msg_seq(snapshot);
                        return Ok(());
                    }
                }
            }
            // Drain any further messages whose fragments were buffered
            // before earlier ones (out-of-order record delivery).
            loop {
                let spoofable = !authenticated && self.plaintext_flight_state();
                let snapshot = self.reassembler.expected_msg_seq();
                let Some((msg_type, body)) = self.reassembler.pop_ready() else {
                    break;
                };
                match self.dispatch_one(msg_type, snapshot, &body) {
                    Ok(()) => {}
                    Err(e) if !spoofable || matches!(e, Error::InappropriateState) => {
                        return Err(e);
                    }
                    Err(_) => {
                        self.reassembler.rewind_expected_msg_seq(snapshot);
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// True while the messages this client still expects arrive as epoch-0
    /// plaintext — i.e. anything up to and including ServerHelloDone. A
    /// dispatch fault in one of those states is attacker-spoofable and is
    /// dropped silently; from `WaitServerFinished` on, the peer's messages
    /// are AEAD-protected and every fault is a genuine peer fault.
    fn plaintext_flight_state(&self) -> bool {
        // In `WaitServerFinished` the Finished itself is authenticated, but
        // the RFC 5077 NewSessionTicket before it travels in plaintext.
        matches!(
            self.state,
            State::WaitServerHelloOrHvr
                | State::WaitServerHello
                | State::WaitCertificate
                | State::WaitServerKeyExchange
                | State::WaitServerHelloDone
                | State::WaitServerFinished
        )
    }

    /// Recognises a retransmitted server Finished of a resumed handshake —
    /// the server did not get our final flight — and re-sends that flight
    /// (RFC 6347 §4.2.4), boundedly. `true` when the fragment was consumed.
    fn on_retransmitted_server_finished(&mut self, frag: &HandshakeFragment<'_>) -> bool {
        if frag.msg_type != hs_type::FINISHED
            || frag.fragment_offset != 0
            || frag.total_length != 12
            || frag.fragment.len() != 12
        {
            return false;
        }
        let Some(expected) = self.server_finished.as_ref() else {
            return false;
        };
        if !bool::from(expected.as_slice().ct_eq(frag.fragment)) {
            return false;
        }
        if self.final_flight_resends >= MAX_FINAL_FLIGHT_RESENDS {
            self.final_flight = None;
            return true;
        }
        if let Some(flight) = self.final_flight.take() {
            // Fresh sequence numbers (see `encode_flight_record`); the CCS
            // stays epoch 0, the Finished epoch 1.
            for rec in &flight.records {
                if let Ok(dg) = self.encode_flight_record(rec) {
                    self.out_dgrams.push(dg);
                }
            }
            self.final_flight = Some(flight);
            self.final_flight_resends += 1;
        }
        true
    }

    /// Dispatches one reassembled handshake message. `message_seq` is the
    /// sequence number it arrived under, which the transcript covers (RFC
    /// 6347 §4.2.6): `raw` is the message as hashed, DTLS header included.
    fn dispatch_one(&mut self, msg_type: u8, message_seq: u16, body: &[u8]) -> Result<(), Error> {
        let raw = transcript_message(msg_type, message_seq, body);
        self.dispatch_handshake(msg_type, body, &raw)
    }

    fn dispatch_handshake(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        match self.state {
            State::WaitServerHelloOrHvr | State::WaitServerHello => {
                self.on_server_hello(msg_type, body, raw)
            }
            State::WaitCertificate => self.on_certificate(msg_type, body, raw),
            State::WaitServerKeyExchange => self.on_server_key_exchange(msg_type, body, raw),
            State::WaitServerHelloDone => self.on_server_hello_done(msg_type, body, raw),
            // RFC 5077 §3.3: the NewSessionTicket precedes the server's CCS
            // (epoch 0); the Finished follows it (epoch 1). Their order in
            // the transcript is fixed by `message_seq` — the reassembler
            // dispatches in sequence — and by the state: once the Finished
            // has verified we are `Connected` and no ticket is accepted.
            // The CCS itself is no ordering signal: it is plaintext and may
            // be reordered after the ticket or forged ahead of it (see
            // `process_record`), so `ccs_received` gates only the Finished,
            // which cannot be read without the keys the CCS switches in.
            State::WaitServerFinished if msg_type == hs_type::NEW_SESSION_TICKET => {
                self.on_new_session_ticket(body, raw)
            }
            State::WaitServerFinished if !self.ccs_received => Err(Error::UnexpectedMessage),
            State::WaitServerFinished => self.on_server_finished(msg_type, body, raw),
            State::Connected | State::Closed => Err(Error::UnexpectedMessage),
        }
    }

    fn handle_hello_verify_request(&mut self, frag: &HandshakeFragment<'_>) -> Result<(), Error> {
        // A genuine HVR is consumed exactly once. After it, the client has
        // already reset its transcript, adopted the cookie, advanced state
        // and bumped the reassembler msg_seq. A second HVR — duplicate or
        // off-path spoofed — would re-do all that and derail the in-flight
        // second flight (e.g. discard a just-received genuine ServerHello),
        // so it is ignored without mutating any state. The caller treats
        // `Ok(())` as "fully handled, do not fall through to the
        // reassembler".
        if self.hvr_consumed {
            return Ok(());
        }
        // HVR may itself be fragmented; require it whole for simplicity.
        if frag.fragment_offset != 0 || (frag.fragment.len() as u32) != frag.total_length {
            // Unsupported HVR fragmentation; reject.
            return Err(Error::Decode);
        }
        let body = frag.fragment;
        let mut c = ReadCursor::new(body);
        let _version = c.u16()?; // server_version
        let cookie = c.vec_u8()?.to_vec();
        c.expect_empty()?;
        if cookie.is_empty() {
            return Err(Error::Decode);
        }
        self.cookie = cookie;

        // Per RFC 6347 §4.2.2, the second CH's message_seq is 1. The
        // server's next message_seq is also 1 (HVR was 0). Our reassembler
        // is currently waiting on msg_seq=0 from the server; the next real
        // message we'll receive is msg_seq=1, so we need to advance it.
        // The simplest approach: feed a synthetic fragment for msg_seq=0
        // so the reassembler bumps to 1. We use msg_type=HS_HELLO_VERIFY_REQUEST
        // body=empty body — but our reassembler accepts only fragments
        // with positive total_length to "complete" empty messages; let's
        // use a different approach.
        //
        // Easier: rebuild the reassembler so it starts at msg_seq=1.
        self.reassembler = Reassembler::dtls12_client();
        // Replay a "completed" msg_seq=0 to advance the counter.
        // Feed an empty-body fragment with msg_seq=0; total_length=0;
        // fragment_length=0 — this completes msg_seq=0 and advances to 1.
        let mut synthetic = Vec::new();
        super::reassembly::write_message(&mut synthetic, HS_HELLO_VERIFY_REQUEST, 0, b"", 0);
        let synth_frag = super::reassembly::read_fragment(&synthetic)?;
        let _ = self.reassembler.feed(synth_frag);
        // Now reassembler.expected_msg_seq() == 1.

        // Cancel the retransmit timer for the first CH; build and send
        // the cookie-bearing second CH.
        self.retransmit.on_peer_response();

        self.state = State::WaitServerHello;
        self.out_msg_seq = 1;
        // Reset the write epoch sequence — but actually no, the record-layer
        // seq spans all records at this epoch. The HVR was at epoch 0, the
        // new CH continues at epoch 0. RFC 6347 §4.1: "The first record
        // transmitted in any epoch MUST have sequence number 0... A separate
        // sequence number is maintained separately for each epoch." We're
        // still in epoch 0 (haven't done CCS yet), so the seq counter
        // continues, NOT resets. Our `write_seq_in_epoch` is correct as-is.

        // RFC 6347 §4.2.1: the initial CH + HVR are not in the transcript.
        // The transcript starts fresh with the second CH. The hash stays
        // unpinned until ServerHello selects the suite.
        self.transcript = Transcript::new();

        // The cookie has a field of its own (RFC 6347 §4.2.1), so the
        // extensions are those of the first hello and still fit.
        let flight = self.build_client_hello_flight()?;
        self.send_flight(flight)?;
        // A genuine HVR is now consumed; any subsequent HVR is a duplicate or
        // spoof and must be ignored (handled at the top of this function).
        self.hvr_consumed = true;
        Ok(())
    }

    fn on_server_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_HELLO {
            return Err(Error::UnexpectedMessage);
        }
        let sh = ServerHello::decode_dtls(body)?;
        // RFC 5246 §7.4.1.3: `SessionID<0..32>`. Outside the RFC 5077 §3.4
        // echo of our resumption id (below), a non-empty id is simply a
        // server-assigned one we never present again: this client resumes
        // by ticket only. An oversized id is a protocol violation, though,
        // and is refused like the TLS 1.2 client refuses it.
        if sh.session_id.len() > 32 {
            return Err(Error::IllegalParameter);
        }
        // RFC 5246 §7.4.1.3: the SH's `cipher_suite` MUST be one of those the
        // client offered. We additionally require it to be a member of our
        // SUITES_12 table; an unknown / non-offered codepoint is a fatal
        // handshake_failure.
        let suite = lookup_suite_12(sh.cipher_suite).ok_or(Error::HandshakeFailure)?;
        if !self.config.cipher_suites.contains(&sh.cipher_suite) {
            return Err(Error::HandshakeFailure);
        }
        // Everything below is computed into locals and only committed to
        // `self` once every check has passed: this message is unauthenticated
        // epoch-0 input, and a dispatch fault here is silently dropped (see
        // `process_handshake_record`), so a half-applied ServerHello — a
        // spoofed one that plants an ALPN selection or the EMS flag and then
        // fails a later check — would otherwise survive into the genuine
        // handshake.
        //
        // RFC 7627 §5.1: detect the EMS echo. Body MUST be empty; a
        // non-empty body fails parsing → decode_error.
        let ems_negotiated = match ext::find(
            &sh.extensions,
            crate::tls::codec::ExtensionType::EXTENDED_MASTER_SECRET,
        ) {
            Some(ems_body) => {
                ext::parse_extended_master_secret(ems_body)?;
                true
            }
            None => false,
        };
        // RFC 7627 §5.3: we always offer EMS, so a server that does not echo
        // it either predates RFC 7627 or had the offer stripped by an
        // attacker; either way the master secret would not be bound to the
        // handshake transcript (the triple-handshake family). Abort unless
        // the caller opted into legacy interop, as the TLS 1.2 client does.
        if self.config.require_ems && !ems_negotiated {
            return Err(Error::HandshakeFailure);
        }
        // RFC 7301 §3.1: the server may select exactly one of the protocols
        // we offered; an unsolicited or foreign selection is a protocol
        // violation.
        let alpn_negotiated =
            match ext::find(&sh.extensions, crate::tls::codec::ExtensionType::ALPN) {
                Some(alpn_body) => {
                    let selected = ext::parse_alpn(alpn_body)?;
                    let [proto] = selected.as_slice() else {
                        return Err(Error::IllegalParameter);
                    };
                    if !self.config.alpn_protocols.iter().any(|p| p == proto) {
                        return Err(Error::IllegalParameter);
                    }
                    Some(proto.clone())
                }
                None => None,
            };
        // RFC 9146 §3: the server answers our `connection_id` offer with
        // the CID it wants to receive, or not at all; an answer we never
        // asked for is `unsupported_extension`. DTLS 1.2 issues no further
        // CIDs, so there is no pool to draw.
        let cid = negotiate_client(
            self.config.connection_id.as_deref(),
            ext::find(
                &sh.extensions,
                crate::tls::codec::ExtensionType::CONNECTION_ID,
            ),
        )?
        .map(|(local, peer)| CidState::negotiated(local, peer, Vec::new()));
        // RFC 5077 §3.4: a server that accepts our ticket echoes the session
        // ID we sent with it; comparing against what we generated (never
        // an empty id) keeps a server from claiming a resumption we never
        // offered.
        let server_resumed = self
            .resume_session_id
            .as_deref()
            .is_some_and(|sid| !sh.session_id.is_empty() && sh.session_id == sid);
        let resumed_keys = if server_resumed {
            let stored = self
                .config
                .session
                .as_ref()
                .ok_or(Error::IllegalParameter)?;
            // RFC 5246 §7.4.1.3: a resumed session keeps its cipher suite.
            if stored.cipher_suite != sh.cipher_suite.0 {
                return Err(Error::IllegalParameter);
            }
            // RFC 7627 §5.3: EMS status must match the original session.
            if stored.ems_used != ems_negotiated {
                return Err(Error::IllegalParameter);
            }
            let master = stored.master_secret;
            let cr = self.client_random;
            let sr = sh.random;
            if let Some(kl) = self.config.key_log.as_ref() {
                kl.log("CLIENT_RANDOM", &cr, &master);
            }
            let (write_crypter, read_crypter) = RecordCrypter12::derive_pair(
                suite.hash,
                suite.aead,
                suite.key_len,
                &master,
                &sr,
                &cr,
            );
            Some((master, write_crypter, read_crypter))
        } else {
            None
        };

        // All checks passed: commit. Pin the transcript hash now that the
        // suite is known; the buffered bytes (CH-with-cookie and onward) are
        // hashed on demand under this algorithm.
        self.transcript.set_alg(suite.hash);
        self.suite = Some(suite);
        self.ems_negotiated = ems_negotiated;
        self.alpn_negotiated = alpn_negotiated;
        self.cid = cid;
        if let Some((master, write_crypter, read_crypter)) = resumed_keys {
            self.master = Some(master);
            // The read keys are needed for the server's CCS; ours are only
            // used once we send our own CCS (write_epoch stays 0 till then).
            self.read_crypter = Some(read_crypter);
            self.write_crypter = Some(write_crypter);
            self.resumed = true;
        }
        self.server_random = Some(sh.random);
        self.transcript.update(raw);
        self.state = if server_resumed {
            State::WaitServerFinished
        } else {
            State::WaitCertificate
        };
        // The server's flight is arriving, so our CH-with-cookie need not be
        // retransmitted. The timer keeps running all the same: a ServerHello
        // is unauthenticated, and if this one was forged, or the rest never
        // comes, only the timer ends the handshake (`GiveUp`).
        self.retransmit.release_flight();
        Ok(())
    }

    /// RFC 5077 §3.3: the NewSessionTicket right before the server's CCS.
    /// It is a handshake message covered by the server's Finished, so it
    /// joins the transcript; the ticket is held until that Finished has
    /// verified (see [`Self::take_session`]). A ticket too large to fit a
    /// later ClientHello is kept out of the session but still hashed.
    fn on_new_session_ticket(&mut self, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if self.received_ticket.is_some() {
            return Err(Error::UnexpectedMessage);
        }
        let nst = NewSessionTicket12::decode(body)?;
        self.transcript.update(raw);
        if !nst.ticket.is_empty() && nst.ticket.len() <= MAX_DTLS_SESSION_TICKET_LEN {
            self.received_ticket = Some((nst.ticket, nst.lifetime));
        }
        Ok(())
    }

    fn on_certificate(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE {
            return Err(Error::UnexpectedMessage);
        }
        let chain = parse_certificate_list(body)?;
        if chain.is_empty() {
            return Err(Error::BadCertificate);
        }
        let leaf = Certificate::from_der(chain[0].clone()).map_err(|_| Error::BadCertificate)?;
        leaf.check_well_formed()
            .map_err(|_| Error::BadCertificate)?;
        let leaf_key = if self.config.verify_certificates {
            let now = super::verification_now(self.config.verification_time.as_ref(), system_now)?;
            let key = verify_chain_with_crls(
                &self.config.roots,
                &self.config.crls,
                &chain,
                Some(&now),
                &self.config.signature_policy,
            )?;
            // RFC 6125: confirm the validated leaf is actually issued for the
            // host we intended to reach. Without this, any cert chaining to a
            // trusted CA (e.g. a legit cert for attacker.com) would be accepted
            // for any target host — a server-authentication bypass.
            verify_hostname(&leaf, &self.config.server_name)?;
            key
        } else {
            crate::tls::pki::cert_key(&leaf, &self.config.signature_policy)
                .map_err(|_| Error::BadCertificate)?
        };
        self.cert_chain = chain;
        self.leaf_key = Some(leaf_key);
        self.transcript.update(raw);
        self.state = State::WaitServerKeyExchange;
        Ok(())
    }

    fn on_server_key_exchange(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_KEY_EXCHANGE {
            return Err(Error::UnexpectedMessage);
        }
        let ske = ServerKeyExchange::decode(body)?;
        // RFC 4492 §5.4: the server's selected ECDHE group MUST be one the
        // client advertised in `supported_groups`. Reject any other group
        // before using/verifying the share (mirrors the TLS 1.2 client).
        if !self.config.groups.contains(&ske.group) {
            return Err(Error::IllegalParameter);
        }
        // RFC 5246 §7.4.3: the signature's (hash, signature) pair "MUST be
        // one of those present in the signature_algorithms extension" we
        // sent (`signature_algorithms_tls12()`); a server signing under a
        // scheme it was not offered is `illegal_parameter` (mirrors the TLS
        // 1.2 client).
        if !ext::offered_signature_schemes_tls12().contains(&ske.scheme) {
            return Err(Error::IllegalParameter);
        }
        // Verify the SKE signature under the leaf's key.
        let cr = self.client_random;
        let sr = self.server_random.ok_or(Error::InappropriateState)?;
        let msg = signed_message(&cr, &sr, ske.group, &ske.point);
        let key = self
            .leaf_key
            .as_ref()
            .ok_or(Error::InappropriateState)?
            .clone();
        verify_signature_tls12(
            ske.scheme,
            &key,
            &msg,
            &ske.signature,
            &self.config.signature_policy,
        )?;
        self.server_cert_verified = true;
        self.peer_signature_scheme = Some(ske.scheme);
        self.peer_group = Some(ske.group);
        self.peer_point = Some(ske.point);
        self.transcript.update(raw);
        self.state = State::WaitServerHelloDone;
        Ok(())
    }

    fn on_server_hello_done(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        // mTLS: a `CertificateRequest` (RFC 5246 §7.4.4) MAY appear between
        // ServerKeyExchange and ServerHelloDone — exactly one (§7.3). Its
        // `supported_signature_algorithms` bound our CertificateVerify
        // scheme; the certificate types and CA names are advisory (a chain
        // the server cannot validate fails on its side).
        if msg_type == hs_type::CERTIFICATE_REQUEST {
            if self.cert_request.is_some() {
                return Err(Error::UnexpectedMessage);
            }
            let cr = CertificateRequest12::decode(body)?;
            self.cert_request = Some(cr.sig_schemes);
            self.transcript.update(raw);
            return Ok(());
        }
        if msg_type != hs_type::SERVER_HELLO_DONE {
            return Err(Error::UnexpectedMessage);
        }
        if !body.is_empty() {
            return Err(Error::Decode);
        }
        // Complete ECDHE + derive master + key block. Everything that can
        // fail happens BEFORE the transcript is touched: this message is
        // unauthenticated epoch-0 input, and a dispatch fault here is
        // silently dropped, so a half-applied transcript would poison the
        // genuine retransmit.
        let group = self.peer_group.ok_or(Error::InappropriateState)?;
        let peer_point = self.peer_point.clone().ok_or(Error::InappropriateState)?;
        let (mut premaster, our_point) = self.ecdhe(group, &peer_point)?;
        self.transcript.update(raw);

        // Build the client's final flight: [Certificate], CKE,
        // [CertificateVerify], CCS, Finished (RFC 5246 §7.3).
        let mut flight = Flight::new();

        // mTLS: the CertificateRequest is answered first, with our chain or
        // — with no identity, or one that signs under none of the offered
        // schemes (§7.4.8) — an empty `certificate_list` (§7.4.6); a chain
        // commits us to a CertificateVerify after the ClientKeyExchange.
        let cert_verify_scheme = match self.cert_request.as_ref() {
            Some(offered) => {
                let scheme = self
                    .config
                    .client_cert
                    .as_ref()
                    .and_then(|cc| cc.scheme_for_request_12(offered));
                self.push_client_certificate(&mut flight, scheme.is_some());
                scheme
            }
            None => None,
        };

        // ClientKeyExchange — DTLS handshake msg_seq advances; record at epoch 0.
        // We must feed CKE into the transcript BEFORE deriving the master
        // secret so the EMS session_hash covers it (RFC 7627 §4).
        let cke = ClientKeyExchange { point: our_point }.encode();
        // `cke` carries the 4-byte TLS handshake header; DTLS fragments the
        // body under its own 12-byte header, and the transcript covers the
        // message in that shape (RFC 6347 §4.2.6).
        let cke_body = &cke[4..];
        let cke_msg_seq = self.out_msg_seq;
        self.out_msg_seq += 1;
        self.transcript.update(&transcript_message(
            hs_type::CLIENT_KEY_EXCHANGE,
            cke_msg_seq,
            cke_body,
        ));
        for frag in write_fragments(
            hs_type::CLIENT_KEY_EXCHANGE,
            cke_msg_seq,
            cke_body,
            DEFAULT_MAX_FRAGMENT,
        ) {
            flight.push_record(ContentType::Handshake, 0, frag);
        }

        let cr = self.client_random;
        let sr = self.server_random.ok_or(Error::InappropriateState)?;
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let master = if self.ems_negotiated {
            // RFC 7627 §4: session_hash = Hash(CH..CKE).
            let sh = self.transcript.current_hash();
            extended_master_secret(suite.hash, &premaster, sh.as_slice())
        } else {
            master_secret(suite.hash, &premaster, &cr, &sr)
        };
        // The premaster is dead once the master secret exists (DTLS-L7).
        crate::tls::conn::wipe(&mut premaster);

        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log("CLIENT_RANDOM", &cr, &master);
        }

        // key_block (RFC 5246 §6.3): c_key || s_key || c_iv || s_iv, the
        // IVs 4 bytes each for GCM (RFC 5288 §3) and 12 for ChaCha20-Poly1305
        // (RFC 7905 §2); `derive_pair` lays it out and scrubs the buffer.
        let (write_crypter, read_crypter) =
            RecordCrypter12::derive_pair(suite.hash, suite.aead, suite.key_len, &master, &sr, &cr);
        self.master = Some(master);
        self.write_crypter = Some(write_crypter);
        self.read_crypter = Some(read_crypter);

        // mTLS: CertificateVerify (RFC 5246 §7.4.8) over the handshake
        // messages so far — ClientHello through ClientKeyExchange, our
        // Certificate included, in their DTLS form (RFC 6347 §4.2.6) —
        // under the negotiated scheme. Signed in-process: an external key
        // never reaches here (refused at construction).
        if let Some(scheme) = cert_verify_scheme {
            let cc = self
                .config
                .client_cert
                .as_ref()
                .ok_or(Error::InappropriateState)?;
            let to_sign = self.transcript.buffered_bytes().to_vec();
            let signature = crate::tls::crypto::sign::sign_client_certificate_verify(
                &cc.key, scheme, &to_sign,
            )?;
            let mut cv_body = Vec::with_capacity(4 + signature.len());
            cv_body.extend_from_slice(&scheme.0.to_be_bytes());
            with_len_u16(&mut cv_body, |b| b.extend_from_slice(&signature));
            self.push_plain_handshake(&mut flight, hs_type::CERTIFICATE_VERIFY, &cv_body);
        }

        // ChangeCipherSpec — its own DTLS record, plaintext, epoch 0, content_type 20.
        flight.push_record(ContentType::ChangeCipherSpec, 0, alloc::vec![0x01]);

        // Bump our write epoch — the next record (Finished) is encrypted
        // under the new write crypter at epoch 1.
        self.write_epoch = 1;
        self.write_seq_in_epoch = 0;

        // Finished: 12-byte verify_data over transcript hash.
        let th = self.transcript.current_hash();
        let verify_data =
            finished_verify_data(suite.hash, &master, b"client finished", th.as_slice());
        // Build the Finished body (just 12 bytes — verify_data).
        let fin_body: Vec<u8> = verify_data.to_vec();
        // DTLS handshake fragment; the transcript covers the message under
        // its header (RFC 6347 §4.2.6).
        let fin_msg_seq = self.out_msg_seq;
        self.out_msg_seq += 1;
        self.transcript.update(&transcript_message(
            hs_type::FINISHED,
            fin_msg_seq,
            &fin_body,
        ));
        for frag in write_fragments(
            hs_type::FINISHED,
            fin_msg_seq,
            &fin_body,
            DEFAULT_MAX_FRAGMENT,
        ) {
            flight.push_record(ContentType::Handshake, 1, frag);
        }

        self.send_flight(flight)?;
        self.state = State::WaitServerFinished;
        Ok(())
    }

    /// Test-only: queues application data as an RFC 6347 record (no
    /// connection ID, the plain MAC input) under the current write key,
    /// whatever was negotiated — to exercise the peer's rule that a
    /// CID-less record is invalid once it expects a CID (RFC 9146 §3).
    #[cfg(test)]
    pub(crate) fn send_without_cid_for_test(&mut self, payload: &[u8]) {
        let crypter = self.write_crypter.as_ref().expect("write keys installed");
        let combined = ((self.write_epoch as u64) << 48) | self.write_seq_in_epoch;
        let fragment = crypter
            .encrypt_dtls(combined, ContentType::ApplicationData, payload)
            .expect("payload fits a record");
        let mut out = Vec::new();
        record::write_record(
            &mut out,
            ContentType::ApplicationData,
            ProtocolVersion::DTLSv1_2,
            self.write_epoch,
            self.write_seq_in_epoch,
            &fragment,
        )
        .expect("fragment fits a record");
        self.write_seq_in_epoch += 1;
        self.out_dgrams.push(out);
    }

    /// mTLS: appends our `Certificate` (RFC 5246 §7.4.6) to `flight` — the
    /// configured chain, or an empty `certificate_list` for "no
    /// certificate" when `present` is false.
    fn push_client_certificate(&mut self, flight: &mut Flight, present: bool) {
        let mut body = Vec::new();
        with_len_u24(&mut body, |list| {
            if let (true, Some(cc)) = (present, self.config.client_cert.as_ref()) {
                for cert in &cc.chain {
                    with_len_u24(list, |c| c.extend_from_slice(cert));
                }
            }
        });
        self.push_plain_handshake(flight, hs_type::CERTIFICATE, &body);
    }

    /// Allocates the next `message_seq`, adds `msg_type` / `body` to the
    /// transcript under its DTLS header (RFC 6347 §4.2.6) and appends it to
    /// `flight`, fragmented, as epoch-0 records.
    fn push_plain_handshake(&mut self, flight: &mut Flight, msg_type: u8, body: &[u8]) {
        let msg_seq = self.out_msg_seq;
        self.out_msg_seq += 1;
        self.transcript
            .update(&transcript_message(msg_type, msg_seq, body));
        for frag in write_fragments(msg_type, msg_seq, body, DEFAULT_MAX_FRAGMENT) {
            flight.push_record(ContentType::Handshake, 0, frag);
        }
    }

    /// Test-only: the bytes held by the reassembler.
    #[cfg(test)]
    pub(crate) fn reassembler_buffered_bytes_for_test(&self) -> usize {
        self.reassembler.buffered_bytes()
    }

    /// Test-only: whether the connection has closed.
    #[cfg(test)]
    pub(crate) fn is_closed_for_test(&self) -> bool {
        self.state == State::Closed
    }

    /// Test-only: queues a raw 2-byte alert (`level ‖ description`) under
    /// the current write key (see the server-side twin).
    #[cfg(test)]
    pub(crate) fn send_alert_record_for_test(&mut self, level: u8, description: u8) {
        self.send_record_for_test(ContentType::Alert, &[level, description]);
    }

    /// Test-only: queues `payload` as one record under the current write
    /// key, whatever the handshake state.
    #[cfg(test)]
    pub(crate) fn send_record_for_test(&mut self, ct: ContentType, payload: &[u8]) {
        let dg = self
            .encrypt_record_dtls(ct, payload)
            .expect("write keys installed");
        self.out_dgrams.push(dg);
    }

    fn on_server_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        if body.len() != 12 {
            return Err(Error::Decode);
        }
        let master = self.master.ok_or(Error::InappropriateState)?;
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let th = self.transcript.current_hash();
        let expected = finished_verify_data(suite.hash, &master, b"server finished", th.as_slice());
        if !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::HandshakeFailure);
        }
        self.transcript.update(raw);
        self.retransmit.on_peer_response();
        if self.resumed {
            // RFC 5077 §3.4 / RFC 6347 §4.2.4 (figure 2): on a resumed
            // handshake our CCS + Finished follow the server's Finished and
            // are the final flight — sent once and kept, not timer-driven,
            // re-sent when the server retransmits its Finished.
            let mut sf = [0u8; 12];
            sf.copy_from_slice(body);
            self.server_finished = Some(sf);
            let mut flight = Flight::new();
            flight.push_record(ContentType::ChangeCipherSpec, 0, alloc::vec![0x01]);
            self.write_epoch = 1;
            self.write_seq_in_epoch = 0;
            let th = self.transcript.current_hash();
            let verify_data =
                finished_verify_data(suite.hash, &master, b"client finished", th.as_slice());
            let fin_body: Vec<u8> = verify_data.to_vec();
            let fin_msg_seq = self.out_msg_seq;
            self.out_msg_seq += 1;
            self.transcript.update(&transcript_message(
                hs_type::FINISHED,
                fin_msg_seq,
                &fin_body,
            ));
            for frag in write_fragments(
                hs_type::FINISHED,
                fin_msg_seq,
                &fin_body,
                DEFAULT_MAX_FRAGMENT,
            ) {
                flight.push_record(ContentType::Handshake, 1, frag);
            }
            for rec in &flight.records {
                let dg = self.encode_flight_record(rec)?;
                self.out_dgrams.push(dg);
            }
            self.final_flight = Some(flight);
            self.final_flight_resends = 0;
        }
        // The handshake is over, and DTLS 1.2 has no handshake message
        // after the Finished (renegotiation is refused): anything still in
        // the reassembler is a spoofed plaintext fragment planted at a
        // later `message_seq` while the flight was in progress. Left
        // there, the drain loop that just dispatched the Finished would
        // pop it next, in `Connected`, under the authenticated record's
        // error policy — a fatal `UnexpectedMessage`, i.e. an off-path
        // one-datagram kill of an established connection. Discard it all;
        // `expected_msg_seq` is kept, so a genuine (authenticated)
        // handshake message after this point is still a fatal peer fault
        // and a retransmitted Finished is still recognised before the
        // reassembler (`on_retransmitted_server_finished`).
        self.reassembler.clear();
        self.state = State::Connected;
        self.handshake_completed = true;
        Ok(())
    }

    fn ecdhe(&self, group: NamedGroup, peer_point: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        match group {
            NamedGroup::X25519 => {
                let peer: [u8; 32] = peer_point.try_into().map_err(|_| Error::Decode)?;
                // RFC 7748 §6.1: reject the all-zero (small-order) DH output.
                let ss = self
                    .x25519
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                Ok((ss.to_vec(), self.x25519.public_key().to_vec()))
            }
            NamedGroup::SECP256R1 => {
                let peer = super::peer_uncompressed_point(CurveId::P256, peer_point)?;
                let ss = self
                    .p256
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok((ss, self.p256.public_key().to_sec1()))
            }
            NamedGroup::SECP384R1 => {
                let peer = super::peer_uncompressed_point(CurveId::P384, peer_point)?;
                let ss = self
                    .p384
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok((ss, self.p384.public_key().to_sec1()))
            }
            NamedGroup::SECP521R1 => {
                let peer = super::peer_uncompressed_point(CurveId::P521, peer_point)?;
                let ss = self
                    .p521
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok((ss, self.p521.public_key().to_sec1()))
            }
            _ => Err(Error::HandshakeFailure),
        }
    }

    /// Builds the current ClientHello as a one-element flight. The body uses
    /// the current `cookie` (empty for the first attempt). Cipher suites come
    /// from [`ClientConfig12Internal::cipher_suites`] (default: all six
    /// entries of [`SUITES_12`]). Extensions that fit one by one but not
    /// together are refused with `HandshakeFailure`.
    fn build_client_hello_flight(&mut self) -> Result<Flight, Error> {
        let suites: Vec<CipherSuite> = self.config.cipher_suites.clone();
        let groups: Vec<NamedGroup> = self.config.groups.clone();

        let mut extensions = alloc::vec![
            ext::supported_groups_list(&groups),
            // The (D)TLS 1.2 list: no RFC 8734 Brainpool code points.
            ext::signature_algorithms_tls12(),
            ext::ec_point_formats(),
            // RFC 7627 §5.1: DTLS 1.2 inherits the EMS rules from TLS 1.2.
            // Always offer; the server echoes only when it also supports EMS.
            ext::extended_master_secret_empty(),
        ];
        // RFC 5077 §3.1: always send `session_ticket` — empty to be issued
        // a ticket, or a stored session's ticket to resume it.
        extensions.push(ext::session_ticket(
            self.config
                .session
                .as_ref()
                .map_or(&[][..], |s| s.ticket.as_slice()),
        ));
        // RFC 7301: offer ALPN protocols when configured.
        if !self.config.alpn_protocols.is_empty() {
            let protos: Vec<&[u8]> = self
                .config
                .alpn_protocols
                .iter()
                .map(|p| p.as_slice())
                .collect();
            extensions.push(ext::alpn_protocols(&protos));
        }
        // RFC 9146 §3: the CID this client wants to receive.
        if let Some(cid) = self.config.connection_id.as_deref() {
            extensions.push(connection_id_extension(cid));
        }
        // RFC 6066 §3: omit SNI when there is no server name (e.g. connecting by
        // IP with certificate verification off).
        if !self.config.server_name.is_empty() {
            extensions.insert(0, ext::server_name(&self.config.server_name));
        }
        super::check_hello_extensions(&extensions, 0)?;

        // Encode the DTLS ClientHello body. Wire layout (RFC 6347 §4.2.1):
        //   ProtocolVersion legacy_version  (0xfefd for DTLS 1.2)
        //   Random random
        //   opaque legacy_session_id<0..32>
        //   opaque cookie<0..32>                  // DTLS-only
        //   CipherSuite cipher_suites<2..2^16-2>
        //   opaque legacy_compression_methods<1..255>  ([0])
        //   Extension extensions<0..2^16-1>
        let mut body = Vec::new();
        body.extend_from_slice(&0xfefd_u16.to_be_bytes());
        body.extend_from_slice(&self.client_random);
        // RFC 5077 §3.4: the resumption session ID (empty otherwise).
        let sid = self.resume_session_id.clone().unwrap_or_default();
        with_len_u8(&mut body, |b| b.extend_from_slice(&sid));
        with_len_u8(&mut body, |b| b.extend_from_slice(&self.cookie));
        with_len_u16(&mut body, |b| {
            for cs in &suites {
                b.extend_from_slice(&cs.0.to_be_bytes());
            }
        });
        with_len_u8(&mut body, |b| b.push(0)); // compression: null only
        // Encode extensions inline.
        with_len_u16(&mut body, |b| {
            for (ty, e) in &extensions {
                b.extend_from_slice(&ty.0.to_be_bytes());
                with_len_u16(b, |bb| bb.extend_from_slice(e));
            }
        });

        // Transcript bookkeeping (RFC 6347 §4.2.1): the initial CH +
        // HelloVerifyRequest are NOT in the transcript; the second CH
        // (with cookie) IS, along with everything that follows. We can't
        // know yet whether the server will demand a cookie, so always feed
        // this CH into the transcript. On HVR we reset the transcript and
        // feed the second CH instead. The CH is hashed under its 12-byte
        // DTLS handshake header — `message_seq` (0, or 1 after a
        // HelloVerifyRequest), `fragment_offset` 0 and `fragment_length`
        // equal to the length — per RFC 6347 §4.2.6, cookie field included.
        let ch_msg_seq = self.out_msg_seq;
        // out_msg_seq is incremented after build (CH=0 first time, CH=1 after HVR)
        // by the caller flow — but here we have to do it explicitly since the
        // CH is a one-message flight.
        self.out_msg_seq += 1;
        self.transcript.update(&transcript_message(
            hs_type::CLIENT_HELLO,
            ch_msg_seq,
            &body,
        ));

        // Wrap as a DTLS handshake fragment.
        let mut flight = Flight::new();
        // One record per fragment (RFC 6347 §4.2.3): a hello that outgrows
        // the MTU is split across datagrams rather than IP-fragmented.
        for frag in write_fragments(
            hs_type::CLIENT_HELLO,
            ch_msg_seq,
            &body,
            DEFAULT_MAX_FRAGMENT,
        ) {
            flight.push_record(ContentType::Handshake, 0, frag);
        }
        Ok(flight)
    }

    /// Wraps a plaintext fragment in an epoch-0 DTLS record header with the
    /// next epoch-0 sequence number.
    fn wrap_plain_record(&mut self, ct: ContentType, fragment: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        record::write_record(
            &mut out,
            ct,
            ProtocolVersion::DTLSv1_2,
            0,
            self.plain_write_seq,
            fragment,
        )?;
        self.plain_write_seq += 1;
        Ok(out)
    }

    /// Frames one stored flight record for the wire under a FRESH sequence
    /// number: plaintext for epoch 0, encrypted under the current write
    /// crypter otherwise. Used both for the initial send and for every
    /// retransmission, so a re-sent record is never a byte-for-byte copy
    /// the peer's replay window would discard (DTLS-L3).
    fn encode_flight_record(&mut self, rec: &FlightRecord) -> Result<Vec<u8>, Error> {
        if rec.epoch == 0 {
            self.wrap_plain_record(rec.content_type, &rec.plaintext)
        } else if rec.epoch == self.write_epoch {
            self.encrypt_record_dtls(rec.content_type, &rec.plaintext)
        } else {
            Err(Error::InappropriateState)
        }
    }

    /// Encrypts `payload` under the current write epoch's crypter and wraps
    /// it in a DTLS record header. The combined epoch-seq is also the AEAD
    /// nonce/AAD seq slot.
    fn encrypt_record_dtls(&mut self, ct: ContentType, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let crypter = self
            .write_crypter
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        // Refuse to reuse an AEAD nonce: the nonce is `epoch‖seq`, so cap the
        // per-epoch record count well below the 48-bit field (see
        // `record::MAX_RECORDS_PER_EPOCH`). Connection-fatal — no rekey path.
        record::check_seq_cap(self.write_seq_in_epoch)?;
        let combined = ((self.write_epoch as u64) << 48) | self.write_seq_in_epoch;
        // RFC 9146 §3: with a non-empty CID negotiated for this direction,
        // every protected record is a `tls12_cid` record under the CID
        // MAC input (§5.3); otherwise the RFC 6347 form is used.
        let cid = self
            .cid
            .as_ref()
            .map(CidState::peer)
            .filter(|c| !c.is_empty());
        // The record is built in one buffer: the header, then the fragment
        // sealed in place behind it.
        let frag_len = crypter.dtls_fragment_len(payload.len(), cid.is_some());
        let mut out =
            Vec::with_capacity(record::HEADER_LEN + cid.map_or(0, <[u8]>::len) + frag_len);
        record::write_record_header_cid(
            &mut out,
            ct,
            ProtocolVersion::DTLSv1_2,
            self.write_epoch,
            self.write_seq_in_epoch,
            cid,
            frag_len,
        )?;
        match cid {
            Some(cid) => crypter.encrypt_dtls_cid_into(&mut out, combined, cid, ct, payload)?,
            None => crypter.encrypt_dtls_into(&mut out, combined, ct, payload)?,
        }
        self.write_seq_in_epoch += 1;
        Ok(out)
    }

    /// Frames and sends each record in `flight`, then arms the retransmit
    /// timer.
    fn send_flight(&mut self, flight: Flight) -> Result<(), Error> {
        for rec in &flight.records {
            let dg = self.encode_flight_record(rec)?;
            self.out_dgrams.push(dg);
        }
        self.retransmit.set_flight(flight, self.last_now);
        Ok(())
    }
}

/// Parses a TLS-shaped Certificate message body (same wire as TLS 1.2; the
/// DTLS handshake header was already stripped by the caller).
fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut c = ReadCursor::new(body);
    let list = c.vec_u24()?;
    c.expect_empty()?;
    let mut entries = ReadCursor::new(list);
    let mut certs = Vec::new();
    while !entries.is_empty() {
        let cert = entries.vec_u24()?.to_vec();
        if cert.is_empty() {
            return Err(Error::BadCertificate);
        }
        certs.push(cert);
    }
    Ok(certs)
}
