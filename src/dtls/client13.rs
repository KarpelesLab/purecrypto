// Private module, re-exported only as `pub(crate)`, so its `pub` items are
// crate-internal: allow `unreachable_pub` module-wide. `dead_code` is not
// suppressed (the module is fully used).
#![allow(unreachable_pub)]

//! DTLS 1.3 client state machine (RFC 9147).
//!
//! Mirrors the TLS 1.3 client handshake flow, wrapped in:
//!
//! - DTLS 1.3 unified record framing (`super::record13`) for protected
//!   records, including encrypted sequence numbers (RFC 9147 §4.2.3).
//! - Plaintext DTLS records (`super::record`) for the initial flight
//!   (ClientHello / HelloRetryRequest), per RFC 9147 §4.1.
//! - The DTLS-shaped ClientHello (RFC 9147 §5.3): `legacy_version =
//!   0xfefd`, an empty `legacy_cookie` field, and `supported_versions`
//!   offering `0xfefc`; the ServerHello / HelloRetryRequest must select
//!   `0xfefc`.
//! - DTLS handshake header (`Type ‖ Length ‖ MessageSeq ‖ FragmentOffset ‖
//!   FragmentLength`) for handshake messages.
//! - ACK-driven retransmission (`super::reliability13`) — every received
//!   protected handshake record is ACKed back; unACKed records are
//!   retransmitted on timer fire (RFC 9147 §7).
//! - Server-initiated cookie exchange via HelloRetryRequest carrying a
//!   `cookie` extension (RFC 9147 §5.1, extension type 44 per RFC 8446
//!   §4.2.2). The client echoes the cookie in a new ClientHello.
//! - PSK resumption (RFC 8446 §2.2 / §4.2.11, `psk_dhe_ke` only) from a
//!   `StoredSession` captured off a previous connection's
//!   `NewSessionTicket`, with the binder computed over the DTLS transcript
//!   under the `"dtls13"` label prefix (RFC 9147 §5.2, §5.9) — and
//!   recomputed over `message_hash(CH1) ‖ HelloRetryRequest ‖ CH2` when the
//!   server's cookie exchange makes the hello go out twice (RFC 8446
//!   §4.2.11.2).
//! - 0-RTT early data (RFC 8446 §4.2.10) under epoch 1 (RFC 9147 §6.1),
//!   written before the ServerHello arrives; no `EndOfEarlyData` is sent —
//!   the epoch change marks the end (RFC 9147 §5.6). A HelloRetryRequest
//!   rejects the early data and the retry hello offers none.
//!
//! Negotiation surface (matches the TLS 1.3 layer):
//!
//! - Cipher suites: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
//!   `TLS_CHACHA20_POLY1305_SHA256`.
//! - Groups: X25519, P-256, X25519+ML-KEM-768
//!   (draft-ietf-tls-ecdhe-mlkem).
//! - Server certificate signatures: RSA-PSS, ECDSA (any curve), Ed25519,
//!   ML-DSA-44/65/87 (draft-ietf-tls-mldsa).
//! - Connection IDs (RFC 9146, RFC 9147 §9): offered when configured,
//!   carried in the unified header of every protected record once
//!   negotiated, plus the `NewConnectionId` / `RequestConnectionId`
//!   post-handshake messages (see `src/dtls/cid.rs`).
//! - Client certificates (mutual authentication, RFC 8446 §4.4.2): the
//!   configured identity answers a `CertificateRequest`, an in-process key
//!   signing inline and an external one through the suspend / resume
//!   pair `pending_signature` / `provide_signature`, as on TLS 1.3.
//! - Out of scope: external PSKs.

use crate::ct::ConstantTimeEq;
use crate::dh::DhPrivateKey;
use crate::ec::x25519::X25519PrivateKey;
use crate::ec::{BoxedEcdhPrivateKey, CurveId};
use crate::mlkem::{CIPHERTEXT_BYTES, MlKem768Ciphertext, MlKem768DecapsKey, MlKem1024DecapsKey};
use crate::rng::RngCore;
use crate::signature_registry::SignaturePolicy;
use crate::tls::codec::extension as ext;
use crate::tls::codec::{
    CipherSuite, ClientHello, ExtensionType, KeyUpdate, NamedGroup, NewSessionTicket, Random,
    ReadCursor, ServerHello, SignatureScheme, hs_type, with_len_u16, with_len_u24,
};
use crate::tls::conn::StoredSession;
use crate::tls::conn::{ClientCertConfig, ClientKey, check_client_names};
use crate::tls::crypto::{
    AeadAlg, HashAlg, KeySchedule, LabelPrefix, RecordCrypter, Secret, SuiteParams, Transcript,
    certificate_verify_content, ct_find_last_nonzero, expand_label_dyn_with,
    finished_verify_data_with, kex, lookup_suite, next_traffic_secret_with,
    psk_from_resumption_with, supported_suites, verify_signature,
};
use crate::tls::keylog::KeyLog;
use crate::tls::pki::{CrlStore, RootCertStore, verify_chain_with_crls, verify_hostname};
use crate::tls::{AlertDescription, ContentType, Error, ProtocolVersion};
use crate::x509::{AnyPublicKey, Certificate, Time};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;

use super::ack::{ACK_CONTENT_TYPE, MAX_PENDING_ACKS, RecordNumber, decode as decode_ack};
use super::cid::{
    CidState, ConnectionIdUsage, NewConnectionId, RequestConnectionId, connection_id_extension,
    draw_cid_pool, negotiate_client,
};
use super::epoch13::{
    AuthFailure, KEY_UPDATE_WINDOW, MAX_KEY_UPDATES_RECEIVED, PREV_EPOCH_GRACE_RECORDS,
    PREV_EPOCH_GRACE_TIME, ReadEpoch, select_read_epoch,
};
use super::reassembly::{
    DTLS13_PLAINTEXT_MAX_IN_PROGRESS, DTLS13_PLAINTEXT_MAX_MESSAGE_LEN, HandshakeFragment,
    MAX_IN_PROGRESS, MAX_MESSAGE_LEN, Reassembler, read_fragment, write_fragments,
};
use super::record::{self, MAX_PLAINTEXT_LEN, ParsedDtlsRecord};
use super::record13::{
    self, SnKey, header_aad_into, header_cid, peek_header_layout, reconstruct_seq,
};
use super::reliability13::{ACK_DELAY, InFlightRecord, Retransmit13};
use super::system_now;
use super::ticket::{
    MAX_DTLS_SESSION_TICKET_LEN, obfuscated_age, patch_binder13, ticket_now, usable_session13,
};

/// HelloRetryRequest sentinel `random` value (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// `cookie` extension type (RFC 8446 §4.2.2).
const EXT_COOKIE: u16 = 0x002C;

/// What the first ClientHello leaves free in its extension block for the
/// retry a HelloRetryRequest asks for: that one adds the server's cookie
/// (which arrives in a plaintext message of at most
/// `DTLS13_PLAINTEXT_MAX_MESSAGE_LEN` bytes) and may carry a longer key share
/// than the first did (none exceeds 2 KiB). A hello that fits at
/// construction can then never be pushed past the wire limit by a peer.
const RETRY_HELLO_RESERVE: usize = DTLS13_PLAINTEXT_MAX_MESSAGE_LEN as usize + 2048;

/// Configuration for a DTLS 1.3 client connection.
pub(crate) struct ClientConfig13Internal {
    /// Trust anchors for the server's certificate chain.
    pub roots: RootCertStore,
    /// Hostname to verify in the leaf certificate. `None` disables hostname
    /// checking (e.g. for tests / pinned-key flows).
    pub server_name: Option<String>,
    /// Optional ALPN preferences (highest first).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Allowed signature algorithms (chain + CertificateVerify).
    pub signature_policy: Arc<SignaturePolicy>,
    /// Ceiling on the size of an emitted handshake record, header included
    /// (default 1200, comfortably below typical path MTUs — RFC 9147 §4.4).
    /// Every outbound handshake message is fragmented so that each
    /// fragment, framed as its own record and datagram, fits within it.
    /// Application data is not fragmented: `send()` emits one record per
    /// call, capped at 2^14 by
    /// [`MAX_PLAINTEXT_LEN`](super::record::MAX_PLAINTEXT_LEN), so callers
    /// should keep payloads under the path MTU themselves.
    pub max_record_size: usize,
    /// When `false`, the certificate chain is not validated. Intended for
    /// pinned-key and test scenarios.
    pub verify_certificates: bool,
    /// Wall-clock used to evaluate certificate validity. `None` uses the
    /// system clock under `std`.
    pub verification_time: Option<Time>,
    /// CRLs consulted during chain validation. Empty by default.
    pub crls: CrlStore,
    /// Optional [`KeyLog`] sink (NSS `SSLKEYLOGFILE` format).
    pub key_log: Option<Arc<dyn KeyLog>>,
    /// Cipher suites advertised in ClientHello, in descending preference
    /// order. Defaults to all suites the crate supports (RFC 8446 §B.4 —
    /// AES-128-GCM > AES-256-GCM > ChaCha20-Poly1305).
    pub cipher_suites: Vec<CipherSuite>,
    /// Key-exchange groups offered in ClientHello, in descending preference
    /// order. Defaults to the TLS layer's order
    /// (`crate::tls::conn::DEFAULT_GROUPS`). Each entry both
    /// populates `supported_groups` and (subject to
    /// [`Self::key_share_groups`]) contributes a `key_share` entry.
    pub groups: Vec<NamedGroup>,
    /// Subset of `groups` for which a `key_share` is included in CH1. The
    /// default (`None`) emits a share for every entry in `groups` — except
    /// when `groups` is itself the default, which shares only the TLS
    /// layer's `DEFAULT_SHARE_GROUPS`: the secp521r1 and NIST-curve hybrid
    /// shares would add some 3 kB, three more handshake fragments, to
    /// every ClientHello. Setting this to a strict subset lets a caller
    /// drive a HelloRetryRequest (RFC 8446 §4.1.4) — the server will
    /// request the preferred group it can't find a share for.
    pub key_share_groups: Option<Vec<NamedGroup>>,
    /// The connection ID this client wants to receive (RFC 9146 §3),
    /// offered in the `connection_id` extension; `None` does not offer the
    /// extension. An empty value asks the server to send without a CID
    /// while this client will send with the server's. At most
    /// [`super::cid::MAX_LOCAL_CID_LEN`] bytes.
    pub connection_id: Option<Vec<u8>>,
    /// Client certificate + signing key presented when the server sends a
    /// `CertificateRequest` (RFC 8446 §4.3.2). `None` answers such a
    /// request with an empty `Certificate`; a server that requires one
    /// then aborts with `certificate_required`. Forwarded from
    /// [`crate::tls::Config::identity`].
    pub client_cert: Option<ClientCertConfig>,
    /// A session captured off a previous DTLS 1.3 connection
    /// ([`DtlsClientConnection13::take_session`]) to resume by PSK (RFC
    /// 8446 §2.2). Dropped, and a full handshake run instead, unless it
    /// was issued by this `server_name` under a verification context at
    /// least as strict, is unexpired, and its ticket fits a ClientHello
    /// (see `ticket::usable_session13`). A session captured off a TLS or
    /// QUIC connection never reaches this field: the protocol is bound
    /// into [`crate::tls::ResumptionSession`].
    pub session: Option<StoredSession>,
}

impl ClientConfig13Internal {
    /// New configuration trusting `roots`, verifying certificates against
    /// `server_name`.
    pub fn new(roots: RootCertStore, server_name: &str) -> Self {
        Self {
            roots,
            // An empty name (verification off, connecting by IP) means "no SNI,
            // no hostname check" — store `None` so the optional handling applies.
            server_name: if server_name.is_empty() {
                None
            } else {
                Some(String::from(server_name))
            },
            alpn_protocols: Vec::new(),
            signature_policy: Arc::new(SignaturePolicy::modern()),
            max_record_size: record::DEFAULT_MAX_RECORD_SIZE,
            verify_certificates: true,
            verification_time: None,
            crls: CrlStore::new(),
            key_log: None,
            cipher_suites: supported_suites().iter().map(|s| s.suite).collect(),
            groups: crate::tls::conn::DEFAULT_GROUPS.to_vec(),
            key_share_groups: None,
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
    pub fn with_signature_policy(mut self, p: Arc<SignaturePolicy>) -> Self {
        self.signature_policy = p;
        self
    }
}

/// Handshake progress.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
enum State {
    /// Sent ClientHello, awaiting ServerHello (or HelloRetryRequest).
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    /// External-signing pause: the final flight is sent through our
    /// `Certificate` and waits for the caller to supply the
    /// `CertificateVerify` signature ([`DtlsClientConnection13::provide_signature`]).
    AwaitingCertVerifySignature,
    Connected,
    Closed,
}

/// State stashed while the final flight is suspended awaiting an external
/// `CertificateVerify` signature (see [`ClientKey::External`]). The
/// application secrets are already parked on the connection, so only the
/// signature input and scheme need keeping.
struct PendingFlight {
    /// Negotiated signature scheme for the `CertificateVerify`.
    scheme: SignatureScheme,
    /// The signature input the caller signs.
    content: Vec<u8>,
}

/// The PSK offered in the ClientHello, kept until the ServerHello says
/// whether the server took it.
struct PskOffer {
    /// The stored session's PSK, wiped on drop.
    psk: crate::zeroize::Zeroizing<Vec<u8>>,
    /// The hash of the session's cipher suite: the binder, and the key
    /// schedule if accepted, are computed under it.
    hash: HashAlg,
}

/// The epoch-1 write context for 0-RTT data (RFC 9147 §6.1), keyed from
/// `client_early_traffic_secret` over `Hash(ClientHello1)` at construction
/// and dropped at the first HelloRetryRequest or ServerHello: early data
/// is only ever written before the server has answered.
struct EarlyWrite {
    /// The stored session's suite, which keys the early data (RFC 8446
    /// §4.2.10); the ServerHello must select it again for the server to
    /// have accepted.
    suite: SuiteParams,
    crypter: RecordCrypter,
    sn_key: SnKey,
    seq: u64,
    /// Plaintext bytes still allowed under the ticket's
    /// `max_early_data_size` (RFC 8446 §4.6.1).
    remaining: u32,
}

/// A write context retired by an epoch change but kept for retransmitting
/// the records sent under it (see `DtlsClientConnection13::hs_write`).
struct RetiredWrite {
    epoch: u16,
    crypter: RecordCrypter,
    sn_key: SnKey,
    /// Next sequence number in that epoch.
    seq: u64,
}

/// The `(d, z)` seeds of an ML-KEM key pair (FIPS 203 §7.1), held until
/// the key is expanded with `from_seeds` — or never, when no share needs
/// it. Wiped on drop like the key they derive.
struct MlKemSeeds {
    d: [u8; 32],
    z: [u8; 32],
}

impl MlKemSeeds {
    /// Draws the seeds in the order `MlKem768DecapsKey::generate` does.
    fn draw<R: RngCore>(rng: &mut R) -> Self {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        rng.fill_bytes(&mut d);
        rng.fill_bytes(&mut z);
        Self { d, z }
    }
}

impl Drop for MlKemSeeds {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.d);
        crate::zeroize::Zeroize::zeroize(&mut self.z);
    }
}

/// A DTLS 1.3 client connection.
pub struct DtlsClientConnection13 {
    config: ClientConfig13Internal,
    /// Caller-supplied opaque peer-address bytes — not used by the client
    /// (we just echo cookies the server gives us).
    #[allow(dead_code)]
    peer_addr: Vec<u8>,

    state: State,

    /// DTLS handshake msg_seq counter for outbound messages.
    out_msg_seq: u16,
    /// Reassembler for inbound handshake messages.
    reassembler: Reassembler,

    /// Outbound UDP datagrams.
    out_dgrams: Vec<Vec<u8>>,
    /// Decrypted application data ready for the consumer.
    app_in: Vec<u8>,
    /// Receive scratch: a protected record is opened here (see
    /// `decrypt_dtls13_record_into`) and kept across records, so the
    /// receive path allocates nothing in steady state.
    rx_scratch: Vec<u8>,

    /// Write-side record state for plaintext (epoch 0) records.
    plain_write_epoch: u16,
    plain_write_seq: u64,

    /// Write epoch for protected records: 2 = handshake, 3 = application.
    /// (Epochs 0 = plaintext, 1 = early-data 0-RTT [not used here].)
    enc_write_epoch: u16,
    /// Per-direction record sequence counter for protected records.
    enc_write_seq: u64,
    /// Current protected read epoch (keys, seq reconstruction state, replay
    /// window). `None` until the ServerHello installs the handshake keys.
    read: Option<ReadEpoch>,
    /// The read epoch retired by the most recent epoch change, kept so
    /// reordered / retransmitted records still protected under it decrypt
    /// and get ACKed (RFC 9147 §4.2.2, §8). Dropped after
    /// [`PREV_EPOCH_GRACE_RECORDS`] records arrive under `read`, or at the
    /// next epoch change.
    prev_read: Option<ReadEpoch>,
    /// Records authenticated under `read` since `prev_read` was retired.
    prev_read_grace: u32,
    /// Caller-clock deadline after which `prev_read` is dropped even if the
    /// record count never reaches [`PREV_EPOCH_GRACE_RECORDS`]. `None` when
    /// no epoch is retired, or while the caller has not driven the clock
    /// yet (it is armed at the first clock observation).
    prev_read_deadline: Option<Duration>,
    /// True while our own `KeyUpdate` is in flight: we keep writing under
    /// the current epoch until the peer ACKs it (RFC 9147 §8).
    key_update_pending: bool,
    /// Peer `KeyUpdate`s accepted in the current [`KEY_UPDATE_WINDOW`],
    /// bounded by [`MAX_KEY_UPDATES_RECEIVED`].
    key_updates_received: u32,
    /// Start of the current KeyUpdate rate-limit window on the caller's
    /// clock.
    key_update_window_start: Duration,
    /// True once the caller has driven the sans-I/O clock, i.e. once
    /// `last_now` means anything.
    clock_driven: bool,
    /// The group of the ServerHello `key_share`, once known.
    negotiated_group: Option<NamedGroup>,
    /// `KeyUpdate`s sent (see [`Self::sent_key_updates`]).
    key_updates_sent: u32,
    /// `KeyUpdate`s received over the life of the connection (the windowed
    /// `key_updates_received` above is the rate limiter's).
    key_updates_received_total: u32,
    /// The peer's `close_notify` was authenticated.
    close_notify_received: bool,
    /// Our `close_notify` went out (or is held, below); no more
    /// application data may follow.
    close_notify_sent: bool,
    /// [`Self::send_close_notify`] was called while our Finished was still
    /// unacknowledged: the alert is withheld until the flight is
    /// acknowledged (or its retransmission budget is spent), so it can
    /// never reach a server that has not completed the handshake.
    close_notify_held: bool,

    /// Random + key material. The ECDHE scalar of every group is drawn up
    /// front — cheap, the public point is only computed when a share is
    /// built — so the `key_share` of whichever group the server selects via
    /// HelloRetryRequest can be made without an RNG. All of the ephemeral
    /// key material below is dropped (and so wiped) once the final
    /// ServerHello's key agreement is done (`drop_ephemeral_keys`): it has
    /// no further use, and must not outlive the handshake (forward secrecy
    /// against a later memory compromise).
    x25519: Option<X25519PrivateKey>,
    p256: Option<BoxedEcdhPrivateKey>,
    p384: Option<BoxedEcdhPrivateKey>,
    /// Ephemeral P-521 key, for secp521r1.
    p521: Option<BoxedEcdhPrivateKey>,
    /// Ephemeral ML-KEM-768 key, shared by the X25519MLKEM768 and
    /// SecP256r1MLKEM768 shares (RFC 9954 §3.2 allows it). Expanded from
    /// `mlkem_seeds` the first time a share needs it.
    mlkem: Option<MlKem768DecapsKey>,
    mlkem_seeds: MlKemSeeds,
    /// Ephemeral ML-KEM-1024 key, for SecP384r1MLKEM1024; expanded from
    /// `mlkem1024_seeds` on demand (a HelloRetryRequest asking for the
    /// group — it is not in the default share set).
    mlkem1024: Option<alloc::boxed::Box<MlKem1024DecapsKey>>,
    mlkem1024_seeds: MlKemSeeds,
    /// The serialised `key_share` entries built so far, by group. CH2 after
    /// a cookie-only HelloRetryRequest repeats CH1's shares byte for byte
    /// (RFC 8446 §4.1.2), straight from here — no public point is computed
    /// twice.
    share_cache: Vec<(NamedGroup, Vec<u8>)>,
    /// Seed of the RFC 7919 FFDHE exponents (`kex::ffdhe_key`), drawn at
    /// construction — only when an FFDHE group is offered — so that a
    /// HelloRetryRequest asking for one needs no RNG.
    ffdhe_seed: crate::zeroize::Zeroizing<[u8; 32]>,
    /// The FFDHE keys derived so far, one per group a share was built for.
    ffdhe: Vec<(NamedGroup, DhPrivateKey)>,
    client_random: Random,
    server_random: Option<Random>,

    /// HRR-cookie storage: when present, the next CH echoes this extension
    /// verbatim (extension type 44).
    cookie_extension: Option<Vec<u8>>,
    /// HRR-selected group: when present, the next CH carries only the
    /// `key_share` for this group (RFC 8446 §4.1.4).
    hrr_selected_group: Option<NamedGroup>,
    /// Set true after one HRR has been processed; a second is rejected.
    hrr_processed: bool,
    /// Groups CH1 carried a `key_share` for. An HRR selecting one of them
    /// is a protocol violation (RFC 8446 §4.2.8).
    offered_share_groups: Vec<NamedGroup>,

    /// Transcript hash carried through the handshake.
    transcript: Transcript,
    /// `KeySchedule` carried through Early → Handshake → Master, and the
    /// handshake traffic secrets: dropped, and so wiped, once our Finished
    /// is out. The application traffic secrets follow from the master
    /// secret, so keeping it would undo what a KeyUpdate is for — that a
    /// later memory compromise does not reach earlier epochs.
    ks: Option<KeySchedule>,
    client_hs_secret: Option<Secret>,
    server_hs_secret: Option<Secret>,
    client_app_secret: Option<Secret>,
    server_app_secret: Option<Secret>,

    /// Active write-side RecordCrypter (post-handshake-keys).
    write_crypter: Option<RecordCrypter>,
    /// Sequence-number protection key for outgoing records (key length
    /// matches the AEAD key length: 16 for AES-128-GCM, 32 for AES-256-GCM
    /// and ChaCha20-Poly1305, per RFC 9147 §4.2.3).
    write_sn_key: Option<SnKey>,
    /// Application write-side `sn_key`, ready to swap in at our Finished.
    write_app_sn_key: Option<SnKey>,
    /// Application (epoch 3) read epoch, parked until our Finished.
    pending_read_app: Option<ReadEpoch>,
    /// Application-secret write crypter, parked until our Finished.
    pending_write_app_crypter: Option<RecordCrypter>,
    /// The epoch-2 (handshake) write context, retained after the switch
    /// to application keys for as long as our Finished may still have to
    /// be retransmitted: RFC 9147 §4.2.1 requires a retransmission to use
    /// the epoch of the original record, and §4.5.3 a fresh record number
    /// (DTLS-L3). Dropped once the in-flight set drains.
    hs_write: Option<RetiredWrite>,
    /// Negotiated cipher suite parameters (set when ServerHello arrives).
    suite: Option<SuiteParams>,
    /// `exporter_master_secret` (RFC 8446 §7.5), retained after the
    /// server-Finished derivation so [`Self::tls_exporter`] can be called
    /// any number of times once the handshake completes.
    exporter_secret: Option<Secret>,

    /// Peer cert chain (leaf first), as presented: see `peer_certificates`.
    cert_chain: Vec<Vec<u8>>,
    /// Peer leaf public key (recovered or verified).
    leaf_key: Option<AnyPublicKey>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under, for the negotiated-parameter report. `None` until
    /// then.
    peer_signature_scheme: Option<SignatureScheme>,
    /// The server's Finished has verified and ours is out. Stays set when
    /// the connection closes, unlike `State::Connected`.
    handshake_completed: bool,
    /// A datagram was a fatal error before `handshake_completed`.
    handshake_failed: bool,
    /// Negotiated ALPN protocol from EncryptedExtensions.
    alpn_negotiated: Option<Vec<u8>>,
    /// The server sent a `CertificateRequest` (RFC 8446 §4.3.2): our final
    /// flight opens with a `Certificate` (and, with a chain, a
    /// `CertificateVerify`).
    cert_request_received: bool,
    /// The `signature_algorithms` the `CertificateRequest` offered, which
    /// our `CertificateVerify` scheme is chosen from (§4.4.3).
    cr_signature_algorithms: Vec<SignatureScheme>,
    /// External-signing continuation; `Some` while suspended awaiting the
    /// `CertificateVerify` signature.
    pending_flight: Option<PendingFlight>,

    /// Pending ACKs to emit: (epoch, seq) of records we received that need
    /// acknowledgement.
    pending_acks: Vec<RecordNumber>,
    /// When the ACK timer fires (RFC 9147 §7.1): armed by the first record
    /// of a flight that is still arriving, cleared by `flush_pending_acks`.
    ack_deadline: Option<Duration>,
    /// The epoch of the datagram at the end of `out_dgrams` while further
    /// records of the same flight may still be coalesced into it; `None`
    /// once a datagram of another kind follows or the queue is drained.
    open_dgram: Option<u16>,
    /// ACK-driven retransmit state machine.
    retransmit: Retransmit13,
    /// Current logical time.
    last_now: Duration,

    /// Connection-ID state once the extension is negotiated (RFC 9146 §3,
    /// RFC 9147 §9); `None` when no CIDs are in use.
    cid: Option<CidState>,
    /// Spare receive CIDs drawn at construction from the caller's RNG (the
    /// engine has no entropy source afterwards), handed to `cid` at
    /// negotiation and issued through `NewConnectionId`.
    cid_pool: Vec<Vec<u8>>,
    /// CIDs a peer `RequestConnectionId` asked for while a
    /// `NewConnectionId` of ours was still unacknowledged — RFC 9147 §9
    /// allows only one outstanding, so the answer waits for the ACK.
    cid_reply_owed: u8,
    /// The PSK the ClientHello offers, while a session is being resumed.
    psk_offered: Option<PskOffer>,
    /// The ServerHello selected our PSK (RFC 8446 §4.2.11).
    psk_accepted: bool,
    /// 0-RTT is being offered: `early_data` in the ClientHello and the
    /// epoch-1 write key installed. Cleared by a HelloRetryRequest (§4.2.10)
    /// and by a ServerHello that does not take the PSK.
    early_data_offered: bool,
    /// Sticky record of `early_data_offered` for reporting.
    early_data_was_offered: bool,
    /// The server's EncryptedExtensions carried `early_data` (§4.2.10).
    early_data_accepted: bool,
    /// The epoch-1 write context, while early data may still be written.
    early_write: Option<EarlyWrite>,
    /// `resumption_master_secret` (RFC 8446 §7.1), derived once our
    /// Finished is in the transcript; seeds the PSK of every
    /// NewSessionTicket the server sends.
    rms: Option<Secret>,
    /// The latest resumable session, built from the server's
    /// NewSessionTicket (RFC 8446 §4.6.1) — see [`Self::take_session`].
    stored_session: Option<StoredSession>,
    /// Unix time the handshake started, for the reported ticket age
    /// (§4.2.11.1) and the stored session's `received_at`. `None` without
    /// a clock.
    handshake_start: Option<u64>,
}

impl DtlsClientConnection13 {
    /// Test shorthand for [`Self::try_new`] that panics on error.
    #[cfg(test)]
    pub(crate) fn new<R: RngCore>(
        config: ClientConfig13Internal,
        peer_addr: Vec<u8>,
        rng: &mut R,
    ) -> Self {
        Self::try_new(config, peer_addr, rng).expect("ClientHello encodes")
    }

    /// Creates a fresh client and emits the first ClientHello. The RNG
    /// supplies the ephemeral X25519 key and client random.
    ///
    /// Errors with [`Error::IllegalParameter`] when the server name or an
    /// ALPN protocol cannot be encoded (see `check_client_names`), and with
    /// [`Error::HandshakeFailure`] when the ClientHello as a whole is too
    /// long (see [`RETRY_HELLO_RESERVE`]).
    pub(crate) fn try_new<R: RngCore>(
        config: ClientConfig13Internal,
        peer_addr: Vec<u8>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        check_client_names(
            config.server_name.as_deref().unwrap_or(""),
            &config.alpn_protocols,
        )?;
        let x25519 = X25519PrivateKey::generate(rng);
        let p256 = BoxedEcdhPrivateKey::generate(CurveId::P256, rng);
        let p384 = BoxedEcdhPrivateKey::generate(CurveId::P384, rng);
        let p521 = BoxedEcdhPrivateKey::generate(CurveId::P521, rng);
        // The ML-KEM keys are expanded from these seeds only when a share
        // needs them (`share_for`): ML-KEM-1024 keygen alone is a third of
        // the default ClientHello's cost, for a group no default share uses.
        let mlkem_seeds = MlKemSeeds::draw(rng);
        let mlkem1024_seeds = MlKemSeeds::draw(rng);
        let mut ffdhe_seed = crate::zeroize::Zeroizing::new([0u8; 32]);
        if config.groups.iter().any(|g| kex::is_ffdhe(*g)) {
            rng.fill_bytes(&mut ffdhe_seed[..]);
        }
        let mut client_random: Random = [0u8; 32];
        rng.fill_bytes(&mut client_random);
        let cid_pool = draw_cid_pool(rng, config.connection_id.as_ref().map_or(0, |c| c.len()));

        // RFC 8446 §4.6.1 / §2.2: a stored session is only offered to the
        // server that issued it, under a verification context at least as
        // strict, before it expires — a resumed handshake carries no
        // certificate to re-establish any of that (`usable_session13`).
        let mut config = config;
        let handshake_start = ticket_now(config.verification_time.as_ref());
        if let Some(session) = config.session.as_ref()
            && !usable_session13(
                session,
                config.server_name.as_deref(),
                config.verify_certificates,
                handshake_start,
            )
        {
            config.session = None;
        }
        // Resuming: the offer is narrowed to the suites of the session's
        // hash (the binder and the PSK key schedule are computed under it,
        // RFC 8446 §4.2.11). An offer left empty by that means the session
        // cannot be resumed under this configuration: full handshake.
        if let Some(session) = config.session.as_ref() {
            let hash = session.cipher_suite_hash;
            let narrowed: Vec<CipherSuite> = config
                .cipher_suites
                .iter()
                .copied()
                .filter(|s| lookup_suite(*s).is_some_and(|p| p.hash == hash))
                .collect();
            if narrowed.is_empty() {
                config.session = None;
            } else {
                config.cipher_suites = narrowed;
            }
        }
        let psk_offered = config.session.as_ref().map(|s| PskOffer {
            psk: s.psk.clone(),
            hash: s.cipher_suite_hash,
        });
        // 0-RTT is offered when the ticket allows early data and the suite
        // it keys the early data under (RFC 8446 §4.2.10) is still offered.
        let early_suite = config.session.as_ref().and_then(|s| {
            let suite = lookup_suite(CipherSuite(s.cipher_suite))?;
            (matches!(s.max_early_data_size, Some(n) if n > 0)
                && config.cipher_suites.contains(&suite.suite))
            .then_some((suite, s.max_early_data_size.unwrap_or(0)))
        });

        let mut conn = Self {
            config,
            peer_addr,
            state: State::WaitServerHello,
            out_msg_seq: 0,
            // Only the ServerHello / HelloRetryRequest can arrive before
            // the handshake keys, in plaintext: start with caps sized for
            // them (lifted in `on_server_hello`).
            reassembler: Reassembler::with_limits(
                DTLS13_PLAINTEXT_MAX_MESSAGE_LEN,
                DTLS13_PLAINTEXT_MAX_IN_PROGRESS,
            ),
            out_dgrams: Vec::new(),
            app_in: Vec::new(),
            rx_scratch: Vec::new(),
            plain_write_epoch: 0,
            plain_write_seq: 0,
            enc_write_epoch: 0,
            enc_write_seq: 0,
            read: None,
            prev_read: None,
            prev_read_grace: 0,
            prev_read_deadline: None,
            key_update_pending: false,
            key_updates_received: 0,
            key_update_window_start: Duration::from_secs(0),
            clock_driven: false,
            x25519: Some(x25519),
            p256: Some(p256),
            p384: Some(p384),
            p521: Some(p521),
            mlkem: None,
            mlkem_seeds,
            mlkem1024: None,
            mlkem1024_seeds,
            share_cache: Vec::new(),
            ffdhe_seed,
            ffdhe: Vec::new(),
            client_random,
            server_random: None,
            cookie_extension: None,
            hrr_selected_group: None,
            hrr_processed: false,
            negotiated_group: None,
            key_updates_sent: 0,
            key_updates_received_total: 0,
            close_notify_received: false,
            close_notify_sent: false,
            close_notify_held: false,
            offered_share_groups: Vec::new(),
            transcript: Transcript::new(),
            ks: None,
            client_hs_secret: None,
            server_hs_secret: None,
            client_app_secret: None,
            server_app_secret: None,
            write_crypter: None,
            write_sn_key: None,
            write_app_sn_key: None,
            pending_read_app: None,
            pending_write_app_crypter: None,
            hs_write: None,
            suite: None,
            exporter_secret: None,
            cert_chain: Vec::new(),
            leaf_key: None,
            peer_signature_scheme: None,
            handshake_completed: false,
            handshake_failed: false,
            alpn_negotiated: None,
            cert_request_received: false,
            cr_signature_algorithms: Vec::new(),
            pending_flight: None,
            pending_acks: Vec::new(),
            ack_deadline: None,
            open_dgram: None,
            retransmit: Retransmit13::for_handshake(),
            last_now: Duration::from_secs(0),
            cid: None,
            cid_pool,
            cid_reply_owed: 0,
            psk_offered,
            psk_accepted: false,
            early_data_offered: early_suite.is_some(),
            early_data_was_offered: early_suite.is_some(),
            early_data_accepted: false,
            early_write: None,
            rms: None,
            stored_session: None,
            handshake_start,
        };
        // Transcript hash is pinned later once ServerHello arrives — TLS 1.3
        // (and DTLS 1.3) buffer the handshake bytes and only commit to a hash
        // after suite selection.
        for frag in conn.build_client_hello()? {
            conn.emit_plaintext(frag)?;
        }
        // 0-RTT: `client_early_traffic_secret` over `Hash(ClientHello1)`
        // (RFC 8446 §7.1), under the stored session's suite and the
        // `"dtls13"` prefix, keys epoch 1 (RFC 9147 §6.1) so the caller can
        // write early data right after this constructor returns.
        if let (Some((suite, budget)), Some(offer)) = (early_suite, conn.psk_offered.as_ref()) {
            let ks = KeySchedule::with_psk_prefixed(LabelPrefix::Dtls13, suite.hash, &offer.psk);
            let mut t = Transcript::new();
            t.set_alg(suite.hash);
            t.update(conn.transcript.buffered_bytes());
            let cets = ks.client_early_traffic_secret(t.current_hash().as_slice());
            if let Some(kl) = conn.config.key_log.as_ref() {
                kl.log(
                    "CLIENT_EARLY_TRAFFIC_SECRET",
                    &conn.client_random,
                    cets.as_slice(),
                );
            }
            conn.early_write = Some(EarlyWrite {
                suite,
                crypter: RecordCrypter::new_with(
                    LabelPrefix::Dtls13,
                    suite.hash,
                    suite.aead,
                    suite.key_len,
                    &cets,
                ),
                sn_key: SnKey::new(
                    suite.aead,
                    derive_sn_key(suite.hash, &cets, sn_key_len_for(suite.aead)),
                ),
                seq: 0,
                remaining: budget,
            });
        }
        Ok(conn)
    }

    /// Largest handshake fragment body that keeps every record we emit
    /// within the configured `max_record_size` (RFC 9147 §4.4).
    fn max_fragment(&self) -> usize {
        record::max_fragment_for(self.config.max_record_size)
    }

    /// Returns true once the handshake completes.
    pub fn is_handshake_complete(&self) -> bool {
        self.state == State::Connected
    }

    /// IANA cipher-suite identifier of the negotiated suite, or `None`
    /// until the handshake completes.
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        if self.is_handshake_complete() {
            self.suite.map(|s| s.suite.0)
        } else {
            None
        }
    }

    /// RFC 8446 §7.5 / RFC 5705 — DTLS 1.3 application-layer Exporter.
    /// Derives `out.len()` bytes from the `exporter_master_secret` under
    /// `(label, context)`. The derivation matches TLS 1.3's exporter —
    /// DTLS 1.3 explicitly reuses the TLS 1.3 key schedule. Returns
    /// `Err(InappropriateState)` until the handshake completes (the peer's
    /// Finished verified), even once the exporter secret is derived.
    pub fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        // The key material exists before the peer's Finished has been
        // verified; exporting it then would hand the application keys bound
        // to a handshake that may still fail (or be a forgery).
        if !self.is_handshake_complete() {
            return Err(Error::InappropriateState);
        }
        let ems = self
            .exporter_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        crate::tls::crypto::tls_exporter_with(
            LabelPrefix::Dtls13,
            suite.hash,
            ems,
            label,
            context,
            out,
        )
    }

    /// Drains pending UDP datagrams to send. Also drains any pending ACKs
    /// into a final ACK record.
    pub fn pop_outbound_datagrams(&mut self) -> Vec<Vec<u8>> {
        self.open_dgram = None;
        core::mem::take(&mut self.out_dgrams)
    }

    /// [`Self::pop_outbound_datagrams`] moving the datagrams into `out`
    /// instead: the engine's queue keeps its capacity across drains.
    pub fn pop_outbound_into(&mut self, out: &mut impl Extend<Vec<u8>>) {
        self.open_dgram = None;
        out.extend(self.out_dgrams.drain(..));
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

    /// The server's certificate chain in wire order (DER), leaf first, once
    /// its `CertificateVerify` has verified: a chain that merely validates
    /// is public data, and does not say that the server holds the leaf's
    /// key. Empty on a resumed handshake, which carries no certificate, and
    /// after a handshake that failed.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        // `peer_signature_scheme` is set by the signature that verified.
        let proven = self.peer_signature_scheme.is_some()
            && !self.handshake_failed
            && self.state != State::Closed;
        if proven || self.handshake_completed {
            &self.cert_chain
        } else {
            &[]
        }
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature, — its `CertificateVerify` — once verified.
    pub fn peer_signature_scheme(&self) -> Option<u16> {
        self.peer_signature_scheme.map(|s| s.0)
    }

    /// The negotiated ALPN protocol, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_negotiated.as_deref()
    }

    /// `true` when the server answered the first ClientHello with a
    /// HelloRetryRequest (RFC 8446 §4.1.4) — on DTLS 1.3 that is the norm,
    /// since the stateless cookie exchange rides on one (RFC 9147 §5.1).
    pub fn hello_retry_request_seen(&self) -> bool {
        self.hrr_processed
    }

    /// `true` when the ServerHello selected the offered PSK: the handshake
    /// resumed the stored session (RFC 8446 §2.2).
    pub fn psk_accepted(&self) -> bool {
        self.psk_accepted
    }

    /// `true` when the server accepted the early data this client offered
    /// (`early_data` in its EncryptedExtensions, RFC 8446 §4.2.10).
    /// Rejected early data was never delivered: the caller re-sends it
    /// with [`Self::send`] once the handshake completes.
    pub fn early_data_accepted(&self) -> bool {
        self.early_data_accepted
    }

    /// `true` when 0-RTT was offered on this connection, whether or not it
    /// was then accepted.
    // The sticky record, not the live `early_data_offered` flag a
    // HelloRetryRequest clears — a caller asking after the handshake wants
    // whether 0-RTT was ever offered.
    #[allow(clippy::misnamed_getters)]
    pub fn early_data_offered(&self) -> bool {
        self.early_data_was_offered
    }

    /// Sends `data` as 0-RTT early data in an epoch-1 record (RFC 9147
    /// §6.1) under `client_early_traffic_secret`. Valid only between
    /// construction and the server's first answer, and only when the
    /// stored session enabled early data (`max_early_data_size > 0`); the
    /// total is bounded by that size (RFC 8446 §4.6.1). One record per
    /// call, at most 2^14 bytes.
    ///
    /// Early data is not retransmitted (RFC 9147 §4.2.1 tracks handshake
    /// messages only): a datagram lost on the way is lost, as any
    /// application-data record is. **Replay risk**: the server-side
    /// anti-replay window is best effort; only idempotent data belongs in
    /// 0-RTT (RFC 8446 §8).
    pub fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state != State::WaitServerHello || !self.early_data_offered {
            return Err(Error::InappropriateState);
        }
        if data.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::RecordOverflow);
        }
        let ctx = self.early_write.as_mut().ok_or(Error::InappropriateState)?;
        let len = u32::try_from(data.len()).map_err(|_| Error::RecordOverflow)?;
        if len > ctx.remaining {
            return Err(Error::RecordOverflow);
        }
        let seq = ctx.seq;
        let wire = encrypt_protected_record_with(
            ctx.suite,
            &mut ctx.crypter,
            &ctx.sn_key,
            1,
            seq,
            // 0-RTT precedes the ServerHello that negotiates any CID (RFC
            // 9146 §3): early records never carry one.
            &[],
            ContentType::ApplicationData,
            data,
        )?;
        ctx.seq += 1;
        ctx.remaining -= len;
        self.push_datagram(wire);
        Ok(())
    }

    /// Moves out the latest session suitable for PSK resumption on the next
    /// connection to the same server, built from the server's
    /// NewSessionTicket (RFC 8446 §4.6.1). `None` until a ticket has
    /// arrived — post-handshake, so never before the handshake completed.
    pub fn take_session(&mut self) -> Option<StoredSession> {
        self.stored_session.take()
    }

    /// The key-exchange group the handshake used (the `key_share` the
    /// ServerHello carried), or `None` before the ServerHello.
    pub(crate) fn negotiated_group(&self) -> Option<NamedGroup> {
        self.negotiated_group
    }

    /// Number of `KeyUpdate` messages this side has sent: explicit
    /// [`request_key_update`](Self::request_key_update) calls and answers to
    /// the peer's `update_requested` alike.
    pub fn sent_key_updates(&self) -> u32 {
        self.key_updates_sent
    }

    /// Number of `KeyUpdate` messages received from the peer.
    pub fn peer_key_updates(&self) -> u32 {
        self.key_updates_received_total
    }

    /// `true` once the peer's `close_notify` has been authenticated
    /// (RFC 8446 §6.1, carried in a protected record on DTLS 1.3).
    pub fn received_close_notify(&self) -> bool {
        self.close_notify_received
    }

    /// The connection ID the server puts in records to this client
    /// (RFC 9146 §3): `Some(&[])` when CIDs were negotiated but this side
    /// receives none, `None` when they were not negotiated (or not yet).
    pub fn local_connection_id(&self) -> Option<&[u8]> {
        self.cid.as_ref().map(CidState::local)
    }

    /// The connection ID this client currently puts in records to the
    /// server; `Some(&[])` when the server receives none, `None` when CIDs
    /// were not negotiated.
    pub fn peer_connection_id(&self) -> Option<&[u8]> {
        self.cid.as_ref().map(CidState::peer)
    }

    /// Spare send CIDs the server issued (`NewConnectionId(cid_spare)`,
    /// RFC 9147 §9) that [`Self::use_spare_connection_id`] can switch to.
    pub fn spare_connection_ids(&self) -> usize {
        self.cid.as_ref().map_or(0, CidState::spare_count)
    }

    /// `true` when the datagram most recently fed contained a record that
    /// carried a connection ID, authenticated, and was newer (epoch, then
    /// sequence number) than every record received before it — the two
    /// record-layer conditions RFC 9146 §6 sets for moving the peer's
    /// transport address to that datagram's source. The third, a
    /// reachability test of the new address, is the caller's: RFC 9147 §9
    /// / RFC 9146 §6 forbid updating the address without one, since an
    /// on-path attacker who rewrites source addresses can otherwise turn
    /// this side into a reflector towards a third party — an application
    /// that answers with more than it received must exchange a
    /// ping-pong (or a return-routability check) with the new address
    /// before sending it anything else. A datagram that fails this test is
    /// still a valid datagram; only the address must not move.
    pub fn datagram_allows_peer_address_update(&self) -> bool {
        self.cid.as_ref().is_some_and(CidState::address_update_ok)
    }

    /// Asks the server for `num` fresh send CIDs with a
    /// `RequestConnectionId` (RFC 9147 §9) — for instance ahead of a path
    /// change, so a fresh CID can go with the new path
    /// ([`Self::use_spare_connection_id`]). The message is tracked and
    /// retransmitted until acknowledged like any handshake message. Refused
    /// with [`Error::InappropriateState`] before the handshake completes,
    /// when CIDs were not negotiated, when this client sends without a CID
    /// (§9: "MUST NOT send RequestConnectionId when sending an empty
    /// Connection ID"), or while an earlier request is unanswered.
    pub fn request_connection_ids(&mut self, num: u8) -> Result<(), Error> {
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        let cid = self.cid.as_mut().ok_or(Error::InappropriateState)?;
        if cid.peer().is_empty() {
            return Err(Error::InappropriateState);
        }
        cid.begin_request()?;
        let body = RequestConnectionId { num_cids: num }.encode_body();
        self.send_post_handshake(hs_type::REQUEST_CONNECTION_ID, &body)
    }

    /// Switches the CID this client sends with to the next spare the
    /// server issued (RFC 9147 §9: "implementations SHOULD use a new CID
    /// whenever sending on a new path"). Every record from now on carries
    /// it; the server keeps accepting the old one for records still in
    /// flight. [`Error::InappropriateState`] when no spare is on hand.
    pub fn use_spare_connection_id(&mut self) -> Result<(), Error> {
        if self.cid.as_mut().is_some_and(CidState::use_spare) {
            Ok(())
        } else {
            Err(Error::InappropriateState)
        }
    }

    /// `true` while handshake records this side sent are still waiting for
    /// the server's acknowledgement (RFC 9147 §7): the flight in progress
    /// during the handshake and, once [`Self::is_handshake_complete`], the
    /// final flight — our `Finished` — or a `KeyUpdate`.
    ///
    /// The client completes the handshake the moment it has *sent* its
    /// Finished; the server completes it only when that record arrives.
    /// While this returns `true` the caller must keep driving the
    /// connection — [`Self::feed_datagram`], [`Self::on_timeout`] at
    /// [`Self::next_timeout`], [`Self::pop_outbound_datagrams`] — or a
    /// lost Finished is never retransmitted and the server is left waiting
    /// in its handshake (RFC 9147 §5.8.1: the flight is retransmitted
    /// until the ACK for it arrives). Application data may be sent in the
    /// meantime, but a server that has not yet received the Finished
    /// discards or buffers it (§5.8.1), so a request that must not be lost
    /// waits for `false`.
    pub fn handshake_flight_pending(&self) -> bool {
        // (A closed connection waits for nothing.)
        self.state != State::Closed && !self.retransmit.is_empty()
    }

    /// True while our Finished (the only flight sent under the retired
    /// epoch-2 write keys) is unacknowledged.
    fn final_flight_unacked(&self) -> bool {
        self.state == State::Connected && self.hs_write.is_some() && !self.retransmit.is_empty()
    }

    /// Ends the session with a `close_notify` alert under the current
    /// write keys (RFC 9147 §4 / RFC 8446 §6.1). No application data can be
    /// sent afterwards, but records from the peer — its own `close_notify`
    /// in particular — are still read. Idempotent; an error before the
    /// handshake completes.
    ///
    /// While our Finished is unacknowledged
    /// ([`Self::handshake_flight_pending`]) the alert is **held back**, not
    /// queued: a server that has not received the Finished is still in its
    /// handshake, and a `close_notify` reaching it there ends that
    /// handshake in failure. The engine keeps retransmitting the Finished
    /// (RFC 9147 §5.8.1) and queues the alert by itself as soon as the
    /// server's ACK arrives, or when the retransmission budget is spent.
    /// The caller keeps driving the connection until
    /// [`Self::handshake_flight_pending`] is `false`, then sends what
    /// [`Self::pop_outbound_datagrams`] returns.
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
        self.close_notify_sent = true;
        if self.final_flight_unacked() {
            self.close_notify_held = true;
            return Ok(());
        }
        self.queue_close_notify()
    }

    /// Encrypts and queues the `close_notify` record.
    fn queue_close_notify(&mut self) -> Result<(), Error> {
        let dg = self.encrypt_protected_record(
            ContentType::Alert,
            // RFC 8446 §6: `close_notify` is a warning-level (1) alert.
            &[1, AlertDescription::CloseNotify.as_u8()],
        )?;
        self.push_datagram(dg);
        Ok(())
    }

    /// Queues a held `close_notify` once nothing of the final flight is
    /// left to wait for: it was acknowledged, its retransmission budget is
    /// spent, or the peer closed the session.
    fn release_held_close_notify(&mut self, force: bool) {
        if self.close_notify_held && (force || !self.final_flight_unacked()) {
            self.close_notify_held = false;
            // The write keys exist (checked when the close was requested);
            // a sequence-number cap is the only possible failure, and then
            // there is nothing left to send the alert with.
            let _ = self.queue_close_notify();
        }
    }

    /// Queues application plaintext for transmission as a single DTLS
    /// record. The handshake must already be complete.
    ///
    /// `plaintext` may be at most 2^14 bytes (`TLSPlaintext.length`, RFC
    /// 8446 §5.1); larger input is rejected with [`Error::RecordOverflow`]
    /// rather than silently truncating the record's 16-bit length field.
    /// Callers wanting to send more must chunk. Note that DTLS is a
    /// datagram protocol: a record above the path MTU will be fragmented
    /// or dropped by IP, so practical payloads are far smaller.
    pub fn send(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        if self.state != State::Connected || self.close_notify_sent {
            return Err(Error::InappropriateState);
        }
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::RecordOverflow);
        }
        let dg = self.encrypt_protected_record(ContentType::ApplicationData, plaintext)?;
        self.push_datagram(dg);
        Ok(())
    }

    /// Advances the connection's monotonic clock to `now` (the same clock
    /// [`Self::on_timeout`] is driven with). A flight queued by
    /// [`Self::feed_datagram`] arms its retransmission timer relative to
    /// the engine's notion of the current time, which otherwise only moves
    /// when a timer fires: call this before feeding a datagram so that
    /// timer starts from the real time. Older times are ignored.
    pub fn set_now(&mut self, now: Duration) {
        self.clock_driven = true;
        if now > self.last_now {
            self.last_now = now;
        }
        self.expire_prev_read();
    }

    /// Returns the next absolute monotonic time at which the caller should
    /// invoke `on_timeout`: for a retransmission, a delayed ACK or, while
    /// the server's flight is arriving, for the deadline of the unfinished
    /// handshake. That deadline is the retransmission budget of our last
    /// flight, restarted only when an authenticated handshake message is
    /// accepted: a handshake the server abandons closes the connection about
    /// two minutes later. `None` when closed, and on an established
    /// connection with nothing in flight.
    pub fn next_timeout(&self) -> Option<Duration> {
        match (self.retransmit.next_timeout(), self.ack_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Drives the retransmit machine. Any retransmitted datagrams land in
    /// `pop_outbound_datagrams`.
    pub fn on_timeout(&mut self, now: Duration) {
        self.last_now = now;
        self.clock_driven = true;
        self.expire_prev_read();
        // The ACK timer (RFC 9147 §7.1): a flight that stopped arriving is
        // acknowledged as far as it got, so the peer retransmits the rest
        // only.
        if self.ack_deadline.is_some_and(|deadline| now >= deadline) {
            self.flush_pending_acks();
        }
        match self.retransmit.on_timeout(now) {
            super::reliability::Action::Retransmit => {
                self.retransmit_in_flight();
                // While the ServerHello is awaited, drop half-assembled
                // inbound messages, but only when nothing of
                // the peer's flight arrived since the last timer fire. A
                // fragmented ServerHello (hybrid key share) must assemble
                // from fragments that survived different retransmissions;
                // a stalled map is cleared to evict any poisoned candidate
                // seeded by a spoofed epoch-0 fragment. Past the ServerHello
                // partials are authenticated, and acknowledged: the server
                // will not send them again, so they are kept.
                if self.state == State::WaitServerHello {
                    self.reassembler.clear_if_stalled();
                }
            }
            super::reliability::Action::GiveUp => {
                if self.state == State::Connected && !self.key_update_pending {
                    // A fully established connection must never self-close
                    // just because a stale handshake record was not
                    // explicitly ACKed (e.g. the server's final ACK was
                    // lost). Drop the leftover in-flight state and stay
                    // Connected; only an in-progress handshake times out.
                    self.retransmit = Retransmit13::new();
                    self.hs_write = None;
                    // A close requested meanwhile has nothing left to
                    // wait for.
                    self.release_held_close_notify(false);
                } else {
                    // An unacknowledged KeyUpdate is different: RFC 9147
                    // §8 forbids moving to the new epoch without the ACK,
                    // and the peer may already have — the epochs can no
                    // longer be reconciled.
                    self.state = State::Closed;
                    self.reassembler.shut();
                }
            }
            super::reliability::Action::Idle => {}
        }
    }

    /// Feeds an incoming UDP datagram.
    pub fn feed_datagram(&mut self, datagram: &[u8]) -> Result<(), Error> {
        let was_connected = self.state == State::Connected;
        let result = self.feed_datagram_records(datagram);
        if result.is_ok() {
            self.schedule_acks(was_connected);
        } else if !self.handshake_completed {
            self.handshake_failed = true;
        }
        result
    }

    /// Decides, once a datagram is processed, when the records it queued
    /// for acknowledgement are ACKed (RFC 9147 §7.1). A complete flight is
    /// acknowledged implicitly by the flight that answers it: reaching
    /// `Connected` means our final flight answers the server's, so those
    /// ACKs are dropped. A post-handshake message, or a retransmitted
    /// server flight after the handshake, is answered by nothing and is
    /// ACKed at once. A flight still arriving is ACKed when the ACK timer
    /// fires (`on_timeout`), so that only what is missing is retransmitted.
    fn schedule_acks(&mut self, was_connected: bool) {
        if self.pending_acks.is_empty() {
            return;
        }
        if self.state == State::Connected {
            if was_connected {
                self.flush_pending_acks();
            } else {
                self.pending_acks.clear();
                self.ack_deadline = None;
            }
        } else if self.ack_deadline.is_none() {
            self.ack_deadline = Some(self.last_now + ACK_DELAY);
        }
    }

    /// Queues a handshake record for the wire, coalescing it into the
    /// datagram being built when both are of the same epoch and the result
    /// stays within `max_record_size` (RFC 9147 §4.3: a datagram may carry
    /// several records, each of ours carrying its length). Everything else
    /// goes through `push_datagram`, which ends the datagram being built;
    /// so does draining the queue, so a flight never spans two drains.
    fn push_handshake_record(&mut self, epoch: u16, record: Vec<u8>) {
        if self.open_dgram == Some(epoch)
            && let Some(last) = self.out_dgrams.last_mut()
            && last.len() + record.len() <= self.config.max_record_size
        {
            last.extend_from_slice(&record);
            return;
        }
        self.out_dgrams.push(record);
        self.open_dgram = Some(epoch);
    }

    /// Queues a datagram of its own (application data, ACKs, alerts).
    fn push_datagram(&mut self, datagram: Vec<u8>) {
        self.out_dgrams.push(datagram);
        self.open_dgram = None;
    }

    /// The records of one datagram, in order.
    fn feed_datagram_records(&mut self, datagram: &[u8]) -> Result<(), Error> {
        if let Some(cid) = self.cid.as_mut() {
            cid.start_datagram();
        }
        // A datagram may carry multiple records back-to-back. Plaintext
        // records use the legacy 13-byte DTLS 1.2 header; protected records
        // use the DTLS 1.3 unified header (first byte's top 3 bits = 001).
        let mut off = 0usize;
        while off < datagram.len() {
            // Sniff first byte: a value of 20 (CCS), 21 (alert), 22 (handshake),
            // 23 (application_data), or 26 (ack) is the legacy plaintext path.
            // Anything in 0x20..=0x3F is the unified header.
            let first = datagram[off];
            if first < 32 {
                // Legacy plaintext record. A truncated trailing record or a
                // header whose declared length is bogus (RecordOverflow)
                // means record framing is lost for the rest of the datagram:
                // RFC 9147 §4.5.2 requires invalid records to be silently
                // discarded — a single spoofed datagram must never be fatal.
                let rec = match record::read_record(&datagram[off..]) {
                    Ok(Some(rec)) => rec,
                    Ok(None) | Err(_) => return Ok(()),
                };
                off += rec.len;
                self.process_plaintext_record(rec)?;
            } else if (first & 0b1110_0000) == 0b0010_0000 {
                // Unified-header (protected) record.
                let consumed = self.process_protected_record(&datagram[off..])?;
                if consumed == 0 {
                    return Ok(());
                }
                off += consumed;
            } else {
                // Unknown — drop the rest of the datagram silently.
                return Ok(());
            }
        }
        Ok(())
    }

    /// Processes one legacy-framed plaintext record (epoch 0).
    ///
    /// Everything in here is unauthenticated, attacker-spoofable input, so
    /// per RFC 9147 §4.5.2 every rejection is a silent drop — never fatal.
    fn process_plaintext_record(&mut self, rec: ParsedDtlsRecord<'_>) -> Result<(), Error> {
        if rec.version != ProtocolVersion::DTLSv1_2 && rec.version != ProtocolVersion::DTLSv1_0 {
            // Unknown record version: silently discard.
            return Ok(());
        }
        if rec.epoch != 0 {
            // Plaintext records can only live in epoch 0.
            return Ok(());
        }
        match rec.content_type {
            ContentType::Handshake => {
                // Plaintext handshake records are only meaningful while we
                // await ServerHello / HelloRetryRequest. Afterwards (and in
                // particular once connected) they are trivially spoofable
                // and must not be able to affect the connection.
                if self.state == State::WaitServerHello {
                    self.process_handshake_record(rec.fragment, false)
                } else {
                    Ok(())
                }
            }
            ContentType::Alert => Ok(()),
            ContentType::ChangeCipherSpec => Ok(()), // Middlebox compat: ignore.
            // Unknown / unexpected plaintext content type: silent discard.
            _ => Ok(()),
        }
    }

    /// Processes one unified-header protected record, returning the number
    /// of bytes consumed from `buf` (0 = couldn't parse, drop datagram).
    ///
    /// Until the AEAD tag verifies, everything in here is unauthenticated,
    /// attacker-spoofable input — per RFC 9147 §4.5.2 every rejection is a
    /// silent drop (skip the record, or the rest of the datagram where
    /// framing is lost), never connection-fatal.
    fn process_protected_record(&mut self, buf: &[u8]) -> Result<usize, Error> {
        // The CID length this side receives (RFC 9147 §4: not on the wire,
        // so the header is parsed with the negotiated length). With none
        // negotiated, a record with the C bit set is refused (§9) — as a
        // malformed header, below.
        let cid_len = self.cid.as_ref().map_or(0, CidState::local_len);
        // First, peek the header layout (without unmasking the seq). A
        // malformed unified header means framing is lost: drop the rest of
        // the datagram.
        let Ok((hdr_len, body_len)) = peek_header_layout(buf, cid_len) else {
            return Ok(0);
        };
        let total = hdr_len + body_len;
        if total > buf.len() {
            return Ok(0);
        }
        // RFC 9146 §3 / RFC 9147 §4: once this side receives a CID, a record
        // without one is invalid, and one under a CID we never issued is
        // another association's (or forged): silently dropped either way,
        // before any key is touched.
        if cid_len > 0 {
            let has_cid = buf[0] & 0b0001_0000 != 0;
            if !has_cid
                || !self
                    .cid
                    .as_ref()
                    .is_some_and(|c| c.accepts(&buf[1..1 + cid_len]))
            {
                return Ok(total);
            }
        }
        let body = &buf[hdr_len..total];
        if body.len() < 16 {
            // Smaller than the AEAD tag alone — bogus; skip this record.
            return Ok(total);
        }

        // A protected record that arrives before the protected read keys
        // exist is unprocessable — skip it.
        if self.suite.is_none() {
            return Ok(total);
        }
        // RFC 9147 §4.2.2: the unified header carries only the low two
        // epoch bits. Resolve them against the current read epoch first,
        // then the retained previous one; anything else is unreadable and
        // dropped silently.
        let Some((ctx, is_prev)) =
            select_read_epoch(&mut self.read, &mut self.prev_read, buf[0] & 0b11)
        else {
            return Ok(total);
        };
        let mask_full = ctx.sn_key.mask(body);
        let mask: &[u8] = if (buf[0] & 0b0000_1000) != 0 {
            &mask_full[..2]
        } else {
            &mask_full[..1]
        };

        let Ok((hdr, ct_body)) = record13::decode_record(buf, mask, cid_len) else {
            return Ok(total);
        };
        let consumed = hdr.header_len + ct_body.len();

        // Reconstruct the full 48-bit seq against this epoch's high-water
        // mark.
        let seq = reconstruct_seq(hdr.seq_low, hdr.seq_is_16bit, ctx.seq.wrapping_add(1));

        // RFC 9147 §4.2.3: AAD is the unified header bytes (CID included)
        // prior to sequence-number masking.
        let mut aad_buf = [0u8; record13::MAX_HEADER_LEN];
        let aad = header_aad_into(buf, &hdr, mask, &mut aad_buf);
        // Pre-AEAD anti-replay check: cheap rejection of duplicate /
        // too-old seq numbers without touching window state. The window
        // is `mark`-ed only after AEAD verification succeeds so a forged
        // packet that fails AEAD cannot burn a slot.
        if !ctx.replay.check(seq) {
            return Ok(consumed);
        }
        // Opened into the retained scratch (handed back below), so a
        // record costs no allocation.
        let mut plain = core::mem::take(&mut self.rx_scratch);
        plain.clear();
        let Ok(inner_type) =
            decrypt_dtls13_record_into(&mut ctx.crypter, seq, aad, ct_body, &mut plain)
        else {
            // AEAD authentication failed — a single spoofed datagram must
            // not kill the connection (RFC 9147 §4.5.2): silent drop. The
            // replay window was deliberately not advanced.
            let failure = ctx.note_auth_failure();
            self.rx_scratch = plain;
            self.on_auth_failure(failure, is_prev)?;
            return Ok(consumed);
        };

        // RFC 9147 §4.5.1: AEAD verified — commit to the window now.
        ctx.replay.mark(seq);
        if seq > ctx.seq {
            ctx.seq = seq;
        }
        let read_epoch = ctx.epoch;
        // RFC 9146 §6: an authenticated record newer than any before it,
        // carrying a CID, may move the peer's address (the caller's
        // decision, see `datagram_allows_peer_address_update`).
        if let Some(cid) = self.cid.as_mut() {
            cid.note_authenticated(read_epoch, seq, !header_cid(buf, &hdr).is_empty());
        }
        // Grace accounting for the retired epoch: once enough traffic has
        // arrived under the current epoch, nothing from the previous one is
        // still plausibly in flight (RFC 9147 §4.2.2).
        if !is_prev && self.prev_read.is_some() {
            self.prev_read_grace += 1;
            if self.prev_read_grace >= PREV_EPOCH_GRACE_RECORDS {
                self.prev_read = None;
                self.prev_read_deadline = None;
            }
        }
        // Wall-clock backstop for a connection too quiet to reach the
        // record count (see `PREV_EPOCH_GRACE_TIME`).
        self.expire_prev_read();

        // Schedule an ACK for this protected record. Handshake records only
        // (RFC 9147 §7): application_data is skipped to reduce noise, alerts
        // are not handshake messages, and ACK records themselves MUST NOT
        // be acknowledged — ACKing an ACK provokes the peer's ACK in
        // return, locking two conforming endpoints into a perpetual
        // encrypted ping-pong.
        let is_handshake = matches!(inner_type, ContentType::Handshake);
        if is_handshake {
            // Bounded queue: RFC 9147 §7.1 only requires acknowledging the
            // current flight, so drop the oldest entry rather than growing
            // one record number per AEAD-verified record forever.
            if self.pending_acks.len() >= MAX_PENDING_ACKS {
                self.pending_acks.remove(0);
            }
            self.pending_acks.push(RecordNumber {
                epoch: read_epoch as u64,
                seq,
            });
        }

        // Once connected, the handshake epoch (2) is only still readable as
        // the retired epoch so a retransmitted server flight — whose ACKs
        // we lost — can be re-ACKed, and that ACK was queued above. RFC
        // 9147 §4.2.1 / RFC 8446 §4.6 put every post-handshake message
        // (NewSessionTicket, KeyUpdate) and every alert of an established
        // connection under the application keys, so nothing else under
        // epoch 2 may act on the connection: a handshake fragment with a
        // fresh `message_seq` would otherwise reach `on_post_handshake`
        // through the reassembler (a KeyUpdate under the retired handshake
        // keys would rotate our read epoch, and any message would advance
        // `expected_msg_seq` past the genuine epoch-3 stream), and a
        // close_notify would tear the connection down under keys the peer
        // has retired. The genuine server only ever retransmits under
        // epoch 2, so the whole payload is dropped here; application data
        // under epoch 2 stays fatal below, as before.
        let retired_handshake_epoch = self.state == State::Connected && read_epoch == 2;

        // Past this point the record is authenticated: protocol violations
        // below come from the genuine peer and remain fatal.
        match inner_type {
            ContentType::Handshake if retired_handshake_epoch => {}
            ContentType::Handshake => self.process_handshake_record(&plain, true)?,
            ContentType::ApplicationData => {
                if self.state != State::Connected {
                    return Err(Error::UnexpectedMessage);
                }
                // RFC 9147 §4.2.2 / RFC 8446 §4.6: application data is
                // never protected with the handshake keys. Epoch 2 is only
                // still readable as the retired epoch, kept so a
                // retransmitted server flight can be re-ACKed; accepting
                // app data under it would extend the handshake keys'
                // reach over the connection's data.
                if read_epoch == 2 {
                    return Err(Error::UnexpectedMessage);
                }
                self.app_in.extend_from_slice(&plain);
            }
            ContentType::Alert if retired_handshake_epoch => {}
            ContentType::Alert => self.process_peer_alert(&plain)?,
            ContentType::Unknown(t) if t == ACK_CONTENT_TYPE => {
                let acks = decode_ack(&plain)?;
                self.retransmit.on_ack(&acks);
                if self.retransmit.is_empty() {
                    // Nothing left to retransmit under the retired keys.
                    self.hs_write = None;
                }
                // The server holds our Finished: a close requested
                // meanwhile can go out now.
                self.release_held_close_notify(false);
                self.complete_key_update_if_acked()?;
                self.flush_owed_new_connection_id()?;
            }
            _ => return Err(Error::UnexpectedMessage),
        }
        self.rx_scratch = plain;
        Ok(consumed)
    }

    /// Acts on a record that failed authentication under the current read
    /// epoch, or under one being retired (`retired`), per RFC 9147 §4.5.3:
    /// such records are dropped silently, but only so many of them.
    fn on_auth_failure(&mut self, failure: AuthFailure, retired: bool) -> Result<(), Error> {
        match failure {
            AuthFailure::Drop => Ok(()),
            AuthFailure::RequestUpdate => {
                // Refused while a KeyUpdate of ours is unacknowledged, and
                // before the handshake is over; then there is only the limit.
                if !retired {
                    let _ = self.request_key_update(true);
                }
                Ok(())
            }
            AuthFailure::Exhausted if retired => {
                // Only retransmissions of what we already have still arrive
                // under these keys.
                self.prev_read = None;
                self.prev_read_deadline = None;
                Ok(())
            }
            AuthFailure::Exhausted => {
                self.state = State::Closed;
                Err(Error::TooManyRecords)
            }
        }
    }

    /// Initiates a key update (RFC 9147 §8 / RFC 8446 §4.6.3): sends a
    /// `KeyUpdate` under the current write epoch and, once the server
    /// acknowledges it, advances our write keys to the next epoch. Until
    /// that ACK arrives [`Self::send`] keeps using the current keys — the
    /// RFC forbids sending under the new epoch (or a further `KeyUpdate`)
    /// before then, so a second call while one is in flight is refused
    /// with [`Error::InappropriateState`]. With `request_peer` the server
    /// is asked to update its own keys too.
    ///
    /// Must be called only after the handshake completes. A `KeyUpdate`
    /// that is never acknowledged (six retransmits, RFC 9147 §5.8.1) closes
    /// the connection: the peer may already have moved on, and the two
    /// sides can no longer agree on an epoch.
    pub fn request_key_update(&mut self, request_peer: bool) -> Result<(), Error> {
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        if self.key_update_pending {
            return Err(Error::InappropriateState);
        }
        if self.enc_write_epoch == u16::MAX {
            return Err(Error::TooManyRecords);
        }
        let body = KeyUpdate {
            request_update: request_peer,
        }
        .encode();
        // `message_seq` is 16 bits (RFC 9147 §5.2) and this path stays open
        // for the life of the connection — the peer drives it with
        // `update_requested` KeyUpdates — so running out is an error to
        // surface, not an overflow to panic on.
        let msg_seq = self.out_msg_seq;
        self.out_msg_seq = msg_seq.checked_add(1).ok_or(Error::TooManyRecords)?;
        for frag in write_fragments(
            hs_type::KEY_UPDATE,
            msg_seq,
            &body[4..],
            self.max_fragment(),
        ) {
            self.emit_protected_handshake(frag)?;
        }
        self.key_update_pending = true;
        self.key_updates_sent += 1;
        Ok(())
    }

    /// True while a `KeyUpdate` we sent is still waiting for the server's
    /// ACK (our write epoch has not advanced yet).
    pub fn key_update_pending(&self) -> bool {
        self.key_update_pending
    }

    /// Current protected write epoch (3 for the first application keys;
    /// one more per acknowledged `KeyUpdate` we sent).
    pub fn write_epoch(&self) -> u16 {
        self.enc_write_epoch
    }

    /// Current protected read epoch (3 for the first application keys; one
    /// more per `KeyUpdate` received). `None` until the handshake keys are
    /// installed.
    pub fn read_epoch(&self) -> Option<u16> {
        self.read.as_ref().map(|r| r.epoch)
    }

    /// RFC 9147 §8: once the peer has ACKed our `KeyUpdate` — i.e. no
    /// `KeyUpdate` fragment remains in the in-flight set — switch the write
    /// keys to the next epoch. Application secrets advance with
    /// `HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)`
    /// (RFC 8446 §7.2); the sequence-number key is re-derived from the new
    /// secret (RFC 9147 §4.2.3).
    fn complete_key_update_if_acked(&mut self) -> Result<(), Error> {
        if !self.key_update_pending {
            return Ok(());
        }
        let still_in_flight = self
            .retransmit
            .in_flight()
            .iter()
            .any(|r| r.fragment.first() == Some(&hs_type::KEY_UPDATE));
        if still_in_flight {
            return Ok(());
        }
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let cur = self
            .client_app_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let next = next_traffic_secret_with(LabelPrefix::Dtls13, suite.hash, cur);
        let sn_len = sn_key_len_for(suite.aead);
        self.write_crypter = Some(RecordCrypter::new_with(
            LabelPrefix::Dtls13,
            suite.hash,
            suite.aead,
            suite.key_len,
            &next,
        ));
        self.write_sn_key = Some(SnKey::new(
            suite.aead,
            derive_sn_key(suite.hash, &next, sn_len),
        ));
        self.client_app_secret = Some(next);
        self.enc_write_epoch += 1;
        self.enc_write_seq = 0;
        self.key_update_pending = false;
        Ok(())
    }

    /// Post-handshake handshake messages from the server (RFC 9147 §8 /
    /// RFC 8446 §4.6). The record was AEAD-authenticated and has already
    /// been queued for ACK.
    fn on_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        match msg_type {
            hs_type::KEY_UPDATE => {
                let ku = KeyUpdate::decode(body)?;
                self.on_key_update_received(ku)
            }
            hs_type::NEW_SESSION_TICKET => {
                let nst = NewSessionTicket::decode(body)?;
                self.on_new_session_ticket(nst)
            }
            hs_type::NEW_CONNECTION_ID => self.on_new_connection_id(body),
            hs_type::REQUEST_CONNECTION_ID => self.on_request_connection_id(body),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// A server `NewConnectionId` (RFC 9147 §9): switch to the first CID
    /// at once for `cid_immediate`, keep the rest as spares (bounded). A
    /// server that never negotiated CIDs, or that negotiated receiving an
    /// empty one, MUST NOT send this: `unexpected_message`.
    fn on_new_connection_id(&mut self, body: &[u8]) -> Result<(), Error> {
        let cid = self.cid.as_mut().ok_or(Error::UnexpectedMessage)?;
        if cid.peer().is_empty() {
            return Err(Error::UnexpectedMessage);
        }
        let msg = NewConnectionId::decode(body)?;
        cid.on_new_connection_id(msg);
        Ok(())
    }

    /// A server `RequestConnectionId` (RFC 9147 §9): answer with a
    /// `NewConnectionId(cid_spare)` carrying up to `num_cids` fresh receive
    /// CIDs from the pool (possibly none once it is spent), as soon as no
    /// earlier `NewConnectionId` of ours is unacknowledged. A server that
    /// sends without a CID MUST NOT ask (`unexpected_message`); one that
    /// asks too often is refused with `too_many_cids_requested`.
    fn on_request_connection_id(&mut self, body: &[u8]) -> Result<(), Error> {
        let cid = self.cid.as_mut().ok_or(Error::UnexpectedMessage)?;
        if cid.local().is_empty() {
            return Err(Error::UnexpectedMessage);
        }
        cid.note_request_received()?;
        let req = RequestConnectionId::decode(body)?;
        self.cid_reply_owed = self.cid_reply_owed.saturating_add(req.num_cids);
        self.flush_owed_new_connection_id()
    }

    /// Sends the `NewConnectionId` owed for received `RequestConnectionId`s
    /// once no earlier one is in flight (RFC 9147 §9: "endpoints MUST NOT
    /// have more than one NewConnectionId message outstanding").
    fn flush_owed_new_connection_id(&mut self) -> Result<(), Error> {
        if self.cid_reply_owed == 0 || self.state != State::Connected {
            return Ok(());
        }
        let outstanding = self
            .retransmit
            .in_flight()
            .iter()
            .any(|r| r.fragment.first() == Some(&hs_type::NEW_CONNECTION_ID));
        if outstanding {
            return Ok(());
        }
        let Some(cid) = self.cid.as_mut() else {
            return Ok(());
        };
        let cids = cid.issue(self.cid_reply_owed as usize);
        self.cid_reply_owed = 0;
        let body = NewConnectionId {
            cids,
            usage: ConnectionIdUsage::Spare,
        }
        .encode_body();
        self.send_post_handshake(hs_type::NEW_CONNECTION_ID, &body)
    }

    /// Fragments and sends one post-handshake message under the current
    /// write keys, tracked for retransmission until acknowledged.
    fn send_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        // 16-bit `message_seq` (RFC 9147 §5.2) on a path the peer can drive
        // (`RequestConnectionId`): exhaustion is an error, not a panic.
        let msg_seq = self.out_msg_seq;
        self.out_msg_seq = msg_seq.checked_add(1).ok_or(Error::TooManyRecords)?;
        for frag in write_fragments(msg_type, msg_seq, body, self.max_fragment()) {
            self.emit_protected_handshake(frag)?;
        }
        Ok(())
    }

    /// A NewSessionTicket from the (authenticated) server, RFC 8446 §4.6.1:
    /// derives the ticket's PSK from `resumption_master_secret` under the
    /// `"dtls13"` prefix (RFC 9147 §5.9) and keeps the newest session for
    /// [`Self::take_session`]. The record was ACKed on the way in (the
    /// server retransmits the ticket until it is, RFC 9147 §5.8.4).
    fn on_new_session_ticket(&mut self, nst: NewSessionTicket) -> Result<(), Error> {
        // RFC 8446 §4.6.1: the lifetime is capped at seven days; zero
        // means the ticket must be discarded at once.
        const MAX_LIFETIME: u32 = 7 * 24 * 60 * 60;
        if nst.ticket_lifetime > MAX_LIFETIME {
            return Err(Error::Decode);
        }
        let mut max_early_data_size = None;
        for (ty, body) in &nst.extensions {
            if *ty == ExtensionType::EARLY_DATA {
                if body.len() != 4 {
                    return Err(Error::Decode);
                }
                max_early_data_size =
                    Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]]));
            }
        }
        // A ticket too large to fit a later ClientHello is useless for
        // resumption (see `MAX_DTLS_SESSION_TICKET_LEN`).
        if nst.ticket_lifetime == 0 || nst.ticket.len() > MAX_DTLS_SESSION_TICKET_LEN {
            return Ok(());
        }
        let (Some(rms), Some(suite)) = (self.rms.as_ref(), self.suite) else {
            return Ok(());
        };
        let hash_len = suite.hash.output_len();
        let mut psk = crate::zeroize::Zeroizing::new(alloc::vec![0u8; hash_len]);
        psk_from_resumption_with(
            LabelPrefix::Dtls13,
            suite.hash,
            rms,
            &nst.ticket_nonce,
            &mut psk,
        );
        // The engine's own clock, else the handshake start, else 0: a
        // clock-less client reports an age of 0 and is refused 0-RTT but
        // still resumes (the server bounds the ticket's lifetime itself).
        let received_at = ticket_now(self.config.verification_time.as_ref())
            .or(self.handshake_start)
            .unwrap_or(0);
        self.stored_session = Some(StoredSession {
            server_name: self.config.server_name.clone().unwrap_or_default(),
            ticket: nst.ticket,
            psk,
            age_add: nst.ticket_age_add,
            lifetime_seconds: nst.ticket_lifetime,
            received_at: Time::from_unix(received_at),
            max_early_data_size,
            negotiated_alpn: self.alpn_negotiated.clone(),
            verify_certificates: self.config.verify_certificates,
            cipher_suite_hash: suite.hash,
            cipher_suite: suite.suite.0,
        });
        Ok(())
    }

    /// Arms the wall-clock expiry of the read epoch just retired into
    /// `prev_read` (see [`PREV_EPOCH_GRACE_TIME`]). While the caller has
    /// not driven the clock the deadline stays unarmed and is set at the
    /// first clock observation, so a caller whose clock starts far from
    /// zero cannot retire the epoch the instant it first calls in.
    fn arm_prev_read_expiry(&mut self) {
        self.prev_read_grace = 0;
        self.prev_read_deadline = self
            .clock_driven
            .then(|| self.last_now.saturating_add(PREV_EPOCH_GRACE_TIME));
    }

    /// Drops the retired read epoch once its grace period has elapsed:
    /// nothing the peer may still be retransmitting under it can plausibly
    /// be in flight any more, and stale keys should not outlive their use
    /// (RFC 9147 §4.2.2).
    fn expire_prev_read(&mut self) {
        if self.prev_read.is_none() {
            self.prev_read_deadline = None;
            return;
        }
        if !self.clock_driven {
            return;
        }
        match self.prev_read_deadline {
            None => {
                self.prev_read_deadline = Some(self.last_now.saturating_add(PREV_EPOCH_GRACE_TIME));
            }
            Some(deadline) if self.last_now >= deadline => {
                self.prev_read = None;
                self.prev_read_deadline = None;
            }
            Some(_) => {}
        }
    }

    /// Rate-limits inbound `KeyUpdate`s to [`MAX_KEY_UPDATES_RECEIVED`] per
    /// [`KEY_UPDATE_WINDOW`] instead of capping them for the life of the
    /// connection: an authenticated peer must not be able to burn our CPU
    /// on key schedules, but a long-lived connection that rekeys at a sane
    /// rate must not be torn down either.
    fn note_key_update_received(&mut self) -> Result<(), Error> {
        if self.clock_driven
            && self.last_now.saturating_sub(self.key_update_window_start) >= KEY_UPDATE_WINDOW
        {
            self.key_update_window_start = self.last_now;
            self.key_updates_received = 0;
        }
        self.key_updates_received += 1;
        if self.key_updates_received > MAX_KEY_UPDATES_RECEIVED {
            return Err(Error::PeerMisbehaved);
        }
        Ok(())
    }

    /// RFC 9147 §8: the server's write epoch advances. Install the next read
    /// epoch, retire the current one for the reordering / retransmit grace
    /// window, and — when asked — answer with a `KeyUpdate` of our own
    /// (`update_not_requested`, RFC 8446 §4.6.3) unless one is already in
    /// flight, which will rotate our keys just the same.
    fn on_key_update_received(&mut self, ku: KeyUpdate) -> Result<(), Error> {
        self.note_key_update_received()?;
        self.key_updates_received_total += 1;
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let cur_epoch = self.read.as_ref().map(|r| r.epoch).unwrap_or(0);
        if cur_epoch == u16::MAX {
            return Err(Error::TooManyRecords);
        }
        let prev_secret = self
            .server_app_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let next = next_traffic_secret_with(LabelPrefix::Dtls13, suite.hash, prev_secret);
        let new_read = ReadEpoch::new(suite, cur_epoch + 1, &next);
        self.server_app_secret = Some(next);
        // Only the immediately previous epoch stays readable (§4.2.2).
        self.prev_read = self.read.replace(new_read);
        self.arm_prev_read_expiry();
        if ku.request_update && !self.key_update_pending {
            self.request_key_update(false)?;
        }
        Ok(())
    }

    /// Handles an authenticated peer alert (RFC 9147 §4: once keys exist,
    /// alerts travel inside protected records; the payload is the 2-byte
    /// TLS alert `level ‖ description`). Mirrors the TLS engines:
    /// `close_notify` is a clean shutdown (state → Closed, no error); every
    /// other alert is fatal per RFC 8446 §6 and surfaced as
    /// [`Error::AlertReceived`].
    fn process_peer_alert(&mut self, plain: &[u8]) -> Result<(), Error> {
        // The record authenticated, so a malformed alert is a genuine peer
        // fault (RFC 8446 §6: an alert is exactly two bytes).
        if plain.len() != 2 {
            return Err(Error::Decode);
        }
        let desc = AlertDescription::from_u8(plain[1]);
        self.state = State::Closed;
        if desc == AlertDescription::CloseNotify {
            self.close_notify_received = true;
            // The session is over on the peer's side: a held close_notify
            // (RFC 8446 §6.1: answered in kind) goes out now.
            self.release_held_close_notify(true);
            Ok(())
        } else {
            Err(Error::AlertReceived(desc))
        }
    }

    /// Processes the handshake fragments in one record body.
    ///
    /// `authenticated` is true when the bytes came out of a successfully
    /// AEAD-verified record. Framing errors in unauthenticated (plaintext)
    /// records are attacker-spoofable and dropped silently; the same errors
    /// in authenticated records are genuine peer faults and stay fatal.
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
            let frag = HandshakeFragment {
                msg_type: frag.msg_type,
                total_length: frag.total_length,
                message_seq: frag.message_seq,
                fragment_offset: frag.fragment_offset,
                fragment: frag.fragment,
                len: frag.len,
            };
            off += consumed;
            if !authenticated {
                // The reassembler is shared between the epoch-0 plaintext
                // path and the AEAD-protected one, so what the plaintext
                // path may leave in it is bounded here, by construction:
                //
                // - Plaintext handshake input only exists while we await
                //   the ServerHello / HelloRetryRequest. The record gate
                //   already checks that per record; this re-checks it per
                //   fragment, because a ServerHello dispatched earlier in
                //   this very record has installed the handshake keys and
                //   whatever follows it in the same plaintext record is as
                //   unauthenticated as before.
                // - The only plaintext messages of DTLS 1.3 are the
                //   HelloRetryRequest and the ServerHello, and each is
                //   exactly the head of the queue when it is legitimate
                //   (`message_seq` 0, or 1 for the ServerHello that follows
                //   an HRR — which the server only sends in answer to our
                //   second ClientHello, i.e. after we dispatched the HRR).
                //   A plaintext fragment at any LATER `message_seq` can
                //   only be an attempt to plant a message for the
                //   authenticated part of the handshake: buffered, it
                //   would be popped once a genuine protected record moved
                //   the head there and dispatched as if it had been
                //   authenticated — a forged EncryptedExtensions, a fatal
                //   `UnexpectedMessage` from garbage, or a KeyUpdate /
                //   NewConnectionId processed in `Connected`. It never
                //   reaches the reassembler.
                //
                // Both are silent drops of the rest of the record (RFC
                // 9147 §4.5.2).
                if self.state != State::WaitServerHello
                    || frag.message_seq != self.reassembler.expected_msg_seq()
                {
                    return Ok(());
                }
                // A single spoofed handshake record — e.g. a forged
                // ServerHello or HRR — must never abort OR derail the
                // in-flight handshake: feed and dispatch, but turn any
                // dispatch fault into a silent drop, keeping only our own
                // `InappropriateState` misconfig fatal — mirroring the
                // DTLS 1.3 server pre-cookie wrapper. `feed` advances
                // `expected_msg_seq` BEFORE dispatch, so on a silent drop
                // we also rewind the reassembler: otherwise a spoofed but
                // well-framed ServerHello/HRR would pin `expected_msg_seq`
                // past the genuine message (same message_seq), which would
                // then be rejected as stale.
                //
                // Nothing is drained with `pop_ready` here: the gate above
                // admits head-of-queue fragments only, so no plaintext
                // message is ever buffered ahead of the head, and after a
                // ServerHello the head belongs to the protected flight.
                let snapshot = self.reassembler.expected_msg_seq();
                if let Some((mt, body)) = self.reassembler.feed(frag) {
                    match self.dispatch_one(mt, &body) {
                        Ok(()) => {}
                        Err(e) if matches!(e, Error::InappropriateState) => return Err(e),
                        Err(_) => {
                            self.reassembler.rewind_expected_msg_seq(snapshot);
                            return Ok(());
                        }
                    }
                }
                continue;
            }
            // Authenticated (epoch ≥ 2) path: every fault is a genuine peer
            // fault and stays fatal. Whatever `pop_ready` releases was
            // buffered from authenticated records too — the plaintext path
            // above never buffers ahead of the head, and `on_server_hello`
            // empties the reassembler when the keys are installed.
            if let Some((mt, body)) = self.reassembler.feed(frag) {
                self.dispatch_one(mt, &body)?;
            }
            while let Some((mt, body)) = self.reassembler.pop_ready() {
                self.dispatch_one(mt, &body)?;
            }
        }
        Ok(())
    }

    fn dispatch_one(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        let mut raw = Vec::with_capacity(4 + body.len());
        raw.push(msg_type);
        let n = body.len() as u32;
        raw.push(((n >> 16) & 0xff) as u8);
        raw.push(((n >> 8) & 0xff) as u8);
        raw.push((n & 0xff) as u8);
        raw.extend_from_slice(body);
        match self.state {
            // Unauthenticated, hence not the progress noted below: the
            // deadline our ClientHello started keeps running.
            State::WaitServerHello => return self.on_server_hello(msg_type, body, &raw),
            State::WaitEncryptedExtensions => self.on_encrypted_extensions(msg_type, &raw),
            State::WaitCertificate => self.on_certificate(msg_type, body, &raw),
            State::WaitCertificateVerify => self.on_certificate_verify(msg_type, body, &raw),
            State::WaitFinished => self.on_finished(msg_type, body, &raw),
            State::Connected => self.on_post_handshake(msg_type, body),
            // The server has nothing new to say while we sign; a
            // retransmission of its flight is a duplicate the reassembler
            // already dropped.
            State::AwaitingCertVerifySignature | State::Closed => Err(Error::UnexpectedMessage),
        }?;
        // An accepted message is progress: the handshake deadline starts
        // over (no-op once the handshake is complete).
        self.retransmit.note_progress(self.last_now);
        Ok(())
    }

    fn on_server_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_HELLO {
            return Err(Error::UnexpectedMessage);
        }
        let sh = ServerHello::decode_dtls(body)?;
        if sh.random == HRR_RANDOM {
            return self.on_hello_retry_request(sh, raw);
        }
        // RFC 8446 §4.1.3: the ServerHello MUST echo `legacy_session_id`
        // verbatim. This client always offers an empty `legacy_session_id`,
        // so any non-empty echo means the server did not faithfully reflect
        // what we offered — abort with illegal_parameter (mirrors the TLS 1.3
        // client; also applied on the HRR path below).
        if !sh.session_id.is_empty() {
            return Err(Error::IllegalParameter);
        }
        // The server must have picked one of the suites WE offered — the
        // configured list, not the crate-wide `supported_suites()` (which
        // used to let a patched ServerHello select a suite this client
        // had deliberately excluded — DTLS-L4).
        let suite = lookup_suite(sh.cipher_suite).ok_or(Error::HandshakeFailure)?;
        if !self.config.cipher_suites.contains(&suite.suite) {
            return Err(Error::HandshakeFailure);
        }
        // RFC 8446 §4.1.4: after a HelloRetryRequest the ServerHello MUST
        // carry the same cipher suite the HRR did.
        if self.hrr_processed
            && let Some(hrr_suite) = self.suite
            && hrr_suite.suite != suite.suite
        {
            return Err(Error::IllegalParameter);
        }
        // RFC 9147 §5.3: the server MUST select DTLS 1.3 (`0xfefc`) in
        // `supported_versions`; the TLS codepoint is not acceptable.
        let sv = ext::find(&sh.extensions, ExtensionType::SUPPORTED_VERSIONS)
            .ok_or(Error::UnsupportedVersion)?;
        if ext::parse_selected_version(sv)? != ProtocolVersion::DTLSv1_3 {
            return Err(Error::UnsupportedVersion);
        }

        // ECDHE / KEM from the server's key share. The server must have
        // picked a group we offered (RFC 8446 §4.2.8).
        let ks_ext =
            ext::find(&sh.extensions, ExtensionType::KEY_SHARE).ok_or(Error::HandshakeFailure)?;
        let (group, server_pub) = ext::parse_server_key_share(ks_ext)?;
        if !self.config.groups.contains(&group) {
            return Err(Error::HandshakeFailure);
        }
        // RFC 8446 §4.1.4: when this ServerHello follows a HelloRetryRequest
        // that selected a group, the server MUST send a key_share for that
        // exact group. Pin it — a mismatch is a protocol violation (the server
        // forcing us to a different group than the one it just demanded).
        if let Some(hrr_group) = self.hrr_selected_group
            && group != hrr_group
        {
            return Err(Error::IllegalParameter);
        }
        // RFC 9146 §3: the server answers our `connection_id` offer with
        // the CID it wants to receive, or not at all; an answer we never
        // asked for is `unsupported_extension`.
        let cid = negotiate_client(
            self.config.connection_id.as_deref(),
            ext::find(&sh.extensions, ExtensionType::CONNECTION_ID),
        )?;
        // PSK acceptance (RFC 8446 §4.2.11): the ServerHello echoes
        // `pre_shared_key` with the index of the one identity we offered,
        // and the selected suite must carry the PSK's hash. Decided before
        // the key agreement so a rejected hello commits nothing.
        let psk_selected = match ext::find(&sh.extensions, ExtensionType::PRE_SHARED_KEY) {
            Some(psk_body) => {
                let idx = ext::parse_server_pre_shared_key(psk_body)?;
                let offered = self.psk_offered.as_ref().ok_or(Error::IllegalParameter)?;
                if idx != 0 || suite.hash != offered.hash {
                    return Err(Error::IllegalParameter);
                }
                true
            }
            None => false,
        };
        let mut shared = self.key_agreement(group, &server_pub)?;
        // Only commit the ServerHello's choices once every check and the key
        // agreement have succeeded: this is unauthenticated epoch-0 input,
        // and a spoofed ServerHello that is silently dropped must not leave
        // `self.suite` (pinned against the HRR suite above) or
        // `server_random` changed for the genuine one.
        self.server_random = Some(sh.random);
        self.suite = Some(suite);
        self.negotiated_group = Some(group);
        self.cid = cid.map(|(local, peer)| {
            CidState::negotiated(local, peer, core::mem::take(&mut self.cid_pool))
        });
        self.psk_accepted = psk_selected;
        // The shared secret is computed and this is the final ServerHello
        // (a HelloRetryRequest returned earlier): the ephemeral keys have
        // no further use.
        self.drop_ephemeral_keys();
        // The early-data write key served its purpose: nothing may be
        // written under epoch 1 once the server has answered (RFC 9147
        // §5.6). A server that did not take the PSK, or picked another
        // suite than the ticket's, has skipped those records (RFC 8446
        // §4.2.10) and cannot accept them below.
        let early_suite = self.early_write.take().map(|w| w.suite.suite);
        if !psk_selected || early_suite != Some(suite.suite) {
            self.early_data_offered = false;
        }

        // Commit the transcript to the negotiated hash (suite hash is fixed
        // by the ServerHello, RFC 8446 §4.4.1) and append SH.
        self.transcript.set_alg(suite.hash);
        self.transcript.update(raw);

        // Derive handshake traffic secrets. A resumed handshake seeds the
        // schedule with the PSK instead of zeros (RFC 8446 §7.1); the
        // offered PSK is consumed either way.
        let offer = self.psk_offered.take();
        let mut ks = match (psk_selected, offer) {
            (true, Some(offer)) => {
                KeySchedule::with_psk_prefixed(LabelPrefix::Dtls13, suite.hash, &offer.psk)
            }
            _ => KeySchedule::new_with(LabelPrefix::Dtls13, suite.hash),
        };
        ks.enter_handshake(&shared);
        // The (EC)DHE / KEM shared secret is absorbed into the key
        // schedule; scrub the heap copy (DTLS-L7).
        crate::tls::conn::wipe(&mut shared);
        let th = self.transcript.current_hash();
        let chts = ks.client_handshake_traffic_secret(th.as_slice());
        let shts = ks.server_handshake_traffic_secret(th.as_slice());

        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log(
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                &self.client_random,
                chts.as_slice(),
            );
            kl.log(
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                &self.client_random,
                shts.as_slice(),
            );
        }

        // Install protected crypters (epoch 2 for handshake).
        let w_crypter = RecordCrypter::new_with(
            LabelPrefix::Dtls13,
            suite.hash,
            suite.aead,
            suite.key_len,
            &chts,
        );
        self.write_crypter = Some(w_crypter);
        let sn_len = sn_key_len_for(suite.aead);
        self.write_sn_key = Some(SnKey::new(
            suite.aead,
            derive_sn_key(suite.hash, &chts, sn_len),
        ));
        self.enc_write_epoch = 2;
        self.enc_write_seq = 0;
        self.read = Some(ReadEpoch::new(suite, 2, &shts));
        self.prev_read = None;
        self.prev_read_deadline = None;

        self.ks = Some(ks);
        self.client_hs_secret = Some(chts);
        self.server_hs_secret = Some(shts);
        // From here on every handshake message is authenticated under the
        // handshake keys (plaintext handshake records are ignored outside
        // `WaitServerHello`), so the reassembler may hold a certificate
        // chain again. Whatever it still holds was fed in plaintext (no
        // protected record is readable before this point: there was no
        // read key), i.e. is unauthenticated: competing claims at the
        // ServerHello's own `message_seq` were evicted when it dispatched,
        // and the plaintext path buffers nothing ahead of the head, but
        // the switch from spoofable to authenticated input is exactly
        // here, so make the hand-over explicit — nothing fed before the
        // keys existed may ever be delivered as an authenticated message.
        // The genuine ServerHello has already left the reassembler, and
        // the protected records of its datagram are fed after this.
        self.reassembler.clear();
        self.reassembler
            .set_limits(MAX_MESSAGE_LEN, MAX_IN_PROGRESS);
        // RFC 9147 §7.1 implicit acknowledgement: the server's responding
        // flight proves our plaintext (epoch 0) ClientHello arrived. The
        // peer never sends explicit ACKs for epoch-0 records, so without
        // this release the CH would sit in the in-flight set forever, the
        // retransmit timer would keep firing after the handshake completed,
        // and the GiveUp cap would eventually tear down a healthy
        // connection. The timer itself keeps running until the handshake is
        // over: if this (unauthenticated) ServerHello was forged, or the
        // rest of the flight never comes, it is all that ends the attempt.
        self.retransmit.release_epoch(0);
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    fn on_hello_retry_request(&mut self, hrr: ServerHello, raw: &[u8]) -> Result<(), Error> {
        if self.hrr_processed {
            return Err(Error::UnexpectedMessage);
        }
        // RFC 8446 §4.1.3: the HelloRetryRequest MUST echo `legacy_session_id`
        // verbatim. This client always offers an empty `legacy_session_id`, so
        // any non-empty echo is a protocol violation — abort with
        // illegal_parameter (mirrors the TLS 1.3 client).
        if !hrr.session_id.is_empty() {
            return Err(Error::IllegalParameter);
        }
        // HRR carries the same suite the eventual ServerHello will use
        // (RFC 8446 §4.1.4). Accept any suite we offered — checked against
        // the configured list, not the crate-wide one (DTLS-L4).
        let suite = lookup_suite(hrr.cipher_suite).ok_or(Error::IllegalParameter)?;
        if !self.config.cipher_suites.contains(&suite.suite) {
            return Err(Error::IllegalParameter);
        }
        // RFC 9147 §5.3: the HRR, like the ServerHello, selects `0xfefc`.
        let sv = ext::find(&hrr.extensions, ExtensionType::SUPPORTED_VERSIONS)
            .ok_or(Error::UnsupportedVersion)?;
        if ext::parse_selected_version(sv)? != ProtocolVersion::DTLSv1_3 {
            return Err(Error::UnsupportedVersion);
        }

        // Optional `cookie` (RFC 9147 §5.1) and optional `key_share`
        // selected_group (RFC 8446 §4.2.8.1). At least one must be present;
        // otherwise CH2 would be identical to CH1 and we'd loop.
        let cookie_body = hrr
            .extensions
            .iter()
            .find(|(t, _)| t.0 == EXT_COOKIE)
            .map(|(_, v)| v.clone());
        let selected_group = match ext::find(&hrr.extensions, ExtensionType::KEY_SHARE) {
            Some(body) => {
                let g = ext::parse_hrr_key_share(body)?;
                if !self.config.groups.contains(&g) {
                    return Err(Error::IllegalParameter);
                }
                // RFC 8446 §4.2.8: the client MUST abort with
                // illegal_parameter if the HRR selects a group for which
                // CH1 already carried a key_share (DTLS-L4).
                if self.offered_share_groups.contains(&g) {
                    return Err(Error::IllegalParameter);
                }
                Some(g)
            }
            None => None,
        };
        if cookie_body.is_none() && selected_group.is_none() {
            return Err(Error::IllegalParameter);
        }
        self.cookie_extension = cookie_body;
        self.hrr_selected_group = selected_group;

        // Pin the suite now so the post-HRR transcript hashes with the
        // server-selected hash, and rewrite the transcript per RFC 8446
        // §4.4.1 (synthetic message_hash).
        self.suite = Some(suite);
        self.transcript.set_alg(suite.hash);
        self.transcript.replace_with_message_hash();
        self.transcript.update(raw);

        self.hrr_processed = true;
        // RFC 8446 §4.2.10: a server that sends a HelloRetryRequest rejects
        // the early data, and the retry hello MUST NOT offer any: drop the
        // epoch-1 write key. The PSK is offered again, with its binder
        // recomputed over the HRR-inclusive transcript (§4.2.11.2) by
        // `build_client_hello`.
        self.early_data_offered = false;
        self.early_write = None;
        // Re-arm the retransmit cycle for the new flight (drop any leftover
        // in-flight state from the prior CH).
        self.retransmit = Retransmit13::for_handshake();

        // Build and send CH2 (cookie + narrowed key_share, per HRR). The
        // first hello left room for both (`RETRY_HELLO_RESERVE`).
        for frag in self.build_client_hello()? {
            self.emit_plaintext(frag)?;
        }
        Ok(())
    }

    /// Derives the DTLS 1.3 ECDHE/KEM shared secret from the server's
    /// `key_share` (RFC 8446 §7.4 / draft-ietf-tls-ecdhe-mlkem §3).
    fn key_agreement(&self, group: NamedGroup, server_pub: &[u8]) -> Result<Vec<u8>, Error> {
        match group {
            // RFC 7919 FFDHE, shared with the TLS 1.3 engine; a group the
            // hello never shared has no key (the ServerHello check already
            // refused it).
            g if kex::is_ffdhe(g) => {
                let (_, sk) = self
                    .ffdhe
                    .iter()
                    .find(|(k, _)| *k == g)
                    .ok_or(Error::IllegalParameter)?;
                kex::ffdhe_client(sk, server_pub).map(|s| s.as_slice().to_vec())
            }
            NamedGroup::X25519 => {
                let peer: [u8; 32] = server_pub.try_into().map_err(|_| Error::Decode)?;
                // RFC 7748 §6.1 / RFC 8446 §7.4.2: reject all-zero output.
                let mut ss = self
                    .eph(&self.x25519)?
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                let out = ss.to_vec();
                crate::tls::conn::wipe(&mut ss);
                Ok(out)
            }
            NamedGroup::SECP256R1 => {
                let peer = super::peer_uncompressed_point(CurveId::P256, server_pub)?;
                let ss = self
                    .eph(&self.p256)?
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok(ss)
            }
            NamedGroup::SECP384R1 => {
                let peer = super::peer_uncompressed_point(CurveId::P384, server_pub)?;
                let ss = self
                    .eph(&self.p384)?
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok(ss)
            }
            NamedGroup::X25519MLKEM768 => {
                // Server share: ML-KEM ciphertext (1088) ‖ X25519 (32).
                if server_pub.len() != CIPHERTEXT_BYTES + 32 {
                    return Err(Error::Decode);
                }
                let mut ct = [0u8; CIPHERTEXT_BYTES];
                ct.copy_from_slice(&server_pub[..CIPHERTEXT_BYTES]);
                let peer: [u8; 32] = server_pub[CIPHERTEXT_BYTES..]
                    .try_into()
                    .map_err(|_| Error::Decode)?;
                // A server selecting a group this hello carried no share
                // for is a protocol violation (RFC 8446 §4.2.8).
                let mlkem = self.mlkem.as_ref().ok_or(Error::IllegalParameter)?;
                let mut ml_ss = mlkem.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
                // RFC 8446 §7.4.2: reject all-zero X25519 contribution.
                let mut x_ss = self
                    .eph(&self.x25519)?
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                // Combined secret: ML-KEM shared secret first, then X25519.
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(&ml_ss);
                combined.extend_from_slice(&x_ss);
                // Only the combined copy survives (the caller wipes it once
                // the key schedule has absorbed it); scrub the halves.
                crate::tls::conn::wipe(&mut ml_ss);
                crate::tls::conn::wipe(&mut x_ss);
                Ok(combined)
            }
            // secp521r1 and the NIST-curve hybrids (RFC 10024) are shared
            // with the TLS 1.3 engine; the caller wipes the copy it gets.
            NamedGroup::SECP521R1 => {
                kex::ecdhe_client(self.eph(&self.p521)?, server_pub).map(|s| s.as_slice().to_vec())
            }
            NamedGroup::SECP256R1MLKEM768 => {
                let mlkem = self.mlkem.as_ref().ok_or(Error::IllegalParameter)?;
                kex::p256_mlkem768_client(self.eph(&self.p256)?, mlkem, server_pub)
                    .map(|s| s.as_slice().to_vec())
            }
            NamedGroup::SECP384R1MLKEM1024 => {
                let mlkem = self.mlkem1024.as_ref().ok_or(Error::IllegalParameter)?;
                kex::p384_mlkem1024_client(self.eph(&self.p384)?, mlkem, server_pub)
                    .map(|s| s.as_slice().to_vec())
            }
            _ => Err(Error::HandshakeFailure),
        }
    }

    fn on_encrypted_extensions(&mut self, msg_type: u8, raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::ENCRYPTED_EXTENSIONS {
            return Err(Error::UnexpectedMessage);
        }
        // Parse for ALPN and `early_data`; ignore the rest.
        let mut early_data_in_ee = false;
        if raw.len() >= 4 {
            let body = &raw[4..];
            let mut c = ReadCursor::new(body);
            let exts_bytes = c.vec_u16()?;
            let mut ec = ReadCursor::new(exts_bytes);
            while !ec.is_empty() {
                let ty = ec.u16()?;
                let ext_body = ec.vec_u16()?;
                if ty == ExtensionType::ALPN.0 {
                    let names = ext::parse_alpn(ext_body)?;
                    if names.len() != 1 {
                        return Err(Error::IllegalParameter);
                    }
                    if !self.config.alpn_protocols.iter().any(|p| p == &names[0]) {
                        return Err(Error::IllegalParameter);
                    }
                    self.alpn_negotiated = Some(names.into_iter().next().unwrap());
                } else if ty == ExtensionType::EARLY_DATA.0 {
                    // RFC 8446 §4.2.10: an empty `early_data` here means the
                    // server accepted our 0-RTT. Only meaningful when we
                    // offered it and the server took the PSK under the
                    // ticket's suite (`early_data_offered` is cleared
                    // otherwise): anything else is a server claiming to
                    // read data we never keyed that way.
                    if !ext_body.is_empty() || !self.early_data_offered || !self.psk_accepted {
                        return Err(Error::IllegalParameter);
                    }
                    early_data_in_ee = true;
                }
            }
        }
        self.early_data_accepted = early_data_in_ee;
        // The 0-RTT offer is settled either way; no more early data.
        self.early_data_offered = false;
        self.transcript.update(raw);
        // RFC 8446 §2.2: a resumed handshake carries no Certificate /
        // CertificateVerify — the server's Finished comes next.
        self.state = if self.psk_accepted {
            State::WaitFinished
        } else {
            State::WaitCertificate
        };
        Ok(())
    }

    fn on_certificate(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        // mTLS: a `CertificateRequest` may precede the server's Certificate
        // (RFC 8446 §4.3.2) — at most one, and only there; a second is a
        // protocol violation like any other unexpected message.
        if msg_type == hs_type::CERTIFICATE_REQUEST {
            if self.cert_request_received {
                return Err(Error::UnexpectedMessage);
            }
            self.cr_signature_algorithms =
                crate::tls::conn::parse_certificate_request_13(body)?.signature_algorithms;
            self.cert_request_received = true;
            self.transcript.update(raw);
            return Ok(());
        }
        if msg_type != hs_type::CERTIFICATE {
            return Err(Error::UnexpectedMessage);
        }
        self.cert_chain = parse_certificate_list(body)?;
        if self.cert_chain.is_empty() {
            return Err(Error::BadCertificate);
        }
        self.transcript.update(raw);
        self.state = State::WaitCertificateVerify;
        Ok(())
    }

    fn on_certificate_verify(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE_VERIFY {
            return Err(Error::UnexpectedMessage);
        }
        let mut c = ReadCursor::new(body);
        let scheme = SignatureScheme(c.u16()?);
        let signature = c.vec_u16()?.to_vec();
        c.expect_empty()?;

        let leaf =
            Certificate::from_der(self.cert_chain[0].clone()).map_err(|_| Error::BadCertificate)?;
        leaf.check_well_formed()
            .map_err(|_| Error::BadCertificate)?;
        let leaf_key = if self.config.verify_certificates {
            let now = super::verification_now(self.config.verification_time.as_ref(), system_now)?;
            let key = verify_chain_with_crls(
                &self.config.roots,
                &self.config.crls,
                &self.cert_chain,
                Some(&now),
                &self.config.signature_policy,
            )?;
            // RFC 6125: a chain-valid certificate is meaningless without an
            // identity binding. Skipping `verify_hostname` while chain
            // verification is on would accept ANY CA-valid cert for ANY host
            // (a MITM bypass). When certificate verification is enabled we
            // therefore REQUIRE a server name and always check it — mirroring
            // the DTLS 1.2 client and the TLS clients, which fail closed on an
            // empty/absent name. (`verify_hostname` itself rejects an empty
            // name and handles iPAddress-SAN matching for IP literals.)
            let name = self
                .config
                .server_name
                .as_deref()
                .ok_or(Error::BadCertificate)?;
            verify_hostname(&leaf, name)?;
            key
        } else {
            crate::tls::pki::cert_key(&leaf, &self.config.signature_policy)
                .map_err(|_| Error::BadCertificate)?
        };

        let th = self.transcript.current_hash();
        let content = certificate_verify_content(true, th.as_slice());
        verify_signature(
            scheme,
            &leaf_key,
            &content,
            &signature,
            &self.config.signature_policy,
        )?;
        self.peer_signature_scheme = Some(scheme);
        self.leaf_key = Some(leaf_key);
        self.transcript.update(raw);
        self.state = State::WaitFinished;
        Ok(())
    }

    fn on_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let shts = self
            .server_hs_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let th = self.transcript.current_hash();
        let expected =
            finished_verify_data_with(LabelPrefix::Dtls13, suite.hash, shts, th.as_slice());
        if !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::HandshakeFailure);
        }
        self.transcript.update(raw);

        // Derive application traffic secrets.
        let (cats, sats, ems) = {
            let ks = self.ks.as_mut().ok_or(Error::InappropriateState)?;
            ks.enter_master();
            let th_app = self.transcript.current_hash();
            let cats = ks.client_application_traffic_secret(th_app.as_slice());
            let sats = ks.server_application_traffic_secret(th_app.as_slice());
            let ems = ks.exporter_master_secret(th_app.as_slice());
            (cats, sats, ems)
        };
        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log(
                "CLIENT_TRAFFIC_SECRET_0",
                &self.client_random,
                cats.as_slice(),
            );
            kl.log(
                "SERVER_TRAFFIC_SECRET_0",
                &self.client_random,
                sats.as_slice(),
            );
            kl.log("EXPORTER_SECRET", &self.client_random, ems.as_slice());
        }
        self.exporter_secret = Some(ems);
        // Stash the app keys; they're installed atomically below.
        self.pending_write_app_crypter = Some(RecordCrypter::new_with(
            LabelPrefix::Dtls13,
            suite.hash,
            suite.aead,
            suite.key_len,
            &cats,
        ));
        self.pending_read_app = Some(ReadEpoch::new(suite, 3, &sats));
        let sn_len = sn_key_len_for(suite.aead);
        self.write_app_sn_key = Some(SnKey::new(
            suite.aead,
            derive_sn_key(suite.hash, &cats, sn_len),
        ));
        self.client_app_secret = Some(cats);
        self.server_app_secret = Some(sats);

        // mTLS (RFC 8446 §4.4.2): a `CertificateRequest` is answered, ahead
        // of our Finished, with a `Certificate` — our chain, or an empty
        // one when no identity is configured or it can sign under none of
        // the offered schemes (§4.4.3) — and, with a chain, a
        // `CertificateVerify`. All of it rides under the handshake keys in
        // the same flight as the Finished.
        if self.cert_request_received {
            let scheme = self
                .config
                .client_cert
                .as_ref()
                .and_then(|cc| cc.scheme_for_request(&self.cr_signature_algorithms));
            self.send_client_certificate(scheme.is_some())?;
            if let Some(scheme) = scheme {
                let th = self.transcript.current_hash();
                let content = certificate_verify_content(false, th.as_slice());
                let external = self
                    .config
                    .client_cert
                    .as_ref()
                    .is_some_and(|cc| matches!(cc.key, ClientKey::External { .. }));
                if external {
                    // The caller signs `content` and resumes via
                    // `provide_signature`, which emits the CertificateVerify
                    // and the rest of the flight. The Certificate already
                    // queued goes out (and is retransmitted) meanwhile.
                    self.pending_flight = Some(PendingFlight { scheme, content });
                    self.state = State::AwaitingCertVerifySignature;
                    // The handshake now waits for our caller, not the
                    // server: only the records in flight are on the clock.
                    self.retransmit.end_handshake();
                    return Ok(());
                }
                let cc = self
                    .config
                    .client_cert
                    .as_ref()
                    .ok_or(Error::InappropriateState)?;
                let signature = crate::tls::crypto::sign::sign_client_certificate_verify(
                    &cc.key, scheme, &content,
                )?;
                self.emit_client_certificate_verify(scheme, &signature)?;
            }
        }
        self.finish_client_flight()
    }

    /// mTLS external signing: emits the `CertificateVerify` with the
    /// caller-supplied `signature`, then finishes the flight. Only valid
    /// while suspended ([`Self::pending_signature`] is `Some`); an error in
    /// any other state — after a fatal error closed the connection in
    /// particular — and nothing is emitted.
    pub(crate) fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        if self.state != State::AwaitingCertVerifySignature {
            return Err(Error::InappropriateState);
        }
        let pf = self
            .pending_flight
            .take()
            .ok_or(Error::InappropriateState)?;
        self.emit_client_certificate_verify(pf.scheme, &signature)?;
        self.finish_client_flight()
    }

    /// If the final flight is suspended awaiting an external signature,
    /// returns the IANA scheme code point and the bytes to sign.
    pub(crate) fn pending_signature(&self) -> Option<(u16, Vec<u8>)> {
        self.pending_flight
            .as_ref()
            .map(|pf| (pf.scheme.0, pf.content.clone()))
    }

    /// mTLS: emits our `Certificate` (RFC 8446 §4.4.2) — the configured
    /// chain, or an empty `certificate_list` for "no certificate" when
    /// `present` is false. `certificate_request_context` echoes the
    /// request's, always empty in handshake authentication.
    fn send_client_certificate(&mut self, present: bool) -> Result<(), Error> {
        let mut body = Vec::new();
        body.push(0);
        with_len_u24(&mut body, |list| {
            if let (true, Some(cc)) = (present, self.config.client_cert.as_ref()) {
                for cert in &cc.chain {
                    with_len_u24(list, |c| c.extend_from_slice(cert));
                    with_len_u16(list, |_| {}); // per-cert extensions
                }
            }
        });
        self.emit_final_flight_message(hs_type::CERTIFICATE, &body)
    }

    /// mTLS: emits our `CertificateVerify` (RFC 8446 §4.4.3) under
    /// `scheme` from the produced `signature`.
    fn emit_client_certificate_verify(
        &mut self,
        scheme: SignatureScheme,
        signature: &[u8],
    ) -> Result<(), Error> {
        let mut body = Vec::with_capacity(4 + signature.len());
        body.extend_from_slice(&scheme.0.to_be_bytes());
        with_len_u16(&mut body, |b| b.extend_from_slice(signature));
        self.emit_final_flight_message(hs_type::CERTIFICATE_VERIFY, &body)
    }

    /// Adds the TLS-shaped `msg_type` / `body` to the transcript (RFC 9147
    /// §5.2) and emits it, fragmented to the record ceiling, under the
    /// handshake write keys, each fragment tracked for retransmission.
    fn emit_final_flight_message(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        let mut tls_msg = Vec::with_capacity(4 + body.len());
        tls_msg.push(msg_type);
        let n = body.len() as u32;
        tls_msg.push(((n >> 16) & 0xff) as u8);
        tls_msg.push(((n >> 8) & 0xff) as u8);
        tls_msg.push((n & 0xff) as u8);
        tls_msg.extend_from_slice(body);
        self.transcript.update(&tls_msg);
        let msg_seq = self.out_msg_seq;
        self.out_msg_seq += 1;
        for frag in write_fragments(msg_type, msg_seq, body, self.max_fragment()) {
            self.emit_protected_handshake(frag)?;
        }
        Ok(())
    }

    /// The tail of the final flight, shared by the inline and external
    /// signing paths: emits our Finished over the transcript so far (our
    /// Certificate and CertificateVerify included under mTLS) and installs
    /// the application keys parked by `on_finished`.
    fn finish_client_flight(&mut self) -> Result<(), Error> {
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        // Emit our Finished under the handshake-write key.
        let chts = self
            .client_hs_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let th_for_cfin = self.transcript.current_hash();
        let verify_data = finished_verify_data_with(
            LabelPrefix::Dtls13,
            suite.hash,
            chts,
            th_for_cfin.as_slice(),
        );
        let fin_body = verify_data.as_slice().to_vec();
        self.emit_final_flight_message(hs_type::FINISHED, &fin_body)?;
        // `resumption_master_secret` over Hash(CH..client Finished) (RFC
        // 8446 §7.1): the PSK of every ticket the server sends later is
        // expanded from it. That is the last transcript hash needed; seal
        // the transcript so post-handshake messages cannot grow it. It is
        // also the last derivation from the key schedule and the handshake
        // traffic secrets (see `Self::ks`).
        let th_rms = self.transcript.current_hash();
        if let Some(ks) = self.ks.take() {
            self.rms = Some(ks.resumption_master_secret(th_rms.as_slice()));
        }
        self.client_hs_secret = None;
        self.server_hs_secret = None;
        self.transcript.seal();

        // Swap in application keys. The handshake write context is
        // retired, not dropped: our Finished is still in flight and a
        // retransmission must be re-encrypted under epoch 2.
        if let (Some(crypter), Some(sn_key)) = (self.write_crypter.take(), self.write_sn_key.take())
        {
            self.hs_write = Some(RetiredWrite {
                epoch: self.enc_write_epoch,
                crypter,
                sn_key,
                seq: self.enc_write_seq,
            });
        }
        self.write_crypter = self.pending_write_app_crypter.take();
        self.write_sn_key = self.write_app_sn_key.take();
        self.enc_write_epoch = 3;
        self.enc_write_seq = 0;
        // The epoch-2 read keys are retired, not dropped (RFC 9147 §5.8.3
        // / §8): if our ACKs for the server flight are lost, the server
        // retransmits it under epoch 2, and those copies must still decrypt
        // so we can re-ACK them instead of leaving the server to resend the
        // whole flight on every backoff step (DTLS-I3). The reassembler
        // drops the duplicate `message_seq`s; only the ACKs matter.
        let app_read = self.pending_read_app.take();
        self.prev_read = core::mem::replace(&mut self.read, app_read);
        self.arm_prev_read_expiry();

        self.state = State::Connected;
        self.handshake_completed = true;
        // What remains on the timer is the acknowledgement of our flight.
        self.retransmit.end_handshake();
        Ok(())
    }

    /// An ephemeral key that must still be held: one that
    /// `drop_ephemeral_keys` already released is a state error.
    fn eph<'a, K>(&self, key: &'a Option<K>) -> Result<&'a K, Error> {
        key.as_ref().ok_or(Error::InappropriateState)
    }

    /// Drops — and so wipes (every key type zeroizes on drop) — the
    /// ephemeral key-exchange material once the final ServerHello's shared
    /// secret is in the key schedule. A HelloRetryRequest never gets here,
    /// so the keys a retried ClientHello needs survive until then.
    fn drop_ephemeral_keys(&mut self) {
        self.x25519 = None;
        self.p256 = None;
        self.p384 = None;
        self.p521 = None;
        self.mlkem = None;
        self.mlkem1024 = None;
        crate::zeroize::Zeroize::zeroize(&mut self.mlkem_seeds.d);
        crate::zeroize::Zeroize::zeroize(&mut self.mlkem_seeds.z);
        crate::zeroize::Zeroize::zeroize(&mut self.mlkem1024_seeds.d);
        crate::zeroize::Zeroize::zeroize(&mut self.mlkem1024_seeds.z);
        crate::zeroize::Zeroize::zeroize(&mut self.ffdhe_seed[..]);
        self.ffdhe = Vec::new();
    }

    /// Test-only: whether any ephemeral key-exchange secret is still held.
    #[cfg(test)]
    pub(crate) fn holds_ephemeral_keys_for_test(&self) -> bool {
        self.x25519.is_some()
            || self.p256.is_some()
            || self.p384.is_some()
            || self.p521.is_some()
            || self.mlkem.is_some()
            || self.mlkem1024.is_some()
            || !self.ffdhe.is_empty()
            || self.mlkem_seeds.d != [0; 32]
            || self.ffdhe_seed.iter().any(|&b| b != 0)
    }

    /// Test-only: whether the key schedule or a handshake traffic secret is
    /// still held.
    #[cfg(test)]
    pub(crate) fn holds_handshake_secrets_for_test(&self) -> bool {
        self.ks.is_some() || self.client_hs_secret.is_some() || self.server_hs_secret.is_some()
    }

    /// The ML-KEM-768 decapsulation key, expanded from its seeds on first
    /// use.
    fn mlkem768(&mut self) -> &MlKem768DecapsKey {
        let seeds = &self.mlkem_seeds;
        self.mlkem
            .get_or_insert_with(|| MlKem768DecapsKey::from_seeds(&seeds.d, &seeds.z).0)
    }

    /// The ML-KEM-1024 decapsulation key, expanded from its seeds on first
    /// use.
    fn mlkem1024(&mut self) -> &MlKem1024DecapsKey {
        let seeds = &self.mlkem1024_seeds;
        self.mlkem1024.get_or_insert_with(|| {
            alloc::boxed::Box::new(MlKem1024DecapsKey::from_seeds(&seeds.d, &seeds.z).0)
        })
    }

    /// Our X25519 public key: taken from the X25519 share, or the tail of
    /// the X25519MLKEM768 one, when either is already built; otherwise the
    /// scalar multiplication.
    fn x25519_public(&self) -> Option<[u8; 32]> {
        for (g, share) in &self.share_cache {
            match *g {
                NamedGroup::X25519 => return Some(share.as_slice().try_into().expect("32 bytes")),
                NamedGroup::X25519MLKEM768 => {
                    return Some(share[share.len() - 32..].try_into().expect("32 bytes"));
                }
                _ => {}
            }
        }
        self.x25519.as_ref().map(X25519PrivateKey::public_key)
    }

    /// The serialised `key_share` entry for `group`, built once per
    /// connection (see `share_cache`). `None` for a group this client holds
    /// no key for.
    fn share_for(&mut self, group: NamedGroup) -> Option<Vec<u8>> {
        if let Some((_, share)) = self.share_cache.iter().find(|(g, _)| *g == group) {
            return Some(share.clone());
        }
        let share = match group {
            NamedGroup::X25519 => self.x25519_public()?.to_vec(),
            NamedGroup::SECP256R1 => self.p256.as_ref()?.public_key().to_sec1(),
            NamedGroup::SECP384R1 => self.p384.as_ref()?.public_key().to_sec1(),
            NamedGroup::SECP521R1 => self.p521.as_ref()?.public_key().to_sec1(),
            NamedGroup::X25519MLKEM768 => {
                // Client share: ML-KEM-768 encapsulation key ‖ X25519 key
                // (draft-ietf-tls-ecdhe-mlkem §3.1.1).
                let x = self.x25519_public()?;
                let mut share = self.mlkem768().encapsulation_key().to_bytes().to_vec();
                share.extend_from_slice(&x);
                share
            }
            NamedGroup::SECP256R1MLKEM768 => {
                self.mlkem768();
                let mlkem = self.mlkem.as_ref().expect("expanded above");
                kex::p256_mlkem768_client_share(self.p256.as_ref()?, mlkem)
            }
            NamedGroup::SECP384R1MLKEM1024 => {
                self.mlkem1024();
                let mlkem = self.mlkem1024.as_ref().expect("expanded above");
                kex::p384_mlkem1024_client_share(self.p384.as_ref()?, mlkem)
            }
            g if kex::is_ffdhe(g) => {
                let sk = kex::ffdhe_key(g, &self.ffdhe_seed)?;
                let share = kex::ffdhe_share(&sk);
                self.ffdhe.push((g, sk));
                share
            }
            _ => return None,
        };
        self.share_cache.push((group, share.clone()));
        Some(share)
    }

    /// Builds the current ClientHello as DTLS handshake fragments, one per
    /// record to emit (RFC 9147 §4.4: a multi-share hello exceeds the MTU).
    /// If `self.cookie_extension` is set, the CH includes a `cookie`
    /// extension. If `self.hrr_selected_group` is set (post-HRR retry), the
    /// `key_share` list is narrowed to that single group per RFC 8446
    /// §4.1.4. Extensions that fit one by one but not together are refused
    /// with `HandshakeFailure`, before anything is committed.
    fn build_client_hello(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        let groups = self.config.groups.clone();
        // The default offer shares only the usual groups (see
        // `ClientConfig13Internal::key_share_groups`).
        let default_offer = groups == crate::tls::conn::DEFAULT_GROUPS;
        let mut key_shares: Vec<(NamedGroup, Vec<u8>)> = Vec::new();
        for &g in &groups {
            if let Some(sel) = self.hrr_selected_group
                && g != sel
            {
                continue;
            }
            // Skip groups not in `key_share_groups` (when set). HRR-selected
            // group always gets a share regardless of this filter — the
            // caller asked for one.
            if self.hrr_selected_group.is_none() {
                let shared = match self.config.key_share_groups.as_ref() {
                    Some(filter) => filter.contains(&g),
                    None => !default_offer || crate::tls::conn::DEFAULT_SHARE_GROUPS.contains(&g),
                };
                if !shared {
                    continue;
                }
            }
            if let Some(share) = self.share_for(g) {
                key_shares.push((g, share));
            }
        }

        if self.hrr_selected_group.is_none() {
            self.offered_share_groups = key_shares.iter().map(|(g, _)| *g).collect();
        }

        let mut extensions = alloc::vec![ext::supported_groups_list(&groups),];
        if let Some(name) = self.config.server_name.as_deref() {
            extensions.insert(0, ext::server_name(name));
        }
        extensions.push(ext::signature_algorithms());
        // RFC 9147 §5.3: offer DTLS 1.3 (`0xfefc`) — the TLS codepoint
        // `0x0304` is not a DTLS version and a conforming DTLS server would
        // refuse to select it.
        extensions.push(super::client_supported_versions_dtls13());
        extensions.push(ext::client_key_shares(&key_shares));
        if !self.config.alpn_protocols.is_empty() {
            let protos: Vec<&[u8]> = self
                .config
                .alpn_protocols
                .iter()
                .map(|v| v.as_slice())
                .collect();
            extensions.push(ext::alpn_protocols(&protos));
        }
        // RFC 9146 §3 / RFC 9147 §5.3: the CID this client wants to receive.
        if let Some(cid) = self.config.connection_id.as_deref() {
            extensions.push(connection_id_extension(cid));
        }
        // The cookie goes first: a stateless server validates it before it
        // keeps anything, and one that reassembles a fragmented CH2 only
        // after that check (wolfSSL) needs it inside the first fragment,
        // ahead of a multi-KB hybrid `key_share`.
        if let Some(cookie) = self.cookie_extension.as_ref() {
            extensions.insert(0, (ExtensionType(EXT_COOKIE), cookie.clone()));
        }
        // RFC 8446 §4.2.9: `psk_key_exchange_modes` names the resumption
        // modes this client can use for the tickets it is about to be
        // issued; a server MUST NOT issue tickets to a client that sent
        // none, so it goes on every hello (`psk_dhe_ke` only).
        extensions.push(ext::psk_key_exchange_modes(&[1]));
        // Resuming: `early_data` (only on the first hello and only when
        // 0-RTT is actually offered, §4.2.10), then `pre_shared_key`, which
        // MUST be the last extension (§4.2.11) — its binder is computed over
        // the hello up to itself and patched in below.
        let mut binder: Option<(HashAlg, crate::zeroize::Zeroizing<Vec<u8>>, usize)> = None;
        if let (Some(session), Some(offer)) =
            (self.config.session.as_ref(), self.psk_offered.as_ref())
        {
            if self.early_data_offered && !self.hrr_processed {
                extensions.push(ext::early_data_empty());
            }
            let age = obfuscated_age(session, self.handshake_start);
            let hash_len = offer.hash.output_len();
            // The ticket length was bounded when the session was adopted
            // (`usable_session13`), so the placeholder cannot overflow.
            if let Ok((psk_ext, binders_len)) =
                ext::client_pre_shared_key_placeholder(&[(session.ticket.clone(), age, hash_len)])
            {
                extensions.push(psk_ext);
                binder = Some((offer.hash, offer.psk.clone(), binders_len));
            }
        }
        let reserve = if self.hrr_processed {
            0
        } else {
            RETRY_HELLO_RESERVE
        };
        super::check_hello_extensions(&extensions, reserve)?;

        // RFC 9147 §5.3: `legacy_version` is the DTLS 1.2 codepoint
        // `0xfefd`; the DTLS-shaped body carries an (always empty in DTLS
        // 1.3) `legacy_cookie` field — the HelloRetryRequest cookie rides in
        // the `cookie` extension pushed above, never here.
        let mut ch = ClientHello {
            legacy_version: ProtocolVersion::DTLSv1_2.as_u16(),
            random: self.client_random,
            session_id: Vec::new(),
            // Offer the configured suites in descending preference order.
            cipher_suites: self.config.cipher_suites.clone(),
            extensions,
        }
        .encode_dtls(&[]);
        // RFC 8446 §4.2.11.2: the binder is an HMAC over the transcript up
        // to the truncated hello — on the retry hello that transcript
        // starts with `message_hash(CH1) ‖ HelloRetryRequest`, which is
        // exactly what the transcript buffer holds at this point; on the
        // first hello it is empty. Computed under the `"dtls13"` prefix
        // (RFC 9147 §5.9), over the DTLS-shaped hello (§5.2).
        if let Some((hash, psk, binders_len)) = binder {
            patch_binder13(
                &mut ch,
                binders_len,
                hash,
                &psk,
                self.transcript.buffered_bytes(),
            );
        }

        // Transcript: the 4-byte TLS handshake header + the DTLS-shaped body
        // (RFC 9147 §5.2 — only the DTLS fragment fields are excluded).
        self.transcript.update(&ch);

        // Wrap as DTLS handshake fragments.
        let ch_body = &ch[4..];
        let msg_seq = self.out_msg_seq;
        self.out_msg_seq += 1;
        Ok(write_fragments(
            hs_type::CLIENT_HELLO,
            msg_seq,
            ch_body,
            self.max_fragment(),
        ))
    }

    fn wrap_plain_record(&mut self, ct: ContentType, fragment: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        record::write_record(
            &mut out,
            ct,
            ProtocolVersion::DTLSv1_2,
            self.plain_write_epoch,
            self.plain_write_seq,
            fragment,
        )?;
        self.plain_write_seq += 1;
        Ok(out)
    }

    /// Encrypts and frames a protected DTLS 1.3 record. The returned
    /// `Vec<u8>` is a single record's worth of bytes (header + body), ready
    /// for the wire.
    fn encrypt_protected_record(
        &mut self,
        ct: ContentType,
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let crypter = self
            .write_crypter
            .as_mut()
            .ok_or(Error::InappropriateState)?;
        let sn_key = self
            .write_sn_key
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let epoch = self.enc_write_epoch;
        let seq = self.enc_write_seq;
        let cid = self.cid.as_ref().map_or(&[][..], CidState::peer);
        let wire =
            encrypt_protected_record_with(suite, crypter, sn_key, epoch, seq, cid, ct, payload)?;
        self.enc_write_seq += 1;
        Ok(wire)
    }

    /// Frames `fragment` as a plaintext (epoch 0) handshake record, sends
    /// it and registers it with the retransmit machine.
    fn emit_plaintext(&mut self, fragment: Vec<u8>) -> Result<(), Error> {
        let datagram = self.wrap_plain_record(ContentType::Handshake, &fragment)?;
        let record_number = RecordNumber {
            epoch: self.plain_write_epoch as u64,
            seq: self.plain_write_seq.saturating_sub(1),
        };
        self.push_handshake_record(self.plain_write_epoch, datagram);
        self.retransmit.on_record_sent(
            InFlightRecord::new(record_number, self.plain_write_epoch, fragment),
            self.last_now,
        );
        Ok(())
    }

    /// Encrypts `fragment` as a handshake record under the current write
    /// epoch, sends it and registers it with the retransmit machine.
    /// (Application records are never retransmitted and bypass this.)
    fn emit_protected_handshake(&mut self, fragment: Vec<u8>) -> Result<(), Error> {
        let datagram = self.encrypt_protected_record(ContentType::Handshake, &fragment)?;
        let record_number = RecordNumber {
            epoch: self.enc_write_epoch as u64,
            seq: self.enc_write_seq.saturating_sub(1),
        };
        self.push_handshake_record(self.enc_write_epoch, datagram);
        self.retransmit.on_record_sent(
            InFlightRecord::new(record_number, self.enc_write_epoch, fragment),
            self.last_now,
        );
        Ok(())
    }

    /// Re-frames every in-flight handshake record under a FRESH record
    /// number — plaintext for epoch 0, re-encrypted under the epoch's keys
    /// otherwise — and registers the new number so the peer's ACK for
    /// this copy releases the record (RFC 9147 §4.5.3 / §7; DTLS-L3).
    fn retransmit_in_flight(&mut self) {
        for i in 0..self.retransmit.in_flight().len() {
            let (epoch, fragment) = {
                let r = &self.retransmit.in_flight()[i];
                (r.epoch, r.fragment.clone())
            };
            let framed = if epoch == self.plain_write_epoch {
                self.wrap_plain_record(ContentType::Handshake, &fragment)
                    .map(|dg| {
                        let rn = RecordNumber {
                            epoch: epoch as u64,
                            seq: self.plain_write_seq.saturating_sub(1),
                        };
                        (dg, rn)
                    })
            } else if epoch == self.enc_write_epoch {
                self.encrypt_protected_record(ContentType::Handshake, &fragment)
                    .map(|dg| {
                        let rn = RecordNumber {
                            epoch: epoch as u64,
                            seq: self.enc_write_seq.saturating_sub(1),
                        };
                        (dg, rn)
                    })
            } else if let (Some(suite), Some(ctx)) = (self.suite, self.hs_write.as_mut())
                && ctx.epoch == epoch
            {
                let seq = ctx.seq;
                encrypt_protected_record_with(
                    suite,
                    &mut ctx.crypter,
                    &ctx.sn_key,
                    epoch,
                    seq,
                    self.cid.as_ref().map_or(&[][..], CidState::peer),
                    ContentType::Handshake,
                    &fragment,
                )
                .map(|dg| {
                    ctx.seq += 1;
                    (
                        dg,
                        RecordNumber {
                            epoch: epoch as u64,
                            seq,
                        },
                    )
                })
            } else {
                Err(Error::InappropriateState)
            };
            if let Ok((dg, rn)) = framed {
                self.push_handshake_record(epoch, dg);
                self.retransmit.note_resent(i, rn);
            }
        }
    }

    /// Emits all queued ACKs as a single ACK record under the current
    /// protected write key. No-op if there are no pending ACKs or we
    /// haven't yet installed the protected write key.
    fn flush_pending_acks(&mut self) {
        self.ack_deadline = None;
        if self.pending_acks.is_empty() {
            return;
        }
        if self.write_crypter.is_none() {
            // No keys yet — keep them around for later.
            return;
        }
        let acks = core::mem::take(&mut self.pending_acks);
        // Chunked so every ACK record stays within `max_record_size` (a
        // fragmented multi-KB flight is dozens of record numbers), which
        // also keeps each body's `u16` length prefix exact.
        let per_ack = super::ack::entries_per_record(self.config.max_record_size);
        for body in super::ack::encode_with_limit(&acks, per_ack) {
            // ACK uses its own content type (26).
            if let Ok(dg) =
                self.encrypt_protected_record(ContentType::Unknown(ACK_CONTENT_TYPE), &body)
            {
                // ACK records are NOT retransmitted (RFC 9147 §7: only
                // handshake and application records get tracked).
                self.push_datagram(dg);
            }
        }
    }

    /// Test-only: the reassembly buffer bytes held right now.
    #[cfg(test)]
    pub(crate) fn reassembler_buffered_bytes_for_test(&self) -> usize {
        self.reassembler.buffered_bytes()
    }

    /// Test-only: sets how many records have failed authentication under
    /// the current read epoch.
    #[cfg(test)]
    pub(crate) fn set_auth_failures_for_test(&mut self, n: u64) {
        self.read
            .as_mut()
            .expect("read keys installed")
            .auth_failures = n;
    }

    /// Test-only: whether the connection has closed.
    #[cfg(test)]
    pub(crate) fn is_closed_for_test(&self) -> bool {
        self.state == State::Closed
    }

    /// Test-only: pins the outbound handshake `message_seq`, so a test can
    /// drive the counter to its end without 65 535 messages.
    #[cfg(test)]
    pub(crate) fn set_out_msg_seq_for_test(&mut self, seq: u16) {
        self.out_msg_seq = seq;
    }

    /// Test-only: queues a raw 2-byte alert (`level ‖ description`) under
    /// the current protected write key, so loopback tests can exercise the
    /// peer's authenticated-alert path without widening the public API.
    #[cfg(test)]
    pub(crate) fn send_alert_record_for_test(&mut self, level: u8, description: u8) {
        let dg = self
            .encrypt_protected_record(ContentType::Alert, &[level, description])
            .expect("protected write keys installed");
        self.push_datagram(dg);
    }

    /// Test-only: sends an arbitrary handshake message (`msg_type` + body)
    /// under the current protected write key and tracks it for
    /// retransmission, so tests can exercise the peer's post-handshake
    /// dispatch with messages this engine never emits itself.
    #[cfg(test)]
    pub(crate) fn send_handshake_for_test(&mut self, msg_type: u8, body: &[u8]) {
        let msg_seq = self.out_msg_seq;
        self.out_msg_seq += 1;
        for frag in write_fragments(msg_type, msg_seq, body, self.max_fragment()) {
            self.emit_protected_handshake(frag)
                .expect("protected write keys installed");
        }
    }

    /// Test-only: queues one record of `ct` / `payload` under the RETIRED
    /// handshake write keys (epoch 2), which a conforming client only ever
    /// uses to retransmit its Finished. Lets tests exercise the server's
    /// handling of post-handshake traffic under the handshake epoch. Only
    /// available while our Finished is unacknowledged (the retired context
    /// is dropped once nothing is left to retransmit under it).
    #[cfg(test)]
    pub(crate) fn send_under_retired_keys_for_test(&mut self, ct: ContentType, payload: &[u8]) {
        let suite = self.suite.expect("suite negotiated");
        let ctx = self
            .hs_write
            .as_mut()
            .expect("handshake write keys retired");
        let seq = ctx.seq;
        ctx.seq += 1;
        let dg = encrypt_protected_record_with(
            suite,
            &mut ctx.crypter,
            &ctx.sn_key,
            ctx.epoch,
            seq,
            self.cid.as_ref().map_or(&[][..], CidState::peer),
            ct,
            payload,
        )
        .expect("retired write keys usable");
        self.push_datagram(dg);
    }

    /// Test-only: `send_under_retired_keys_for_test` for one unfragmented
    /// handshake message at the NEXT `message_seq`. The sequence number is
    /// neither consumed nor the record tracked for retransmission, so a
    /// later genuine message reuses it — which lets a test confirm the
    /// peer never fed the epoch-2 copy to its reassembler.
    #[cfg(test)]
    pub(crate) fn send_handshake_under_retired_keys_for_test(&mut self, msg_type: u8, body: &[u8]) {
        let mut frags = write_fragments(msg_type, self.out_msg_seq, body, self.max_fragment());
        assert_eq!(frags.len(), 1, "test message must fit one fragment");
        let frag = frags.remove(0);
        self.send_under_retired_keys_for_test(ContentType::Handshake, &frag);
    }
}

/// Parses a TLS 1.3 Certificate body (with the 1-byte
/// `certificate_request_context` prefix). Returns the leaf-first chain of
/// DER blobs.
fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut c = ReadCursor::new(body);
    let _ctx = c.vec_u8()?;
    let list = c.vec_u24()?;
    c.expect_empty()?;
    let mut entries = ReadCursor::new(list);
    let mut certs = Vec::new();
    while !entries.is_empty() {
        let cert = entries.vec_u24()?.to_vec();
        if cert.is_empty() {
            return Err(Error::BadCertificate);
        }
        // Per-cert extensions: skip.
        let _exts = entries.vec_u16()?;
        certs.push(cert);
    }
    Ok(certs)
}

/// Derives a DTLS 1.3 sequence-number protection key of `len` bytes from a
/// TLS 1.3 traffic secret (RFC 9147 §4.2.3, `sn = HKDF-Expand-Label(secret,
/// "sn", "", key_length)`). The key length matches the negotiated AEAD's
/// key length (16 for AES-128-GCM, 32 for AES-256-GCM and
/// ChaCha20-Poly1305).
pub(crate) fn derive_sn_key(hash: HashAlg, secret: &Secret, len: usize) -> Secret {
    let mut out = alloc::vec![0u8; len];
    expand_label_dyn_with(
        LabelPrefix::Dtls13,
        hash,
        secret.as_slice(),
        b"sn",
        &[],
        &mut out,
    );
    // `Secret` wipes itself on drop; scrub the scratch `Vec` too.
    let key = Secret::new(&out);
    crate::tls::conn::wipe(&mut out);
    key
}

/// Encrypts and frames one protected DTLS 1.3 record under an explicit
/// write context `(crypter, sn_key, epoch, seq)`. Shared by both engines
/// and by the retransmit path, which must re-encrypt a retired epoch's
/// records with that epoch's keys (RFC 9147 §4.2.1) under a fresh `seq`.
/// The caller owns the sequence counter and must advance it on success.
///
/// RFC 9147 §4.2.3: the additional data is the unified-header bytes PRIOR
/// to sequence-number masking. Build the header, compute the AEAD with
/// that AAD, then compute and apply the sn_mask. `cid` is the connection
/// ID the peer asked to receive (RFC 9146 §3; empty for none), carried in
/// the header and thus covered by the AEAD. The suite is fixed by
/// `crypter` and `sn_key`, which are keyed for it; `_suite` is unused.
#[allow(clippy::too_many_arguments)] // one record's worth of write context
pub(crate) fn encrypt_protected_record_with(
    _suite: SuiteParams,
    crypter: &mut RecordCrypter,
    sn_key: &SnKey,
    epoch: u16,
    seq: u64,
    cid: &[u8],
    ct: ContentType,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    // Refuse to reuse an AEAD nonce: the DTLS 1.3 nonce is `IV XOR seq`, so
    // cap the per-epoch record count well below the 48-bit field (see
    // `record::MAX_RECORDS_PER_EPOCH`). Connection-fatal — no rekey path.
    record::check_seq_cap(seq)?;
    // Always emit 16-bit seq + explicit length (the simpler subset).
    let seq_is_16bit = true;
    let omit_length = false;

    // The record is built in place: the header (sequence number still
    // unmasked — that is the AAD) and behind it the inner plaintext,
    // payload || true_content_type (TLS 1.3 InnerPlaintext, no extra
    // padding), encrypted where it lies.
    let ct_len = payload.len() + 1 + 16;
    let mut wire = Vec::with_capacity(1 + cid.len() + 2 + 2 + ct_len);
    record13::encode_header(
        &mut wire,
        epoch,
        seq,
        seq_is_16bit,
        omit_length,
        cid,
        ct_len,
        &[0u8; 2],
    )?;
    let hdr_len = wire.len();
    wire.extend_from_slice(payload);
    wire.push(ct.as_u8());
    // `encrypt_raw`, not `RecordCrypter::encrypt`: the AAD is the unified
    // header, not TLS 1.3's 5-byte one, and `seq` alone forms the nonce
    // (static IV XOR 64-bit big-endian seq, RFC 9147 §4.2.2); the epoch is
    // implicit in `crypter`, which is keyed per epoch.
    let (aad, inner) = wire.split_at_mut(hdr_len);
    let tag = crypter.encrypt_raw(seq, aad, inner)?;
    wire.extend_from_slice(&tag);
    // Declassified (Valgrind harness): the ciphertext and tag are the
    // record's public wire bytes; the sequence-number mask is computed from
    // them (RFC 9147 §4.2.3).
    crate::ct::declassify(&wire[hdr_len..]);

    // Compute sn_mask over the first 16 bytes of ciphertext+tag and
    // mask the on-wire sequence number, which follows the first byte and
    // the CID.
    let mask = sn_key.mask(&wire[hdr_len..]);
    let seq_off = 1 + cid.len();
    wire[seq_off] ^= mask[0];
    if seq_is_16bit {
        wire[seq_off + 1] ^= mask[1];
    }
    Ok(wire)
}

/// Sequence-number key length for the given AEAD, per RFC 9147 §4.2.3:
/// the `sn_key` length equals the AEAD key length.
pub(crate) fn sn_key_len_for(aead: AeadAlg) -> usize {
    match aead {
        AeadAlg::Aes128Gcm => 16,
        AeadAlg::Aes256Gcm | AeadAlg::ChaCha20Poly1305 => 32,
    }
}

/// Decrypts one DTLS 1.3 protected record into a fresh buffer (the engines
/// use [`decrypt_dtls13_record_into`]).
#[cfg(test)]
pub(crate) fn decrypt_dtls13_record(
    crypter: &mut RecordCrypter,
    seq: u64,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<(ContentType, Vec<u8>), Error> {
    let mut out = Vec::new();
    let ct = decrypt_dtls13_record_into(crypter, seq, aad, ciphertext, &mut out)?;
    Ok((ct, out))
}

/// [`decrypt_dtls13_record`] appending the content to `out`: the ciphertext
/// is copied onto `out`'s tail and opened there, so an engine that keeps
/// `out` across records allocates nothing per record. On failure `out` is
/// left as it was.
pub(crate) fn decrypt_dtls13_record_into(
    crypter: &mut RecordCrypter,
    seq: u64,
    aad: &[u8],
    ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> Result<ContentType, Error> {
    if ciphertext.len() < 16 {
        return Err(Error::Decode);
    }
    let (ct, tag_bytes) = ciphertext.split_at(ciphertext.len() - 16);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(tag_bytes);
    let base = out.len();
    out.extend_from_slice(ct);
    // TLSInnerPlaintext: content || true_type || zeros*. A backward search
    // for the last non-zero byte would take time proportional to the
    // padding, handing an on-path observer the true content length the
    // padding exists to hide (RFC 9147 §4 inherits RFC 8446 §5.4); use the
    // TLS 1.3 record layer's single front-to-back constant-time scan.
    let opened = crypter
        .decrypt_raw(seq, aad, &mut out[base..], &tag)
        .and_then(|()| ct_find_last_nonzero(&out[base..]));
    match opened {
        Ok((true_type, end)) => {
            out.truncate(base + end);
            Ok(ContentType::from_u8(true_type))
        }
        Err(e) => {
            out.truncate(base);
            Err(e)
        }
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;

    /// The pre-in-place construction of a protected record: AAD from a
    /// placeholder-body header, encrypt a separate inner buffer, mask, then
    /// encode the full record. Kept as the oracle for the in-place builder.
    #[allow(clippy::too_many_arguments)]
    fn reference_record(
        crypter: &mut RecordCrypter,
        sn_key: &SnKey,
        epoch: u16,
        seq: u64,
        cid: &[u8],
        ct: ContentType,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut inner = payload.to_vec();
        inner.push(ct.as_u8());
        let ct_len = inner.len() + 16;
        let mut aad = Vec::new();
        record13::encode_record(
            &mut aad,
            epoch,
            seq,
            true,
            false,
            cid,
            &alloc::vec![0u8; ct_len],
            &[0, 0],
        )
        .unwrap();
        aad.truncate(aad.len() - ct_len);
        let tag = crypter.encrypt_raw(seq, &aad, &mut inner).unwrap();
        inner.extend_from_slice(&tag);
        let mask = sn_key.mask(&inner);
        let mut wire = Vec::new();
        record13::encode_record(&mut wire, epoch, seq, true, false, cid, &inner, &mask).unwrap();
        wire
    }

    /// The in-place record builder emits byte-identical records for every
    /// suite, with and without a connection ID, across payload sizes.
    #[test]
    fn in_place_record_matches_reference() {
        for suite in supported_suites() {
            let secret = Secret::new(&alloc::vec![0x5au8; suite.hash.output_len()]);
            let sn_key = SnKey::new(
                suite.aead,
                derive_sn_key(suite.hash, &secret, sn_key_len_for(suite.aead)),
            );
            let mk = || {
                RecordCrypter::new_with(
                    LabelPrefix::Dtls13,
                    suite.hash,
                    suite.aead,
                    suite.key_len,
                    &secret,
                )
            };
            let (mut a, mut b) = (mk(), mk());
            for (i, cid) in [&[][..], &[1, 2, 3, 4][..]].iter().enumerate() {
                for len in [0usize, 1, 15, 16, 17, 1000] {
                    let payload: Vec<u8> = (0..len).map(|j| (j * 31 + i) as u8).collect();
                    let seq = (len as u64) * 977 + i as u64;
                    let got = encrypt_protected_record_with(
                        *suite,
                        &mut a,
                        &sn_key,
                        3,
                        seq,
                        cid,
                        ContentType::ApplicationData,
                        &payload,
                    )
                    .unwrap();
                    let want = reference_record(
                        &mut b,
                        &sn_key,
                        3,
                        seq,
                        cid,
                        ContentType::ApplicationData,
                        &payload,
                    );
                    assert_eq!(got, want);
                }
            }
        }
    }
}
