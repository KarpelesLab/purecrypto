// `server12` is a private module whose types are re-exported only as
// `pub(crate)`, so its `pub` items are intentionally crate-internal: allow
// `unreachable_pub` module-wide rather than demoting dozens of items. `dead_code`
// is deliberately NOT allowed here so unused handshake code is caught; the few
// introspection accessors not yet surfaced through the public connection wrapper
// carry their own targeted `#[allow(dead_code)]`.
#![allow(unreachable_pub)]

//! TLS 1.2 server state machine (RFC 5246 + RFC 5077) — ECDHE-AEAD.
//!
//! [`ServerConnection12`] is the server-side mirror of
//! [`super::client12::ClientConnection12`]: it consumes a `ClientHello`, picks
//! a cipher suite and key-exchange group, emits the server flight
//! (`ServerHello`, `Certificate`, `ServerKeyExchange`, [`CertificateRequest`],
//! `ServerHelloDone`), then processes the client's `Certificate` /
//! `ClientKeyExchange` / [`CertificateVerify`] / `ChangeCipherSpec` /
//! `Finished` and emits its own [`NewSessionTicket`] / `ChangeCipherSpec` +
//! `Finished`.
//!
//! Supports mTLS (RFC 5246 §7.4.4 + §7.4.6 + §7.4.8) via
//! [`ServerConfig12::with_client_auth`], RFC 5077 stateless session
//! tickets via [`ServerConfig12::with_ticket_key`], and RFC 7250 raw public
//! keys in both directions (`server_certificate_type` /
//! `client_certificate_type`, selected in the ServerHello; the `Certificate`
//! then carries a bare `SubjectPublicKeyInfo`, and a client's raw key is
//! authenticated against [`ServerConfig12::add_expected_client_raw_public_key`]).
//!
//! # Record-layer note
//!
//! As with [`super::client12`], we keep our own `inbuf`/`outbuf`/`hs_pending`
//! buffers and a pair of [`crate::tls::crypto::aead12::RecordCrypter12`]
//! instances rather than reuse the TLS-1.3-shaped
//! [`super::common::ConnectionCore`].

use super::super::codec::{
    MAX_PLAINTEXT_FRAGMENT, ParsedRecord, fragments, is_legal_record_version, read_record_with_max,
    write_record,
};
use super::client12::{
    GROUPS_12, SUITES_12, SigKind, SuiteParams12, lookup_suite_12, parse_certificate_list_12,
};
use super::common::MAX_HANDSHAKE_REASSEMBLY;
use super::server::ServerKey;
use super::ticket12::{Ticket12Plaintext, open_ticket, seal_ticket};
#[cfg(feature = "tls-legacy")]
use crate::ct::ConditionallySelectable;
use crate::ct::ConstantTimeEq;
use crate::ec::x25519::X25519PrivateKey;
use crate::ec::{BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, CurveId};
#[cfg(feature = "tls-legacy")]
use crate::hash::{Digest, Md5, Sha1};
use crate::hash::{Sha256, Sha384, Sha512};
use crate::rng::RngCore;
use crate::rsa::BoxedRsaPrivateKey;
use crate::signature_registry::SignaturePolicy;
use crate::tls::codec::extension as ext;
#[cfg(feature = "tls-legacy")]
use crate::tls::codec::handshake12::RsaClientKeyExchange;
use crate::tls::codec::handshake12::{
    CertificateRequest12, ClientKeyExchange, NewSessionTicket12, ServerHelloDone,
    ServerKeyExchange, decode_raw_public_key_certificate, encode_raw_public_key_certificate,
    signed_message,
};
use crate::tls::codec::{
    CipherSuite, ClientHello, ExtensionType, NamedGroup, Random, ReadCursor, ServerHello,
    SignatureScheme, cert_type, hs_type, read_handshake, with_len_u24,
};
use crate::tls::crypto::Transcript;
use crate::tls::crypto::aead12::RecordCrypter12;
#[cfg(feature = "tls-legacy")]
use crate::tls::crypto::cbc_rec::{
    CbcMacAlg, LEGACY_CBC_SUITES, LegacyCbcSuite, LegacyKx, build_legacy_crypters,
};
use crate::tls::crypto::prf::{
    extended_master_secret, finished_verify_data, master_secret, tls12_exporter,
};
#[cfg(feature = "tls-legacy")]
use crate::tls::crypto::prf::{
    extended_master_secret_legacy, finished_verify_data_legacy, legacy_session_hash,
    master_secret_legacy,
};
use crate::tls::crypto::record_prot::RecordProtection;
#[cfg(feature = "tls-legacy")]
use crate::tls::crypto::ssl3;
use crate::tls::crypto::verify_signature_tls12;
use crate::tls::keylog::KeyLog;
use crate::tls::pki::RootCertStore;
use crate::tls::reneg::RenegState;
use crate::tls::{Alert, AlertDescription, ContentType, Error, ProtocolVersion};
use crate::x509::AnyPublicKey;
use crate::zeroize::Zeroize;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Configuration for a TLS 1.2 server connection.
///
/// Parallels [`super::server::ServerConfig`], including mTLS via
/// [`Self::with_client_auth`] and RFC 5077 session tickets via
/// [`Self::with_ticket_key`]. The server key is RSA, ECDSA, Ed25519 or
/// Ed448: RFC 8422 §2.2 puts EdDSA keys under the `ECDHE_ECDSA` suites
/// ("Ephemeral ECDH with ECDSA or EdDSA signatures"). Unlike the TLS 1.3
/// server, ML-DSA keys are not accepted here — no specification defines
/// them for TLS 1.2 (draft-ietf-tls-mldsa is TLS 1.3 only).
pub(crate) struct ServerConfig12 {
    /// Certificate chain (leaf first) presented to the peer.
    cert_chain: Vec<Vec<u8>>,
    /// The server's signing key. Reused from [`super::server::ServerKey`] but
    /// only the RSA, [`ServerKey::Ecdsa`], [`ServerKey::Ed25519`] and
    /// [`ServerKey::Ed448`] variants are valid here.
    key: ServerKey,
    /// ALPN protocols this server accepts, in preference order.
    alpn_protocols: Vec<Vec<u8>>,
    /// `record_size_limit` (RFC 8449) we advertise — the largest plaintext
    /// fragment the peer may send us.
    record_size_limit: Option<u16>,
    /// Whitelist of signature algorithms the server is willing to use in its
    /// `ServerKeyExchange` signature, and to accept in client-cert chains /
    /// `CertificateVerify` under mTLS. Defaults to
    /// [`SignaturePolicy::modern`].
    signature_policy: SignaturePolicy,
    /// mTLS policy: when set, the server emits `CertificateRequest` and
    /// validates the client's chain against `roots`. When `required` is
    /// `true`, an empty client `Certificate` aborts with
    /// `certificate_required`. `None` skips mTLS entirely.
    client_auth: Option<ClientAuthPolicy12>,
    /// RFC 5077 ticket-encryption key. When set, the server emits a
    /// `NewSessionTicket` on fresh full handshakes and accepts resumption
    /// from clients that present a valid ticket. `None` disables tickets.
    ticket_key: Option<[u8; 32]>,
    /// Lifetime advertised in NewSessionTickets (seconds) and used to
    /// expire decrypted tickets server-side. Defaults to 7200 (2 hours).
    ticket_lifetime: u32,
    /// CRLs consulted during client-cert chain validation under mTLS.
    /// Empty by default; opt in via [`ServerConfig12::with_crls`].
    crls: crate::tls::pki::CrlStore,
    /// Clock used to enforce the `notBefore`/`notAfter` validity period of
    /// client certificates under mTLS. `None` (the default) falls back to the
    /// system clock under the `std` feature; under `no_std` with no configured
    /// time every client certificate is rejected (`bad_certificate`) rather
    /// than accepted with its validity period unchecked. Set explicitly for
    /// `no_std` targets or for reproducible verification via
    /// [`ServerConfig12::with_verification_time`].
    verification_time: Option<crate::x509::Time>,
    /// Optional DER-encoded OCSP response stapled when the client opted
    /// into OCSP stapling via the `status_request` extension. On TLS 1.2
    /// the bytes are emitted as the body of a `CertificateStatus`
    /// handshake message (RFC 6066 §8) sent right after `Certificate`.
    stapled_ocsp_response: Option<Vec<u8>>,
    /// Optional [`KeyLog`] sink (NSS `SSLKEYLOGFILE` format).
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,
    /// RFC 7627 §5.3 — when `true` (the default), the server aborts a
    /// handshake whose client did not offer `extended_master_secret`.
    /// This prevents triple-handshake-style downgrades against clients
    /// that would happily speak legacy TLS 1.2. Set to `false` only to
    /// interoperate with very old clients that predate RFC 7627.
    ///
    /// Enforced identically on the opt-in `tls-legacy` TLS 1.0/1.1 path
    /// (RFC 7627 covers every version from 1.0 up). SSL 3.0 has no extended
    /// master secret: with the default an SSL 3.0 ClientHello is refused,
    /// and opting into SSL 3.0 requires `require_ems = false`.
    pub(crate) require_ems: bool,
    /// Whether the *deployment* supports TLS 1.3 (i.e. this 1.2 engine is the
    /// downgrade target of a version-spanning server, not a pinned `max=1.2`
    /// server). Per RFC 8446 §4.1.3 ONLY a 1.3-capable server sets the
    /// `DOWNGRD\x01` sentinel in `server_random`; a pure 1.2 server must NOT,
    /// or 1.3-capable clients abort with `illegal_parameter`. Defaults to
    /// `false`; set by `build_tls12_server` when `Config::max_version` is 1.3.
    pub(crate) supports_tls13: bool,
    /// Lowest protocol version this server will negotiate. Defaults to
    /// TLS 1.2. Lowered to TLS 1.0/1.1 via [`Self::with_min_version`] to accept
    /// the deprecated legacy suites (off by default; see the module docs).
    #[cfg(feature = "tls-legacy")]
    pub(crate) min_version: ProtocolVersion,
    /// Highest protocol version this server will negotiate. Defaults to
    /// TLS 1.2 (this engine's ceiling). Lowered to TLS 1.1/1.0 via
    /// [`Self::with_max_version`] so a 1.2-capable client is answered with
    /// the configured maximum instead of TLS 1.2.
    #[cfg(feature = "tls-legacy")]
    pub(crate) max_version: ProtocolVersion,
    /// RFC 7250 §3 `server_certificate_type` accept-set (`0 = X509`,
    /// `2 = RawPublicKey`). Defaults to `[X509]`; `RawPublicKey` is only
    /// ever selected when `raw_public_key_spki` is set. Mirrors
    /// [`super::server::ServerConfig`].
    server_cert_type_preference: Vec<u8>,
    /// RFC 7250 §3 `client_certificate_type` accept-set for mTLS.
    /// `RawPublicKey` is only ever selected while
    /// `expected_client_raw_public_keys` is non-empty.
    client_cert_type_preference: Vec<u8>,
    /// The bare `SubjectPublicKeyInfo` DER sent as our `Certificate` when
    /// `RawPublicKey` is the negotiated server certificate type (RFC 7250
    /// §4.2). Must correspond to `key`.
    raw_public_key_spki: Option<Vec<u8>>,
    /// Allowlist of client raw public keys (bare `SubjectPublicKeyInfo`
    /// DER) accepted under `client_certificate_type = RawPublicKey` (RFC
    /// 7250 §4.4). A raw key has no chain, so this list is the entire trust
    /// root for that path.
    expected_client_raw_public_keys: Vec<Vec<u8>>,
    /// Cipher suites this server accepts, in ITS preference order. Empty
    /// (the default) is the engine's full set ([`SUITES_12`], then the
    /// legacy CBC suites) in its built-in order. See
    /// [`crate::tls::Config::cipher_suites`].
    pub(crate) cipher_suites: Vec<CipherSuite>,
    /// Caller check of a client's chain (mTLS). See
    /// [`crate::tls::Config::certificate_verifier`].
    pub(crate) certificate_verifier: Option<Arc<dyn crate::tls::CertificateVerifier>>,
    /// Pick the first suite in the *client's* order that this server
    /// accepts, instead of the first in the server's own order. See
    /// [`crate::tls::Config::prefer_server_cipher_order`].
    pub(crate) prefer_client_order: bool,
    /// RFC 5746 secure renegotiation. See
    /// [`crate::tls::Config::renegotiation`].
    pub(crate) renegotiation: crate::tls::RenegotiationPolicy,
}

/// Client-authentication policy for a TLS 1.2 server (RFC 5246 §7.4.4 +
/// §7.4.6 + §7.4.8). Parallels [`super::server::ClientAuthPolicy`] — kept
/// separate so the TLS 1.2 path is not coupled to the TLS 1.3 server's
/// config layout.
pub(crate) struct ClientAuthPolicy12 {
    /// Trust anchors used to validate the client chain.
    pub roots: RootCertStore,
    /// When `true`, an empty client `Certificate` aborts the handshake with
    /// `certificate_required`. When `false`, an empty `Certificate` is
    /// accepted and no `CertificateVerify` is required.
    pub required: bool,
}

// The ticket key seals (and unseals) every RFC 5077 ticket this server
// issues: a leak lets an attacker mint tickets and recover their master
// secrets, so scrub it when the configuration is dropped — as the TLS 1.3
// `ServerConfig` does, and as the `Secret32` it is copied out of would.
impl Drop for ServerConfig12 {
    fn drop(&mut self) {
        if let Some(key) = self.ticket_key.as_mut() {
            super::wipe(key);
        }
    }
}

impl ServerConfig12 {
    /// Shared constructor: a default TLS 1.2 configuration presenting
    /// `cert_chain` and signing with `key`. The `with_*` helpers differ only
    /// in which [`ServerKey`] they wrap.
    fn from_key(cert_chain: Vec<Vec<u8>>, key: ServerKey) -> Self {
        let key = key.bound_to_leaf(&cert_chain);
        ServerConfig12 {
            cert_chain,
            key,
            alpn_protocols: Vec::new(),
            record_size_limit: None,
            signature_policy: SignaturePolicy::modern(),
            client_auth: None,
            ticket_key: None,
            ticket_lifetime: 7200,
            crls: crate::tls::pki::CrlStore::new(),
            verification_time: None,
            stapled_ocsp_response: None,
            key_log: None,
            require_ems: true,
            supports_tls13: false,
            #[cfg(feature = "tls-legacy")]
            min_version: ProtocolVersion::TLSv1_2,
            #[cfg(feature = "tls-legacy")]
            max_version: ProtocolVersion::TLSv1_2,
            server_cert_type_preference: alloc::vec![cert_type::X509],
            client_cert_type_preference: alloc::vec![cert_type::X509],
            raw_public_key_spki: None,
            expected_client_raw_public_keys: Vec::new(),
            cipher_suites: Vec::new(),
            certificate_verifier: None,
            prefer_client_order: false,
            renegotiation: crate::tls::RenegotiationPolicy::default(),
        }
    }

    /// Restricts the accepted cipher suites to `suites`, in server preference
    /// order (see [`ServerConfig12::cipher_suites`]). Entries this engine does
    /// not implement are ignored; an empty list is the default set.
    pub fn with_cipher_suites(mut self, suites: Vec<CipherSuite>) -> Self {
        self.cipher_suites = suites;
        self
    }

    /// Selects the cipher suite in the client's preference order rather
    /// than the server's (see [`ServerConfig12::prefer_client_order`]).
    pub fn with_client_cipher_order(mut self, client_order: bool) -> Self {
        self.prefer_client_order = client_order;
        self
    }

    /// `true` when the configured restriction (if any) admits `suite`.
    fn accepts_suite(&self, suite: CipherSuite) -> bool {
        self.cipher_suites.is_empty() || self.cipher_suites.contains(&suite)
    }

    /// The TLS 1.2 AEAD suites this server negotiates from, in its
    /// preference order.
    fn suite_preference_12(&self) -> Vec<SuiteParams12> {
        if self.cipher_suites.is_empty() {
            return SUITES_12.to_vec();
        }
        self.cipher_suites
            .iter()
            .filter_map(|s| SUITES_12.iter().copied().find(|p| p.suite == *s))
            .collect()
    }

    /// The legacy CBC suites this server negotiates from (TLS 1.0/1.1 and
    /// SSL 3.0), in its preference order.
    #[cfg(feature = "tls-legacy")]
    fn suite_preference_legacy(&self) -> Vec<LegacyCbcSuite> {
        if self.cipher_suites.is_empty() {
            return LEGACY_CBC_SUITES.to_vec();
        }
        self.cipher_suites
            .iter()
            .filter_map(|s| LEGACY_CBC_SUITES.iter().copied().find(|p| p.suite == *s))
            .collect()
    }

    /// Sets the RFC 7250 `server_certificate_type` accept-set (`0 = X509`,
    /// `2 = RawPublicKey`). An empty list is coerced to `[X509]`. Combine
    /// with [`with_raw_public_key_spki`](Self::with_raw_public_key_spki) —
    /// without an SPKI to send, `RawPublicKey` is never selected.
    pub fn with_server_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.server_cert_type_preference = if prefs.is_empty() {
            alloc::vec![cert_type::X509]
        } else {
            prefs
        };
        self
    }

    /// Sets the RFC 7250 `client_certificate_type` accept-set (mTLS). Same
    /// semantics as [`with_server_cert_type_preference`](Self::with_server_cert_type_preference);
    /// `RawPublicKey` is only selected once
    /// [`add_expected_client_raw_public_key`](Self::add_expected_client_raw_public_key)
    /// has given the server something to authenticate a raw key against.
    pub fn with_client_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.client_cert_type_preference = if prefs.is_empty() {
            alloc::vec![cert_type::X509]
        } else {
            prefs
        };
        self
    }

    /// Sets the bare `SubjectPublicKeyInfo` DER sent as our `Certificate`
    /// when `RawPublicKey` is negotiated (RFC 7250 §4.2). Must match the
    /// configured signing key.
    pub fn with_raw_public_key_spki(mut self, spki_der: Vec<u8>) -> Self {
        self.raw_public_key_spki = Some(spki_der);
        self
    }

    /// Appends an accepted client raw public key (bare `SubjectPublicKeyInfo`
    /// DER) to the mTLS allowlist (RFC 7250 §4.4).
    pub fn add_expected_client_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.expected_client_raw_public_keys.push(spki_der);
        self
    }

    /// Marks this 1.2 engine as the downgrade target of a 1.3-capable
    /// deployment (RFC 8446 §4.1.3 — see [`supports_tls13`](Self::supports_tls13)).
    pub(crate) fn with_supports_tls13(mut self, yes: bool) -> Self {
        self.supports_tls13 = yes;
        self
    }

    /// A configuration presenting `cert_chain` and signing with an RSA private
    /// `key` (RSA-PSS, scheme `rsa_pss_rsae_sha256`).
    pub fn with_rsa(cert_chain: Vec<Vec<u8>>, key: BoxedRsaPrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Rsa(key))
    }

    /// A configuration presenting `cert_chain` and signing with an ECDSA
    /// private `key` (scheme follows the curve).
    pub fn with_ecdsa(cert_chain: Vec<Vec<u8>>, key: BoxedEcdsaPrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Ecdsa(key))
    }

    /// A configuration presenting `cert_chain` and signing with an Ed25519
    /// private `key`, for the `ECDHE_ECDSA` suites (RFC 8422 §2.2). The
    /// `ServerKeyExchange` is signed with `ed25519` (0x0807): PureEdDSA over
    /// the unhashed parameters (RFC 8422 §5.4, §5.10).
    pub fn with_ed25519(cert_chain: Vec<Vec<u8>>, key: crate::ec::Ed25519PrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Ed25519(key))
    }

    /// [`Self::with_ed25519`] for an Ed448 key, signing with `ed448`
    /// (0x0808) under the empty context (RFC 8422 §5.10).
    pub fn with_ed448(cert_chain: Vec<Vec<u8>>, key: crate::ec::Ed448PrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Ed448(key))
    }

    /// Sets the ALPN protocols the server is willing to negotiate.
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Advertises `record_size_limit = limit` (RFC 8449).
    pub fn with_record_size_limit(mut self, limit: u16) -> Self {
        self.record_size_limit = Some(limit);
        self
    }

    /// RFC 7627 §5.3 — require the client to offer Extended Master
    /// Secret. Default is `true`. Disable only for legacy interop with
    /// clients that predate RFC 7627.
    pub fn with_require_ems(mut self, required: bool) -> Self {
        self.require_ems = required;
        self
    }

    /// Lowers the minimum negotiable version to accept the deprecated
    /// TLS 1.0/1.1 legacy CBC suites (RFC 8996 — weak; interop only). With the
    /// default `TLSv1_2` the server negotiates only the modern AEAD suites.
    #[cfg(feature = "tls-legacy")]
    pub fn with_min_version(mut self, v: ProtocolVersion) -> Self {
        self.min_version = v;
        self
    }

    /// Caps the highest version negotiated (at most TLS 1.2). Set below
    /// TLS 1.2 to answer every client with TLS 1.1/1.0 at most, the way an
    /// OpenSSL server with `max_proto_version` below 1.2 does: a client
    /// offering 1.2 is downgraded to this version (or refused if that is
    /// below [`Self::with_min_version`]).
    #[cfg(feature = "tls-legacy")]
    pub fn with_max_version(mut self, v: ProtocolVersion) -> Self {
        self.max_version = v;
        self
    }

    /// Replaces the signature-algorithm whitelist.
    pub fn with_signature_policy(mut self, policy: SignaturePolicy) -> Self {
        self.signature_policy = policy;
        self
    }

    /// Installs a [`crate::tls::pki::CrlStore`] consulted during client-cert
    /// chain validation under mTLS.
    pub fn with_crls(mut self, crls: crate::tls::pki::CrlStore) -> Self {
        self.crls = crls;
        self
    }

    /// Sets the verification clock used to enforce the `notBefore`/`notAfter`
    /// validity period of client certificates under mTLS. Set this on `no_std`
    /// targets (where the system clock is unavailable) or for reproducible
    /// verification; under `std` the system clock is used when this is unset.
    ///
    /// Session tickets ([`Self::with_ticket_key`]) are aged by the system
    /// clock under `std`, whatever is set here. On `no_std` this constant is
    /// the only clock there is, and ticket expiry is frozen at it.
    pub fn with_verification_time(mut self, t: crate::x509::Time) -> Self {
        self.verification_time = Some(t);
        self
    }

    /// Staples `ocsp_der` (a DER-encoded RFC 6960 `OCSPResponse`) to the
    /// leaf cert via a `CertificateStatus` handshake message (RFC 6066
    /// §8). Emitted only when the client advertised `status_request` in
    /// its `ClientHello`; the bytes themselves are passed through
    /// unparsed by this layer.
    pub fn with_stapled_ocsp_response(mut self, ocsp_der: Vec<u8>) -> Self {
        self.stapled_ocsp_response = Some(ocsp_der);
        self
    }

    /// Demand a client certificate from peers (RFC 5246 §7.4.4). When
    /// `required` is `true`, a peer that presents an empty `Certificate`
    /// aborts the handshake with `certificate_required`. When `false`, an
    /// absent client cert is allowed.
    ///
    /// Interaction with resumption: an abbreviated (RFC 5077) handshake
    /// performs no client authentication, so the peer's identity is whatever
    /// the *issuing* handshake established. Tickets record whether that
    /// handshake authenticated the client (and the leaf it presented, restored
    /// via [`ServerConnection12::peer_certificates`] on resumption). With
    /// `required == true` a ticket issued by a handshake that did **not**
    /// authenticate the client — e.g. by another listener sharing the ticket
    /// key — is ignored and the client is put through a full handshake with
    /// `CertificateRequest`.
    pub fn with_client_auth(mut self, roots: RootCertStore, required: bool) -> Self {
        self.client_auth = Some(ClientAuthPolicy12 { roots, required });
        self
    }

    /// Enables RFC 5077 session resumption: the server emits one
    /// `NewSessionTicket` after a fresh handshake (encrypted under this 32-byte
    /// AES-256-GCM key) and decrypts client-presented tickets to resume.
    /// Without this, the server does not emit tickets and clients cannot
    /// resume.
    ///
    /// Tickets are sealed under a fresh random 96-bit nonce and a fixed,
    /// version-specific associated-data string (a TLS 1.3 ticket minted by
    /// [`ServerConfig`](super::ServerConfig) under the same key can never be
    /// presented here, and vice versa). Random nonces bound the key's safe
    /// lifetime: **rotate the key well before 2^32 tickets have been issued
    /// under it** (NIST SP 800-38D §8.3). The ticket records whether the
    /// issuing handshake authenticated the client; see
    /// [`Self::with_client_auth`].
    ///
    /// Tickets expire [`Self::with_ticket_lifetime`] after they were issued
    /// by the system clock. A `no_std` server has no clock that advances: it
    /// measures against [`Self::with_verification_time`], so a ticket that
    /// is acceptable once stays so until the configuration is rebuilt with a
    /// current time or the key is rotated (and with no time configured,
    /// tickets are neither issued nor accepted).
    pub fn with_ticket_key(mut self, key: [u8; 32]) -> Self {
        self.ticket_key = Some(key);
        self
    }

    /// Sets the lifetime advertised in `NewSessionTicket` (seconds), also used
    /// as the server-side expiry cap on decrypted tickets. Capped at 7 days;
    /// defaults to two hours.
    #[allow(dead_code)] // builder not yet surfaced by the public config wrapper
    pub fn with_ticket_lifetime(mut self, seconds: u32) -> Self {
        const MAX: u32 = 7 * 24 * 60 * 60;
        self.ticket_lifetime = seconds.min(MAX);
        self
    }

    /// Which signature family the configured server key belongs to. Drives
    /// suite negotiation: an RSA key can only sign RSA suites; an ECDSA or
    /// EdDSA key can only sign ECDSA suites (RFC 8422 §2.2: `ECDHE_ECDSA`
    /// is "Ephemeral ECDH with ECDSA or EdDSA signatures").
    fn sig_kind(&self) -> SigKind {
        match &self.key {
            ServerKey::Rsa(_) | ServerKey::RsaPss(..) => SigKind::Rsa,
            ServerKey::Ecdsa(_) | ServerKey::Ed25519(_) | ServerKey::Ed448(_) => SigKind::Ecdsa,
            // Other variants are inhabited by the shared `ServerKey` enum but
            // are unreachable through the public TLS-1.2 constructors. Default
            // to a kind that will fail to match any of our suites.
            _ => SigKind::Rsa,
        }
    }

    /// The signature scheme this server's key will use in `ServerKeyExchange`
    /// given the client's `offered` `signature_algorithms`. For ECDSA the choice
    /// tracks the curve: the NIST curves have RFC 8446 code points; the RFC
    /// 8734 Brainpool code points are TLS 1.3 only (§2: "MUST NOT be used in
    /// TLS 1.2"), and secp256k1 / SM2 have none at all — the ClientHello
    /// handler reports a key with no scheme as `Error::UnsupportedKeyType`
    /// rather than signing under a NIST code point the client would reject.
    /// An `rsaEncryption` RSA key takes the first of
    /// `TLS12_RSA_SCHEME_PREFERENCE` the client offered — RSA-PSS (RFC 8446
    /// §4.2.3 defines it for TLS 1.2 too), else RSASSA-PKCS1-v1_5 (RFC 5246
    /// §7.4.1.4.1; forbidden only in TLS 1.3 handshake signatures); a leaf
    /// certified as `id-RSASSA-PSS` signs `rsa_pss_pss_*` only. An EdDSA key
    /// signs under its own scheme and no other (RFC 8422 §5.9: "EdDSA keys
    /// using the Ed25519 algorithm MUST use the ed25519 signature algorithm,
    /// and Ed448 keys MUST use the ed448 signature algorithm").
    ///
    /// `Error::HandshakeFailure` when the client offered none of the
    /// schemes the key could use (RFC 5246 §7.4.3: the signature must use a
    /// pair "present in the signature_algorithms extension").
    fn signature_scheme(&self, offered: &[SignatureScheme]) -> Result<SignatureScheme, Error> {
        let own = match &self.key {
            ServerKey::Rsa(k) => {
                return crate::tls::crypto::sign::tls12_rsa_scheme_for(k, offered)
                    .ok_or(Error::HandshakeFailure);
            }
            ServerKey::RsaPss(_, hash) => Some(crate::tls::crypto::sign::rsa_pss_pss_scheme(*hash)),
            ServerKey::Ecdsa(k) => {
                crate::tls::crypto::sign::tls_signature_scheme_for_curve(k.curve())
                    .filter(|s| !s.is_brainpool_tls13())
            }
            ServerKey::Ed25519(_) => Some(SignatureScheme::ED25519),
            ServerKey::Ed448(_) => Some(SignatureScheme::ED448),
            // ML-DSA has no TLS 1.2 definition, and this engine has no
            // external-signer path. Neither is reachable through the
            // constructors above.
            _ => None,
        };
        let own = own.ok_or(Error::UnsupportedKeyType)?;
        if offered.contains(&own) {
            Ok(own)
        } else {
            Err(Error::HandshakeFailure)
        }
    }
}

/// The server handshake progress.
#[derive(PartialEq, Eq, Debug)]
enum State {
    WaitClientHello,
    /// mTLS only: after our `ServerHelloDone`, the client's first message
    /// MUST be `Certificate` (RFC 5246 §7.3).
    WaitClientCertificate,
    WaitClientKeyExchange,
    /// mTLS only: after `ClientKeyExchange`, expect `CertificateVerify` —
    /// but only if the client actually sent a non-empty `Certificate`.
    WaitClientCertVerify,
    /// We've processed CKE (+ CertVerify under mTLS) and are now expecting
    /// the client's CCS record followed by their encrypted Finished.
    WaitClientFinished,
    /// Resumed handshake (RFC 5077 §3.4): we picked up a valid ticket from
    /// the client's CH; the next message after our SH/CCS/Finished is the
    /// client's encrypted Finished.
    WaitResumedClientFinished,
    Connected,
    Closed,
}

/// The session-visible state of the handshake a renegotiation is replacing.
///
/// While a renegotiation is in flight the connection is still the *old*
/// session as far as the application can tell: application data keeps
/// arriving under the old keys until the client's ChangeCipherSpec, so
/// everything an accessor or the exporter reports must keep describing the
/// handshake that authenticated those keys. The new handshake's values are
/// unproven until the client's `Finished` verifies — a client can send a
/// `Certificate` it holds no key for and simply never follow it with a
/// `CertificateVerify`.
///
/// So the old values are parked here when the renegotiation starts; the
/// engine's own fields then hold the in-flight handshake's working state
/// (which the handshake needs for its key derivation and `Finished`), and
/// every accessor reads from this snapshot for as long as it exists. It is
/// dropped — committing the new session — only once the client's `Finished`
/// has verified, and moved back if the renegotiation fails.
struct ReplacedSession {
    suite: Option<SuiteParams12>,
    master: Option<[u8; 48]>,
    client_random: Option<Random>,
    server_random: Option<Random>,
    group: Option<NamedGroup>,
    alpn_negotiated: Option<Vec<u8>>,
    peer_server_name: Option<alloc::string::String>,
    client_cert_chain: Vec<Vec<u8>>,
    peer_signature_scheme: Option<SignatureScheme>,
    resumed: bool,
    ems_negotiated: bool,
}

impl Drop for ReplacedSession {
    fn drop(&mut self) {
        if let Some(m) = self.master.as_mut() {
            super::wipe(m);
        }
    }
}

/// A TLS 1.2 server connection.
pub struct ServerConnection12<R: RngCore> {
    config: ServerConfig12,
    rng: R,
    state: State,
    /// True once the peer's close_notify alert has been processed. Lets
    /// callers distinguish a graceful TLS shutdown from an abrupt
    /// transport close (truncation attack) — `state` alone can't, since
    /// failure paths also park the connection in [`State::Closed`].
    received_close_notify: bool,
    /// True once we have queued our own `close_notify`. RFC 5246 §7.2.1 /
    /// RFC 8446 §6.1: the sender MUST NOT send more data afterwards, so
    /// [`Self::send_application_data`] refuses once this is set.
    sent_close_notify: bool,
    /// True once the handshake has actually completed (the client's Finished
    /// verified and the engine entered [`State::Connected`]). Sticky: it stays
    /// set after a later transition to [`State::Closed`], and — unlike
    /// `!is_handshaking()` — is never set by a pre-completion failure or alert.
    handshake_completed: bool,
    /// RFC 5746 renegotiation bookkeeping (see [`crate::tls::reneg`]).
    reneg: RenegState,
    /// The session a renegotiation in flight is replacing — what the
    /// accessors and the exporter report until the client's `Finished`
    /// verifies (see [`ReplacedSession`]). `None` outside a renegotiation.
    replaced: Option<ReplacedSession>,

    /// Inbound TLS bytes to parse into records.
    inbuf: Vec<u8>,
    /// Read cursor into `inbuf`: bytes before it have been consumed. Records
    /// are parsed at this offset and the buffer is compacted ONCE per
    /// `process_new_packets` call, instead of draining from the front per
    /// record (which is quadratic in the number of buffered records).
    in_off: usize,
    /// Outbound TLS bytes ready to send.
    outbuf: Vec<u8>,
    /// Reassembly buffer for handshake messages spanning records.
    hs_pending: Vec<u8>,
    /// Decrypted application data awaiting the application.
    app_in: Vec<u8>,
    /// Buffered handshake transcript hash (RFC 5246 §7.4.9).
    transcript: Transcript,
    /// `true` while ChangeCipherSpec is allowed (between CH and our Finished).
    /// Closed once we transition to `Connected`.
    ccs_window_open: bool,
    /// Set when the client's ChangeCipherSpec has been processed. A second
    /// CCS in the same handshake direction is a protocol violation (RFC 5246
    /// §7.1 allows exactly one per direction).
    ccs_received: bool,

    /// Negotiated record-layer protocol version (set on CH). Defaults to
    /// TLS 1.2; lowered to TLS 1.0/1.1 only on the opt-in legacy path. Threaded
    /// into record framing and (for CBC suites) the record MAC.
    negotiated_version: ProtocolVersion,
    /// Negotiated suite parameters (set on CH).
    suite: Option<SuiteParams12>,
    /// Negotiated legacy CBC suite (set on CH when the negotiated version is
    /// TLS 1.0/1.1). Mutually exclusive with `suite`.
    #[cfg(feature = "tls-legacy")]
    legacy_suite: Option<LegacyCbcSuite>,
    /// `ClientHello.client_version` as sent (RFC 5246 §7.4.7.1): the version
    /// a static-RSA premaster must start with. It can be above
    /// `negotiated_version` when `max_version` caps the negotiation.
    #[cfg(feature = "tls-legacy")]
    client_offered_version: u16,
    // The ephemeral keys: the one of the group we picked is generated with
    // the ServerKeyExchange, and consumed by the ClientKeyExchange.
    /// Ephemeral X25519 private key (used when we pick X25519).
    x25519: Option<X25519PrivateKey>,
    /// Ephemeral P-256 ECDH private key (used when we pick SECP256R1).
    p256: Option<BoxedEcdhPrivateKey>,
    /// Ephemeral P-384 ECDH private key (used when we pick SECP384R1).
    p384: Option<BoxedEcdhPrivateKey>,
    /// Ephemeral P-521 ECDH private key (used when we pick SECP521R1).
    p521: Option<BoxedEcdhPrivateKey>,
    /// Negotiated group (one of [`GROUPS_12`]).
    group: Option<NamedGroup>,

    /// Handshake randoms.
    client_random: Option<Random>,
    server_random: Option<Random>,
    /// Negotiated ALPN, if any.
    alpn_negotiated: Option<Vec<u8>>,
    /// SNI host_name parsed from the ClientHello `server_name` extension
    /// (RFC 6066 §3); surfaced via [`peer_server_name`](Self::peer_server_name).
    peer_server_name: Option<alloc::string::String>,
    /// Whether the peer sent a `renegotiation_info` extension — drives whether
    /// we echo our own per RFC 5746 §3.6.
    peer_offered_reneg_info: bool,
    /// Whether the peer sent a `record_size_limit` — drives whether we echo
    /// our own configured value.
    peer_offered_record_size_limit: bool,
    /// The client's `record_size_limit` (RFC 8449), bounding the plaintext
    /// fragment of every protected record we send it.
    peer_record_size_limit: Option<u16>,
    /// Our own `record_size_limit`, once negotiated (offered by the client
    /// and echoed by us): enforced on every record the client sends under
    /// the negotiated keys (RFC 8449 §4 — a larger record is a fatal
    /// `record_overflow`).
    inbound_record_size_limit: Option<u16>,

    /// 48-byte master secret derived once CKE is processed (or recovered
    /// from a valid ticket on resumed handshakes).
    master: Option<[u8; 48]>,
    /// Record-protection state once `server_crypter` is installed (after we
    /// emit our CCS).
    server_crypter: Option<RecordProtection>,
    /// Record-protection state once `client_crypter` is installed (after the
    /// peer's CCS arrives).
    client_crypter: Option<RecordProtection>,
    /// Pre-built crypters held until the matching CCS event installs them.
    /// Populated when we process the CKE (fresh) or right after parsing the
    /// CH (resumed).
    pending_client_crypter: Option<RecordProtection>,
    pending_server_crypter: Option<RecordProtection>,

    /// mTLS: the client's certificate chain (leaf first) after parsing its
    /// `Certificate` message. Empty if the client offered no cert.
    client_cert_chain: Vec<Vec<u8>>,
    /// mTLS: the client's leaf public key, recovered from the chain. `None`
    /// when the chain is empty.
    client_leaf_key: Option<AnyPublicKey>,
    /// mTLS: the client's `CertificateVerify` has verified under
    /// `client_leaf_key`, i.e. it holds the key of the chain it presented.
    client_cert_verified: bool,
    /// The scheme our `ServerKeyExchange` is signed under, chosen against
    /// the client's `signature_algorithms` on the ClientHello.
    ske_scheme: Option<SignatureScheme>,
    /// mTLS: the `supported_signature_algorithms` our `CertificateRequest`
    /// carried, which the client's `CertificateVerify` scheme must be one of
    /// (RFC 5246 §7.4.8). Empty until the request is sent.
    cert_request_schemes: Vec<SignatureScheme>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under (its `CertificateVerify`), for the negotiated-parameter
    /// report. `None` until then, and on a connection without client
    /// authentication.
    peer_signature_scheme: Option<SignatureScheme>,
    /// RFC 5077: whether the peer advertised the `session_ticket` extension
    /// in its CH. Drives whether we echo the empty extension in SH and emit
    /// `NewSessionTicket` after our Finished.
    peer_offered_session_ticket: bool,
    /// RFC 6066 §8: whether the peer offered `status_request` in its CH.
    /// Drives whether we echo the empty extension in SH and emit a
    /// `CertificateStatus` handshake message after `Certificate`. Effective
    /// only when [`ServerConfig12::with_stapled_ocsp_response`] is set.
    peer_offered_ocsp_staple: bool,
    /// RFC 5077: true on resumed handshakes (we recovered a master secret
    /// from a valid ticket presented in the client's CH). Skips Certificate /
    /// SKE / CertReq / SHDone and changes the post-CH state path.
    resumed: bool,
    /// The `session_id` the client sent in its CH. RFC 5077 §3.4: when we
    /// accept the client's ticket and this is non-empty, the ServerHello MUST
    /// echo it — that echo is how the client tells the abbreviated flight
    /// (our Finished comes next) from a full one (Certificate comes next).
    /// Never echoed on a full handshake: we keep no session-id cache, so an
    /// echoed id would falsely promise resumability.
    client_session_id: Vec<u8>,

    /// RFC 7627 §5.1 — set when the client offered
    /// `extended_master_secret` and we elected to echo it. Drives the
    /// master-secret derivation (EMS vs legacy) and resumption gating.
    pub(crate) ems_negotiated: bool,
    /// Test-only: when `true`, the server pretends it does NOT support
    /// EMS — it ignores the client's offer and never echoes the
    /// extension. Lets the loopback tests drive the legacy fallback
    /// derivation against an EMS-offering client.
    #[cfg(test)]
    pub(crate) test_force_no_ems: bool,
    /// Test-only: the renegotiation limiter's clock, overriding the system
    /// time.
    #[cfg(test)]
    pub(crate) test_reneg_now: Option<u64>,
    /// Test-only: the session-ticket clock, overriding the system time.
    #[cfg(test)]
    pub(crate) test_ticket_now: Option<u64>,
    /// RFC 7627 §4 — snapshot of `Hash(CH ‖ SH ‖ … ‖ CKE)` captured the
    /// instant the ClientKeyExchange is fed into the transcript. Used as
    /// the `session_hash` input to `extended_master_secret`.
    ems_session_hash: Option<Vec<u8>>,
    /// RFC 7250: whether the client offered `server_certificate_type` —
    /// drives whether the ServerHello echoes our selection.
    peer_offered_server_cert_type: bool,
    /// RFC 7250: whether the client offered `client_certificate_type`.
    peer_offered_client_cert_type: bool,
    /// The certificate type our `Certificate` carries (`X509` unless
    /// `RawPublicKey` was negotiated).
    negotiated_server_cert_type: u8,
    /// The certificate type the client's `Certificate` must carry under mTLS.
    negotiated_client_cert_type: u8,
}

// Unlike the TLS 1.3 schedule (whose secrets are consumed as the handshake
// ratchets forward), the TLS 1.2 master secret lives for the whole
// connection — it feeds tickets, exporters and Finished verification.
// Scrub it on drop so it does not linger in freed memory (the crate's
// volatile `zeroize` stores). The same goes for received application data.
impl<R: RngCore> Drop for ServerConnection12<R> {
    fn drop(&mut self) {
        // Whole allocations: plaintext also lingers in the part of `app_in`
        // the application has drained, and in `inbuf` where a record was
        // decrypted but not delivered.
        self.app_in.zeroize();
        self.inbuf.zeroize();
        if let Some(m) = self.master.as_mut() {
            super::wipe(m);
        }
    }
}

impl<R: RngCore> ServerConnection12<R> {
    /// Creates a server awaiting a `ClientHello`. `rng` supplies the server
    /// random, the ephemeral key share, and (for RSA-PSS) the salt.
    pub fn new(config: ServerConfig12, rng: R) -> Self {
        ServerConnection12 {
            config,
            rng,
            state: State::WaitClientHello,
            received_close_notify: false,
            sent_close_notify: false,
            handshake_completed: false,
            reneg: RenegState::default(),
            replaced: None,
            inbuf: Vec::new(),
            in_off: 0,
            outbuf: Vec::new(),
            hs_pending: Vec::new(),
            app_in: Vec::new(),
            transcript: Transcript::new(),
            ccs_window_open: true,
            ccs_received: false,
            negotiated_version: ProtocolVersion::TLSv1_2,
            suite: None,
            #[cfg(feature = "tls-legacy")]
            legacy_suite: None,
            #[cfg(feature = "tls-legacy")]
            client_offered_version: 0,
            x25519: None,
            p256: None,
            p384: None,
            p521: None,
            group: None,
            client_random: None,
            server_random: None,
            alpn_negotiated: None,
            peer_server_name: None,
            peer_offered_reneg_info: false,
            peer_offered_record_size_limit: false,
            peer_record_size_limit: None,
            inbound_record_size_limit: None,
            master: None,
            server_crypter: None,
            client_crypter: None,
            pending_client_crypter: None,
            pending_server_crypter: None,
            client_cert_chain: Vec::new(),
            client_leaf_key: None,
            client_cert_verified: false,
            ske_scheme: None,
            cert_request_schemes: Vec::new(),
            peer_signature_scheme: None,
            peer_offered_session_ticket: false,
            peer_offered_ocsp_staple: false,
            resumed: false,
            client_session_id: Vec::new(),
            ems_negotiated: false,
            ems_session_hash: None,
            #[cfg(test)]
            test_force_no_ems: false,
            #[cfg(test)]
            test_reneg_now: None,
            #[cfg(test)]
            test_ticket_now: None,
            peer_offered_server_cert_type: false,
            peer_offered_client_cert_type: false,
            negotiated_server_cert_type: cert_type::X509,
            negotiated_client_cert_type: cert_type::X509,
        }
    }

    /// The client's certificate chain in wire order (DER), leaf first — on a
    /// resumed handshake, the leaf its ticket recorded. Empty when no mTLS
    /// was negotiated, when the client offered an empty `Certificate`, and
    /// after a handshake that failed.
    ///
    /// A `Certificate` the client has not yet proven possession of is never
    /// exposed. A chain is public, so it only says who the peer is once its
    /// `CertificateVerify` has verified; so is a ticket (it can be replayed
    /// from someone else's ClientHello), which takes the client's `Finished`.
    /// And during a renegotiation this — like every other accessor
    /// describing the session — keeps reporting the handshake being replaced
    /// until the new one's `Finished` has verified.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.replaced {
            Some(prev) => &prev.client_cert_chain,
            None if self.client_cert_verified || self.handshake_completed => {
                &self.client_cert_chain
            }
            None => &[],
        }
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature, once verified (mTLS only).
    pub fn peer_signature_scheme(&self) -> Option<u16> {
        match &self.replaced {
            Some(prev) => prev.peer_signature_scheme,
            None => self.peer_signature_scheme,
        }
        .map(|s| s.0)
    }

    /// `true` if this handshake resumed a prior session via RFC 5077
    /// session ticket. `false` until the client's `Finished` has verified:
    /// a ticket alone is not proof that its sender holds the session.
    #[allow(dead_code)] // introspection not yet surfaced by the public connection wrapper
    pub fn did_resume(&self) -> bool {
        match &self.replaced {
            Some(prev) => prev.resumed,
            None => self.handshake_completed && self.resumed,
        }
    }

    /// The suite of the session in force: the handshake being replaced
    /// while a renegotiation is in flight (see [`ReplacedSession`]).
    fn visible_suite(&self) -> Option<SuiteParams12> {
        match &self.replaced {
            Some(prev) => prev.suite,
            None => self.suite,
        }
    }

    /// The negotiated cipher-suite wire identifier, available once the
    /// `ClientHello` has been processed.
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        #[cfg(feature = "tls-legacy")]
        if let Some(ls) = self.legacy_suite {
            return Some(ls.suite.0);
        }
        self.visible_suite().map(|s| s.suite.0)
    }

    /// The ECDHE group of the key exchange, once `ServerKeyExchange` fixed
    /// it (`None` for a resumed session, which performs no key exchange).
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        match &self.replaced {
            Some(prev) => prev.group,
            None => self.group,
        }
    }

    /// Protocol version string (`"TLSv1.2"`, or `"TLSv1.1"`/`"TLSv1.0"` on the
    /// opt-in legacy path) once a CH has been processed.
    #[allow(dead_code)] // introspection not yet surfaced by the public connection wrapper
    pub fn protocol_version(&self) -> Option<&'static str> {
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return Some(match self.negotiated_version {
                ProtocolVersion::TLSv1_1 => "TLSv1.1",
                ProtocolVersion::TLSv1_0 => "TLSv1.0",
                _ => "TLS",
            });
        }
        self.visible_suite().map(|_| "TLSv1.2")
    }

    /// The negotiated record-layer protocol version once it is fixed (after the
    /// ClientHello is processed). `None` while still awaiting it. Always
    /// `TLSv1_2` on the modern path; the real legacy version otherwise.
    pub(crate) fn negotiated_protocol_version(&self) -> Option<ProtocolVersion> {
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return Some(self.negotiated_version);
        }
        self.visible_suite().map(|_| self.negotiated_version)
    }

    /// The ALPN protocol the server selected, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.replaced {
            Some(prev) => prev.alpn_negotiated.as_deref(),
            None => self.alpn_negotiated.as_deref(),
        }
    }

    /// SNI host_name the client offered in the `server_name` extension
    /// (RFC 6066 §3). `None` if the client did not send the extension.
    /// Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&str> {
        match &self.replaced {
            Some(prev) => prev.peer_server_name.as_deref(),
            None => self.peer_server_name.as_deref(),
        }
    }

    /// The TLS 1.2 master secret derived during the handshake. `None` until
    /// the CKE has been processed. Useful for cross-peer agreement checks
    /// and for writing the NSS `SSLKEYLOGFILE` `CLIENT_RANDOM` line from
    /// the server side. The connection's own copy is scrubbed on drop; the
    /// returned copy is the caller's to wipe.
    #[allow(dead_code)] // introspection not yet surfaced by the public connection wrapper
    pub fn master_secret(&self) -> Option<[u8; 48]> {
        match &self.replaced {
            Some(prev) => prev.master,
            None => self.master,
        }
    }

    /// Whether the handshake negotiated RFC 7627 Extended Master Secret.
    #[allow(dead_code)] // introspection not yet surfaced by the public connection wrapper
    pub fn ems_negotiated(&self) -> bool {
        match &self.replaced {
            Some(prev) => prev.ems_negotiated,
            None => self.ems_negotiated,
        }
    }

    /// RFC 5705 §4 — TLS 1.2 application-layer Exporter. Derives `out.len()`
    /// bytes of keying material from the negotiated `master_secret` under
    /// `(label, context)`. See the [`ClientConnection12::tls_exporter`]
    /// counterpart for the formula, the no-context vs empty-context
    /// distinction and the context length bound.
    ///
    /// [`ClientConnection12::tls_exporter`]: super::client12::ClientConnection12::tls_exporter
    #[allow(dead_code)] // introspection not yet surfaced by the public connection wrapper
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
        // The master secret exists as soon as the ClientKeyExchange (or a
        // ticket in the ClientHello) has been processed, but the client is
        // only authenticated — and its possession of the secret only proven —
        // once its Finished verifies. Nothing is exported before that, nor
        // from a handshake that failed.
        if !self.handshake_completed {
            return Err(Error::InappropriateState);
        }
        // Mid-renegotiation the exporter stays bound to the session whose
        // keys still protect the application data (see `ReplacedSession`).
        let (master, suite, cr, sr) = match &self.replaced {
            Some(prev) => (
                prev.master.as_ref(),
                prev.suite,
                prev.client_random,
                prev.server_random,
            ),
            None => (
                self.master.as_ref(),
                self.suite,
                self.client_random,
                self.server_random,
            ),
        };
        let master = master.ok_or(Error::InappropriateState)?;
        let suite = suite.ok_or(Error::InappropriateState)?;
        let cr = cr.ok_or(Error::InappropriateState)?;
        let sr = sr.ok_or(Error::InappropriateState)?;
        tls12_exporter(suite.hash, master, label, &cr, &sr, context, out);
        Ok(())
    }

    /// Feeds received TLS bytes.
    pub fn read_tls(&mut self, bytes: &[u8]) {
        self.inbuf.extend_from_slice(bytes);
    }

    /// Removes and returns bytes queued for transmission.
    pub fn write_tls(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outbuf)
    }

    /// Whether there are bytes queued for transmission.
    pub fn wants_write(&self) -> bool {
        !self.outbuf.is_empty()
    }

    /// Whether the handshake is still in progress.
    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected | State::Closed)
    }

    /// True once the handshake has actually completed: the client's Finished
    /// verified. Unlike `!is_handshaking()`, this stays `false` when the
    /// connection was closed (by an error or a peer alert) before completion,
    /// so it is the signal to base "peer authenticated" decisions on.
    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_completed
    }

    /// True once the peer's close_notify alert has been processed.
    ///
    /// After transport EOF, a `false` here means the TLS stream was cut
    /// without a graceful shutdown — for EOF-delimited application
    /// protocols that is a truncation attack indicator (RFC 5246 §7.2.1).
    pub fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }

    /// Sends application data (only valid once the handshake completes, and
    /// only until [`Self::send_close_notify`] — RFC 5246 §7.2.1 forbids
    /// sending anything after our own `close_notify`; both misuses are
    /// reported as `InappropriateState`).
    ///
    /// While a renegotiation is in flight the data is queued and sent under
    /// the new keys once it completes. That queue is bounded (1 MiB): a
    /// call that would overflow it queues nothing and fails with
    /// [`Error::RenegotiationBufferFull`], a transient condition — keep
    /// feeding the peer's records in until [`Self::is_renegotiating`]
    /// turns `false`, then retry.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.sent_close_notify {
            return Err(Error::InappropriateState);
        }
        if self.reneg.active && self.state != State::Closed {
            return self.reneg.queue_app_out(data);
        }
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        // Fragment to at most 2^14 bytes per record (RFC 5246 §6.2.1), or
        // to the client's `record_size_limit` when it sent one (RFC 8449 §4:
        // in TLS 1.2 the limit is the plaintext fragment length itself).
        let cap = super::client12::record_fragment_cap(self.peer_record_size_limit);
        // BEAST (TLS 1.0 CBC) mitigation: 1/n-1 record split of the first byte.
        // Applies to every chained-IV version — SSL 3.0 chains exactly like
        // TLS 1.0 — on the opt-in legacy path; TLS 1.1+ uses fresh explicit
        // IVs.
        #[cfg(feature = "tls-legacy")]
        if matches!(
            self.negotiated_version,
            ProtocolVersion::TLSv1_0 | ProtocolVersion::SSLv3
        ) && data.len() > 1
        {
            self.emit_encrypted(ContentType::ApplicationData, &data[..1])?;
            for chunk in data[1..].chunks(cap) {
                self.emit_encrypted(ContentType::ApplicationData, chunk)?;
            }
            return Ok(());
        }
        if data.len() <= cap {
            self.emit_encrypted(ContentType::ApplicationData, data)?;
        } else {
            for chunk in data.chunks(cap) {
                self.emit_encrypted(ContentType::ApplicationData, chunk)?;
            }
        }
        Ok(())
    }

    /// Test hook: emits one protected `application_data` record carrying all
    /// of `data`, bypassing the peer-limit fragmentation of
    /// `send_application_data`, to exercise the peer's RFC 8449 receive-side
    /// enforcement.
    #[cfg(test)]
    pub(crate) fn emit_unfragmented_application_data_for_test(
        &mut self,
        data: &[u8],
    ) -> Result<(), Error> {
        self.emit_encrypted(ContentType::ApplicationData, data)
    }

    /// RFC 8449 §4: a protected record whose plaintext exceeds the
    /// `record_size_limit` we echoed is a fatal `record_overflow`.
    fn check_inbound_record_size_limit(&self, plaintext_len: usize) -> Result<(), Error> {
        match self.inbound_record_size_limit {
            Some(limit) if plaintext_len > usize::from(limit) => Err(Error::RecordOverflow),
            _ => Ok(()),
        }
    }

    /// Removes and returns any received application plaintext.
    pub fn take_received_plaintext(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_in)
    }

    /// Borrow the application input and wire output without taking their allocations.
    pub(crate) fn stream_buffers(&mut self) -> (&mut Vec<u8>, &mut Vec<u8>) {
        (&mut self.app_in, &mut self.outbuf)
    }

    /// Queues a `close_notify` warning alert. Idempotent: a second call is a
    /// no-op. Afterwards [`Self::send_application_data`] is refused
    /// (RFC 5246 §7.2.1); the read side stays open for the peer's own
    /// `close_notify` and any data it sends before it.
    pub fn send_close_notify(&mut self) {
        if self.sent_close_notify {
            return;
        }
        self.sent_close_notify = true;
        // Behind any application data queued during a renegotiation.
        if self.reneg.active {
            self.reneg.close_pending = true;
            return;
        }
        let body = [1u8, AlertDescription::CloseNotify.as_u8()];
        let _ = self.emit_alert(&body);
    }

    /// Queues a fatal alert with `description` and closes the connection
    /// (see [`crate::tls::Connection::abort_with_alert`]).
    pub(crate) fn abort(&mut self, description: AlertDescription) {
        let _ = self.emit_alert(&[2u8, description.as_u8()]); // level = fatal
        self.close();
    }

    /// Parks the engine in [`State::Closed`]. A renegotiation still in
    /// flight dies with the connection: its unproven session state is
    /// discarded (the new master secret wiped) and the session it was
    /// replacing — the last one the peer actually authenticated — is what
    /// the accessors keep describing. The renegotiation bookkeeping is
    /// cleared with it, so a closed engine never looks like one that is
    /// still renegotiating (and still reading application data): what the
    /// caller queued for after the renegotiation is dropped unsent.
    ///
    /// An initial handshake that dies here leaves no session to describe:
    /// the client identity it was establishing is dropped.
    fn close(&mut self) {
        self.state = State::Closed;
        self.reneg.active = false;
        self.reneg.prev_peer_leaf = None;
        self.reneg.pending_app_out = Vec::new();
        self.reneg.close_pending = false;
        if let Some(mut prev) = self.replaced.take() {
            if let Some(m) = self.master.as_mut() {
                super::wipe(m);
            }
            self.suite = prev.suite;
            self.master = prev.master.take();
            self.client_random = prev.client_random;
            self.server_random = prev.server_random;
            self.group = prev.group;
            self.alpn_negotiated = prev.alpn_negotiated.take();
            self.peer_server_name = prev.peer_server_name.take();
            self.client_cert_chain = core::mem::take(&mut prev.client_cert_chain);
            self.client_leaf_key = None;
            self.peer_signature_scheme = prev.peer_signature_scheme;
            self.resumed = prev.resumed;
            self.ems_negotiated = prev.ems_negotiated;
            self.pending_client_crypter = None;
            self.pending_server_crypter = None;
        } else if !self.handshake_completed {
            self.client_cert_chain = Vec::new();
            self.client_leaf_key = None;
            self.resumed = false;
        }
    }

    /// Processes all buffered records, advancing the handshake.
    ///
    /// Once the peer's `close_notify` has been processed, everything received
    /// after it — records coalesced behind the alert or fed later — is
    /// discarded unread (RFC 5246 §7.2.1 ends the read side; RFC 8446 §6.1
    /// spells out "MUST be ignored", which the TLS 1.3 engines already do)
    /// rather than failing the cleanly closed connection with a fatal alert.
    pub fn process_new_packets(&mut self) -> Result<(), Error> {
        if self.received_close_notify {
            self.discard_input();
            return Ok(());
        }
        let r = self.process_buffered_records();
        if self.received_close_notify {
            self.discard_input();
            return r;
        }
        // One compaction per call (see `in_off`), on both the success and
        // the error path.
        if self.in_off != 0 {
            self.inbuf.drain(..self.in_off);
            self.in_off = 0;
        }
        r
    }

    /// Drops every received byte not yet handed to the state machine (see
    /// [`Self::process_new_packets`]).
    fn discard_input(&mut self) {
        core::mem::take(&mut self.inbuf).zeroize();
        self.in_off = 0;
        self.hs_pending.clear();
    }

    /// Drains every complete buffered record, advancing the state machine.
    /// The inbound read cursor is compacted by the caller.
    fn process_buffered_records(&mut self) -> Result<(), Error> {
        loop {
            match self.next_message() {
                Ok(Some(Incoming::Handshake(msg))) => {
                    if let Err(e) = self.handle_handshake(msg) {
                        self.fail(&e);
                        return Err(e);
                    }
                }
                Ok(Some(Incoming::ApplicationData)) => {
                    if !self.app_data_readable() {
                        let e = Error::UnexpectedMessage;
                        self.fail(&e);
                        return Err(e);
                    }
                }
                Ok(Some(Incoming::Alert(alert))) => {
                    // RFC 5246 §7.2.1: TLS 1.2 warning alerts other than
                    // close_notify are non-fatal.
                    match alert.description {
                        // A close_notify before the handshake completed is
                        // not a graceful shutdown: the peer was never
                        // authenticated (and a plaintext alert is trivially
                        // injectable). Fail the handshake hard so no caller
                        // mistakes the closed engine for a completed one.
                        AlertDescription::CloseNotify if !self.handshake_completed => {
                            self.close();
                            self.ccs_window_open = false;
                            return Err(Error::AlertReceived(AlertDescription::CloseNotify));
                        }
                        AlertDescription::CloseNotify => {
                            self.received_close_notify = true;
                            self.close();
                            return Ok(());
                        }
                        // Only at warning level: a fatal-level alert is fatal
                        // whatever its description (RFC 5246 §7.2.2).
                        AlertDescription::UserCanceled | AlertDescription::NoRenegotiation
                            if !alert.fatal =>
                        {
                            // The client declined our HelloRequest (RFC 5746
                            // §4.2): the session simply carries on.
                            if alert.description == AlertDescription::NoRenegotiation {
                                self.reneg.hello_request_pending = false;
                            }
                            continue;
                        }
                        _ => {
                            // Any other alert (fatal, or a warning we do not
                            // recognise as benign) ends the connection: park
                            // the engine in `Closed` so no further records
                            // are processed and writes are refused
                            // (RFC 5246 §7.2.2), matching the TLS 1.3 core.
                            self.close();
                            self.ccs_window_open = false;
                            return Err(Error::AlertReceived(alert.description));
                        }
                    }
                }
                Ok(None) => return Ok(()),
                Err(e) => {
                    self.fail(&e);
                    return Err(e);
                }
            }
        }
    }

    fn fail(&mut self, error: &Error) {
        let body = [2u8, alert_for(error).as_u8()];
        let _ = self.emit_alert(&body);
        self.close();
    }

    /// Writes a plaintext record straight to the outbound buffer. A
    /// handshake message longer than 2^14 bytes (a certificate chain of a
    /// few post-quantum certificates) spans several records, as RFC 5246
    /// §6.2.1 requires; unprotected records are not subject to the peer's
    /// `record_size_limit` (RFC 8449 §4). Each fragment is within the bound
    /// `write_record` enforces, so it cannot fail.
    ///
    /// During a renegotiation (RFC 5746) the handshake runs under the
    /// current write keys: once a `server_crypter` is installed, every
    /// record written here — the new handshake's messages and our
    /// ChangeCipherSpec — is protected under it instead, fragmented to the
    /// client's `record_size_limit`. A protection failure (the record
    /// sequence cap) is returned, and ends the handshake like any other
    /// error in it: the caller must not carry on with a flight the
    /// client will not see all of.
    fn write_plain_record(&mut self, ct: ContentType, payload: &[u8]) -> Result<(), Error> {
        if self.server_crypter.is_some() {
            let cap = super::client12::record_fragment_cap(self.peer_record_size_limit);
            for chunk in fragments(payload, cap) {
                self.emit_encrypted(ct, chunk)?;
            }
            return Ok(());
        }
        for chunk in fragments(payload, MAX_PLAINTEXT_FRAGMENT) {
            write_record(&mut self.outbuf, ct, self.negotiated_version, chunk)?;
        }
        Ok(())
    }

    /// Encrypts `payload` under the installed `server_crypter` and frames it.
    fn emit_encrypted(&mut self, ct: ContentType, payload: &[u8]) -> Result<(), Error> {
        let version = self.negotiated_version;
        let crypter = self
            .server_crypter
            .as_mut()
            .ok_or(Error::InappropriateState)?;
        crypter.encrypt_into(ct, version, payload, &mut self.outbuf)
    }

    /// Test-only: like [`Self::emit_encrypted`], but a CBC record is padded
    /// to the RFC 5246 §6.2.3.2 maximum, so a full 2^14-byte fragment
    /// produces a record past the `2^14 + 256` AEAD bound (the way a peer
    /// randomising its padding may). Exercises the client's CBC record cap.
    #[cfg(all(test, feature = "tls-legacy"))]
    pub(super) fn test_emit_encrypted_max_padding(
        &mut self,
        ct: ContentType,
        payload: &[u8],
    ) -> Result<(), Error> {
        let version = self.negotiated_version;
        let crypter = self
            .server_crypter
            .as_mut()
            .ok_or(Error::InappropriateState)?;
        let fragment = crypter.encrypt_max_padding(ct, version, payload)?;
        write_record(&mut self.outbuf, ct, version, &fragment)
    }

    /// Test-only: swaps the configuration (identity, renegotiation policy)
    /// of an established connection, to drive a renegotiation that presents
    /// a different certificate.
    #[cfg(test)]
    pub(super) fn test_replace_config(&mut self, config: ServerConfig12) {
        self.config = config;
    }

    /// Test-only: corrupts the `verify_data` the next renegotiation binds
    /// to, as a man in the middle splicing two connections would see it.
    #[cfg(test)]
    pub(super) fn test_corrupt_renegotiation_binding(&mut self) {
        if let Some(b) = self.reneg.server_verify_data.first_mut() {
            *b ^= 1;
        }
    }

    /// Test-only: fast-forwards the write sequence number, to reach the
    /// per-key record cap.
    #[cfg(test)]
    pub(super) fn test_set_write_seq(&mut self, seq: u64) {
        if let Some(RecordProtection::Aead(c)) = self.server_crypter.as_mut() {
            c.set_seq(seq);
        }
    }

    /// Test-only: whether any ephemeral key-exchange secret is still held.
    #[cfg(test)]
    pub(super) fn test_holds_ephemeral_keys(&self) -> bool {
        self.x25519.is_some() || self.p256.is_some() || self.p384.is_some() || self.p521.is_some()
    }

    /// Test-only: handshake bytes the engine still holds on to — the
    /// buffered transcript and the reassembly buffer's allocation.
    #[cfg(test)]
    pub(super) fn test_retained_handshake_bytes(&self) -> usize {
        self.transcript.buffered_len() + self.hs_pending.capacity()
    }

    /// Test-only: the limiter's clock, in seconds.
    #[cfg(test)]
    pub(super) fn test_set_renegotiation_clock(&mut self, now: u64) {
        self.test_reneg_now = Some(now);
    }

    /// Test-only: encrypt and emit an attacker-shaped record (any content
    /// type, any payload) under the server's outbound crypter. Used to drive
    /// hostile-peer hardening tests that need to inject post-handshake
    /// renegotiation prompts or other forbidden messages.
    #[cfg(test)]
    pub(super) fn test_emit_encrypted(
        &mut self,
        ct: ContentType,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.emit_encrypted(ct, payload)
    }

    /// Queues an alert (plaintext or encrypted depending on whether write keys
    /// are installed).
    fn emit_alert(&mut self, body: &[u8; 2]) -> Result<(), Error> {
        if self.server_crypter.is_some() {
            self.emit_encrypted(ContentType::Alert, body)
        } else {
            self.write_plain_record(ContentType::Alert, body)
        }
    }

    /// Ceiling on an inbound record's fragment length: `2^14 + 2048` once a
    /// CBC suite's read key is installed (RFC 5246 §6.2.3 — IV, MAC and up
    /// to 256 bytes of padding on a full fragment), `2^14 + 256` for AEAD
    /// suites and for the plaintext records before the client's CCS.
    fn inbound_fragment_cap(&self) -> usize {
        self.client_crypter
            .as_ref()
            .map_or(crate::tls::codec::MAX_FRAGMENT, |c| c.max_fragment_len())
    }

    /// Pulls the next decoded message from the inbound buffer.
    fn next_message(&mut self) -> Result<Option<Incoming>, Error> {
        loop {
            if let Some(msg) = self.pop_handshake() {
                return Ok(Some(Incoming::Handshake(msg)));
            }

            let max_fragment = self.inbound_fragment_cap();
            let Some(ParsedRecord {
                content_type,
                version,
                fragment: _,
                len,
            }) = read_record_with_max(&self.inbuf[self.in_off..], max_fragment)?
            else {
                return Ok(None);
            };
            // RFC 5246 §6.2.1: record `legacy_version` must be in
            // `0x0301..=0x0303`. Pre-TLS-1.0 codepoints (SSL 3.0 and below)
            // are downgrade attempts; unknown future codepoints are also
            // rejected.
            if !is_legal_record_version(version) {
                return Err(Error::UnsupportedVersion);
            }
            let mut header = [0u8; 5];
            header.copy_from_slice(&self.inbuf[self.in_off..self.in_off + 5]);
            // The fragment stays in `inbuf` (at `frag`) and is decrypted
            // there, in place; the read cursor moves past it now, so an
            // error below leaves nothing to re-read.
            let frag = self.in_off + 5..self.in_off + len;
            self.in_off += len;

            match content_type {
                ContentType::ChangeCipherSpec => {
                    // RFC 5246 §7.1: the only legal body is `[0x01]`. We only
                    // accept it in the middlebox-compat window, and only when
                    // we're waiting for the client's Finished (fresh or
                    // resumed) — and we have a pending read crypter ready.
                    //
                    // During a renegotiation the CCS itself is protected
                    // under the current read keys (RFC 5246 §6.1).
                    if !self.ccs_window_open {
                        return Err(Error::UnexpectedMessage);
                    }
                    let body = if let Some(c) = self.client_crypter.as_mut() {
                        let (_ct, r) =
                            c.decrypt_in_place(&header, &mut self.inbuf[frag.clone()])?;
                        frag.start + r.start..frag.start + r.end
                    } else {
                        frag.clone()
                    };
                    if self.inbuf[body] != [0x01] {
                        return Err(Error::UnexpectedMessage);
                    }
                    // RFC 5246 §7.1: exactly one CCS per direction.
                    if self.ccs_received {
                        return Err(Error::UnexpectedMessage);
                    }
                    let awaiting_finished = matches!(
                        self.state,
                        State::WaitClientFinished | State::WaitResumedClientFinished
                    );
                    // The pending read crypter is installed only after
                    // ClientKeyExchange (fresh) or right after CH (resumed).
                    // Receiving a CCS before that — e.g. while still in
                    // `WaitClientKeyExchange` or `WaitClientCertVerify` — is
                    // an out-of-order CCS and a protocol violation.
                    if !awaiting_finished || self.pending_client_crypter.is_none() {
                        return Err(Error::UnexpectedMessage);
                    }
                    // RFC 5246 §6.2.1: handshake messages MUST NOT span a
                    // change of cipher spec. Anything still in the
                    // reassembly buffer was read in plaintext; it must not
                    // be completed by (or consumed alongside) bytes read
                    // under the new key.
                    if !self.hs_pending.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    // Install the read crypter; the next handshake record
                    // (Finished) will be encrypted under it.
                    self.client_crypter = self.pending_client_crypter.take();
                    self.ccs_received = true;
                    continue;
                }
                ContentType::Handshake => {
                    let plain = if let Some(c) = self.client_crypter.as_mut() {
                        let (_ct, r) =
                            c.decrypt_in_place(&header, &mut self.inbuf[frag.clone()])?;
                        self.check_inbound_record_size_limit(r.len())?;
                        frag.start + r.start..frag.start + r.end
                    } else {
                        frag.clone()
                    };
                    // RFC 5246 §6.2.1 / RFC 8446 §5.1: zero-length handshake
                    // fragments MUST NOT be sent, protected or not — the
                    // rule the 1.3 core enforces in `ConnectionCore`.
                    if plain.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    self.append_handshake_range(plain)?;
                }
                ContentType::ApplicationData => {
                    let c = self
                        .client_crypter
                        .as_mut()
                        .ok_or(Error::UnexpectedMessage)?;
                    let (_ct, r) = c.decrypt_in_place(&header, &mut self.inbuf[frag.clone()])?;
                    self.check_inbound_record_size_limit(r.len())?;
                    // Only buffer application data once the handshake has
                    // completed (the client's Finished has verified). Before
                    // that the peer — under mTLS, its certificate — is not
                    // authenticated, so the plaintext must never reach
                    // `take_received_plaintext`, even on the error path.
                    // Mirrors `ConnectionCore::app_data_allowed` (1.3). A
                    // renegotiation keeps accepting it under the
                    // authenticated keys still in force (RFC 5246 §7.4.1.1).
                    if !self.app_data_readable() {
                        return Err(Error::UnexpectedMessage);
                    }
                    let plain = &mut self.inbuf[frag.start + r.start..frag.start + r.end];
                    self.app_in.extend_from_slice(plain);
                    // `app_in` holds the application's copy; the one the
                    // record was decrypted to must not outlive it in
                    // `inbuf`, which compaction never scrubs. A plain fill:
                    // on this bulk path `zeroize`'s word-by-word stores cost
                    // several times as much, and the buffer stays live, so
                    // these are no dead stores. The drop wipes the whole
                    // allocation for good.
                    plain.fill(0);
                    core::hint::black_box(plain);
                    return Ok(Some(Incoming::ApplicationData));
                }
                ContentType::Alert => {
                    let payload = if let Some(c) = self.client_crypter.as_mut() {
                        let (_ct, r) =
                            c.decrypt_in_place(&header, &mut self.inbuf[frag.clone()])?;
                        self.check_inbound_record_size_limit(r.len())?;
                        frag.start + r.start..frag.start + r.end
                    } else {
                        frag.clone()
                    };
                    return Ok(Some(parse_alert(&self.inbuf[payload])?));
                }
                _ => return Err(Error::UnexpectedMessage),
            }
        }
    }

    /// Appends handshake-message bytes to the reassembly buffer, enforcing
    /// [`MAX_HANDSHAKE_REASSEMBLY`]. `pop_handshake` only drains once a
    /// complete `4 + u24_len` message is present, so without this ceiling a
    /// peer could send a giant length-claim and slow-drip fragments that
    /// never complete, pinning up to ~16 MiB per connection pre-authentication.
    /// Mirrors `ConnectionCore::append_handshake_bytes` on the TLS 1.3 path.
    /// The bytes come from `inbuf` at `r` (a record decrypted in place),
    /// so the copy into the reassembly buffer is the only one.
    fn append_handshake_range(&mut self, r: core::ops::Range<usize>) -> Result<(), Error> {
        if self.hs_pending.len().saturating_add(r.len()) > MAX_HANDSHAKE_REASSEMBLY {
            return Err(Error::RecordOverflow);
        }
        self.hs_pending.extend_from_slice(&self.inbuf[r]);
        Ok(())
    }

    /// Removes one complete handshake message from the reassembly buffer.
    fn pop_handshake(&mut self) -> Option<Vec<u8>> {
        if self.hs_pending.len() < 4 {
            return None;
        }
        let len = ((self.hs_pending[1] as usize) << 16)
            | ((self.hs_pending[2] as usize) << 8)
            | self.hs_pending[3] as usize;
        let total = 4 + len;
        if self.hs_pending.len() < total {
            return None;
        }
        // The last buffered message: hand the buffer itself over, so that no
        // (peer-sized) capacity outlives it.
        if self.hs_pending.len() == total {
            return Some(core::mem::take(&mut self.hs_pending));
        }
        Some(self.hs_pending.drain(..total).collect())
    }

    fn handle_handshake(&mut self, msg: Vec<u8>) -> Result<(), Error> {
        let mut c = ReadCursor::new(&msg);
        let (msg_type, body) = read_handshake(&mut c)?;

        // RFC 5246 §7.4.1.1: `HelloRequest` is server-emitted only. A client
        // that sends one to us is misbehaving — reject in every state.
        if msg_type == hs_type::HELLO_REQUEST {
            return Err(Error::UnexpectedMessage);
        }

        match self.state {
            State::WaitClientHello => self.on_client_hello(msg_type, body, &msg),
            State::WaitClientCertificate => self.on_client_certificate(msg_type, body, &msg),
            State::WaitClientKeyExchange => self.on_client_key_exchange(msg_type, body, &msg),
            State::WaitClientCertVerify => self.on_client_cert_verify(msg_type, body, &msg),
            State::WaitClientFinished => self.on_client_finished(msg_type, body, &msg),
            State::WaitResumedClientFinished => {
                self.on_resumed_client_finished(msg_type, body, &msg)
            }
            // RFC 5246 §7.4.1: a `ClientHello` post-Connected is a
            // renegotiation attempt (RFC 5746).
            State::Connected if msg_type == hs_type::CLIENT_HELLO => {
                self.on_renegotiation_client_hello(body, &msg)
            }
            State::Connected | State::Closed => Err(Error::UnexpectedMessage),
        }
    }

    /// Whether application data may be delivered now: once connected, and
    /// during a renegotiation until the client's ChangeCipherSpec switches
    /// the read side to keys whose handshake is not yet authenticated.
    /// Never on a closed engine — a renegotiation that failed (or was cut
    /// short by an alert or [`Self::abort`]) does not leave the read side
    /// open.
    fn app_data_readable(&self) -> bool {
        match self.state {
            State::Connected => true,
            State::Closed => false,
            _ => self.reneg.active && !self.ccs_received,
        }
    }

    /// Whether the current session can be renegotiated: an established
    /// TLS 1.2 AEAD session (never the `tls-legacy` versions) that ran
    /// Extended Master Secret (RFC 7627 §6.2), with our side still open.
    fn renegotiation_eligible(&self) -> bool {
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return false;
        }
        self.state == State::Connected
            && self.handshake_completed
            && !self.reneg.active
            && !self.sent_close_notify
            && self.suite.is_some()
            && self.ems_negotiated
            && self.reneg.client_verify_data.len() == 12
    }

    /// Server-initiated TLS 1.2 renegotiation (RFC 5246 §7.4.1.1): queues a
    /// `HelloRequest` under the current keys. The client answers with a new
    /// ClientHello (which is then not counted against
    /// [`RenegotiationPolicy::client_limit`](crate::tls::RenegotiationPolicy::client_limit))
    /// or with a `no_renegotiation` warning, after which the session simply
    /// carries on. Repeated calls while a request is outstanding send
    /// nothing more.
    ///
    /// Errors with [`Error::InappropriateState`] unless
    /// [`ServerConfig12::renegotiation`] is enabled and the session is
    /// eligible: connected, TLS 1.2 with an AEAD suite (not a `tls-legacy`
    /// version), Extended Master Secret negotiated, no renegotiation in
    /// flight, no `close_notify` sent.
    pub fn renegotiate(&mut self) -> Result<(), Error> {
        if !self.config.renegotiation.enabled || !self.renegotiation_eligible() {
            return Err(Error::InappropriateState);
        }
        if self.reneg.hello_request_pending {
            return Ok(());
        }
        let hr = crate::tls::codec::handshake12::HelloRequest.encode();
        self.emit_encrypted(ContentType::Handshake, &hr)?;
        self.reneg.hello_request_pending = true;
        Ok(())
    }

    /// Completed renegotiations on this connection.
    pub fn renegotiation_count(&self) -> u32 {
        self.reneg.completed
    }

    /// Whether a renegotiation handshake is in flight.
    pub fn is_renegotiating(&self) -> bool {
        self.reneg.active
    }

    /// Client-initiated renegotiation requests received (accepted or not;
    /// those answering our `HelloRequest` are not counted).
    pub fn peer_renegotiation_requests(&self) -> u32 {
        self.reneg.peer_requests
    }

    /// Sticky: the client exceeded
    /// [`RenegotiationPolicy::client_limit`](crate::tls::RenegotiationPolicy::client_limit)
    /// (whatever the configured action).
    pub fn renegotiation_limit_exceeded(&self) -> bool {
        self.reneg.limit_exceeded
    }

    /// A `ClientHello` on an established connection: a renegotiation
    /// request (RFC 5746). Declined with a warning `no_renegotiation` alert
    /// (§4.4) when renegotiation is off or the session is not eligible (a
    /// bounded number of times, see [`Self::decline_renegotiation`]);
    /// otherwise rate-limited (client-initiated requests only) and run as a
    /// full handshake under the current keys.
    fn on_renegotiation_client_hello(&mut self, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        // After our close_notify nothing more goes out (RFC 5246 §7.2.1),
        // not even a refusal.
        if self.sent_close_notify {
            return Ok(());
        }
        let solicited = core::mem::take(&mut self.reneg.hello_request_pending);
        if !solicited {
            self.reneg.peer_requests = self.reneg.peer_requests.saturating_add(1);
        }
        if !self.config.renegotiation.enabled || !self.renegotiation_eligible() {
            return self.decline_renegotiation();
        }
        if !solicited && let Some(limit) = self.config.renegotiation.client_limit {
            let now = self.reneg_now();
            if self.reneg.limiter.record(limit, now) {
                self.reneg.limit_exceeded = true;
                match self.config.renegotiation.on_limit_exceeded {
                    crate::tls::RenegotiationLimitAction::Close => {
                        return Err(Error::RenegotiationLimitExceeded);
                    }
                    crate::tls::RenegotiationLimitAction::Refuse => {
                        return self.decline_renegotiation();
                    }
                    _ => {}
                }
            }
        }

        // Park the session-visible state (suite, master secret, randoms,
        // ALPN, SNI, the client's certificate) in `replaced`: the accessors
        // and the exporter keep reporting it until the new handshake's
        // client Finished verifies (see `ReplacedSession`), while the
        // engine's own fields are reset to carry the new handshake. The
        // record keys change at the ChangeCipherSpecs.
        let prev = ReplacedSession {
            suite: self.suite,
            master: self.master.take(),
            client_random: self.client_random,
            server_random: self.server_random,
            group: self.group,
            alpn_negotiated: self.alpn_negotiated.take(),
            peer_server_name: self.peer_server_name.take(),
            client_cert_chain: core::mem::take(&mut self.client_cert_chain),
            peer_signature_scheme: self.peer_signature_scheme.take(),
            resumed: self.resumed,
            ems_negotiated: self.ems_negotiated,
        };
        self.reneg.prev_peer_leaf = prev
            .client_cert_chain
            .first()
            .map(|leaf| crate::tls::reneg::leaf_pin(leaf));
        self.replaced = Some(prev);
        // The record-size limits are re-decided by the new hello (none
        // unless it offers one again, RFC 8449 §4).
        self.peer_record_size_limit = None;
        self.inbound_record_size_limit = None;
        self.reneg.active = true;
        self.state = State::WaitClientHello;
        self.transcript = Transcript::new();
        self.ccs_window_open = true;
        self.ccs_received = false;
        self.pending_client_crypter = None;
        self.pending_server_crypter = None;
        self.x25519 = None;
        self.p256 = None;
        self.p384 = None;
        self.p521 = None;
        self.group = None;
        self.peer_offered_reneg_info = false;
        self.peer_offered_record_size_limit = false;
        self.client_leaf_key = None;
        self.client_cert_verified = false;
        self.ske_scheme = None;
        self.cert_request_schemes = Vec::new();
        self.peer_offered_session_ticket = false;
        self.peer_offered_ocsp_staple = false;
        self.resumed = false;
        self.client_session_id = Vec::new();
        self.ems_negotiated = false;
        self.ems_session_hash = None;
        self.peer_offered_server_cert_type = false;
        self.peer_offered_client_cert_type = false;
        // The certificate types are re-negotiated from the new hello (RFC
        // 7250 §4.1): one that omits the extensions is back on X.509, not
        // on whatever the previous handshake settled.
        self.negotiated_server_cert_type = cert_type::X509;
        self.negotiated_client_cert_type = cert_type::X509;
        self.on_client_hello(hs_type::CLIENT_HELLO, body, raw)
    }

    /// RFC 5746 §4.4: answer a renegotiation request we do not take with a
    /// warning `no_renegotiation` alert; the session carries on.
    ///
    /// Within a budget ([`crate::tls::reneg::DECLINE_LIMIT`]): a client
    /// that keeps sending ClientHellos it has been refused is not
    /// negotiating anything, and each reply is an encrypted alert parked
    /// in `outbuf` for a 4-byte request. Past the budget the request is a
    /// fatal `unexpected_message`, as a ClientHello on an established
    /// connection is for a server that does not renegotiate at all.
    fn decline_renegotiation(&mut self) -> Result<(), Error> {
        let now = self.reneg_now();
        if self
            .reneg
            .decline_limiter
            .record(crate::tls::reneg::DECLINE_LIMIT, now)
        {
            return Err(Error::UnexpectedMessage);
        }
        let alert = [1u8, AlertDescription::NoRenegotiation.as_u8()]; // level = warning
        self.emit_alert(&alert)
    }

    /// The limiter's clock (wall-clock seconds), or `None` without one.
    fn reneg_now(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(t) = self.test_reneg_now {
            return Some(t);
        }
        crate::tls::reneg::now_secs()
    }

    /// Leaves renegotiation mode, the client's `Finished` having verified:
    /// commits the new session (the replaced one is dropped, its master
    /// secret wiped) and sends the application data (and any
    /// `close_notify`) the caller queued meanwhile.
    fn end_renegotiation(&mut self) -> Result<(), Error> {
        self.replaced = None;
        self.reneg.active = false;
        self.reneg.prev_peer_leaf = None;
        self.reneg.completed = self.reneg.completed.saturating_add(1);
        let queued = core::mem::take(&mut self.reneg.pending_app_out);
        if !queued.is_empty() {
            // `send_application_data` refuses after our close_notify; the
            // data was queued before it.
            let closing = core::mem::replace(&mut self.sent_close_notify, false);
            let r = self.send_application_data(&queued);
            self.sent_close_notify = closing;
            r?;
        }
        if core::mem::take(&mut self.reneg.close_pending) {
            let body = [1u8, AlertDescription::CloseNotify.as_u8()];
            self.emit_alert(&body)?;
        }
        Ok(())
    }

    fn on_client_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::CLIENT_HELLO {
            return Err(Error::UnexpectedMessage);
        }
        // RFC 5246 §7.4.1.2: `SessionID<0..32>`. The shared codec rejects a
        // longer one with `decode_error` before anything could echo it back
        // (RFC 5077 §3.4 makes us echo it on resumption, and an oversized
        // echo is itself a protocol violation).
        let ch = ClientHello::decode(body)?;
        self.client_session_id = ch.session_id.clone();

        // Version negotiation. Our engine tops out at TLS 1.2; a TLS 1.3
        // client keeps `legacy_version = 0x0303` and advertises 1.3 via
        // `supported_versions` (handled below). The client's maximum is its
        // `legacy_version`; we negotiate the highest version both sides
        // support (capped at our configured ceiling, at most 0x0303), and
        // refuse if that falls below our configured floor.
        #[cfg(feature = "tls-legacy")]
        let ceiling = self.config.max_version.as_u16().min(0x0303);
        #[cfg(not(feature = "tls-legacy"))]
        let ceiling = 0x0303u16;
        let neg_version = ch.legacy_version.min(ceiling);
        #[cfg(feature = "tls-legacy")]
        let floor = self.config.min_version.as_u16();
        #[cfg(not(feature = "tls-legacy"))]
        let floor = 0x0303u16;
        if neg_version < floor {
            return Err(Error::UnsupportedVersion);
        }

        // RFC 7507 §3: `TLS_FALLBACK_SCSV` (0x5600) says the client
        // deliberately downgraded because a previous, higher-version attempt
        // failed. If we can in fact negotiate a version above the one this
        // ClientHello asks for, the failure it retried past was not ours —
        // it is the signature of an in-path attacker forcing retries — and
        // the server MUST respond with `inappropriate_fallback`.
        //
        // Two ways we can be above `neg_version`: this engine was reached via
        // `ServerConnectionAuto`, which strips a TLS 1.3 ClientHello and sets
        // `supports_tls13` (so 1.3 was available), or the opt-in legacy path
        // negotiated a version below our configured ceiling. The check runs
        // before the legacy dispatch so both handlers are covered.
        if ch
            .cipher_suites
            .contains(&crate::tls::codec::CipherSuite(0x5600))
            && (self.config.supports_tls13 || neg_version < ceiling)
        {
            return Err(Error::InappropriateFallback);
        }

        // A renegotiation stays at TLS 1.2 (only 1.2 sessions are
        // renegotiated) and MUST NOT carry the
        // `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746 §3.7).
        if self.reneg.active
            && (neg_version != 0x0303
                || ch
                    .cipher_suites
                    .contains(&crate::tls::codec::CipherSuite(0x00ff)))
        {
            return Err(Error::HandshakeFailure);
        }

        // TLS 1.0/1.1 take the opt-in legacy handshake path (separate from the
        // AEAD 1.2 flow below).
        #[cfg(feature = "tls-legacy")]
        if neg_version < 0x0303 {
            return self.on_client_hello_legacy(ch, raw, neg_version);
        }

        // RFC 8446 §4.1.3: validate the structure of `supported_versions`
        // if present (the parser rejects malformed encodings), then ignore
        // its content — we always embed the downgrade sentinel in
        // `server_random` regardless of whether the client advertised
        // TLS 1.3, so an in-path attacker that strips the extension cannot
        // hide the downgrade from a 1.3-aware client.
        if let Some(body) = ext::find(&ch.extensions, ExtensionType::SUPPORTED_VERSIONS) {
            let _ = ext::client_offers_tls13(body)?;
        }

        // RFC 7250 §4.2: certificate-type negotiation, before anything is
        // committed to the transcript (a no-overlap offer is refused).
        self.negotiate_cert_types(&ch.extensions)?;

        // RFC 5246 §7.4.1.4.1: TLS 1.2 ClientHello MUST carry
        // `signature_algorithms`. (Required regardless of resumption: we may
        // fall back to a fresh handshake if the ticket is bad.)
        let sig_algs = ext::find(&ch.extensions, ExtensionType::SIGNATURE_ALGORITHMS)
            .ok_or(Error::HandshakeFailure)?;
        let offered = ext::parse_signature_algorithms(sig_algs)?;
        // A key with no TLS 1.2 scheme (secp256k1 / SM2 / Brainpool) is a
        // configuration error (`UnsupportedKeyType`), distinct from a client
        // that merely does not accept ours (`HandshakeFailure`).
        self.ske_scheme = Some(self.config.signature_scheme(&offered)?);

        // `supported_groups` must include at least one group we can complete.
        let groups_body = ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS)
            .ok_or(Error::HandshakeFailure)?;
        let groups = parse_supported_groups(groups_body)?;
        // Server preference: the engine's own order (`GROUPS_12`).
        let group = GROUPS_12
            .into_iter()
            .find(|g| groups.contains(g))
            .ok_or(Error::HandshakeFailure)?;

        // RFC 4492 §5.1.2: `ec_point_formats` must include `uncompressed` (0).
        let epf = ext::find(&ch.extensions, ExtensionType::EC_POINT_FORMATS)
            .ok_or(Error::HandshakeFailure)?;
        let fmts = ext::parse_ec_point_formats(epf)?;
        if !fmts.contains(&0u8) {
            return Err(Error::HandshakeFailure);
        }

        // SNI: stash the host_name the client offered (RFC 6066 §3) so multi-
        // tenant servers can route on it. Mirrors the TLS 1.3 path in
        // server.rs::on_client_hello.
        if let Some(sni_body) = ext::find(&ch.extensions, ExtensionType::SERVER_NAME) {
            self.peer_server_name = ext::parse_server_name(sni_body)?;
        }

        // ALPN: if both sides have a non-empty offer, pick the first of OUR
        // preferences that's in the client's list. No overlap => fail.
        if let Some(alpn_body) = ext::find(&ch.extensions, ExtensionType::ALPN) {
            let offered_alpn = ext::parse_alpn(alpn_body)?;
            if !self.config.alpn_protocols.is_empty() {
                let pick = self
                    .config
                    .alpn_protocols
                    .iter()
                    .find(|p| offered_alpn.iter().any(|o| o == *p))
                    .ok_or(Error::NoApplicationProtocol)?;
                self.alpn_negotiated = Some(pick.clone());
            }
        }

        // record_size_limit (RFC 8449): the client's value bounds what we
        // send; when we echo our own (configured) value it binds what the
        // client sends under the keys this handshake establishes. §4: a
        // server MUST NOT enforce the protocol maximum on the client's value
        // (it may be enabled by an extension or version we do not
        // understand), so it is clamped rather than rejected; only a value
        // below 64 is `illegal_parameter`.
        if let Some(rsl_body) = ext::find(&ch.extensions, ExtensionType::RECORD_SIZE_LIMIT) {
            let limit = ext::parse_record_size_limit_server(rsl_body)?;
            self.peer_offered_record_size_limit = true;
            self.peer_record_size_limit = Some(limit);
            self.inbound_record_size_limit = self.config.record_size_limit;
        }

        // RFC 6066 §8: detect OCSP-stapling opt-in. We accept the body
        // shape unconditionally and remember the offer; the SH echo and the
        // `CertificateStatus` emission below are both gated on this flag and
        // on `config.stapled_ocsp_response` being set.
        if let Some(sr_body) = ext::find(&ch.extensions, ExtensionType::STATUS_REQUEST) {
            ext::parse_status_request(sr_body)?;
            self.peer_offered_ocsp_staple = true;
        }

        // RFC 5746 §3.6: echo `renegotiation_info` iff the peer signalled
        // secure renegotiation — through the extension, or through the
        // `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` pseudo-suite (0x00FF), which
        // is what OpenSSL clients before 3.2 send on an initial handshake
        // instead of the extension. A strict client that signalled either
        // way and gets no echo aborts with "unsafe legacy renegotiation
        // disabled".
        //
        // On a renegotiation (§3.7) the extension is mandatory and MUST
        // carry the replaced handshake's `client_verify_data`; anything else
        // is a `handshake_failure` — the binding that defeats the RFC 5746
        // prefix-injection attack.
        let reneg_info = ext::find(&ch.extensions, ExtensionType::RENEGOTIATION_INFO)
            .map(ext::parse_renegotiation_info)
            .transpose()?;
        if self.reneg.active {
            let inner = reneg_info.ok_or(Error::HandshakeFailure)?;
            if !RenegState::binding_matches(&self.reneg.client_verify_data, &inner) {
                return Err(Error::HandshakeFailure);
            }
            self.peer_offered_reneg_info = true;
        } else if let Some(inner) = reneg_info {
            if !inner.is_empty() {
                return Err(Error::HandshakeFailure);
            }
            self.peer_offered_reneg_info = true;
        }
        if ch
            .cipher_suites
            .contains(&crate::tls::codec::CipherSuite(0x00ff))
        {
            self.peer_offered_reneg_info = true;
        }

        // RFC 7627 §5.1: client may offer `extended_master_secret`
        // (empty body). When present and well-formed we elect to echo it,
        // switching the master-secret derivation. Modern clients (rustls,
        // BoringSSL, OpenSSL, NSS) require EMS by default.
        #[cfg(test)]
        let echo_ems = !self.test_force_no_ems;
        #[cfg(not(test))]
        let echo_ems = true;
        let client_offered_ems = if let Some(ems_body) =
            ext::find(&ch.extensions, ExtensionType::EXTENDED_MASTER_SECRET)
        {
            ext::parse_extended_master_secret(ems_body)?;
            if echo_ems {
                self.ems_negotiated = true;
            }
            true
        } else {
            false
        };
        // RFC 7627 §5.3: when EMS is required (the default) and the
        // client failed to offer it, abort. Without EMS the master
        // secret isn't bound to the handshake transcript, enabling the
        // triple-handshake family of cross-protocol attacks (TLS-3
        // audit finding).
        //
        // A renegotiation requires EMS whatever the setting (RFC 7627 §6.2:
        // the triple-handshake defence; the replaced session ran it too, see
        // `renegotiation_eligible`).
        if (self.config.require_ems && !client_offered_ems)
            || (self.reneg.active && !self.ems_negotiated)
        {
            return Err(Error::HandshakeFailure);
        }

        // RFC 5077 §3.1: the client advertises ticket support via the
        // `session_ticket` extension. An empty body = "support, no ticket";
        // non-empty = "please resume this ticket".
        let ticket_ext = ext::find(&ch.extensions, ExtensionType::SESSION_TICKET);
        self.peer_offered_session_ticket = ticket_ext.is_some();

        // Attempt resumption only if a ticket key is configured, the client
        // presented a non-empty ticket, and we can decrypt + parse it into a
        // suite we still support (matching the client's offered list).
        // A renegotiation is always a full handshake.
        let resume = ticket_ext
            .filter(|t| !t.is_empty() && !self.reneg.active)
            .and_then(|t| self.try_resume(t, &ch.cipher_suites));

        // RFC 7627 §5.3, with the current handshake's EMS status
        // (`self.ems_negotiated`) set from the client's CH extension and our
        // willingness to echo it:
        //  - a session that used EMS and a ClientHello without it: the
        //    server "MUST abort the handshake" — an attacker stripping the
        //    extension to drive the session back to the legacy derivation;
        //  - a session that did NOT use EMS and a ClientHello offering it:
        //    the server "MUST NOT resume the session" but "SHOULD fall back
        //    to a full handshake" — the client upgraded, which is not an
        //    attack, so the ticket is simply ignored.
        if let Some(rs) = resume.as_ref()
            && rs.ems_used
            && !self.ems_negotiated
        {
            return Err(Error::IllegalParameter);
        }
        let resume = resume.filter(|rs| rs.ems_used || !self.ems_negotiated);

        if let Some(rs) = resume {
            // RESUMED HANDSHAKE PATH (RFC 5077 §3.4).
            self.transcript.set_alg(rs.suite.hash);
            self.transcript.update(raw);

            let mut server_random: Random = [0u8; 32];
            self.rng.fill_bytes(&mut server_random);
            // RFC 8446 §4.1.3: ONLY a TLS-1.3-capable server that negotiates
            // TLS 1.2 embeds the `DOWNGRD\x01` sentinel — it tells a 1.3-aware
            // client "I support 1.3 but we're at 1.2", which the client treats
            // as an attack. A pinned (pure) 1.2 server MUST NOT set it, or every
            // 1.3-capable client would abort. Gated on the deployment's 1.3
            // support (set when this engine is a version-spanning server's
            // downgrade target).
            if self.config.supports_tls13 {
                apply_downgrade_sentinel(&mut server_random);
            }

            self.suite = Some(rs.suite);
            self.client_random = Some(ch.random);
            self.server_random = Some(server_random);
            self.master = Some(rs.master_secret);
            self.resumed = true;
            // Resumption carries the issuing handshake's client identity
            // forward: restore the leaf so `peer_certificates()` reflects it.
            self.client_cert_chain = rs.client_leaf.iter().cloned().collect();

            if let Some(kl) = self.config.key_log.as_ref() {
                kl.log("CLIENT_RANDOM", &ch.random, &rs.master_secret);
            }

            // Derive a fresh key_block from the recovered master_secret and
            // the new randoms.
            let cr = ch.random;
            let sr = server_random;
            let (client_crypter, server_crypter) = RecordCrypter12::derive_pair(
                rs.suite.hash,
                rs.suite.aead,
                rs.suite.key_len,
                &rs.master_secret,
                &sr,
                &cr,
            );
            self.pending_client_crypter = Some(client_crypter.into());
            self.pending_server_crypter = Some(server_crypter.into());

            // SH (without echoing session_ticket — signals resumption to client).
            self.send_server_hello()?;

            // Our CCS + Finished, encrypted under the new server crypter.
            self.write_plain_record(ContentType::ChangeCipherSpec, &[0x01])?;
            self.server_crypter = self.pending_server_crypter.take();

            let th = self.transcript.current_hash();
            let verify_data = finished_verify_data(
                rs.suite.hash,
                &rs.master_secret,
                b"server finished",
                th.as_slice(),
            );
            let finished = build_finished(&verify_data);
            self.transcript.update(&finished);
            self.emit_encrypted(ContentType::Handshake, &finished)?;
            self.reneg.server_verify_data = verify_data.to_vec();

            self.state = State::WaitResumedClientFinished;
            return Ok(());
        }

        // FRESH HANDSHAKE PATH.
        let sig_kind = self.config.sig_kind();
        let candidates: Vec<SuiteParams12> = self
            .config
            .suite_preference_12()
            .into_iter()
            .filter(|p| p.sig_kind == sig_kind)
            .collect();
        let suite = super::choose_suite(
            &candidates,
            |p| p.suite,
            &ch.cipher_suites,
            self.config.prefer_client_order,
        )
        .ok_or(Error::HandshakeFailure)?;

        // Pin the transcript hash now that we know the suite.
        self.transcript.set_alg(suite.hash);
        self.transcript.update(raw);

        // Server random. RFC 8446 §4.1.3: embed the `DOWNGRD\x01` downgrade
        // sentinel ONLY when this deployment is TLS-1.3-capable (a
        // version-spanning server that negotiated down to 1.2). A pinned 1.2
        // server must NOT set it, or 1.3-capable clients abort the handshake.
        let mut server_random: Random = [0u8; 32];
        self.rng.fill_bytes(&mut server_random);
        if self.config.supports_tls13 {
            apply_downgrade_sentinel(&mut server_random);
        }

        self.suite = Some(suite);
        self.group = Some(group);
        self.client_random = Some(ch.random);
        self.server_random = Some(server_random);

        // Emit the server flight: SH, Certificate, SKE, [CertificateRequest],
        // ServerHelloDone. Per RFC 5246 §7.3, CertificateRequest comes
        // AFTER ServerKeyExchange and BEFORE ServerHelloDone.
        self.send_server_hello()?;
        self.send_certificate()?;
        // RFC 6066 §8: `CertificateStatus` (type 22) is sent right after
        // `Certificate`, before `ServerKeyExchange`. We only get here when
        // we echoed `status_request` in SH (gated on both peer offer and
        // configured staple), so emit the staple unconditionally now.
        if self.peer_offered_ocsp_staple && self.config.stapled_ocsp_response.is_some() {
            self.send_certificate_status()?;
        }
        self.send_server_key_exchange()?;
        if self.config.client_auth.is_some() {
            self.send_certificate_request()?;
        }
        self.send_server_hello_done()?;

        // mTLS: the client's first message after our SHDone is Certificate.
        self.state = if self.config.client_auth.is_some() {
            State::WaitClientCertificate
        } else {
            State::WaitClientKeyExchange
        };
        Ok(())
    }

    /// Opt-in TLS 1.0/1.1 ClientHello handler. Selects a legacy CBC suite,
    /// emits the server flight (`ServerHello` carrying the negotiated version,
    /// `Certificate`, optional `CertificateStatus` (RFC 6066 OCSP stapling),
    /// `ServerKeyExchange` for ECDHE, optional `CertificateRequest`,
    /// `ServerHelloDone`), and transitions to `WaitClientKeyExchange`. The
    /// legacy path deliberately omits session tickets.
    #[cfg(feature = "tls-legacy")]
    fn on_client_hello_legacy(
        &mut self,
        ch: ClientHello,
        raw: &[u8],
        neg_version: u16,
    ) -> Result<(), Error> {
        // Every legacy CBC suite here is RSA-authenticated; an ECDSA server
        // key cannot satisfy any of them.
        if self.config.sig_kind() != SigKind::Rsa {
            return Err(Error::HandshakeFailure);
        }
        self.negotiated_version = ProtocolVersion::from_u16(neg_version);
        self.client_offered_version = ch.legacy_version;
        let is_ssl3 = self.negotiated_version == ProtocolVersion::SSLv3;

        // Pick the strongest legacy suite the client also offered. SSL 3.0 has
        // no SHA-256 CBC suites (those are TLS 1.2+), so exclude them there.
        let candidates: Vec<LegacyCbcSuite> = self
            .config
            .suite_preference_legacy()
            .into_iter()
            .filter(|p| !(is_ssl3 && p.mac == CbcMacAlg::Sha256))
            .collect();
        let ls = super::choose_suite(
            &candidates,
            |p| p.suite,
            &ch.cipher_suites,
            self.config.prefer_client_order,
        )
        .ok_or(Error::HandshakeFailure)?;

        if let Some(sni_body) = ext::find(&ch.extensions, ExtensionType::SERVER_NAME) {
            self.peer_server_name = ext::parse_server_name(sni_body)?;
        }

        // RFC 7250 is defined for every extension-capable version: settle
        // the certificate types exactly as on the 1.2 path.
        self.negotiate_cert_types(&ch.extensions)?;

        // RFC 6066 §8 (OCSP stapling) predates TLS 1.2: remember the offer so
        // the legacy ServerHello echoes it and a `CertificateStatus` follows
        // `Certificate` whenever a staple is configured.
        if let Some(sr_body) = ext::find(&ch.extensions, ExtensionType::STATUS_REQUEST) {
            ext::parse_status_request(sr_body)?;
            self.peer_offered_ocsp_staple = true;
        }

        // RFC 7627 applies to TLS 1.0/1.1 as well: echo `extended_master_secret`
        // when the client offers it and derive the master secret from the
        // `MD5 || SHA-1` session hash with the version's PRF (§3/§4). The
        // extension is undefined for SSL 3.0 and never echoed there.
        // `require_ems` (the default) is enforced exactly as on the 1.2 path,
        // which makes SSL 3.0 — where EMS cannot be negotiated — refusable
        // unless the deployment opted out.
        #[cfg(test)]
        let echo_ems = !self.test_force_no_ems;
        #[cfg(not(test))]
        let echo_ems = true;
        let client_offered_ems =
            match ext::find(&ch.extensions, ExtensionType::EXTENDED_MASTER_SECRET) {
                Some(ems_body) => {
                    ext::parse_extended_master_secret(ems_body)?;
                    true
                }
                None => false,
            };
        if self.config.require_ems && (!client_offered_ems || is_ssl3) {
            return Err(Error::HandshakeFailure);
        }
        self.ems_negotiated = client_offered_ems && echo_ems && !is_ssl3;

        // RFC 5746: the client signals secure renegotiation support either via
        // the `renegotiation_info` extension or the `TLS_EMPTY_RENEGOTIATION_-
        // INFO_SCSV` pseudo-suite (0x00FF). When signalled we MUST echo
        // `renegotiation_info` in our ServerHello — strict clients (OpenSSL)
        // abort with `handshake_failure` otherwise.
        //
        // The legacy path only ever runs an initial handshake (a
        // renegotiation stays at TLS 1.2, refused above), so RFC 5746 §3.6
        // applies: the extension MUST be well-formed with an empty
        // `renegotiated_connection`, else `handshake_failure` — as on the
        // 1.2 path.
        let reneg_info = ext::find(&ch.extensions, ExtensionType::RENEGOTIATION_INFO)
            .map(ext::parse_renegotiation_info)
            .transpose()?;
        if reneg_info.as_ref().is_some_and(|inner| !inner.is_empty()) {
            return Err(Error::HandshakeFailure);
        }
        self.peer_offered_reneg_info = reneg_info.is_some()
            || ch
                .cipher_suites
                .contains(&crate::tls::codec::CipherSuite(0x00ff));

        // ECDHE suites need a mutually supported group + uncompressed point
        // format; static-RSA needs neither.
        let group = if ls.kx == LegacyKx::EcdheRsa {
            let groups_body = ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS)
                .ok_or(Error::HandshakeFailure)?;
            let groups = parse_supported_groups(groups_body)?;
            let g = GROUPS_12
                .into_iter()
                .find(|g| groups.contains(g))
                .ok_or(Error::HandshakeFailure)?;
            let epf = ext::find(&ch.extensions, ExtensionType::EC_POINT_FORMATS)
                .ok_or(Error::HandshakeFailure)?;
            if !ext::parse_ec_point_formats(epf)?.contains(&0u8) {
                return Err(Error::HandshakeFailure);
            }
            Some(g)
        } else {
            None
        };

        // Legacy Finished hashes MD5||SHA1 of the raw transcript; pin a defined
        // alg anyway so any incidental `current_hash()` cannot panic.
        self.transcript.set_alg(crate::tls::crypto::HashAlg::Sha256);
        self.transcript.update(raw);

        let mut server_random: Random = [0u8; 32];
        self.rng.fill_bytes(&mut server_random);
        // RFC 8446 §4.1.3: a server that supports TLS 1.2 and negotiates
        // TLS 1.1 or below MUST set the `DOWNGRD\x00` sentinel in the last 8
        // bytes of `server_random`, so a client that really offered 1.2/1.3
        // can detect the downgrade. A server whose `max_version` is below 1.2
        // does not support 1.2, so it must NOT set it: a 1.2/1.3-capable
        // client would otherwise abort a legitimate negotiation.
        if self.config.max_version.as_u16() >= 0x0303 || self.config.supports_tls13 {
            apply_downgrade_sentinel_legacy(&mut server_random);
        }

        self.legacy_suite = Some(ls);
        self.group = group;
        self.client_random = Some(ch.random);
        self.server_random = Some(server_random);

        self.send_server_hello_legacy(ls)?;
        self.send_certificate()?;
        // RFC 6066 §8: `CertificateStatus` sits right after `Certificate`;
        // emitted iff the ServerHello echoed `status_request`.
        if self.peer_offered_ocsp_staple && self.config.stapled_ocsp_response.is_some() {
            self.send_certificate_status()?;
        }
        if ls.kx == LegacyKx::EcdheRsa {
            self.send_server_key_exchange_legacy(group.expect("ecdhe group set"))?;
        }
        // mTLS (RFC 5246 §7.4.4): request a client certificate when configured.
        // The TLS 1.0/1.1 CertificateRequest carries no signature_algorithms.
        if self.config.client_auth.is_some() {
            self.send_certificate_request_legacy()?;
        }
        self.send_server_hello_done()?;

        self.state = if self.config.client_auth.is_some() {
            State::WaitClientCertificate
        } else {
            State::WaitClientKeyExchange
        };
        Ok(())
    }

    /// Emits a TLS 1.0/1.1 `CertificateRequest` (RFC 4346 §7.4.4): cert types
    /// (rsa_sign + ecdsa_sign) and an empty CA list. Unlike TLS 1.2 there is no
    /// `supported_signature_algorithms` field.
    #[cfg(feature = "tls-legacy")]
    fn send_certificate_request_legacy(&mut self) -> Result<(), Error> {
        let mut msg = alloc::vec![hs_type::CERTIFICATE_REQUEST];
        with_len_u24(&mut msg, |b| {
            // certificate_types<1..2^8-1>: rsa_sign (1), ecdsa_sign (64).
            b.push(2);
            b.push(1);
            b.push(64);
            // certificate_authorities<0..2^16-1>: empty.
            b.push(0);
            b.push(0);
        });
        self.transcript.update(&msg);
        self.write_plain_record(ContentType::Handshake, &msg)?;
        Ok(())
    }

    /// Emits the legacy `ServerHello` carrying the negotiated `server_version`
    /// and only the extensions a pre-1.2 peer expects (ec_point_formats for
    /// ECDHE).
    #[cfg(feature = "tls-legacy")]
    fn send_server_hello_legacy(&mut self, ls: LegacyCbcSuite) -> Result<(), Error> {
        let sr = self.server_random.expect("server_random set");
        let mut extensions: Vec<(ExtensionType, Vec<u8>)> = Vec::new();
        // RFC 5746 §3.6: echo `renegotiation_info` (empty) when the client
        // signalled secure renegotiation (via the extension or the SCSV).
        if self.peer_offered_reneg_info {
            extensions.push(ext::renegotiation_info_empty());
        }
        if ls.kx == LegacyKx::EcdheRsa {
            extensions.push(ext::ec_point_formats());
        }
        // RFC 7627 §5.1: echo `extended_master_secret` when negotiated.
        if self.ems_negotiated {
            extensions.push(ext::extended_master_secret_empty());
        }
        // RFC 6066 §8: echo an empty `status_request` iff the client offered
        // it AND a staple is configured — the echo commits us to sending a
        // `CertificateStatus`.
        if self.peer_offered_ocsp_staple && self.config.stapled_ocsp_response.is_some() {
            extensions.push(ext::status_request_sh_ack());
        }
        self.push_cert_type_selections(&mut extensions);
        let sh = ServerHello {
            random: sr,
            session_id: Vec::new(),
            cipher_suite: ls.suite,
            extensions,
        }
        .encode_versioned(self.negotiated_version.as_u16());
        self.transcript.update(&sh);
        self.write_plain_record(ContentType::Handshake, &sh)?;
        Ok(())
    }

    /// Emits a TLS 1.0/1.1 ECDHE `ServerKeyExchange`: the EC params signed with
    /// raw PKCS#1 v1.5 over `MD5(params) || SHA1(params)` (no DigestInfo, no
    /// SignatureAndHashAlgorithm).
    #[cfg(feature = "tls-legacy")]
    fn send_server_key_exchange_legacy(&mut self, group: NamedGroup) -> Result<(), Error> {
        let cr = self.client_random.expect("client_random set");
        let sr = self.server_random.expect("server_random set");
        let point: Vec<u8> = match group {
            NamedGroup::X25519 => {
                let sk = X25519PrivateKey::generate(&mut self.rng);
                let pk = sk.public_key().to_vec();
                self.x25519 = Some(sk);
                pk
            }
            NamedGroup::SECP256R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut self.rng);
                let pk = sk.public_key().to_sec1();
                self.p256 = Some(sk);
                pk
            }
            NamedGroup::SECP384R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P384, &mut self.rng);
                let pk = sk.public_key().to_sec1();
                self.p384 = Some(sk);
                pk
            }
            NamedGroup::SECP521R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P521, &mut self.rng);
                let pk = sk.public_key().to_sec1();
                self.p521 = Some(sk);
                pk
            }
            _ => return Err(Error::HandshakeFailure),
        };
        let to_sign = signed_message(&cr, &sr, group, &point);
        let mut t = Vec::with_capacity(36);
        t.extend_from_slice(Md5::digest(&to_sign).as_ref());
        t.extend_from_slice(Sha1::digest(&to_sign).as_ref());
        let signature = match &self.config.key {
            ServerKey::Rsa(k) => k
                .sign_pkcs1v15_prehashed(&t)
                .map_err(|_| Error::HandshakeFailure)?,
            _ => return Err(Error::HandshakeFailure),
        };
        let ske = ServerKeyExchange {
            group,
            point,
            scheme: SignatureScheme(0),
            signature,
        }
        .encode_legacy();
        self.transcript.update(&ske);
        self.write_plain_record(ContentType::Handshake, &ske)?;
        Ok(())
    }

    /// TLS 1.0/1.1 `ClientKeyExchange` handler: recover the premaster (ECDHE
    /// shared secret or static-RSA-decrypted block), derive the legacy master
    /// secret + CBC key block, and stash the directional crypters.
    #[cfg(feature = "tls-legacy")]
    fn on_client_key_exchange_legacy(
        &mut self,
        ls: LegacyCbcSuite,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CLIENT_KEY_EXCHANGE {
            return Err(Error::UnexpectedMessage);
        }
        let premaster: Vec<u8> = match ls.kx {
            LegacyKx::EcdheRsa => {
                let cke = ClientKeyExchange::decode(body)?;
                let group = self.group.expect("group set");
                match group {
                    NamedGroup::X25519 => {
                        let sk = self.x25519.take().ok_or(Error::InappropriateState)?;
                        let peer: [u8; 32] =
                            cke.point.as_slice().try_into().map_err(|_| Error::Decode)?;
                        sk.diffie_hellman(&peer)
                            .map_err(|_| Error::IllegalParameter)?
                            .to_vec()
                    }
                    NamedGroup::SECP256R1 => {
                        let sk = self.p256.take().ok_or(Error::InappropriateState)?;
                        let peer =
                            super::client12::peer_uncompressed_point(CurveId::P256, &cke.point)?;
                        sk.diffie_hellman(&peer)
                            .map_err(|_| Error::PeerMisbehaved)?
                    }
                    NamedGroup::SECP384R1 => {
                        let sk = self.p384.take().ok_or(Error::InappropriateState)?;
                        let peer =
                            super::client12::peer_uncompressed_point(CurveId::P384, &cke.point)?;
                        sk.diffie_hellman(&peer)
                            .map_err(|_| Error::PeerMisbehaved)?
                    }
                    NamedGroup::SECP521R1 => {
                        let sk = self.p521.take().ok_or(Error::InappropriateState)?;
                        let peer =
                            super::client12::peer_uncompressed_point(CurveId::P521, &cke.point)?;
                        sk.diffie_hellman(&peer)
                            .map_err(|_| Error::PeerMisbehaved)?
                    }
                    _ => return Err(Error::HandshakeFailure),
                }
            }
            LegacyKx::Rsa => {
                let cke = RsaClientKeyExchange::decode(
                    body,
                    self.negotiated_version == ProtocolVersion::SSLv3,
                )?;
                match &self.config.key {
                    // RFC 5246 §7.4.7.1: decrypt to a fixed 48-byte premaster
                    // with Bleichenbacher-safe implicit rejection (a bad
                    // ciphertext yields an unpredictable premaster, so the
                    // handshake fails only later at Finished, leaking nothing).
                    ServerKey::Rsa(k) => {
                        let mut pm = k
                            .decrypt_pkcs1v15_session(&cke.encrypted_premaster, 48)
                            .map_err(|_| Error::DecryptError)?;
                        // RFC 5246 §7.4.7.1 version-rollback check: the first
                        // two premaster bytes MUST equal the version the
                        // client offered in its ClientHello — which is above
                        // `negotiated_version` when our `max_version` capped
                        // the negotiation (e.g. a 1.2 client, a 1.1 server).
                        // Per the RFC, a
                        // mismatch MUST behave exactly like a PKCS#1 padding
                        // failure: substitute `client_version || random` via
                        // a constant-time masked select — no branch, no
                        // distinct error — so a rollback probe is
                        // indistinguishable from a Bleichenbacher probe and
                        // the handshake only fails later at Finished.
                        let offered = self.client_offered_version.to_be_bytes();
                        let version_bad = !(pm[0].ct_eq(&offered[0]) & pm[1].ct_eq(&offered[1]));
                        let mut substitute = [0u8; 48];
                        self.rng.fill_bytes(&mut substitute);
                        substitute[..2].copy_from_slice(&offered);
                        for (b, s) in pm.iter_mut().zip(substitute.iter()) {
                            b.conditional_assign(s, version_bad);
                        }
                        pm
                    }
                    _ => return Err(Error::HandshakeFailure),
                }
            }
        };

        self.transcript.update(raw);
        // RFC 7627 §3: the EMS `session_hash` covers the handshake messages
        // through this `ClientKeyExchange` (a client `CertificateVerify`
        // comes later and is excluded).
        if self.ems_negotiated {
            self.ems_session_hash =
                Some(legacy_session_hash(self.transcript.buffered_bytes()).to_vec());
        }
        let cr = self.client_random.expect("client_random set");
        let sr = self.server_random.expect("server_random set");
        let mut premaster = premaster;
        let master = self.legacy_master_secret(&premaster, &cr, &sr);
        // The raw ECDHE/static-RSA premaster is no longer needed once the
        // master secret is derived; scrub it so it does not linger.
        super::wipe(&mut premaster);
        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log("CLIENT_RANDOM", &cr, &master);
        }
        let crypters = build_legacy_crypters(ls, self.negotiated_version, &master, &cr, &sr);
        self.pending_client_crypter = Some(crypters.client.into());
        self.pending_server_crypter = Some(crypters.server.into());
        self.master = Some(master);
        // mTLS: a `CertificateVerify` follows the CKE iff the client presented a
        // (non-empty) certificate (RFC 5246 §7.4.8).
        self.state = if self.client_leaf_key.is_some() {
            State::WaitClientCertVerify
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    /// TLS 1.0/1.1 client `Finished` handler: verify the client's `verify_data`
    /// (12 bytes of `PRF(master, "client finished", MD5(tr)||SHA1(tr))`), then
    /// emit our CCS + `Finished`.
    #[cfg(feature = "tls-legacy")]
    fn on_client_finished_legacy(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        // The verify_data length is version-dependent (12 for TLS, 36 for
        // SSLv3); it is checked against the expected value below.
        if self.client_crypter.is_none() {
            return Err(Error::UnexpectedMessage);
        }
        // Defense-in-depth, as on the 1.2 path (`on_client_finished`): when
        // client auth is REQUIRED, a validated client leaf key MUST be
        // present before the connection is accepted, so no state-machine
        // change can let a required-cert handshake reach `Connected`
        // unauthenticated.
        if self.config.client_auth.as_ref().is_some_and(|p| p.required)
            && self.client_leaf_key.is_none()
        {
            return Err(Error::CertificateRequired);
        }
        let master = self.master.expect("master set");
        // Verify the client's Finished over the transcript so far (before this
        // message is appended).
        let expected = self.legacy_verify_data(&master, true);
        if body.len() != expected.len() || !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::HandshakeFailure);
        }
        self.transcript.update(raw);

        self.write_plain_record(ContentType::ChangeCipherSpec, &[0x01])?;
        self.server_crypter = self.pending_server_crypter.take();

        let verify_data = self.legacy_verify_data(&master, false);
        let finished = build_finished_var(&verify_data);
        self.transcript.update(&finished);
        self.emit_encrypted(ContentType::Handshake, &finished)?;

        self.ccs_window_open = false;
        self.state = State::Connected;
        self.transcript.seal();
        self.handshake_completed = true;
        Ok(())
    }

    /// Version-aware legacy master secret: the SSL 3.0 MD5/SHA cascade, or
    /// the TLS 1.0/1.1 legacy PRF — over the RFC 7627 session hash when
    /// `extended_master_secret` was negotiated, over the randoms otherwise.
    #[cfg(feature = "tls-legacy")]
    fn legacy_master_secret(&self, premaster: &[u8], cr: &Random, sr: &Random) -> [u8; 48] {
        if self.negotiated_version == ProtocolVersion::SSLv3 {
            ssl3::ssl3_master_secret(premaster, cr, sr)
        } else if self.ems_negotiated {
            let session_hash = self
                .ems_session_hash
                .as_ref()
                .expect("EMS session_hash snapshot taken at ClientKeyExchange");
            extended_master_secret_legacy(premaster, session_hash)
        } else {
            master_secret_legacy(premaster, cr, sr)
        }
    }

    /// Test hook: the derived 48-byte master secret, once the key exchange
    /// has completed.
    #[cfg(all(test, feature = "tls-legacy"))]
    pub(crate) fn master_secret_for_test(&self) -> Option<[u8; 48]> {
        self.master
    }

    /// Version-aware Finished `verify_data` over the current transcript bytes.
    /// `client_sender` picks the role (the client's Finished vs the server's).
    /// SSL 3.0 yields 36 bytes (MD5‖SHA-1 with a Sender tag); TLS 1.0/1.1 yields
    /// the 12-byte legacy PRF value with a label.
    #[cfg(feature = "tls-legacy")]
    fn legacy_verify_data(&self, master: &[u8; 48], client_sender: bool) -> Vec<u8> {
        let buf = self.transcript.buffered_bytes();
        if self.negotiated_version == ProtocolVersion::SSLv3 {
            let sender = if client_sender {
                ssl3::SENDER_CLIENT
            } else {
                ssl3::SENDER_SERVER
            };
            ssl3::ssl3_finished(buf, &sender, master).to_vec()
        } else {
            let label: &[u8] = if client_sender {
                b"client finished"
            } else {
                b"server finished"
            };
            let mut seed = Vec::with_capacity(36);
            seed.extend_from_slice(Md5::digest(buf).as_ref());
            seed.extend_from_slice(Sha1::digest(buf).as_ref());
            finished_verify_data_legacy(master, label, &seed).to_vec()
        }
    }

    /// The clock this engine ages session tickets by: the system clock
    /// under `std`, whether or not a
    /// [`ServerConfig12::with_verification_time`] is pinned. A pinned time
    /// never advances, so a ticket stamped with it and checked against it
    /// would stay within its lifetime for as long as the ticket key is in
    /// use.
    ///
    /// A `no_std` build has no other clock than the pinned time, and that is
    /// exactly what happens there: ticket expiry is frozen at it. Only
    /// rebuilding the configuration with a current time, or rotating the
    /// ticket key, ages tickets out.
    ///
    /// `None` without a usable clock (no configured time on `no_std`, a
    /// system clock at or before 1970 under `std`) — tickets are then
    /// disabled outright rather than issued with a `creation_time` of 0,
    /// which could never expire and would turn every ticket into a permanent
    /// bearer token.
    fn ticket_now(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(t) = self.test_ticket_now {
            return Some(t);
        }
        // `wasm32-unknown-unknown` has `std` but no clock: `SystemTime::now`
        // panics there, so it takes the configured time like `no_std` does.
        #[cfg(all(
            feature = "std",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        ))]
        let now = system_now();
        #[cfg(not(all(
            feature = "std",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        )))]
        let now = self.config.verification_time.clone();
        now.and_then(|t| t.to_unix_checked()).filter(|t| *t != 0)
    }

    /// Whether this engine can issue / accept RFC 5077 tickets: a key must be
    /// configured *and* a clock must be available to bound their lifetime.
    fn tickets_available(&self) -> bool {
        self.config.ticket_key.is_some() && self.ticket_now().is_some()
    }

    /// The effective ticket-sealing key: the configured `ticket_key` bound to
    /// this listener's client-auth trust configuration (present/absent, the
    /// `required` flag, and every trust anchor's subject + SPKI).
    ///
    /// Two listeners that share a `ticket_key` but trust different client
    /// roots therefore derive different sealing keys, so a ticket minted by
    /// one simply fails to open at the other and the handshake falls back to
    /// a full one. Without this binding a ticket that records "the client was
    /// authenticated" is honoured by any listener holding the key, no matter
    /// whose CA signed that client — a cross-listener authentication bypass.
    /// Tickets in the pre-binding format likewise fail to open (never fail
    /// open) and fall back to a full handshake.
    fn ticket_seal_key(&self) -> Option<[u8; 32]> {
        use crate::hash::Hmac;
        let key = self.config.ticket_key.as_ref()?;
        let mut mac = Hmac::<Sha256>::new(key);
        mac.update(b"purecrypto tls12 ticket client-auth binding v1");
        match self.config.client_auth.as_ref() {
            None => mac.update(&[0u8]),
            Some(policy) => {
                mac.update(&[1u8, u8::from(policy.required)]);
                for (subject, spki) in policy.roots.anchor_identities() {
                    mac.update(&(subject.len() as u32).to_be_bytes());
                    mac.update(subject);
                    mac.update(&(spki.len() as u32).to_be_bytes());
                    mac.update(spki);
                }
                // A distrust entry added since the ticket was issued must
                // not be skipped by resuming it. An empty list adds nothing,
                // so tickets of stores without one are unaffected.
                for (tag, hash) in policy.roots.distrust_identities() {
                    mac.update(&[tag]);
                    mac.update(hash);
                }
                // Likewise a CRL added since issuance: a resumed handshake
                // re-uses the issuing handshake's chain verification and
                // never consults the CRL store, so a ticket minted before a
                // revocation was published must stop opening. An empty
                // store adds nothing (pre-existing tickets unaffected).
                for digest in self.config.crls.digests() {
                    mac.update(b"crl");
                    mac.update(digest);
                }
            }
        }
        // RFC 6066 §3: a session may only be resumed under the server name
        // it was established for. The ticket is bound to the SNI of the
        // handshake that issued it (and the current ClientHello's on
        // resumption — `peer_server_name` is settled before `try_resume`),
        // so a ticket presented under another name fails to open and the
        // server runs a full handshake. No SNI adds nothing, keeping
        // SNI-less tickets compatible.
        if let Some(name) = self.peer_server_name.as_deref() {
            mac.update(b"sni");
            mac.update(&(name.len() as u32).to_be_bytes());
            mac.update(name.to_ascii_lowercase().as_bytes());
        }
        let out = mac.finalize();
        let mut bound = [0u8; 32];
        bound.copy_from_slice(out.as_ref());
        Some(bound)
    }

    /// RFC 5077 §3.4: try to decrypt the client's ticket, recover its
    /// `Ticket12Plaintext`, and check it against the client's offered cipher
    /// suites and our configured lifetime. Returns `None` on any failure —
    /// the caller falls back to a fresh full handshake.
    fn try_resume(
        &mut self,
        ticket: &[u8],
        offered: &[crate::tls::codec::CipherSuite],
    ) -> Option<ResumedState> {
        // No clock ⇒ no way to expire the ticket: refuse to resume.
        let now = self.ticket_now()?;
        let mut key = self.ticket_seal_key()?;
        let opened = open_ticket(&key, ticket);
        super::wipe(&mut key);
        let mut plain = opened?;
        let parsed = Ticket12Plaintext::decode(&plain);
        // The decrypted plaintext buffer holds the master secret — scrub it
        // as soon as the structured copy exists (or the parse failed).
        super::wipe(&mut plain);
        let parsed = parsed?;
        // An abbreviated handshake performs no client authentication, so it
        // can only stand in for the identity the issuing handshake
        // established. When this listener requires a client certificate, a
        // ticket from a handshake that never authenticated the client
        // (another listener sharing the key) is not usable: ignore it and
        // run a full handshake — which will demand the certificate.
        if self.config.client_auth.as_ref().is_some_and(|p| p.required)
            && parsed.client_leaf.is_none()
        {
            return None;
        }
        // The recorded client identity must still be valid *now*: a resumed
        // handshake re-uses the issuing handshake's authentication, and an
        // expired (or not-yet-valid, or unparsable) certificate must not be
        // carried across it. Fall back to a full handshake, which re-verifies
        // the chain from scratch.
        if let Some(leaf) = parsed.client_leaf.as_ref() {
            // Certificate validity is judged at the verification time, like
            // the chain's in a full handshake — not by the ticket clock.
            let cert_now = self.config.verification_time.clone().or_else(system_now)?;
            // Discriminate on the validity period, not on whether the bytes
            // "parse as a certificate": `Certificate::from_der` only checks
            // the outer SEQUENCE, which a bare SPKI also satisfies, so a
            // raw-key identity used to land in the X.509 arm, fail
            // `validity()`, and never resume.
            let validity = crate::x509::Certificate::from_der(leaf.clone())
                .ok()
                .and_then(|cert| cert.validity().ok());
            match validity {
                Some(validity) => {
                    if !validity.accepts(&cert_now) {
                        return None;
                    }
                }
                // RFC 7250: a raw-key client identity is a bare SPKI with no
                // validity period; it remains acceptable exactly while it
                // is on this listener's allowlist (the whole trust root for
                // that path). Anything else fails that check too — full
                // handshake.
                None => {
                    super::common::check_raw_public_key(
                        true,
                        &self.config.expected_client_raw_public_keys,
                        leaf,
                    )
                    .ok()?;
                }
            }
        }
        let suite_code = crate::tls::codec::CipherSuite(parsed.cipher_suite);
        // The resumed suite MUST be one the client is still offering, and
        // one this server still accepts (its `cipher_suites` restriction may
        // be narrower than that of the listener that issued the ticket).
        if !offered.contains(&suite_code) || !self.config.accepts_suite(suite_code) {
            return None;
        }
        let suite = lookup_suite_12(suite_code)?;
        // The resumed suite must also match the configured server key's
        // signature family.
        if suite.sig_kind != self.config.sig_kind() {
            return None;
        }
        // Expiry: ticket_lifetime seconds from creation. Every ticket this
        // engine issues carries a real timestamp (we refuse to issue without
        // a clock), so a zero `creation_time` is itself a reason to refuse.
        if parsed.creation_time == 0
            || now.saturating_sub(parsed.creation_time) > self.config.ticket_lifetime as u64
        {
            return None;
        }
        // RFC 7301 §3.2: ALPN is negotiated afresh on every connection,
        // resumed or not, and the server may only ever answer with a
        // protocol the *current* ClientHello offered. `alpn_negotiated` was
        // already settled from this CH before we got here, so the protocol
        // the ticket recorded (`parsed.alpn`) is deliberately not consulted:
        // installing it would send an unsolicited ALPN when this CH offered
        // none, or one outside its list. (Only TLS 1.3 0-RTT needs the
        // issuing connection's protocol; TLS 1.2 has no early data.)
        Some(ResumedState {
            suite,
            master_secret: parsed.master_secret,
            ems_used: parsed.ems_used,
            client_leaf: parsed.client_leaf.clone(),
        })
    }

    /// RFC 7250 §4.2: settles both certificate types from the ClientHello.
    /// Each offered list is walked in the client's preference order and the
    /// first entry in our accept-set wins; an offer with no usable overlap
    /// is refused (`handshake_failure`, as the TLS 1.3 engine does). A
    /// client that does not offer an extension is using X.509 for that
    /// direction. `RawPublicKey` is only usable for our own identity when
    /// there is an SPKI to send, and for the client's when there is an
    /// allowlist to authenticate it against — a raw key has no chain, so
    /// without one anything the client generated on the spot would satisfy
    /// `client_auth.required` (fail closed, RFC 7250 §4.4).
    fn negotiate_cert_types(
        &mut self,
        extensions: &[(ExtensionType, Vec<u8>)],
    ) -> Result<(), Error> {
        if let Some(body) = ext::find(extensions, ExtensionType::SERVER_CERTIFICATE_TYPE) {
            let offered = ext::parse_cert_type_list(body)?;
            self.peer_offered_server_cert_type = true;
            let chosen = offered.iter().copied().find(|ct| {
                self.config.server_cert_type_preference.contains(ct)
                    && (*ct != cert_type::RAW_PUBLIC_KEY
                        || self.config.raw_public_key_spki.is_some())
            });
            self.negotiated_server_cert_type = chosen.ok_or(Error::HandshakeFailure)?;
        }
        if let Some(body) = ext::find(extensions, ExtensionType::CLIENT_CERTIFICATE_TYPE) {
            let offered = ext::parse_cert_type_list(body)?;
            self.peer_offered_client_cert_type = true;
            let chosen = offered.iter().copied().find(|ct| {
                self.config.client_cert_type_preference.contains(ct)
                    && (*ct != cert_type::RAW_PUBLIC_KEY
                        || !self.config.expected_client_raw_public_keys.is_empty())
            });
            self.negotiated_client_cert_type = chosen.ok_or(Error::HandshakeFailure)?;
        }
        Ok(())
    }

    /// RFC 7250 §4.2: echo the selected certificate type for each direction
    /// the client asked about, and only those (RFC 5246 §7.4.1.4). Echoing
    /// an explicit `X509` is legal and removes any ambiguity.
    fn push_cert_type_selections(&self, extensions: &mut Vec<(ExtensionType, Vec<u8>)>) {
        if self.peer_offered_server_cert_type {
            extensions.push(ext::cert_type_selection(
                ExtensionType::SERVER_CERTIFICATE_TYPE,
                self.negotiated_server_cert_type,
            ));
        }
        if self.peer_offered_client_cert_type {
            extensions.push(ext::cert_type_selection(
                ExtensionType::CLIENT_CERTIFICATE_TYPE,
                self.negotiated_client_cert_type,
            ));
        }
    }

    fn send_server_hello(&mut self) -> Result<(), Error> {
        let suite = self.suite.expect("suite set");
        let sr = self.server_random.expect("server_random set");

        let mut extensions: Vec<(ExtensionType, Vec<u8>)> = Vec::new();
        if self.reneg.active {
            // RFC 5746 §3.7: `client_verify_data || server_verify_data`.
            extensions.push(ext::renegotiation_info(&self.reneg.server_binding()));
        } else if self.peer_offered_reneg_info {
            extensions.push(ext::renegotiation_info_empty());
        }
        if let Some(p) = self.alpn_negotiated.as_ref() {
            extensions.push(ext::alpn_protocols(&[p.as_slice()]));
        }
        // RFC 7627 §5.1: echo `extended_master_secret` when negotiated. We
        // do this for both fresh and resumed handshakes — RFC 7627 §5.3
        // explicitly requires resumption to preserve the EMS bit.
        if self.ems_negotiated {
            extensions.push(ext::extended_master_secret_empty());
        }
        // ec_point_formats: we always advertise uncompressed.
        extensions.push(ext::ec_point_formats());
        if let (Some(limit), true) = (
            self.config.record_size_limit,
            self.peer_offered_record_size_limit,
        ) {
            extensions.push(ext::record_size_limit(limit));
        }
        // RFC 5077 §3.2: echo an empty `session_ticket` extension iff
        // (a) the peer advertised support AND (b) we will issue a fresh
        // ticket. On a successful resume we do NOT issue a new ticket this
        // round (simplifies the flow); the extension is therefore absent in
        // SH on resume.
        if self.peer_offered_session_ticket && !self.resumed && self.tickets_available() {
            extensions.push(ext::session_ticket(&[]));
        }
        // RFC 6066 §8: echo an empty `status_request` in SH only when the
        // client offered it AND we have a staple to emit, since the echo
        // commits us to follow with a `CertificateStatus` handshake message.
        if self.peer_offered_ocsp_staple && self.config.stapled_ocsp_response.is_some() {
            extensions.push(ext::status_request_sh_ack());
        }
        self.push_cert_type_selections(&mut extensions);

        // RFC 5077 §3.4: echo the client's `session_id` iff we resumed its
        // ticket (the client distinguishes the abbreviated flight by this
        // echo). A full handshake never echoes: there is no session-id cache
        // behind it, so an echo would promise a resumption we cannot honour.
        let session_id = if self.resumed {
            self.client_session_id.clone()
        } else {
            Vec::new()
        };
        let sh = ServerHello {
            random: sr,
            session_id,
            cipher_suite: suite.suite,
            extensions,
        }
        .encode();
        self.transcript.update(&sh);
        self.write_plain_record(ContentType::Handshake, &sh)?;
        Ok(())
    }

    fn send_certificate(&mut self) -> Result<(), Error> {
        // RFC 7250 §3: under a negotiated `RawPublicKey` the body is our
        // bare SPKI (negotiation already required it to be configured).
        if self.negotiated_server_cert_type == cert_type::RAW_PUBLIC_KEY {
            let msg = encode_raw_public_key_certificate(self.config.raw_public_key_spki.as_deref());
            self.transcript.update(&msg);
            self.write_plain_record(ContentType::Handshake, &msg)?;
            return Ok(());
        }
        // TLS 1.2 Certificate body: u24-length list of u24-length cert DERs
        // (no per-cert extensions).
        let mut msg = alloc::vec![hs_type::CERTIFICATE];
        with_len_u24(&mut msg, |b| {
            with_len_u24(b, |list| {
                for cert in &self.config.cert_chain {
                    with_len_u24(list, |c| c.extend_from_slice(cert));
                }
            });
        });
        self.transcript.update(&msg);
        self.write_plain_record(ContentType::Handshake, &msg)?;
        Ok(())
    }

    /// RFC 6066 §8: emit a `CertificateStatus` handshake message carrying the
    /// stapled OCSP response. Called right after `send_certificate`. The
    /// caller is expected to have echoed an empty `status_request` in SH and
    /// ensured `peer_offered_ocsp_staple && config.stapled_ocsp_response`
    /// holds.
    fn send_certificate_status(&mut self) -> Result<(), Error> {
        let ocsp = self
            .config
            .stapled_ocsp_response
            .as_ref()
            .expect("stapled OCSP response must be set");
        let body = ext::certificate_status_ocsp(ocsp);
        let mut msg = alloc::vec![hs_type::CERTIFICATE_STATUS];
        with_len_u24(&mut msg, |b| b.extend_from_slice(&body));
        self.transcript.update(&msg);
        self.write_plain_record(ContentType::Handshake, &msg)?;
        Ok(())
    }

    /// RFC 5246 §7.4.4: emit a `CertificateRequest` listing the cert types
    /// (rsa_sign + ecdsa_sign), our `signature_algorithms` (the registry's
    /// TLS 1.2 schemes filtered by the configured policy — see
    /// `tls12_certificate_request_schemes`), and an empty CA list (we
    /// accept any chain that validates against the configured `roots`).
    ///
    /// `ecdsa_sign` (64) is also what asks for an EdDSA certificate: RFC
    /// 8422 §5.5 defines no type of its own ("client certificates with EdDSA
    /// public keys also use this type", §3), the `ed25519` / `ed448` entries
    /// of the signature list say whether one is welcome. Schemes with no
    /// TLS 1.2 definition (RFC 8734 Brainpool, ML-DSA) are left out, and
    /// `on_client_cert_verify` holds the client to the list sent here.
    fn send_certificate_request(&mut self) -> Result<(), Error> {
        let cert_types = alloc::vec![1u8, 64u8]; // rsa_sign, ecdsa_sign
        let sig_schemes = crate::tls::crypto::sign::tls12_certificate_request_schemes(
            &self.config.signature_policy,
        );
        self.cert_request_schemes = sig_schemes.clone();
        let cr = CertificateRequest12 {
            cert_types,
            sig_schemes,
            cas: Vec::new(),
        };
        let bytes = cr.encode();
        self.transcript.update(&bytes);
        self.write_plain_record(ContentType::Handshake, &bytes)?;
        Ok(())
    }

    /// mTLS: process the client's `Certificate` message. An empty chain is
    /// allowed only when policy is `required = false`; in that case we skip
    /// straight past `WaitClientCertVerify` to `WaitClientKeyExchange`
    /// (CertificateVerify is omitted per RFC 5246 §7.4.8).
    fn on_client_certificate(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE {
            return Err(Error::UnexpectedMessage);
        }
        let rpk = self.negotiated_client_cert_type == cert_type::RAW_PUBLIC_KEY;
        // RFC 7250 §3: a raw-key `Certificate` is one bare SPKI (empty for
        // "no certificate"); the X.509 form is the usual chain.
        let chain = if rpk {
            let spki = decode_raw_public_key_certificate(body)?;
            if spki.is_empty() {
                Vec::new()
            } else {
                alloc::vec![spki]
            }
        } else {
            parse_certificate_list_12(body)?
        };
        let policy = self
            .config
            .client_auth
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        // A renegotiation must not switch (or drop) the client identity the
        // replaced handshake authenticated, unless the policy allows it.
        // A client that was anonymous before may authenticate now.
        self.reneg.check_peer_leaf(
            &self.config.renegotiation,
            chain.first().map(Vec::as_slice),
            true,
        )?;
        if chain.is_empty() {
            if policy.required {
                return Err(Error::CertificateRequired);
            }
            self.transcript.update(raw);
            self.client_cert_chain.clear();
            self.client_leaf_key = None;
            self.state = State::WaitClientKeyExchange;
            return Ok(());
        }
        if rpk {
            // RFC 7250 §4.4 leaves trust in a client raw key to the
            // application — here the configured allowlist, checked through
            // the helper the TLS 1.3 engine uses. Negotiation never selects
            // `RawPublicKey` with an empty allowlist, so `verify` is
            // unconditionally on.
            let spki = &chain[0];
            super::common::check_raw_public_key(
                true,
                &self.config.expected_client_raw_public_keys,
                spki,
            )?;
            let leaf_key = crate::tls::pki::spki_key(spki, &self.config.signature_policy)
                .map_err(|_| Error::BadCertificate)?;
            self.transcript.update(raw);
            self.client_cert_chain = chain;
            self.client_leaf_key = Some(leaf_key);
            self.state = State::WaitClientKeyExchange;
            return Ok(());
        }
        // Validate the chain, enforcing the client cert's notBefore/notAfter
        // validity period: use the configured verification time, falling back
        // to the system clock under `std` (F1) and failing closed when there
        // is no clock at all. mTLS: the leaf is a client cert, so require
        // `id-kp-clientAuth` EKU.
        let leaf_key = crate::tls::pki::verify_client_chain(
            &policy.roots,
            &self.config.crls,
            &chain,
            self.config.verification_time.as_ref(),
            &self.config.signature_policy,
        )?;
        super::common::run_certificate_verifier(
            &self.config.certificate_verifier,
            &chain,
            None,
            true,
            false,
        )?;
        self.transcript.update(raw);
        self.client_cert_chain = chain;
        self.client_leaf_key = Some(leaf_key);
        self.state = State::WaitClientKeyExchange;
        Ok(())
    }

    /// mTLS: verify the client's `CertificateVerify` over the raw transcript
    /// up to and including `ClientKeyExchange` (RFC 5246 §7.4.8). The signer
    /// hashes internally, so we pass the unmodified transcript bytes.
    fn on_client_cert_verify(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE_VERIFY {
            return Err(Error::UnexpectedMessage);
        }
        // Legacy TLS 1.0/1.1: the CertificateVerify body is a bare
        // `opaque signature<0..2^16-1>` (no SignatureAndHashAlgorithm); RSA
        // signs raw PKCS#1 v1.5 over `MD5(tr)||SHA1(tr)`, ECDSA over `SHA1(tr)`.
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return self.on_client_cert_verify_legacy(body, raw);
        }
        let mut c = ReadCursor::new(body);
        let scheme = SignatureScheme(c.u16()?);
        let signature = c.vec_u16()?.to_vec();
        c.expect_empty()?;
        // RFC 5246 §7.4.8: "The hash and signature algorithms used in the
        // signature MUST be one of those present in the
        // supported_signature_algorithms field of the CertificateRequest
        // message." That list holds nothing TLS 1.2 does not define, so this
        // is also what refuses an ML-DSA or Brainpool-TLS-1.3 code point.
        if !self.cert_request_schemes.contains(&scheme) {
            return Err(Error::IllegalParameter);
        }

        let leaf_key = self
            .client_leaf_key
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        // The signed bytes are exactly the transcript buffer at this point
        // (CH..CKE inclusive). The registry verifier hashes internally.
        let message = self.transcript.buffered_bytes().to_vec();
        verify_signature_tls12(
            scheme,
            leaf_key,
            &message,
            &signature,
            &self.config.signature_policy,
        )
        .map_err(|e| match e {
            // RFC 5246 §7.4.8 calls a bad signature `decrypt_error`, which
            // is what the verifier reports; a key the policy refuses (its
            // size, say) surfaces as BadCertificate and is folded into the
            // same alert here.
            Error::BadCertificate => Error::DecryptError,
            other => other,
        })?;
        self.peer_signature_scheme = Some(scheme);
        self.client_cert_verified = true;

        self.transcript.update(raw);
        self.state = State::WaitClientFinished;
        Ok(())
    }

    /// mTLS for the legacy path: verify a TLS 1.0/1.1 or SSL 3.0
    /// `CertificateVerify`. The body is a bare `opaque signature<0..2^16-1>`
    /// over the transcript `tr` through `ClientKeyExchange`: under TLS
    /// 1.0/1.1 RSA verifies raw PKCS#1 v1.5 over `MD5(tr)||SHA1(tr)` and
    /// ECDSA over `SHA1(tr)`; under SSL 3.0 (RFC 6101 §5.6.8) RSA verifies
    /// the master-keyed cascade [`ssl3::ssl3_certificate_verify`] instead,
    /// and ECDSA — which RFC 6101 never defined — is refused.
    #[cfg(feature = "tls-legacy")]
    fn on_client_cert_verify_legacy(&mut self, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        let mut c = ReadCursor::new(body);
        let signature = c.vec_u16()?.to_vec();
        c.expect_empty()?;
        let leaf_key = self
            .client_leaf_key
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let buf = self.transcript.buffered_bytes();
        let is_ssl3 = self.negotiated_version == ProtocolVersion::SSLv3;
        match leaf_key {
            AnyPublicKey::Rsa(k) => {
                let t: Vec<u8> = if is_ssl3 {
                    // The master secret exists: this message is only
                    // accepted after `ClientKeyExchange` derived it.
                    let master = self.master.as_ref().ok_or(Error::InappropriateState)?;
                    ssl3::ssl3_certificate_verify(buf, master).to_vec()
                } else {
                    let mut t = Vec::with_capacity(36);
                    t.extend_from_slice(Md5::digest(buf).as_ref());
                    t.extend_from_slice(Sha1::digest(buf).as_ref());
                    t
                };
                k.verify_pkcs1v15_prehashed(&t, &signature)
                    .map_err(|_| Error::DecryptError)?;
            }
            AnyPublicKey::Ecdsa(k) if !is_ssl3 => {
                let sig = crate::ec::BoxedEcdsaSignature::from_der(&signature)
                    .map_err(|_| Error::DecryptError)?;
                k.verify::<Sha1>(buf, &sig)
                    .map_err(|_| Error::DecryptError)?;
            }
            // No legacy CertificateVerify encoding for Ed25519/Ed448/ML-DSA,
            // and none for ECDSA under SSL 3.0.
            _ => return Err(Error::HandshakeFailure),
        }
        self.client_cert_verified = true;
        self.transcript.update(raw);
        self.state = State::WaitClientFinished;
        Ok(())
    }

    fn send_server_key_exchange(&mut self) -> Result<(), Error> {
        let group = self.group.expect("group set");
        let cr = self.client_random.expect("client_random set");
        let sr = self.server_random.expect("server_random set");

        // Generate our ephemeral key and capture the on-wire share.
        let point: Vec<u8> = match group {
            NamedGroup::X25519 => {
                let sk = X25519PrivateKey::generate(&mut self.rng);
                let pk = sk.public_key().to_vec();
                self.x25519 = Some(sk);
                pk
            }
            NamedGroup::SECP256R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut self.rng);
                let pk = sk.public_key().to_sec1();
                self.p256 = Some(sk);
                pk
            }
            NamedGroup::SECP384R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P384, &mut self.rng);
                let pk = sk.public_key().to_sec1();
                self.p384 = Some(sk);
                pk
            }
            NamedGroup::SECP521R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P521, &mut self.rng);
                let pk = sk.public_key().to_sec1();
                self.p521 = Some(sk);
                pk
            }
            _ => return Err(Error::HandshakeFailure),
        };

        let to_sign = signed_message(&cr, &sr, group, &point);
        // Settled against the client's offer on the ClientHello.
        let scheme = self.ske_scheme.ok_or(Error::InappropriateState)?;
        let signature: Vec<u8> = match &self.config.key {
            // RSA-PSS or, for a client offering no PSS scheme, PKCS#1 v1.5.
            ServerKey::Rsa(k) => {
                crate::tls::crypto::sign::sign_rsa_tls12(k, scheme, &to_sign, &mut self.rng)?
            }
            ServerKey::RsaPss(k, _) => {
                crate::tls::crypto::sign::sign_rsa_pss(k, scheme, &to_sign, &mut self.rng)?
            }
            ServerKey::Ecdsa(k) => {
                let sig = match k.curve() {
                    CurveId::P384 => k.sign::<Sha384>(&to_sign),
                    CurveId::P521 => k.sign::<Sha512>(&to_sign),
                    _ => k.sign::<Sha256>(&to_sign),
                }
                .map_err(|_| Error::HandshakeFailure)?;
                sig.to_der(k.curve())
            }
            // RFC 8422 §5.4 / §5.10: PureEdDSA over the same bytes ECDSA
            // would hash — `client_random || server_random || params`, fed
            // to the signing algorithm as they are ("with no hashing") —
            // Ed448 with the empty context. The signature is the raw octet
            // string, 64 / 114 bytes.
            ServerKey::Ed25519(k) => k.sign(&to_sign).to_bytes().to_vec(),
            ServerKey::Ed448(k) => k.sign(&to_sign).to_bytes().to_vec(),
            // ML-DSA / external keys: `signature_scheme` found no scheme
            // above, so this is not reached.
            _ => return Err(Error::UnsupportedKeyType),
        };

        let ske = ServerKeyExchange {
            group,
            point,
            scheme,
            signature,
        }
        .encode();
        self.transcript.update(&ske);
        self.write_plain_record(ContentType::Handshake, &ske)?;
        Ok(())
    }

    fn send_server_hello_done(&mut self) -> Result<(), Error> {
        let shd = ServerHelloDone.encode();
        self.transcript.update(&shd);
        self.write_plain_record(ContentType::Handshake, &shd)?;
        Ok(())
    }

    fn on_client_key_exchange(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "tls-legacy")]
        if let Some(ls) = self.legacy_suite {
            return self.on_client_key_exchange_legacy(ls, msg_type, body, raw);
        }
        if msg_type != hs_type::CLIENT_KEY_EXCHANGE {
            return Err(Error::UnexpectedMessage);
        }
        let cke = ClientKeyExchange::decode(body)?;
        let group = self.group.expect("group set");
        let suite = self.suite.expect("suite set");

        // Complete ECDHE and derive the premaster. The ephemeral key has
        // served its purpose either way, and is dropped (wiped) here.
        let premaster: Vec<u8> = match group {
            NamedGroup::X25519 => {
                let sk = self.x25519.take().ok_or(Error::InappropriateState)?;
                let peer: [u8; 32] = cke.point.as_slice().try_into().map_err(|_| Error::Decode)?;
                // RFC 7748 §6.1: reject the all-zero (small-order) DH output.
                sk.diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?
                    .to_vec()
            }
            NamedGroup::SECP256R1 => {
                let sk = self.p256.take().ok_or(Error::InappropriateState)?;
                let peer = super::client12::peer_uncompressed_point(CurveId::P256, &cke.point)?;
                sk.diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?
            }
            NamedGroup::SECP384R1 => {
                let sk = self.p384.take().ok_or(Error::InappropriateState)?;
                let peer = super::client12::peer_uncompressed_point(CurveId::P384, &cke.point)?;
                sk.diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?
            }
            NamedGroup::SECP521R1 => {
                let sk = self.p521.take().ok_or(Error::InappropriateState)?;
                let peer = super::client12::peer_uncompressed_point(CurveId::P521, &cke.point)?;
                sk.diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?
            }
            _ => return Err(Error::HandshakeFailure),
        };

        // master_secret + key_block. The transcript at this point covers
        // CH .. SH .. Cert .. SKE .. (CertReq?) .. SHDone, and we are
        // about to feed CKE. EMS (RFC 7627 §4) requires the session_hash
        // to span CH..CKE inclusive — so we update the transcript with
        // `raw` (the CKE) BEFORE deriving and snapshot the hash here.
        self.transcript.update(raw);
        let cr = self.client_random.expect("client_random set");
        let sr = self.server_random.expect("server_random set");
        let mut premaster = premaster;
        let master = if self.ems_negotiated {
            let sh = self.transcript.current_hash();
            self.ems_session_hash = Some(sh.as_slice().to_vec());
            extended_master_secret(suite.hash, &premaster, sh.as_slice())
        } else {
            master_secret(suite.hash, &premaster, &cr, &sr)
        };
        // The raw ECDHE premaster is no longer needed once the master secret is
        // derived; scrub it so it does not linger in freed memory.
        super::wipe(&mut premaster);
        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log("CLIENT_RANDOM", &cr, &master);
        }
        // key_block (RFC 5246 §6.3), laid out per the suite's AEAD (RFC 5288
        // §3 / RFC 7905 §2) by `derive_pair`. Stash the crypters; we install
        // the read side on the peer's CCS and the write side after we emit
        // our own CCS.
        let (client_crypter, server_crypter) =
            RecordCrypter12::derive_pair(suite.hash, suite.aead, suite.key_len, &master, &sr, &cr);
        self.pending_client_crypter = Some(client_crypter.into());
        self.pending_server_crypter = Some(server_crypter.into());
        self.master = Some(master);

        // CKE was already added to the transcript above for the EMS path.
        // mTLS: if the client presented a non-empty Certificate, the next
        // message is CertificateVerify (RFC 5246 §7.4.8). Otherwise skip
        // straight to expecting their CCS + Finished.
        self.state = if self.client_leaf_key.is_some() {
            State::WaitClientCertVerify
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    fn on_client_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return self.on_client_finished_legacy(msg_type, body, raw);
        }
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        if body.len() != 12 {
            return Err(Error::Decode);
        }
        // The client's CCS must have arrived first so the Finished decrypts
        // under the new `client_crypter` (on a renegotiation, not under the
        // old one).
        if self.client_crypter.is_none() || !self.ccs_received {
            return Err(Error::UnexpectedMessage);
        }
        let suite = self.suite.expect("suite set");
        let master = self.master.expect("master set");

        // Defense-in-depth (RFC 5246 §7.4.6): when client auth is REQUIRED, a
        // validated client leaf key MUST be present before we accept the
        // connection. The normal flow already enforces this (on_certificate
        // rejects an empty chain, and CertificateVerify must validate against
        // `client_leaf_key`), but the invariant otherwise rests solely on
        // state-ordering. Re-check it here so no future state-machine change
        // can let a required-cert handshake reach `Connected` unauthenticated.
        if self.config.client_auth.as_ref().is_some_and(|p| p.required)
            && self.client_leaf_key.is_none()
        {
            return Err(Error::CertificateRequired);
        }

        // The transcript at this point covers CH..CKE (and CertVerify if
        // mTLS was negotiated); the client's verify_data is over exactly
        // that prefix.
        let th = self.transcript.current_hash();
        let expected = finished_verify_data(suite.hash, &master, b"client finished", th.as_slice());
        if !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::HandshakeFailure);
        }
        self.transcript.update(raw);

        // RFC 5077 §3.3: NewSessionTicket comes AFTER the client's Finished
        // but BEFORE our CCS. Emit it under the plaintext (pre-CCS) write
        // path so the wire ordering matches the spec.
        if self.peer_offered_session_ticket && self.tickets_available() {
            self.emit_session_ticket(suite, &master)?;
        }

        // Emit our CCS (plaintext, outside the transcript) and install the
        // server write crypter.
        self.write_plain_record(ContentType::ChangeCipherSpec, &[0x01])?;
        self.server_crypter = self.pending_server_crypter.take();

        // Compute and emit our Finished under the freshly installed crypter.
        let th2 = self.transcript.current_hash();
        let verify_data =
            finished_verify_data(suite.hash, &master, b"server finished", th2.as_slice());
        let finished = build_finished(&verify_data);
        self.transcript.update(&finished);
        self.emit_encrypted(ContentType::Handshake, &finished)?;
        // RFC 5746 §3.1: the next renegotiation's binding.
        self.reneg.client_verify_data = body.to_vec();
        self.reneg.server_verify_data = verify_data.to_vec();

        self.ccs_window_open = false;
        self.state = State::Connected;
        self.complete_handshake()
    }

    /// The `Connected` transition: the transcript, which buffers every
    /// (peer-sized) handshake message and has no further use, is released —
    /// a renegotiation starts a new one; the initial handshake starts the
    /// renegotiation limiter's clock; a renegotiation flushes what the
    /// caller queued meanwhile.
    fn complete_handshake(&mut self) -> Result<(), Error> {
        self.transcript.seal();
        if !self.handshake_completed {
            self.handshake_completed = true;
            let now = self.reneg_now();
            self.reneg.limiter.initial_handshake(now);
        }
        if self.reneg.active {
            self.end_renegotiation()?;
        }
        Ok(())
    }

    /// On a resumed handshake the client's Finished is the LAST message; we
    /// then transition straight to `Connected`. The server's CCS+Finished
    /// were emitted in `on_client_hello`.
    fn on_resumed_client_finished(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        if body.len() != 12 {
            return Err(Error::Decode);
        }
        if self.client_crypter.is_none() || !self.ccs_received {
            return Err(Error::UnexpectedMessage);
        }
        let suite = self.suite.expect("suite set");
        let master = self.master.expect("master set");

        let th = self.transcript.current_hash();
        let expected = finished_verify_data(suite.hash, &master, b"client finished", th.as_slice());
        if !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::HandshakeFailure);
        }
        self.transcript.update(raw);
        self.reneg.client_verify_data = body.to_vec();
        self.ccs_window_open = false;
        self.state = State::Connected;
        self.complete_handshake()
    }

    /// RFC 5077 §3.3: emit one `NewSessionTicket` encoding the negotiated
    /// suite + the freshly derived master secret + creation timestamp.
    fn emit_session_ticket(
        &mut self,
        suite: SuiteParams12,
        master: &[u8; 48],
    ) -> Result<(), Error> {
        // Bound to this listener's client-auth trust configuration, so the
        // ticket can only be resumed by a listener with the same roots.
        let mut key = self.ticket_seal_key().ok_or(Error::InappropriateState)?;
        // We never issue a ticket we cannot expire (see `ticket_now`).
        let creation_time = match self.ticket_now() {
            Some(t) => t,
            None => {
                super::wipe(&mut key);
                return Ok(());
            }
        };
        // Record the authenticated client leaf (if any) so a resumed
        // handshake can prove it was client-authenticated and restore
        // `peer_certificates()`. The ticket format carries it under a u16
        // length; a leaf that does not fit cannot be recorded, and a ticket
        // that silently dropped it would resume an authenticated session as
        // an anonymous one (or, on a listener requiring client auth, be
        // refused and fall back anyway). Issue no usable ticket instead:
        // RFC 5077 §3.3 — having promised one in the ServerHello, send a
        // zero-length ticket, which the client discards.
        // The bound is the sealed ticket's: `NewSessionTicket.ticket` is a
        // `<0..2^16-1>` too, and a leaf that fits the plaintext's `leaf_len`
        // but pushes `nonce ‖ plaintext ‖ tag` past 65 535 bytes would trip
        // the record encoder's length assertion.
        let client_leaf = self.client_cert_chain.first().cloned();
        let alpn_len = self.alpn_negotiated.as_ref().map_or(0, Vec::len);
        let ticket = if client_leaf
            .as_ref()
            .is_some_and(|l| l.len() > Ticket12Plaintext::max_client_leaf_len(alpn_len))
        {
            super::wipe(&mut key);
            Vec::new()
        } else {
            let plain = Ticket12Plaintext {
                cipher_suite: suite.suite.0,
                master_secret: *master,
                creation_time,
                // RFC 7627 §5.3: record the EMS status so resumption can
                // enforce that EMS↔EMS and legacy↔legacy.
                ems_used: self.ems_negotiated,
                alpn: self.alpn_negotiated.clone(),
                client_leaf,
            };
            // `encode()` serialises the master secret into a transient
            // buffer; scrub it once the AEAD-sealed ticket has been
            // produced. (`plain` itself wipes on drop.)
            let mut plain_bytes = plain.encode();
            let ticket = seal_ticket(&mut self.rng, &key, &plain_bytes);
            super::wipe(&mut plain_bytes);
            super::wipe(&mut key);
            ticket
        };
        let nst = NewSessionTicket12 {
            lifetime: self.config.ticket_lifetime,
            ticket,
        }
        .encode();
        // RFC 5077 §3.3: NST is a regular handshake message — feed it into
        // the transcript so the server's Finished signs over it (and the
        // client's expected verify_data matches).
        self.transcript.update(&nst);
        self.write_plain_record(ContentType::Handshake, &nst)?;
        Ok(())
    }
}

/// State recovered from a valid client-presented ticket.
struct ResumedState {
    suite: SuiteParams12,
    master_secret: [u8; 48],
    /// RFC 7627 §5.3 — whether the originating session used Extended
    /// Master Secret. The resumed handshake's EMS negotiation MUST match.
    ems_used: bool,
    /// The client leaf the issuing handshake authenticated, if any.
    client_leaf: Option<Vec<u8>>,
}

// Carries the recovered master secret between ticket decryption and the
// resumed handshake — scrub it on drop like every other holder.
impl Drop for ResumedState {
    fn drop(&mut self) {
        super::wipe(&mut self.master_secret);
    }
}

/// The system clock as an [`crate::x509::Time`] when available; `None` for
/// `no_std`. Used as the default verification time for client-cert validity
/// checks under mTLS.
#[cfg(feature = "std")]
fn system_now() -> Option<crate::x509::Time> {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| crate::x509::Time::from_unix(d.as_secs()))
}

#[cfg(not(feature = "std"))]
fn system_now() -> Option<crate::x509::Time> {
    None
}

/// One decoded inbound message.
enum Incoming {
    Handshake(Vec<u8>),
    ApplicationData,
    Alert(Alert),
}

fn parse_alert(body: &[u8]) -> Result<Incoming, Error> {
    if body.len() != 2 {
        return Err(Error::Decode);
    }
    Ok(Incoming::Alert(Alert {
        fatal: body[0] == 2,
        description: AlertDescription::from_u8(body[1]),
    }))
}

/// Parses a `supported_groups` extension body (RFC 8422 §5.1.1) — a
/// u16-length-prefixed list of u16 group identifiers.
fn parse_supported_groups(body: &[u8]) -> Result<Vec<NamedGroup>, Error> {
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u16()?;
    outer.expect_empty()?;
    if list.len() % 2 != 0 {
        return Err(Error::Decode);
    }
    let mut c = ReadCursor::new(list);
    let mut out = Vec::with_capacity(list.len() / 2);
    while !c.is_empty() {
        out.push(NamedGroup(c.u16()?));
    }
    Ok(out)
}

/// Builds a TLS 1.2 `Finished` handshake message body from a 12-byte
/// `verify_data`.
fn build_finished(verify_data: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 12);
    out.push(hs_type::FINISHED);
    out.extend_from_slice(&[0, 0, 12]);
    out.extend_from_slice(verify_data);
    out
}

/// Builds a `Finished` handshake message for a variable-length `verify_data`
/// (12 bytes for TLS 1.0–1.2, 36 for SSL 3.0).
#[cfg(feature = "tls-legacy")]
fn build_finished_var(verify_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + verify_data.len());
    out.push(hs_type::FINISHED);
    with_len_u24(&mut out, |b| b.extend_from_slice(verify_data));
    out
}

/// RFC 8446 §4.1.3 downgrade sentinel: overwrite the last 8 bytes of
/// `server_random` with `44 4F 57 4E 47 52 44 01` ("DOWNGRD\x01") so a
/// TLS 1.3-aware client can detect that we downgraded the connection from
/// 1.3 to 1.2.
fn apply_downgrade_sentinel(sr: &mut [u8; 32]) {
    // "DOWNGRD\x01"
    const SENTINEL: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];
    sr[24..].copy_from_slice(&SENTINEL);
}

/// RFC 8446 §4.1.3, the TLS 1.1-or-below variant: a server that can speak
/// TLS 1.2 (or 1.3) but negotiated TLS 1.1/1.0/SSLv3 sets `DOWNGRD\x00`.
#[cfg(feature = "tls-legacy")]
fn apply_downgrade_sentinel_legacy(sr: &mut [u8; 32]) {
    // "DOWNGRD\x00"
    const SENTINEL: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00];
    sr[24..].copy_from_slice(&SENTINEL);
}

/// Maps an internal error to the alert to send the peer.
fn alert_for(error: &Error) -> AlertDescription {
    if let Some(alert) = error.certificate_alert() {
        return alert;
    }
    match error {
        Error::Decode => AlertDescription::DecodeError,
        Error::UnexpectedMessage => AlertDescription::UnexpectedMessage,
        Error::BadRecordMac => AlertDescription::BadRecordMac,
        Error::BadCertificate => AlertDescription::BadCertificate,
        Error::UnsupportedVersion => AlertDescription::ProtocolVersion,
        Error::PeerMisbehaved | Error::InappropriateState | Error::IllegalParameter => {
            AlertDescription::IllegalParameter
        }
        Error::InappropriateFallback => AlertDescription::INAPPROPRIATE_FALLBACK,
        Error::RecordOverflow => AlertDescription::RecordOverflow,
        Error::TooManyRecords => AlertDescription::InternalError,
        Error::NoApplicationProtocol => AlertDescription::NoApplicationProtocol,
        Error::DecryptError => AlertDescription::DecryptError,
        Error::CertificateRequired => AlertDescription::CertificateRequired,
        Error::OcspResponseInvalid => AlertDescription::BadCertificate,
        #[cfg(feature = "ech")]
        Error::EchDecryptionFailed => AlertDescription::DecryptError,
        #[cfg(feature = "ech")]
        Error::EchDecodeError | Error::EchInnerMalformed => AlertDescription::IllegalParameter,
        #[cfg(feature = "cert-compression")]
        Error::CertDecompressionFailed => AlertDescription::BadCertificate,
        _ => AlertDescription::HandshakeFailure,
    }
}

#[cfg(feature = "std")]
impl<R: RngCore> super::stream::ConnectionIo for ServerConnection12<R> {
    fn read_tls(&mut self, bytes: &[u8]) {
        ServerConnection12::read_tls(self, bytes)
    }
    fn write_tls(&mut self) -> Vec<u8> {
        ServerConnection12::write_tls(self)
    }
    fn process_new_packets(&mut self) -> Result<(), Error> {
        ServerConnection12::process_new_packets(self)
    }
    fn is_handshaking(&self) -> bool {
        ServerConnection12::is_handshaking(self)
    }
    fn is_handshake_complete(&self) -> bool {
        ServerConnection12::is_handshake_complete(self)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        ServerConnection12::send_application_data(self, data)
    }
    fn take_received_plaintext(&mut self) -> Vec<u8> {
        ServerConnection12::take_received_plaintext(self)
    }
    fn received_close_notify(&self) -> bool {
        ServerConnection12::received_close_notify(self)
    }
}

/// Established-state export / import (live process handover, see
/// `crate::tls::handover`).
impl<R: RngCore> ServerConnection12<R> {
    /// Snapshots a connected, quiescent TLS 1.2 server for handover.
    /// `InappropriateState` unless the handshake completed, neither side has
    /// closed, no renegotiation is in flight or solicited, and every buffer
    /// is drained. `UnsupportedVersion` for the `tls-legacy` CBC versions.
    pub(crate) fn export_established(&self) -> Result<crate::tls::handover::Established, Error> {
        use crate::tls::handover::{Established, Tls12Detail, VersionDetail};
        use crate::zeroize::Zeroizing;
        if self.state != State::Connected
            || !self.handshake_completed
            || self.received_close_notify
            || self.sent_close_notify
            || self.replaced.is_some()
            || self.reneg.active
            || self.reneg.hello_request_pending
            || self.reneg.close_pending
            || !self.reneg.pending_app_out.is_empty()
            || self.in_off != self.inbuf.len()
            || !self.hs_pending.is_empty()
            || !self.outbuf.is_empty()
            || !self.app_in.is_empty()
            || self.pending_client_crypter.is_some()
            || self.pending_server_crypter.is_some()
        {
            return Err(Error::InappropriateState);
        }
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return Err(Error::UnsupportedVersion);
        }
        if self.negotiated_version != ProtocolVersion::TLSv1_2 {
            return Err(Error::UnsupportedVersion);
        }
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let read_seq = self
            .client_crypter
            .as_ref()
            .and_then(RecordProtection::aead_seq)
            .ok_or(Error::InappropriateState)?;
        let write_seq = self
            .server_crypter
            .as_ref()
            .and_then(RecordProtection::aead_seq)
            .ok_or(Error::InappropriateState)?;
        let mut master = Zeroizing::new([0u8; 48]);
        master.copy_from_slice(self.master.as_ref().ok_or(Error::InappropriateState)?);
        Ok(Established {
            version: ProtocolVersion::TLSv1_2,
            suite: suite.suite.0,
            read_seq,
            write_seq,
            alpn: self.alpn_negotiated.clone(),
            server_name: self.peer_server_name.clone(),
            group: self.group.map(|g| g.0),
            peer_certificates: self.client_cert_chain.clone(),
            peer_signature_scheme: self.peer_signature_scheme.map(|s| s.0),
            peer_record_size_limit: self.peer_record_size_limit,
            inbound_record_size_limit: self.inbound_record_size_limit,
            record_size_limit_negotiated: self.peer_offered_record_size_limit,
            resumed: self.resumed,
            server_cert_type: self.negotiated_server_cert_type,
            client_cert_type: self.negotiated_client_cert_type,
            detail: VersionDetail::Tls12(Tls12Detail {
                master,
                client_random: self.client_random.ok_or(Error::InappropriateState)?,
                server_random: self.server_random.ok_or(Error::InappropriateState)?,
                ems: self.ems_negotiated,
                client_verify_data: self.reneg.client_verify_data.clone(),
                server_verify_data: self.reneg.server_verify_data.clone(),
                peer_offered_reneg_info: self.peer_offered_reneg_info,
                renegotiations: self.reneg.completed,
                peer_renegotiation_requests: self.reneg.peer_requests,
            }),
        })
    }

    /// Rebuilds a connected TLS 1.2 server from an exported snapshot: the
    /// key block is re-derived from the master secret and randoms, and each
    /// direction resumes at the carried sequence number. The RFC 5746
    /// binding is restored, so renegotiation follows `config`'s policy as on
    /// the original connection.
    pub(crate) fn import_established(
        config: ServerConfig12,
        rng: R,
        st: &crate::tls::handover::Established,
    ) -> Result<Self, Error> {
        use crate::tls::handover::VersionDetail;
        let VersionDetail::Tls12(d) = &st.detail else {
            return Err(Error::Decode);
        };
        let suite = lookup_suite_12(CipherSuite(st.suite)).ok_or(Error::Decode)?;
        let mut c = Self::new(config, rng);
        let (mut client, mut server) = RecordCrypter12::derive_pair(
            suite.hash,
            suite.aead,
            suite.key_len,
            &d.master,
            &d.server_random,
            &d.client_random,
        );
        client.set_seq(st.read_seq);
        server.set_seq(st.write_seq);
        c.client_crypter = Some(client.into());
        c.server_crypter = Some(server.into());
        c.master = Some(*d.master);
        c.client_random = Some(d.client_random);
        c.server_random = Some(d.server_random);
        c.negotiated_version = ProtocolVersion::TLSv1_2;
        c.suite = Some(suite);
        c.group = st.group.map(NamedGroup);
        c.alpn_negotiated = st.alpn.clone();
        c.peer_server_name = st.server_name.clone();
        c.client_cert_chain = st.peer_certificates.clone();
        c.peer_signature_scheme = st.peer_signature_scheme.map(SignatureScheme);
        c.peer_offered_record_size_limit = st.record_size_limit_negotiated;
        c.peer_record_size_limit = st.peer_record_size_limit;
        c.inbound_record_size_limit = st.inbound_record_size_limit;
        c.negotiated_server_cert_type = st.server_cert_type;
        c.negotiated_client_cert_type = st.client_cert_type;
        c.resumed = st.resumed;
        c.ems_negotiated = d.ems;
        c.peer_offered_reneg_info = d.peer_offered_reneg_info;
        c.reneg.client_verify_data = d.client_verify_data.clone();
        c.reneg.server_verify_data = d.server_verify_data.clone();
        c.reneg.completed = d.renegotiations;
        c.reneg.peer_requests = d.peer_renegotiation_requests;
        // The renegotiation rate limiter restarts its clock here, as at the
        // original handshake's completion.
        let now = c.reneg_now();
        c.reneg.limiter.initial_handshake(now);
        c.ccs_window_open = false;
        c.ccs_received = true;
        c.state = State::Connected;
        c.handshake_completed = true;
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::tls::codec::{CipherSuite, ClientHello, ServerHello, hs_type, read_record};

    fn test_rsa_server_config() -> ServerConfig12 {
        use crate::test_util::rsa_test_key_a;
        use crate::x509::{Certificate, DistinguishedName, Time, Validity};
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("test.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        ServerConfig12::with_rsa(alloc::vec![cert.to_der().to_vec()], boxed)
    }

    /// The TLS 1.2 server's `ServerKeyExchange` scheme for an RSA identity
    /// against the client's offer: RSA-PSS when offered, else PKCS#1 v1.5
    /// (RFC 5246 §7.4.1.4.1 — a client such as Mbed TLS's lists no RSA-PSS
    /// for 1.2), else `handshake_failure`. A key certified as
    /// `id-RSASSA-PSS` never falls back to PKCS#1 v1.5.
    #[test]
    fn server12_rsa_scheme_follows_the_client_offer() {
        let s = |v: &[u16]| v.iter().map(|&c| SignatureScheme(c)).collect::<Vec<_>>();
        let cfg = test_rsa_server_config();
        assert_eq!(
            cfg.signature_scheme(&s(&[0x0403, 0x0401, 0x0501])).unwrap(),
            SignatureScheme::RSA_PKCS1_SHA256
        );
        assert_eq!(
            cfg.signature_scheme(&s(&[0x0401, 0x0804])).unwrap(),
            SignatureScheme::RSA_PSS_RSAE_SHA256
        );
        assert!(matches!(
            cfg.signature_scheme(&s(&[0x0403, 0x0807])),
            Err(Error::HandshakeFailure)
        ));
        let key =
            BoxedRsaPrivateKey::from_pkcs1_der(&crate::test_util::rsa_test_key_a().to_pkcs1_der())
                .unwrap();
        let pss = ServerConfig12::from_key(
            Vec::new(),
            ServerKey::RsaPss(key, crate::x509::PssHash::Sha256),
        );
        assert!(matches!(
            pss.signature_scheme(&s(&[0x0401, 0x0804])),
            Err(Error::HandshakeFailure)
        ));
        assert_eq!(
            pss.signature_scheme(&s(&[0x0401, 0x0809])).unwrap(),
            SignatureScheme::RSA_PSS_PSS_SHA256
        );
    }

    /// A peer that claims a giant handshake-message length in the 3-byte
    /// header and then dribbles fragments that never complete the message
    /// must be rejected with `RecordOverflow` once the reassembly buffer
    /// would exceed `MAX_HANDSHAKE_REASSEMBLY`, rather than growing without
    /// bound (memory DoS, pre-authentication).
    #[test]
    fn server12_caps_handshake_reassembly() {
        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-reasm", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);

        // First fragment: a handshake header claiming a ~16 MiB ClientHello
        // (0xFFFFFF body), with a small slice of body so `pop_handshake`
        // can never complete. Subsequent records dribble more body bytes.
        let mut first = alloc::vec![hs_type::CLIENT_HELLO, 0xFF, 0xFF, 0xFF];
        first.extend_from_slice(&[0u8; 16 * 1024 - 4]);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &first,
        )
        .unwrap();
        s.read_tls(&rec);
        // The first record alone is under the cap; draining it yields no
        // complete message yet (Ok(None) — buffer just grows).
        let _ = s.process_new_packets();

        // Now dribble plenty of plaintext handshake records (each 16 KiB of
        // body) until we cross the 128 KiB ceiling. One of these must fail
        // with RecordOverflow instead of the buffer growing unbounded.
        let chunk = alloc::vec![0u8; 16 * 1024];
        let mut hit_overflow = false;
        for _ in 0..(MAX_HANDSHAKE_REASSEMBLY / chunk.len() + 2) {
            let mut rec = Vec::new();
            write_record(
                &mut rec,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &chunk,
            )
            .unwrap();
            s.read_tls(&rec);
            if matches!(s.process_new_packets(), Err(Error::RecordOverflow)) {
                hit_overflow = true;
                break;
            }
        }
        assert!(
            hit_overflow,
            "dribbled oversize handshake must be rejected with RecordOverflow"
        );
    }

    /// A server with no offered cipher suites matching ours returns
    /// HandshakeFailure.
    #[test]
    fn server12_rejects_no_overlap_suite() {
        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-bad", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);

        // Build a synthetic CH that lists only TLS_NULL_WITH_NULL_NULL.
        let mut crng = HmacDrbg::<Sha256>::new(b"s12-bad-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite(0x0000)],
            extensions: alloc::vec![
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        assert!(matches!(
            s.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));
    }

    /// A CH missing `signature_algorithms` is rejected with HandshakeFailure.
    #[test]
    fn server12_requires_signature_algorithms() {
        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-nosig", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);

        let mut crng = HmacDrbg::<Sha256>::new(b"s12-nosig-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        assert!(matches!(
            s.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));
    }

    /// TLS-3 regression: the server defaults to
    /// `require_extended_master_secret = true` and rejects any CH that
    /// doesn't offer the EMS extension. Without EMS the master secret
    /// is not bound to the handshake transcript, opening the
    /// triple-handshake family of cross-protocol attacks (RFC 7627
    /// §5.3). Configuring the server out of strict mode lets the
    /// handshake proceed for legacy clients.
    #[test]
    fn server12_rejects_client_without_extended_master_secret_by_default() {
        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-noems", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);

        let mut crng = HmacDrbg::<Sha256>::new(b"s12-noems-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                // (no extended_master_secret)
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        assert!(matches!(
            s.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));
    }

    /// TLS-3 follow-up: `with_require_ems(false)` opts the server out
    /// of the EMS requirement and a CH lacking the extension is
    /// accepted (the handshake then proceeds to the SH).
    #[test]
    fn server12_accepts_no_ems_when_requirement_disabled() {
        let cfg = test_rsa_server_config().with_require_ems(false);
        let rng = HmacDrbg::<Sha256>::new(b"s12-noems-ok", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);

        let mut crng = HmacDrbg::<Sha256>::new(b"s12-noems-ok-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        // The CH is now accepted; the handshake reached the SH-emit
        // step without erroring out.
        assert!(s.process_new_packets().is_ok());
    }

    /// RFC 8446 §4.1.3 — the `DOWNGRD\x01` sentinel is set ONLY by a
    /// TLS-1.3-capable server that negotiated TLS 1.2 (`supports_tls13`). A
    /// pinned (pure) TLS 1.2 server MUST NOT set it, or 1.3-capable clients
    /// abort. This checks both arms of the gate.
    #[test]
    fn server12_downgrade_sentinel_gated_on_tls13_support() {
        const DOWNGRD_13: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];

        // A legacy TLS 1.2 ClientHello (no supported_versions), reused for both
        // server variants.
        let build_ch = || {
            let mut crng = HmacDrbg::<Sha256>::new(b"s12-dgrd-c", b"nonce", &[]);
            let mut random = [0u8; 32];
            crng.fill_bytes(&mut random);
            let ch = ClientHello {
                legacy_version: 0x0303,
                random,
                session_id: Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                extensions: alloc::vec![
                    ext::signature_algorithms(),
                    ext::supported_groups_list(&[NamedGroup::X25519]),
                    ext::ec_point_formats(),
                    ext::extended_master_secret_empty(),
                    ext::renegotiation_info_empty(),
                ],
            }
            .encode();
            let mut rec = Vec::new();
            write_record(
                &mut rec,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &ch,
            )
            .unwrap();
            rec
        };

        let server_random = |supports_tls13: bool| -> [u8; 32] {
            let cfg = test_rsa_server_config().with_supports_tls13(supports_tls13);
            let rng = HmacDrbg::<Sha256>::new(b"s12-dgrd", b"nonce", &[]);
            let mut s = ServerConnection12::new(cfg, rng);
            s.read_tls(&build_ch());
            s.process_new_packets().unwrap();
            let out = s.write_tls();
            let parsed = read_record(&out).unwrap().unwrap();
            assert_eq!(parsed.fragment[0], hs_type::SERVER_HELLO);
            ServerHello::decode(&parsed.fragment[4..]).unwrap().random
        };

        // 1.3-capable deployment (version-spanning server downgraded to 1.2):
        // the sentinel IS present.
        assert_eq!(&server_random(true)[24..], &DOWNGRD_13);
        // Pinned 1.2-only server: the sentinel is NOT present.
        assert_ne!(&server_random(false)[24..], &DOWNGRD_13);
    }

    /// A normal CH yields a complete server flight: SH || Certificate ||
    /// ServerKeyExchange || ServerHelloDone.
    #[test]
    fn server12_emits_full_server_flight() {
        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-flight", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);

        let mut crng = HmacDrbg::<Sha256>::new(b"s12-flight-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
                ext::renegotiation_info_empty(),
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        s.process_new_packets().unwrap();
        assert_eq!(
            s.negotiated_cipher_suite(),
            Some(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.0)
        );

        // Walk the emitted records and confirm we see four handshake messages
        // in the right order.
        let out = s.write_tls();
        let mut consumed = 0;
        let mut types: Vec<u8> = Vec::new();
        while consumed < out.len() {
            let rec = read_record(&out[consumed..]).unwrap().unwrap();
            consumed += rec.len;
            // Each record carries one handshake message in this implementation.
            assert_eq!(rec.content_type, ContentType::Handshake);
            types.push(rec.fragment[0]);
        }
        assert_eq!(
            types,
            alloc::vec![
                hs_type::SERVER_HELLO,
                hs_type::CERTIFICATE,
                hs_type::SERVER_KEY_EXCHANGE,
                hs_type::SERVER_HELLO_DONE,
            ],
        );
    }

    /// RFC 5246 §6.2.1: a zero-length plaintext Handshake fragment must be
    /// rejected rather than absorbed into the reassembly buffer.
    #[test]
    fn server12_rejects_empty_handshake_fragment() {
        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-empty-hs", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &[],
        )
        .unwrap();
        s.read_tls(&rec);
        assert!(matches!(
            s.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
    }

    /// Builds a TLS 1.2 `Certificate` handshake message (header + body) and
    /// returns `(body, raw)` from a single-cert chain.
    fn encode_client_certificate_12(cert_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        // CertificateList: u24 outer length wrapping u24-prefixed entries.
        let mut entries = Vec::new();
        let len = cert_der.len();
        entries.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        entries.extend_from_slice(cert_der);
        let mut body = Vec::new();
        let outer = entries.len();
        body.extend_from_slice(&[(outer >> 16) as u8, (outer >> 8) as u8, outer as u8]);
        body.extend_from_slice(&entries);
        let mut raw = Vec::with_capacity(4 + body.len());
        raw.push(hs_type::CERTIFICATE);
        let bl = body.len();
        raw.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
        raw.extend_from_slice(&body);
        (body, raw)
    }

    /// F1 regression: a TLS 1.2 mTLS server enforces the client certificate's
    /// `notBefore`/`notAfter` validity period. With a pinned verification time,
    /// an expired client cert is rejected and an in-window one is accepted.
    /// (The leaf is self-signed, so it is also its own trust anchor.)
    #[test]
    fn tls12_mtls_rejects_expired_client_cert() {
        use crate::ec::Ed25519PrivateKey;
        use crate::tls::pki::RootCertStore;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

        // A client cert valid only during 2020 — long expired relative to the
        // 2026 verification time we pin below.
        let mut seed = HmacDrbg::<Sha256>::new(b"f1-expired-client", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut seed);
        let name = DistinguishedName::common_name("expired-client");
        let validity = Validity::new(
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2020, 12, 31, 23, 59, 59),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &name,
            &validity,
            1,
            false,
            &["expired-client"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();

        // Pin the verification clock to 2026, well after the cert expired.
        let server_cfg = test_rsa_server_config()
            .with_client_auth(roots, true)
            .with_verification_time(Time::utc(2026, 1, 1, 0, 0, 0));
        let rng = HmacDrbg::<Sha256>::new(b"f1-s12", b"nonce", &[]);
        let mut s = ServerConnection12::new(server_cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_12(&cert_der);
        // Expired cert must be rejected now that `now` is enforced (F1).
        assert!(matches!(
            s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw),
            Err(Error::CertificateExpired)
        ));
    }

    /// F1 companion: an in-window client cert is still accepted under the same
    /// enforced verification time, confirming the time check did not break the
    /// happy path.
    #[test]
    fn tls12_mtls_accepts_valid_client_cert() {
        use crate::ec::Ed25519PrivateKey;
        use crate::tls::pki::RootCertStore;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

        let mut seed = HmacDrbg::<Sha256>::new(b"f1-valid-client", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut seed);
        let name = DistinguishedName::common_name("valid-client");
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
            &["valid-client"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();

        let server_cfg = test_rsa_server_config()
            .with_client_auth(roots, true)
            .with_verification_time(Time::utc(2026, 1, 1, 0, 0, 0));
        let rng = HmacDrbg::<Sha256>::new(b"f1-s12-ok", b"nonce", &[]);
        let mut s = ServerConnection12::new(server_cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_12(&cert_der);
        s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)
            .expect("in-window client cert should be accepted");
        assert_eq!(s.client_cert_chain.len(), 1);
        assert!(s.client_leaf_key.is_some());
        assert_eq!(s.state, State::WaitClientKeyExchange);
    }

    /// `no_std` fail-closed: with no configured verification time and no
    /// system clock there is nothing to check a client certificate's
    /// validity period against, so the (otherwise valid) certificate is
    /// refused rather than accepted unchecked.
    #[cfg(not(feature = "std"))]
    #[test]
    fn tls12_mtls_without_a_clock_rejects_client_cert() {
        use crate::ec::Ed25519PrivateKey;
        use crate::tls::pki::RootCertStore;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

        let mut seed = HmacDrbg::<Sha256>::new(b"no-clock-client", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut seed);
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &DistinguishedName::common_name("no-clock-client"),
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["no-clock-client"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();

        let server_cfg = test_rsa_server_config().with_client_auth(roots, true);
        let rng = HmacDrbg::<Sha256>::new(b"no-clock-s12", b"nonce", &[]);
        let mut s = ServerConnection12::new(server_cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_12(&cert_der);
        assert!(matches!(
            s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw),
            Err(Error::BadCertificate)
        ));
        assert!(s.client_leaf_key.is_none());
    }

    /// Feeds a forged TLS 1.0 static-RSA ClientHello carrying `extensions`
    /// to a legacy-enabled server and returns the server plus the result.
    #[cfg(feature = "tls-legacy")]
    fn legacy_ch_result(
        cfg: ServerConfig12,
        extensions: Vec<(ExtensionType, Vec<u8>)>,
        label: &[u8],
    ) -> (ServerConnection12<HmacDrbg<Sha256>>, Result<(), Error>) {
        let srng = HmacDrbg::<Sha256>::new(label, b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, srng);
        let ch = ClientHello {
            legacy_version: 0x0301,
            random: [0x5a; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA],
            extensions,
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_0,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        let r = s.process_new_packets();
        (s, r)
    }

    /// RFC 7627 on the legacy path: with the default `require_ems` a TLS 1.0
    /// ClientHello without `extended_master_secret` is refused with
    /// `handshake_failure`; one that offers it gets the echo in the legacy
    /// ServerHello and the EMS derivation.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_server_requires_and_echoes_extended_master_secret() {
        let legacy = || test_rsa_server_config().with_min_version(ProtocolVersion::TLSv1_0);
        let (_, r) = legacy_ch_result(legacy(), Vec::new(), b"s12-legacy-noems");
        assert!(matches!(r, Err(Error::HandshakeFailure)), "{r:?}");

        let (mut s, r) = legacy_ch_result(
            legacy(),
            alloc::vec![ext::extended_master_secret_empty()],
            b"s12-legacy-ems",
        );
        r.unwrap();
        assert!(s.ems_negotiated());
        // The legacy ServerHello echoes the extension.
        let flight = s.write_tls();
        let rec = read_record(&flight).unwrap().unwrap();
        let (sh, version) = ServerHello::decode_relaxed(&rec.fragment[4..]).unwrap();
        assert_eq!(version, 0x0301);
        assert!(
            ext::find(&sh.extensions, ExtensionType::EXTENDED_MASTER_SECRET).is_some(),
            "legacy ServerHello must echo extended_master_secret"
        );

        // Opting out lets an EMS-less legacy client through (no echo).
        let (s, r) = legacy_ch_result(
            legacy().with_require_ems(false),
            Vec::new(),
            b"s12-legacy-noems-ok",
        );
        r.unwrap();
        assert!(!s.ems_negotiated());
    }

    /// RFC 8446 §4.1.3: a server that can speak TLS 1.2 but negotiates
    /// TLS 1.0/1.1 must mark `server_random` with `DOWNGRD\x00`, so a client
    /// that really offered 1.2/1.3 can detect the forced downgrade.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_server_sets_the_downgrade_sentinel() {
        let cfg = test_rsa_server_config()
            .with_min_version(ProtocolVersion::TLSv1_0)
            .with_require_ems(false);
        let srng = HmacDrbg::<Sha256>::new(b"s12-legacy-downgrd", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, srng);

        let mut crng = HmacDrbg::<Sha256>::new(b"s12-legacy-downgrd-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0301,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA],
            extensions: Vec::new(),
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_0,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        s.process_new_packets().unwrap();
        let sr = s.server_random.expect("server_random set");
        assert_eq!(
            &sr[24..],
            &[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00],
            "legacy ServerHello must carry the DOWNGRD\\x00 sentinel",
        );
        // And the 1.2 path keeps its own sentinel policy: a pinned 1.2 server
        // (not 1.3-capable) sets none.
        assert!(!s.config.supports_tls13);
    }

    /// Drives a legacy TLS 1.0 static-RSA handshake up to `ClientKeyExchange`
    /// with a hand-rolled client whose encrypted premaster claims
    /// `premaster_version` in its first two bytes, and returns
    /// `(derived_master, honest_master)` where `honest_master` is the master
    /// secret that premaster would derive if the server used it as-is. The
    /// server must take the SAME observable path for matching and mismatching
    /// versions: `Ok` from `process_new_packets`, no alert bytes, state
    /// advanced to `WaitClientFinished`.
    #[cfg(feature = "tls-legacy")]
    fn run_legacy_rsa_cke(premaster_version: u16) -> ([u8; 48], [u8; 48]) {
        use crate::test_util::rsa_test_key_a;
        use crate::tls::codec::handshake12::RsaClientKeyExchange;

        let cfg = test_rsa_server_config()
            .with_min_version(ProtocolVersion::TLSv1_0)
            .with_require_ems(false);
        let srng = HmacDrbg::<Sha256>::new(b"s12-rollback-s", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, srng);

        // Legacy ClientHello offering TLS 1.0 and a static-RSA CBC suite.
        let mut crng = HmacDrbg::<Sha256>::new(b"s12-rollback-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0301,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA],
            extensions: Vec::new(),
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_0,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        s.process_new_packets().unwrap();
        // Drain the server flight (SH || Certificate || ServerHelloDone).
        assert!(!s.write_tls().is_empty());

        // ClientKeyExchange: RSA-encrypt `claimed_version || filler` to the
        // server's certificate key.
        let mut pm = [0x42u8; 48];
        pm[..2].copy_from_slice(&premaster_version.to_be_bytes());
        let ct = rsa_test_key_a()
            .public_key()
            .encrypt_pkcs1v15(&pm, &mut crng)
            .unwrap();
        let cke = RsaClientKeyExchange {
            encrypted_premaster: ct,
        }
        .encode(false);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_0,
            &cke,
        )
        .unwrap();
        s.read_tls(&rec);
        // RFC 5246 §7.4.7.1 implicit rejection: a version mismatch MUST NOT
        // produce an error, alert, or state divergence — only a different
        // master secret (the handshake then dies at Finished).
        s.process_new_packets().unwrap();
        assert_eq!(s.state, State::WaitClientFinished);
        assert!(s.write_tls().is_empty(), "no output before client Finished");

        let cr = s.client_random.unwrap();
        let sr = s.server_random.unwrap();
        let honest = s.legacy_master_secret(&pm, &cr, &sr);
        (s.master.unwrap(), honest)
    }

    /// Control: a premaster whose version bytes match the ClientHello offer
    /// (TLS 1.0, 0x0301) is used as-is.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_rsa_premaster_version_match_derives_real_master() {
        let (derived, honest) = run_legacy_rsa_cke(0x0301);
        assert_eq!(derived, honest);
    }

    /// RFC 5246 §7.4.7.1 rollback check: a premaster claiming TLS 1.2
    /// (0x0303) while the ClientHello offered TLS 1.0 must be implicitly
    /// rejected — same `Ok`/state/no-alert behavior as the control (asserted
    /// inside the helper), but the master secret is derived from a
    /// substituted random premaster, so the handshake can only fail later at
    /// Finished, exactly like a Bleichenbacher padding probe.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_rsa_premaster_version_rollback_implicitly_rejected() {
        let (derived, honest) = run_legacy_rsa_cke(0x0303);
        assert_ne!(derived, honest);
    }

    // ---- RFC 5077 ticket binding (session-ticket hardening) --------------

    /// A self-signed client leaf valid over `[from, to]`, plus a root store
    /// trusting it.
    fn ticket_test_client_leaf(
        label: &[u8],
        from: crate::x509::Time,
        to: crate::x509::Time,
    ) -> Vec<u8> {
        use crate::ec::Ed25519PrivateKey;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, Validity};
        let mut seed = HmacDrbg::<Sha256>::new(label, b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut seed);
        let name = DistinguishedName::common_name("ticket-client");
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &name,
            &Validity::new(from, to),
            1,
            false,
            &["ticket-client"],
        )
        .unwrap();
        cert.to_der().to_vec()
    }

    const TICKET_SUITE: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;

    /// Seals a ticket the way `emit_session_ticket` does, under `engine`'s
    /// own (client-auth-bound) sealing key.
    fn seal_test_ticket(
        engine: &mut ServerConnection12<HmacDrbg<Sha256>>,
        client_leaf: Option<Vec<u8>>,
        creation_time: u64,
    ) -> Vec<u8> {
        let key = engine.ticket_seal_key().expect("ticket key configured");
        let plain = Ticket12Plaintext {
            cipher_suite: TICKET_SUITE.0,
            master_secret: [0x5au8; 48],
            creation_time,
            ems_used: false,
            alpn: None,
            client_leaf,
        };
        seal_ticket(&mut engine.rng, &key, &plain.encode())
    }

    fn ticket_engine(config: ServerConfig12) -> ServerConnection12<HmacDrbg<Sha256>> {
        ServerConnection12::new(config, HmacDrbg::<Sha256>::new(b"ticket-s12", b"n", &[]))
    }

    /// T12-F3: an authenticated client whose leaf exceeds the ticket format's
    /// u16 `leaf_len` cannot be recorded in a ticket, and a ticket without the
    /// leaf would resume the session as anonymous. `emit_session_ticket` must
    /// then send the RFC 5077 §3.3 zero-length ticket (the ServerHello already
    /// promised one) instead of a usable ticket with `client_auth = 0`. A leaf
    /// at the bound still gets a real ticket.
    #[test]
    fn tls12_ticket_not_issued_for_an_oversized_client_leaf() {
        use crate::tls::codec::{hs_type, read_record};
        use crate::x509::Time;
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let suite = lookup_suite_12(TICKET_SUITE).unwrap();
        let nst_ticket_len = |engine: &mut ServerConnection12<HmacDrbg<Sha256>>| {
            engine.emit_session_ticket(suite, &[0x5au8; 48]).unwrap();
            let out = engine.write_tls();
            // A 64 KiB NST spans several plaintext records: reassemble.
            let mut body = Vec::new();
            let mut rest = &out[..];
            while let Some(rec) = read_record(rest).unwrap() {
                body.extend_from_slice(rec.fragment);
                rest = &rest[rec.len..];
            }
            assert_eq!(body[0], hs_type::NEW_SESSION_TICKET);
            // body: type(1) len(3) lifetime(4) ticket_len(2) ticket
            let ticket_len = u16::from_be_bytes([body[8], body[9]]) as usize;
            assert_eq!(body.len(), 10 + ticket_len);
            ticket_len
        };

        let mut engine = ticket_engine(
            test_rsa_server_config()
                .with_ticket_key([0x44u8; 32])
                .with_verification_time(now.clone()),
        );
        // One byte past the sealed-ticket bound (which is tighter than the
        // plaintext's `leaf_len`): used to panic in the NST encoder.
        let max_leaf = Ticket12Plaintext::max_client_leaf_len(0);
        assert!(max_leaf < Ticket12Plaintext::MAX_CLIENT_LEAF_LEN);
        engine.client_cert_chain = alloc::vec![alloc::vec![0x30u8; max_leaf + 1]];
        assert_eq!(
            nst_ticket_len(&mut engine),
            0,
            "oversized leaf: empty ticket"
        );

        let mut engine = ticket_engine(
            test_rsa_server_config()
                .with_ticket_key([0x44u8; 32])
                .with_verification_time(now),
        );
        engine.client_cert_chain = alloc::vec![alloc::vec![0x30u8; max_leaf]];
        assert_eq!(
            nst_ticket_len(&mut engine),
            u16::MAX as usize,
            "leaf at the bound: the largest encodable ticket"
        );
    }

    /// A ticket issued by a listener that trusts client-auth root A must NOT
    /// resume at a listener that shares the ticket key but trusts root B:
    /// the recorded "client was authenticated" claim was made against a
    /// different CA. The mismatched listener falls back to a full handshake.
    #[test]
    fn tls12_ticket_is_bound_to_the_client_auth_trust_config() {
        use crate::x509::Time;
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let leaf_a = ticket_test_client_leaf(
            b"ticket-root-a",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let leaf_b = ticket_test_client_leaf(
            b"ticket-root-b",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let key = [0x33u8; 32];

        let cfg = |leaf: &Vec<u8>| {
            let mut roots = RootCertStore::new();
            roots.add_der(leaf.clone()).unwrap();
            test_rsa_server_config()
                .with_ticket_key(key)
                .with_client_auth(roots, true)
                .with_verification_time(now.clone())
        };

        let mut issuer = ticket_engine(cfg(&leaf_a));
        let created = issuer.ticket_now().unwrap();
        let ticket = seal_test_ticket(&mut issuer, Some(leaf_a.clone()), created);

        // Same trust configuration: resumption works.
        let mut same = ticket_engine(cfg(&leaf_a));
        assert!(same.try_resume(&ticket, &[TICKET_SUITE]).is_some());

        // Different client-auth roots: must not resume.
        let mut other = ticket_engine(cfg(&leaf_b));
        assert!(
            other.try_resume(&ticket, &[TICKET_SUITE]).is_none(),
            "a listener trusting different client roots must not honour the ticket"
        );

        // No client auth at all: also a different trust configuration.
        let mut anon = ticket_engine(
            test_rsa_server_config()
                .with_ticket_key(key)
                .with_verification_time(now),
        );
        assert!(anon.try_resume(&ticket, &[TICKET_SUITE]).is_none());
    }

    /// Tickets in the pre-binding format (sealed under the bare `ticket_key`)
    /// must fall back to a full handshake, never fail open.
    #[test]
    fn tls12_ticket_old_format_falls_back_to_full_handshake() {
        use crate::x509::Time;
        let key = [0x21u8; 32];
        let cfg = || {
            test_rsa_server_config()
                .with_ticket_key(key)
                .with_verification_time(Time::utc(2026, 1, 1, 0, 0, 0))
        };
        let mut engine = ticket_engine(cfg());
        let created = engine.ticket_now().unwrap();
        let plain = Ticket12Plaintext {
            cipher_suite: TICKET_SUITE.0,
            master_secret: [0x11u8; 48],
            creation_time: created,
            ems_used: false,
            alpn: None,
            client_leaf: None,
        };
        // Sealed under the raw configured key, as the old code did.
        let legacy_ticket = seal_ticket(&mut engine.rng, &key, &plain.encode());
        let mut server = ticket_engine(cfg());
        assert!(server.try_resume(&legacy_ticket, &[TICKET_SUITE]).is_none());
    }

    /// The recorded client leaf must still be inside its validity period at
    /// resumption: an expired certificate cannot be carried across a resumed
    /// handshake.
    #[test]
    fn tls12_ticket_rechecks_client_leaf_validity() {
        use crate::x509::Time;
        let leaf = ticket_test_client_leaf(
            b"ticket-expiring",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2026, 6, 1, 0, 0, 0),
        );
        let key = [0x44u8; 32];
        let cfg = |at: Time| {
            let mut roots = RootCertStore::new();
            roots.add_der(leaf.clone()).unwrap();
            test_rsa_server_config()
                .with_ticket_key(key)
                .with_client_auth(roots, true)
                .with_verification_time(at)
        };

        // In-window: resumption is allowed.
        let mut issuer = ticket_engine(cfg(Time::utc(2026, 1, 1, 0, 0, 0)));
        let created = issuer.ticket_now().unwrap();
        let ticket = seal_test_ticket(&mut issuer, Some(leaf.clone()), created);
        let mut ok = ticket_engine(cfg(Time::utc(2026, 1, 1, 1, 0, 0)));
        assert!(ok.try_resume(&ticket, &[TICKET_SUITE]).is_some());

        // After the leaf expired: refused (the full handshake will re-verify).
        let mut late =
            ticket_engine(cfg(Time::utc(2026, 7, 1, 0, 0, 0)).with_ticket_lifetime(7 * 24 * 3600));
        let created_late = late.ticket_now().unwrap();
        let ticket_late = seal_test_ticket(&mut late, Some(leaf), created_late);
        assert!(late.try_resume(&ticket_late, &[TICKET_SUITE]).is_none());
    }

    /// An RFC 7250 raw-public-key client identity has no validity period: it
    /// resumes exactly while the key is on the listener's allowlist. (A bare
    /// SPKI passes `Certificate::from_der`'s outer-SEQUENCE check, so it must
    /// not be routed to the X.509 validity check, where it never resumed.)
    #[test]
    fn tls12_ticket_rechecks_raw_public_key_allowlist() {
        use crate::x509::{Certificate, Time};
        let anchor = ticket_test_client_leaf(
            b"ticket-rpk-anchor",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let spki = Certificate::from_der(ticket_test_client_leaf(
            b"ticket-rpk-client",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        ))
        .unwrap()
        .spki_der()
        .unwrap()
        .to_vec();
        let key = [0x48u8; 32];
        let base = || {
            let mut roots = RootCertStore::new();
            roots.add_der(anchor.clone()).unwrap();
            test_rsa_server_config()
                .with_ticket_key(key)
                .with_client_auth(roots, true)
                .with_verification_time(Time::utc(2026, 1, 1, 0, 0, 0))
        };

        let mut listed = ticket_engine(base().add_expected_client_raw_public_key(spki.clone()));
        let created = listed.ticket_now().unwrap();
        let ticket = seal_test_ticket(&mut listed, Some(spki.clone()), created);
        let resumed = listed.try_resume(&ticket, &[TICKET_SUITE]);
        assert_eq!(resumed.and_then(|r| r.client_leaf.clone()), Some(spki));

        // Same trust roots (same sealing key), key no longer allowlisted.
        let mut delisted = ticket_engine(base());
        assert!(delisted.try_resume(&ticket, &[TICKET_SUITE]).is_none());
    }

    /// A ticket older than `ticket_lifetime` by the ticket clock is refused
    /// (on `no_std`, where that is the configured verification time, as
    /// under `std`).
    #[test]
    fn tls12_ticket_expiry_is_enforced() {
        use crate::x509::Time;
        let key = [0x55u8; 32];
        let cfg = || {
            test_rsa_server_config()
                .with_ticket_key(key)
                .with_ticket_lifetime(3600)
                .with_verification_time(Time::utc(2026, 1, 1, 12, 0, 0))
        };
        let mut engine = ticket_engine(cfg());
        let now = engine.ticket_now().unwrap();

        let fresh = seal_test_ticket(&mut engine, None, now - 60);
        assert!(engine.try_resume(&fresh, &[TICKET_SUITE]).is_some());

        let stale = seal_test_ticket(&mut engine, None, now - 3601);
        assert!(engine.try_resume(&stale, &[TICKET_SUITE]).is_none());

        // A ticket with no timestamp at all (what a clock-less build used to
        // mint) is refused outright rather than living forever.
        let timeless = seal_test_ticket(&mut engine, None, 0);
        assert!(engine.try_resume(&timeless, &[TICKET_SUITE]).is_none());
    }

    /// A pinned verification time does not freeze ticket expiry where a
    /// system clock exists: a ticket issued and presented under the same
    /// pinned time still dies of old age. The client leaf it records, on the
    /// other hand, is judged at the pinned time: this one expired in 2020 by
    /// the system clock.
    #[cfg(feature = "std")]
    #[test]
    fn tls12_ticket_expires_under_a_pinned_verification_time() {
        use crate::tls::codec::handshake12::NewSessionTicket12;
        use crate::x509::Time;
        let leaf = ticket_test_client_leaf(
            b"ticket-pinned",
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2020, 12, 31, 0, 0, 0),
        );
        let engine = || {
            let mut roots = RootCertStore::new();
            roots.add_der(leaf.clone()).unwrap();
            ticket_engine(
                test_rsa_server_config()
                    .with_ticket_key([0x56u8; 32])
                    .with_ticket_lifetime(3600)
                    .with_client_auth(roots, true)
                    .with_verification_time(Time::utc(2020, 6, 1, 0, 0, 0)),
            )
        };

        // Issued by the engine itself, which stamps it.
        let mut issuer = engine();
        issuer.client_cert_chain = alloc::vec![leaf.clone()];
        let before = system_now().unwrap().to_unix_checked().unwrap();
        let suite = lookup_suite_12(TICKET_SUITE).unwrap();
        issuer.emit_session_ticket(suite, &[0x5au8; 48]).unwrap();
        let out = issuer.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        let ticket = NewSessionTicket12::decode(&rec.fragment[4..])
            .unwrap()
            .ticket;

        assert!(engine().try_resume(&ticket, &[TICKET_SUITE]).is_some());
        let mut later = engine();
        later.test_ticket_now = Some(before + 1800);
        assert!(later.try_resume(&ticket, &[TICKET_SUITE]).is_some());
        // Allow for the test itself taking a while to issue the ticket.
        later.test_ticket_now = Some(before + 2 * 3600);
        assert!(
            later.try_resume(&ticket, &[TICKET_SUITE]).is_none(),
            "a ticket past its lifetime must not resume"
        );
    }

    /// RFC 7301 §3.2: ALPN is negotiated on every connection. The protocol
    /// recorded in the ticket must not override what the current ClientHello
    /// negotiated — a CH offering no ALPN gets none back (never an
    /// unsolicited extension), and a CH offering a different protocol keeps
    /// its own selection.
    #[test]
    fn tls12_resumption_keeps_the_alpn_negotiated_from_the_current_hello() {
        use crate::x509::Time;
        let key = [0x77u8; 32];
        let cfg = || {
            test_rsa_server_config()
                .with_ticket_key(key)
                .with_alpn(alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                .with_verification_time(Time::utc(2026, 1, 1, 12, 0, 0))
        };
        let mut issuer = ticket_engine(cfg());
        let now = issuer.ticket_now().unwrap();
        // The issuing connection negotiated `h2`.
        let seal = issuer.ticket_seal_key().unwrap();
        let plain = Ticket12Plaintext {
            cipher_suite: TICKET_SUITE.0,
            master_secret: [0x5au8; 48],
            creation_time: now,
            ems_used: false,
            alpn: Some(b"h2".to_vec()),
            client_leaf: None,
        };
        let ticket = seal_ticket(&mut issuer.rng, &seal, &plain.encode());

        // This ClientHello offered no ALPN: nothing may be sent back.
        let mut silent = ticket_engine(cfg());
        assert!(silent.try_resume(&ticket, &[TICKET_SUITE]).is_some());
        assert_eq!(silent.alpn_protocol(), None);

        // This ClientHello negotiated `http/1.1`: that selection stands.
        let mut other = ticket_engine(cfg());
        other.alpn_negotiated = Some(b"http/1.1".to_vec());
        assert!(other.try_resume(&ticket, &[TICKET_SUITE]).is_some());
        assert_eq!(other.alpn_protocol(), Some(&b"http/1.1"[..]));
    }

    /// A one-entry CRL store (signed by a throwaway Ed25519 issuer).
    fn ticket_test_crls(label: &[u8]) -> crate::tls::pki::CrlStore {
        use crate::ec::Ed25519PrivateKey;
        use crate::x509::{CertSigner, CrlBuilder, DistinguishedName, Time};
        let mut seed = HmacDrbg::<Sha256>::new(label, b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut seed);
        let dn = DistinguishedName::common_name("ticket-crl-issuer");
        let mut b = CrlBuilder::new(&dn, Time::utc(2025, 1, 1, 0, 0, 0), None);
        b.revoke(&[0x42], Time::utc(2025, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&CertSigner::Ed25519(&key)).unwrap();
        let mut store = crate::tls::pki::CrlStore::new();
        store.add_der(crl.to_der().to_vec()).unwrap();
        store
    }

    /// T12-1: a resumed handshake re-uses the issuing handshake's client
    /// authentication and never consults the CRL store, so a CRL added to
    /// the listener since the ticket was issued must invalidate the ticket
    /// (full handshake, which checks the CRL) rather than be bypassed by it.
    #[test]
    fn tls12_ticket_is_bound_to_the_crl_store() {
        use crate::x509::Time;
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let leaf = ticket_test_client_leaf(
            b"ticket-crl-root",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cfg = |crls: Option<crate::tls::pki::CrlStore>| {
            let mut roots = RootCertStore::new();
            roots.add_der(leaf.clone()).unwrap();
            let c = test_rsa_server_config()
                .with_ticket_key([0x35u8; 32])
                .with_client_auth(roots, true)
                .with_verification_time(now.clone());
            match crls {
                Some(crls) => c.with_crls(crls),
                None => c,
            }
        };
        let mut issuer = ticket_engine(cfg(None));
        let created = issuer.ticket_now().unwrap();
        let ticket = seal_test_ticket(&mut issuer, Some(leaf.clone()), created);

        // Unchanged (empty) CRL store: resumes.
        let mut same = ticket_engine(cfg(None));
        assert!(same.try_resume(&ticket, &[TICKET_SUITE]).is_some());

        // A CRL published since issuance: the ticket no longer opens.
        let mut revoked = ticket_engine(cfg(Some(ticket_test_crls(b"crl-a"))));
        assert!(
            revoked.try_resume(&ticket, &[TICKET_SUITE]).is_none(),
            "a CRL added after issuance must force a full handshake"
        );

        // Tickets minted under a given CRL store resume under that store, and
        // not under a different one.
        let mut issuer = ticket_engine(cfg(Some(ticket_test_crls(b"crl-a"))));
        let ticket = seal_test_ticket(&mut issuer, Some(leaf.clone()), created);
        let mut same = ticket_engine(cfg(Some(ticket_test_crls(b"crl-a"))));
        assert!(same.try_resume(&ticket, &[TICKET_SUITE]).is_some());
        let mut other = ticket_engine(cfg(Some(ticket_test_crls(b"crl-b"))));
        assert!(other.try_resume(&ticket, &[TICKET_SUITE]).is_none());
    }

    /// T12-2 / RFC 6066 §3: a ticket is only resumable under the server name
    /// of the handshake that issued it; under another name (or none, or
    /// from an SNI-less handshake under a name) the server falls back to a
    /// full handshake. Host names compare ASCII-case-insensitively.
    #[test]
    fn tls12_ticket_is_bound_to_the_server_name() {
        use crate::x509::Time;
        let engine_for = |sni: Option<&str>| {
            let mut e = ticket_engine(
                test_rsa_server_config()
                    .with_ticket_key([0x36u8; 32])
                    .with_verification_time(Time::utc(2026, 1, 1, 0, 0, 0)),
            );
            e.peer_server_name = sni.map(alloc::string::String::from);
            e
        };
        let resumes = |sni: Option<&str>, ticket: &[u8]| {
            engine_for(sni)
                .try_resume(ticket, &[TICKET_SUITE])
                .is_some()
        };
        let mut issuer = engine_for(Some("a.example"));
        let created = issuer.ticket_now().unwrap();
        let ticket = seal_test_ticket(&mut issuer, None, created);

        assert!(resumes(Some("a.example"), &ticket));
        assert!(resumes(Some("A.Example"), &ticket));
        assert!(
            !resumes(Some("b.example"), &ticket),
            "a ticket must not resume under another server name"
        );
        assert!(!resumes(None, &ticket));

        // An SNI-less ticket resumes only without SNI.
        let mut issuer = engine_for(None);
        let ticket = seal_test_ticket(&mut issuer, None, created);
        assert!(resumes(None, &ticket));
        assert!(!resumes(Some("a.example"), &ticket));
    }

    /// T12-3 / RFC 5746 §3.6: on an initial legacy (TLS 1.0) handshake a
    /// `renegotiation_info` extension MUST carry an empty
    /// `renegotiated_connection`; a non-empty one (or a malformed body) is
    /// refused, as on the 1.2 path.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_server_rejects_non_empty_initial_renegotiation_info() {
        let legacy = || {
            test_rsa_server_config()
                .with_min_version(ProtocolVersion::TLSv1_0)
                .with_require_ems(false)
        };
        let (s, r) = legacy_ch_result(
            legacy(),
            alloc::vec![ext::renegotiation_info_empty()],
            b"s12-legacy-ri-empty",
        );
        r.unwrap();
        assert!(s.peer_offered_reneg_info);

        let (_, r) = legacy_ch_result(
            legacy(),
            alloc::vec![ext::renegotiation_info(&[0x11; 12])],
            b"s12-legacy-ri-full",
        );
        assert!(matches!(r, Err(Error::HandshakeFailure)), "{r:?}");

        let (_, r) = legacy_ch_result(
            legacy(),
            alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0x05])],
            b"s12-legacy-ri-bad",
        );
        assert!(r.is_err(), "malformed renegotiation_info must be refused");
    }

    /// T12-5: the ECDHE peer value must be an uncompressed SEC1 point
    /// (RFC 8422 §5.4.1); the compressed encoding of a valid point, and
    /// wrong lengths, are refused with `illegal_parameter`.
    #[test]
    fn tls12_ecdhe_rejects_compressed_points() {
        use super::super::client12::peer_uncompressed_point;
        use crate::ec::BoxedEcdhPrivateKey;
        let mut rng = HmacDrbg::<Sha256>::new(b"s12-compressed", b"nonce", &[]);
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let sk = BoxedEcdhPrivateKey::generate(curve, &mut rng);
            let unc = sk.public_key().to_sec1();
            assert!(peer_uncompressed_point(curve, &unc).is_ok());
            let flen = curve.field_len();
            let mut comp = alloc::vec![0x02 | (unc[unc.len() - 1] & 1)];
            comp.extend_from_slice(&unc[1..1 + flen]);
            assert!(
                crate::ec::BoxedEcdsaPublicKey::from_sec1(curve, &comp).is_ok(),
                "fixture: the compressed form decodes in from_sec1"
            );
            assert!(matches!(
                peer_uncompressed_point(curve, &comp),
                Err(Error::IllegalParameter)
            ));
            assert!(matches!(
                peer_uncompressed_point(curve, &unc[..unc.len() - 1]),
                Err(Error::IllegalParameter)
            ));
            assert!(peer_uncompressed_point(curve, &[]).is_err());
        }
    }

    /// Application data is decrypted in place inside `inbuf`, then copied to
    /// `app_in`. The `inbuf` copy is wiped there and then: compaction only
    /// moves the tail down, leaving whatever it passed over in the
    /// allocation.
    #[test]
    fn server12_wipes_delivered_plaintext_from_the_record_buffer() {
        let mut config = crate::tls::conn::ClientConfig12::new(RootCertStore::new());
        config.verify_certificates = false;
        let mut crng = HmacDrbg::<Sha256>::new(b"s12-inbuf-c", b"nonce", &[]);
        let mut client =
            crate::tls::conn::ClientConnection12::new(config, "test.example", &mut crng).unwrap();
        let mut server = ServerConnection12::new(
            test_rsa_server_config(),
            HmacDrbg::<Sha256>::new(b"s12-inbuf-s", b"nonce", &[]),
        );
        while server.is_handshaking() {
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();
        }

        let secret = b"the application's secret request";
        client.send_application_data(secret).unwrap();
        server.read_tls(&client.write_tls());
        // One step of the record loop, before `inbuf` is compacted.
        assert!(matches!(
            server.next_message(),
            Ok(Some(Incoming::ApplicationData))
        ));
        assert_eq!(server.app_in, secret);
        // Header, explicit nonce, plaintext, tag.
        assert_eq!(server.inbuf.len(), 5 + 8 + secret.len() + 16);
        assert!(
            server.inbuf[5 + 8..][..secret.len()]
                .iter()
                .all(|&b| b == 0)
        );
    }

    /// RFC 5246 §7.4.1.2: `SessionID<0..32>`. A longer one is rejected with
    /// `illegal_parameter` before it could be echoed (RFC 5077 §3.4).
    #[test]
    fn server12_rejects_oversized_session_id() {
        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-sid", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);

        let mut crng = HmacDrbg::<Sha256>::new(b"s12-sid-c", b"nonce", &[]);
        let mut random = [0u8; 32];
        crng.fill_bytes(&mut random);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: alloc::vec![0x5a; 33],
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        s.read_tls(&rec);
        assert!(matches!(s.process_new_packets(), Err(Error::Decode)));
    }

    /// RFC 8449 §4: "A server MUST NOT enforce this restriction" — a client
    /// advertising a `record_size_limit` above the protocol maximum is
    /// clamped, not refused, while a value below 64 stays `illegal_parameter`.
    #[test]
    fn server12_clamps_record_size_limit_above_protocol_max() {
        fn hello_with_limit(limit: u16) -> Vec<u8> {
            let mut crng = HmacDrbg::<Sha256>::new(b"s12-rsl-c", b"nonce", &[]);
            let mut random = [0u8; 32];
            crng.fill_bytes(&mut random);
            let ch = ClientHello {
                legacy_version: 0x0303,
                random,
                session_id: Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                extensions: alloc::vec![
                    ext::signature_algorithms(),
                    ext::supported_groups_list(&[NamedGroup::X25519]),
                    ext::ec_point_formats(),
                    ext::extended_master_secret_empty(),
                    ext::record_size_limit(limit),
                ],
            }
            .encode();
            let mut rec = Vec::new();
            write_record(
                &mut rec,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &ch,
            )
            .unwrap();
            rec
        }

        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-rsl", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);
        s.read_tls(&hello_with_limit(65535));
        assert!(s.process_new_packets().is_ok());
        assert!(s.peer_offered_record_size_limit);

        let cfg = test_rsa_server_config();
        let rng = HmacDrbg::<Sha256>::new(b"s12-rsl", b"nonce", &[]);
        let mut s = ServerConnection12::new(cfg, rng);
        s.read_tls(&hello_with_limit(63));
        assert!(matches!(
            s.process_new_packets(),
            Err(Error::IllegalParameter)
        ));
    }
}
