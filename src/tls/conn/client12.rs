#![allow(dead_code, unreachable_pub)]

//! TLS 1.2 client state machine (RFC 5246 + RFC 5077) — ECDHE-AEAD.
//!
//! [`ClientConnection12`] drives a full 1-RTT TLS 1.2 client handshake using
//! the AEAD-ECDHE suites only:
//!
//! * `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` / `AES_256_GCM_SHA384` /
//!   `CHACHA20_POLY1305_SHA256`
//! * `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` / `AES_256_GCM_SHA384` /
//!   `CHACHA20_POLY1305_SHA256`
//!
//! The state machine is a separate type from [`super::client::ClientConnection`]
//! (TLS 1.3): the wire formats, key schedule (PRF vs HKDF), and record-protection
//! semantics (TLS 1.2 has no `TLSInnerPlaintext` byte and uses an explicit
//! 8-byte nonce per record) are different enough that sharing a single type
//! would obscure both paths.
//!
//! Supports mTLS via [`ClientConfig12::with_client_cert`] (sharing the same
//! [`ClientCertConfig`] type as the TLS 1.3 client), RFC 5077 session
//! tickets via [`ClientConfig12::with_session`], and RFC 7250 raw public
//! keys in both directions (the `server_certificate_type` /
//! `client_certificate_type` extensions, negotiated in the ServerHello; a
//! `Certificate` then carries a bare `SubjectPublicKeyInfo` instead of a
//! chain, and the server's key is authenticated against the
//! [`ClientConfig12::add_expected_raw_public_key`] allowlist). The abbreviated resumed
//! handshake (RFC 5077 §3.4) skips Certificate / SKE / SHDone on both sides.
//! Session resumption via the legacy `session_id` cache is not implemented:
//! only a `session_ticket` carries resumable state. When we present a ticket
//! we also send a random `session_id` purely as the RFC 5077 §3.4 resumption
//! signal — the server echoes it iff it accepted the ticket; without a ticket
//! the `session_id` is empty and the server's echo is ignored.
//!
//! # Record-layer note
//!
//! The shared [`super::common::ConnectionCore`] hardcodes TLS 1.3 record
//! protection (AAD with `ApplicationData` outer + `TLSInnerPlaintext` byte).
//! Rather than parameterize it, we keep our own `inbuf`/`outbuf`/`hs_pending`
//! buffers and run record framing inline with a pair of
//! [`crate::tls::crypto::aead12::RecordCrypter12`] instances. This isolates
//! the two protocol paths cleanly.

use super::super::codec::{
    MAX_PLAINTEXT_FRAGMENT, ParsedRecord, fragments, is_legal_record_version, read_record_with_max,
    write_record,
};
use super::client::ClientCertConfig;
use super::client::ClientKey;
use super::common::MAX_HANDSHAKE_REASSEMBLY;
use crate::ct::ConstantTimeEq;
use crate::ec::x25519::X25519PrivateKey;
use crate::ec::{BoxedEcdhPrivateKey, BoxedEcdsaPublicKey, CurveId};
#[cfg(feature = "tls-legacy")]
use crate::hash::{Digest, Md5, Sha1};
use crate::hash::{Sha256, Sha384, Sha512};
use crate::rng::RngCore;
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
    SignatureScheme, cert_type, hs_type, read_handshake, with_len_u16, with_len_u24,
};
use crate::tls::crypto::HashAlg;
use crate::tls::crypto::aead12::RecordCrypter12;
#[cfg(feature = "tls-legacy")]
use crate::tls::crypto::cbc_rec::{
    CbcMacAlg, LEGACY_CBC_SUITES, LegacyCbcSuite, LegacyKx, build_legacy_crypters,
    lookup_legacy_cbc,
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
use crate::tls::crypto::sign::{is_tls12_signature_scheme, key_fits_ecdhe_ecdsa};
#[cfg(feature = "tls-legacy")]
use crate::tls::crypto::ssl3;
use crate::tls::crypto::{AeadAlg, Transcript, verify_signature_tls12};
use crate::tls::keylog::KeyLog;
use crate::tls::pki::{CrlStore, RootCertStore, verify_chain_with_crls, verify_hostname};
use crate::tls::reneg::RenegState;
use crate::tls::{Alert, AlertDescription, ContentType, Error, ProtocolVersion};
use crate::x509::{AnyPublicKey, Certificate, Time};
use crate::zeroize::Zeroize;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Configuration for a TLS 1.2 client connection.
///
/// Parallels [`super::client::ClientConfig`], including mTLS
/// ([`ClientCertConfig`], shared with the TLS 1.3 path) and RFC 5077
/// session-ticket resumption ([`StoredSession12`]).
pub(crate) struct ClientConfig12 {
    /// Trust anchors used to authenticate the server certificate chain.
    pub roots: RootCertStore,
    /// Caller check of the server's chain. See
    /// [`crate::tls::Config::certificate_verifier`].
    pub(crate) certificate_verifier: Option<Arc<dyn crate::tls::CertificateVerifier>>,
    /// When `false`, the certificate chain, validity period, and host name are
    /// not checked (the SKE signature is still verified against the presented
    /// leaf key, and a malformed leaf is still rejected). Intended for tests
    /// and pinned-key scenarios.
    pub verify_certificates: bool,
    /// The time used for validity-period checks. Defaults (`None`) to the
    /// system clock under the `std` feature; set it explicitly for `no_std`
    /// targets or for reproducible verification. A `no_std` build has no
    /// clock: with [`Self::verify_certificates`] on and this left `None`,
    /// server certificate verification fails with `BadCertificate` rather
    /// than skipping the validity checks.
    pub verification_time: Option<Time>,
    /// ALPN protocols to offer (RFC 7301), in preference order. Empty
    /// suppresses the extension.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Optional restriction on the offered TLS 1.2 cipher suites (IANA wire
    /// IDs, in preference order). `None` offers the full supported set. See
    /// [`crate::tls::Config::cipher_suites`].
    pub cipher_suites: Option<Vec<u16>>,
    /// `record_size_limit` (RFC 8449) we advertise — the largest plaintext
    /// fragment the server may send us.
    pub record_size_limit: Option<u16>,
    /// Whitelist of signature algorithms the client accepts in chain
    /// signatures and in the server's `ServerKeyExchange` signature. Defaults
    /// to [`SignaturePolicy::modern`].
    pub signature_policy: SignaturePolicy,
    /// mTLS: client certificate + signing key, used to satisfy a server's
    /// `CertificateRequest` (RFC 5246 §7.4.4). `None` means we send an empty
    /// `Certificate` and skip `CertificateVerify`; the server then decides
    /// per its `with_client_auth(required)` policy whether to accept us.
    pub client_cert: Option<ClientCertConfig>,
    /// RFC 5077: a previously stored session to attempt resuming via the
    /// `session_ticket` extension. `None` advertises ticket support but
    /// presents no ticket (fresh full handshake).
    pub session: Option<StoredSession12>,
    /// RFC 7507: when `true`, prepend the `TLS_FALLBACK_SCSV` pseudo-suite
    /// (`0x5600`) to the offered cipher-suite list. Set this **only** when the
    /// caller is explicitly downgrading from a higher TLS version after a
    /// previous attempt failed — a fresh TLS 1.2 client must NOT send it, or
    /// 1.3-aware servers will (correctly) abort with `inappropriate_fallback`.
    /// Default `false`.
    pub send_fallback_scsv: bool,
    /// RFC 8446 §4.1.3 downgrade-sentinel acceptance. Defaults to `true`:
    /// the sentinel is meaningful only for a TLS-1.3-aware client that
    /// negotiated 1.2, and *this* implementation is a pure TLS 1.2 client
    /// that never offers `supported_versions = 1.3` — so the sentinel is
    /// informational rather than evidence of an attack. Set to `false`
    /// only if you wrap this client in a higher-layer fallback chain that
    /// also probes TLS 1.3, in which case a sentinel here would indicate a
    /// downgrade past the 1.3 attempt.
    pub accept_downgrade_sentinel: bool,
    /// CRLs consulted during chain validation. Empty by default — opt in via
    /// [`ClientConfig12::with_crls`].
    pub crls: CrlStore,
    /// Optional [`KeyLog`] sink (NSS `SSLKEYLOGFILE` format). When `Some`,
    /// the engine logs the derived `master_secret` keyed by the
    /// `client_random` (TLS 1.2 emits a single `CLIENT_RANDOM` line).
    pub key_log: Option<Arc<dyn KeyLog>>,
    /// RFC 7627 §5.3 — when `true` (the default), the client requires
    /// the server to echo `extended_master_secret`. A server that omits
    /// the echo will cause the handshake to abort with
    /// `handshake_failure`, preventing the triple-handshake family of
    /// cross-protocol attacks. Set to `false` only to interoperate with
    /// servers that predate RFC 7627.
    ///
    /// RFC 7627 covers every TLS version from 1.0 up, so the requirement is
    /// enforced identically on the opt-in `tls-legacy` TLS 1.0/1.1 path
    /// (the session hash is then `MD5 || SHA-1` and the derivation uses the
    /// version's PRF, §3/§4). SSL 3.0 has no extended master secret at all:
    /// with the default an SSL 3.0 handshake is refused, and opting into
    /// SSL 3.0 requires `require_ems = false` on both peers.
    pub require_ems: bool,
    /// Lowest protocol version this client will negotiate. Defaults to
    /// TLS 1.2. Lowered to TLS 1.0/1.1 via [`Self::with_min_version`] to opt
    /// into the deprecated legacy suites (off by default; see the module docs).
    #[cfg(feature = "tls-legacy")]
    pub min_version: ProtocolVersion,
    /// Highest protocol version this client offers (capped at TLS 1.2 by this
    /// engine). Drives the ClientHello `legacy_version` and whether the modern
    /// AEAD suites are offered alongside the legacy CBC ones. Defaults to
    /// TLS 1.2.
    #[cfg(feature = "tls-legacy")]
    pub max_version: ProtocolVersion,
    /// RFC 7250 §3 `server_certificate_type` preference list offered in the
    /// ClientHello (`0 = X509`, `2 = RawPublicKey`), most preferred first.
    /// The default `[0]` keeps the extension off the wire. Mirrors
    /// [`super::client::ClientConfig::server_cert_type_preference`].
    pub server_cert_type_preference: Vec<u8>,
    /// RFC 7250 §3 `client_certificate_type` preference list for the mTLS
    /// direction; same encoding and default as `server_cert_type_preference`.
    pub client_cert_type_preference: Vec<u8>,
    /// Allowlist of bare `SubjectPublicKeyInfo` DER blobs accepted as the
    /// server's raw public key once `RawPublicKey` is negotiated. There is
    /// no chain behind a raw key, so this list is the entire trust root; see
    /// [`super::common::check_raw_public_key`] for how it combines with
    /// `verify_certificates`.
    pub expected_raw_public_keys: Vec<Vec<u8>>,
    /// The bare `SubjectPublicKeyInfo` DER this client sends as its
    /// `Certificate` when `RawPublicKey` is the negotiated
    /// `client_certificate_type` (mTLS, RFC 7250 §4.4). Must correspond to
    /// the `client_cert` signing key; without it a raw-key `Certificate` is
    /// sent empty ("no certificate").
    pub raw_public_key_spki: Option<Vec<u8>>,
    /// Test-only: the `signature_algorithms` the ClientHello carries in
    /// place of `offered_signature_schemes_tls12()`, to model a peer whose
    /// 1.2 offer differs from ours (Mbed TLS lists no RSA-PSS scheme).
    #[cfg(test)]
    pub(crate) test_signature_algorithms: Option<Vec<SignatureScheme>>,
    /// RFC 5746 secure renegotiation. See
    /// [`crate::tls::Config::renegotiation`].
    pub(crate) renegotiation: crate::tls::RenegotiationPolicy,
}

impl ClientConfig12 {
    /// A configuration trusting the given roots, with certificate verification
    /// enabled.
    pub fn new(roots: RootCertStore) -> Self {
        ClientConfig12 {
            roots,
            certificate_verifier: None,
            verify_certificates: true,
            verification_time: None,
            alpn_protocols: Vec::new(),
            cipher_suites: None,
            record_size_limit: None,
            signature_policy: SignaturePolicy::modern(),
            client_cert: None,
            session: None,
            send_fallback_scsv: false,
            accept_downgrade_sentinel: true,
            crls: CrlStore::new(),
            key_log: None,
            require_ems: true,
            #[cfg(feature = "tls-legacy")]
            min_version: ProtocolVersion::TLSv1_2,
            #[cfg(feature = "tls-legacy")]
            max_version: ProtocolVersion::TLSv1_2,
            server_cert_type_preference: alloc::vec![cert_type::X509],
            client_cert_type_preference: alloc::vec![cert_type::X509],
            expected_raw_public_keys: Vec::new(),
            raw_public_key_spki: None,
            #[cfg(test)]
            test_signature_algorithms: None,
            renegotiation: crate::tls::RenegotiationPolicy::default(),
        }
    }

    /// The `signature_algorithms` a 1.2 ClientHello built from this config
    /// carries.
    fn tls12_signature_schemes(&self) -> Vec<SignatureScheme> {
        #[cfg(test)]
        if let Some(list) = &self.test_signature_algorithms {
            return list.clone();
        }
        ext::offered_signature_schemes_tls12()
    }

    /// Sets the RFC 7250 `server_certificate_type` preference list offered
    /// in the ClientHello (`0 = X509`, `2 = RawPublicKey`; most preferred
    /// first). An empty list is coerced to `[0]`. A list without `X509`
    /// makes the handshake fail closed against a server that does not
    /// negotiate raw public keys — the client never falls back to an X.509
    /// chain it did not offer to accept.
    pub fn with_server_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.server_cert_type_preference = if prefs.is_empty() {
            alloc::vec![cert_type::X509]
        } else {
            prefs
        };
        self
    }

    /// Sets the RFC 7250 `client_certificate_type` preference list (mTLS).
    /// Same semantics as [`with_server_cert_type_preference`](Self::with_server_cert_type_preference);
    /// combine with [`with_client_raw_public_key_spki`](Self::with_client_raw_public_key_spki)
    /// and a [`with_client_cert`](Self::with_client_cert) whose key matches.
    pub fn with_client_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.client_cert_type_preference = if prefs.is_empty() {
            alloc::vec![cert_type::X509]
        } else {
            prefs
        };
        self
    }

    /// Sets the bare `SubjectPublicKeyInfo` DER sent as this client's
    /// `Certificate` when `RawPublicKey` is the negotiated
    /// `client_certificate_type` (RFC 7250 §4.4). Must match the
    /// `client_cert` signing key.
    pub fn with_client_raw_public_key_spki(mut self, spki_der: Vec<u8>) -> Self {
        self.raw_public_key_spki = Some(spki_der);
        self
    }

    /// Appends an accepted server raw public key (bare `SubjectPublicKeyInfo`
    /// DER) to the allowlist consulted when `RawPublicKey` is negotiated
    /// (RFC 7250 §4.2).
    pub fn add_expected_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.expected_raw_public_keys.push(spki_der);
        self
    }

    /// Lowers the minimum negotiable version to opt into the deprecated
    /// TLS 1.0/1.1 legacy CBC suites (RFC 8996 — weak; interop only). With the
    /// default `TLSv1_2` the client offers only the modern AEAD suites.
    #[cfg(feature = "tls-legacy")]
    pub fn with_min_version(mut self, v: ProtocolVersion) -> Self {
        self.min_version = v;
        self
    }

    /// Caps the highest version offered (at most TLS 1.2). Set below TLS 1.2
    /// together with [`Self::with_min_version`] to offer *only* the legacy
    /// suites — e.g. to talk to a device that rejects a TLS 1.2 ClientHello.
    #[cfg(feature = "tls-legacy")]
    pub fn with_max_version(mut self, v: ProtocolVersion) -> Self {
        self.max_version = v;
        self
    }

    /// RFC 7627 §5.3 — require the server to negotiate Extended Master
    /// Secret. Default is `true`. Disable only for legacy interop with
    /// servers that predate RFC 7627.
    pub fn with_require_ems(mut self, required: bool) -> Self {
        self.require_ems = required;
        self
    }

    /// Installs a [`CrlStore`] consulted during chain validation. The
    /// store is advisory: a covering CRL signed by an issuer in the chain
    /// rejects the cert; anything else is silently ignored.
    pub fn with_crls(mut self, crls: CrlStore) -> Self {
        self.crls = crls;
        self
    }

    /// Offers the given ALPN protocols (preference order).
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Advertises `record_size_limit = limit` (RFC 8449).
    pub fn with_record_size_limit(mut self, limit: u16) -> Self {
        self.record_size_limit = Some(limit);
        self
    }

    /// Replaces the signature-algorithm whitelist.
    pub fn with_signature_policy(mut self, policy: SignaturePolicy) -> Self {
        self.signature_policy = policy;
        self
    }

    /// Sets the verification clock (use this on `no_std` targets where the
    /// system clock is unavailable).
    pub fn with_verification_time(mut self, t: Time) -> Self {
        self.verification_time = Some(t);
        self
    }

    /// Sets the client certificate + signing key used to satisfy a server's
    /// `CertificateRequest` (mTLS, RFC 5246 §7.4.4). The same
    /// [`ClientCertConfig`] type is shared with the TLS 1.3 client.
    pub fn with_client_cert(mut self, cert: ClientCertConfig) -> Self {
        self.client_cert = Some(cert);
        self
    }

    /// Primes the next handshake to attempt RFC 5077 session resumption
    /// using `session`. If the server rejects the ticket (or its key has
    /// rotated), the client transparently falls back to a fresh handshake.
    pub fn with_session(mut self, session: StoredSession12) -> Self {
        self.session = Some(session);
        self
    }

    /// RFC 7507: enable/disable emitting `TLS_FALLBACK_SCSV` (`0x5600`).
    /// Default is `false`. Use this only when the caller has deliberately
    /// downgraded to TLS 1.2 after a prior higher-version attempt failed.
    pub fn with_fallback_scsv(mut self, enabled: bool) -> Self {
        self.send_fallback_scsv = enabled;
        self
    }

    /// RFC 8446 §4.1.3: when `true`, the client accepts a `server_random`
    /// whose last 8 bytes match the version-downgrade sentinel; when
    /// `false`, the client aborts with `illegal_parameter`. Default is
    /// `true` because this code only ever negotiates TLS 1.2 and the
    /// sentinel is informational; flip to `false` only when wrapping the
    /// client in a TLS-1.3 fallback chain.
    pub fn with_accept_downgrade_sentinel(mut self, enabled: bool) -> Self {
        self.accept_downgrade_sentinel = enabled;
        self
    }
}

/// RFC 8446 §4.1.3 downgrade sentinels — the final 8 bytes of `server_random`
/// a TLS 1.3-aware server sets to flag that it has downgraded the connection.
///
/// * `DOWNGRADE_SENTINEL_TLS12` — server downgraded from 1.3 to 1.2.
/// * `DOWNGRADE_SENTINEL_TLS11_OR_BELOW` — server downgraded from 1.3 to 1.1
///   / 1.0. We never accept those versions ourselves, but include the value so
///   the client can still detect and reject a misbehaving peer that returned
///   such a marker in a 1.2 SH.
pub(crate) const DOWNGRADE_SENTINEL_TLS12: [u8; 8] =
    [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];
pub(crate) const DOWNGRADE_SENTINEL_TLS11_OR_BELOW: [u8; 8] =
    [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00];

/// RFC 7507 §4: the `TLS_FALLBACK_SCSV` pseudo-suite codepoint.
pub(crate) const TLS_FALLBACK_SCSV: u16 = 0x5600;

/// A resumable session for the TLS 1.2 client (RFC 5077). Persist this
/// across connections; pass it back via [`ClientConfig12::with_session`] to
/// attempt resumption.
///
/// The `Debug` output redacts the master secret and the ticket bytes.
#[derive(Clone)]
pub struct StoredSession12 {
    /// The opaque ticket bytes received in `NewSessionTicket`. We re-present
    /// these unchanged in the next ClientHello's `session_ticket` extension.
    pub ticket: Vec<u8>,
    /// The 48-byte master secret derived on the originating connection — the
    /// resumed handshake's PRF expands this into a fresh key block.
    pub master_secret: [u8; 48],
    /// The cipher-suite of the originating connection. The resumed handshake
    /// MUST pick this same suite.
    pub cipher_suite: u16,
    /// ALPN protocol negotiated on the originating connection, if any.
    pub alpn: Option<Vec<u8>>,
    /// Wall-clock time the NST arrived (for caller-side expiry). The server
    /// has its own expiry policy; both are advisory.
    pub received_at: Option<Time>,
    /// RFC 7627 §5.3 — whether the originating session used Extended Master
    /// Secret. Resumption MUST preserve this status: if `true`, the resumed
    /// handshake's `extended_master_secret` MUST be negotiated; if `false`,
    /// it MUST NOT. Cross-EMS resumption is rejected with
    /// `IllegalParameter`.
    pub ems_used: bool,
    /// The server name the originating handshake authenticated. An
    /// abbreviated handshake carries no certificate, so the session is only
    /// offered to this same name (ASCII case-insensitive).
    pub server_name: String,
    /// Whether the originating handshake verified the server certificate. A
    /// session minted with verification off is never resumed under a config
    /// that verifies — it would inherit an unauthenticated peer.
    pub verify_certificates: bool,
    /// The `ticket_lifetime_hint` from `NewSessionTicket` (RFC 5077 §3.3).
    /// `0` means the server gave no hint and the ticket has no client-side
    /// expiry.
    pub lifetime_seconds: u32,
    /// SHA-256 of the server's leaf certificate (the bare SPKI for a raw
    /// public key) as authenticated by the full handshake this session
    /// descends from. An abbreviated handshake carries no certificate, so
    /// this is what a renegotiation of the *resumed* connection is held to
    /// (the same-certificate check of
    /// [`RenegotiationPolicy`](crate::tls::RenegotiationPolicy)). `None`
    /// when unknown — a session that came from a DTLS connection, which
    /// does not renegotiate — in which case the resumed connection is not
    /// renegotiated unless the policy allows the certificate to change.
    pub server_leaf_sha256: Option<[u8; 32]>,
}

impl StoredSession12 {
    /// Whether this session may be offered on a connection to `server_name`
    /// with the given verification setting at time `now` (`None`: no clock,
    /// so no expiry check). Mirrors the TLS 1.3 [`super::StoredSession`]
    /// scoping: same name, no weaker verification context, not expired —
    /// and, like it, a ticket no longer than the 16 KiB the client stores
    /// (a larger one could not be re-presented in a ClientHello).
    pub(crate) fn usable_for(
        &self,
        server_name: &str,
        verify_certificates: bool,
        now: Option<Time>,
    ) -> bool {
        let expired = self.lifetime_seconds != 0
            && match (now, self.received_at.as_ref()) {
                (Some(now), Some(at)) => {
                    now.to_unix().saturating_sub(at.to_unix()) > u64::from(self.lifetime_seconds)
                }
                _ => false,
            };
        !self.ticket.is_empty()
            && self.ticket.len() <= super::client::MAX_SESSION_TICKET_LEN
            && self.server_name.eq_ignore_ascii_case(server_name)
            && (self.verify_certificates || !verify_certificates)
            && !expired
    }
}

impl core::fmt::Debug for StoredSession12 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoredSession12")
            .field(
                "ticket",
                &format_args!("<{} bytes, redacted>", self.ticket.len()),
            )
            .field("master_secret", &format_args!("<48 bytes, redacted>"))
            .field("cipher_suite", &format_args!("{:#06x}", self.cipher_suite))
            .field("alpn", &self.alpn)
            .field("received_at", &self.received_at)
            .field("ems_used", &self.ems_used)
            .field("server_name", &self.server_name)
            .field("verify_certificates", &self.verify_certificates)
            .field("lifetime_seconds", &self.lifetime_seconds)
            .field("server_leaf_sha256", &self.server_leaf_sha256.is_some())
            .finish_non_exhaustive()
    }
}

// A stored session is the long-lived home of a connection's master secret
// (it outlives the connection that derived it, waiting for resumption).
// Scrub the secret when the session is dropped, with the crate's volatile
// `zeroize` stores.
impl Drop for StoredSession12 {
    fn drop(&mut self) {
        super::wipe(&mut self.master_secret);
    }
}

/// Drops `config.session` unless [`StoredSession12::usable_for`] allows
/// offering it to `server_name` under this config — the check the TLS 1.3
/// client applies to its own sessions.
fn drop_unusable_session(config: &mut ClientConfig12, server_name: &str) {
    let now = config.verification_time.clone().or_else(system_now);
    if config
        .session
        .as_ref()
        .is_some_and(|s| !s.usable_for(server_name, config.verify_certificates, now))
    {
        config.session = None;
    }
}

/// Whether the cipher-suite's signature half is RSA or ECDSA — drives which
/// server-cert key types are acceptable.
///
/// Exposed at `pub(crate)` so the DTLS 1.2 client/server (`src/dtls/`) can
/// reuse the same suite-selection surface as the TLS 1.2 layer.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum SigKind {
    Rsa,
    Ecdsa,
}

/// Parameters of a single TLS 1.2 AEAD-ECDHE cipher suite.
///
/// Exposed at `pub(crate)` so the DTLS 1.2 client/server can drive the same
/// 6-suite negotiation matrix without re-declaring the table.
#[derive(Copy, Clone)]
pub(crate) struct SuiteParams12 {
    pub(crate) suite: CipherSuite,
    pub(crate) hash: HashAlg,
    pub(crate) aead: AeadAlg,
    /// AEAD key length in bytes (16 for AES-128, 32 for AES-256/ChaCha20).
    pub(crate) key_len: usize,
    /// Which signature family the server's cert key must belong to (`Rsa` for
    /// `TLS_ECDHE_RSA_*`, `Ecdsa` for `TLS_ECDHE_ECDSA_*`).
    pub(crate) sig_kind: SigKind,
}

/// The TLS 1.2 AEAD-ECDHE suites we offer, in descending preference order.
///
/// Choice rationale:
/// - ECDSA suites first within each AEAD bucket: ECDSA certs are faster to
///   sign/verify and shorter on the wire than RSA, so an ECDHE-ECDSA path is
///   measurably cheaper end-to-end when both are available.
/// - AES-128-GCM ahead of ChaCha20 ahead of AES-256-GCM: AES-128 with AES-NI
///   is the dominant choice in modern stacks, ChaCha20 is the no-AES-NI
///   fallback, and AES-256 is rarely preferred when AES-128 satisfies the
///   security target.
///
/// Exposed at `pub(crate)` so the DTLS 1.2 client/server share this table.
pub(crate) const SUITES_12: [SuiteParams12; 6] = [
    SuiteParams12 {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        hash: HashAlg::Sha256,
        aead: AeadAlg::Aes128Gcm,
        key_len: 16,
        sig_kind: SigKind::Ecdsa,
    },
    SuiteParams12 {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        hash: HashAlg::Sha256,
        aead: AeadAlg::Aes128Gcm,
        key_len: 16,
        sig_kind: SigKind::Rsa,
    },
    SuiteParams12 {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        hash: HashAlg::Sha256,
        aead: AeadAlg::ChaCha20Poly1305,
        key_len: 32,
        sig_kind: SigKind::Ecdsa,
    },
    SuiteParams12 {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        hash: HashAlg::Sha256,
        aead: AeadAlg::ChaCha20Poly1305,
        key_len: 32,
        sig_kind: SigKind::Rsa,
    },
    SuiteParams12 {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        key_len: 32,
        sig_kind: SigKind::Ecdsa,
    },
    SuiteParams12 {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        key_len: 32,
        sig_kind: SigKind::Rsa,
    },
];

/// Parses a peer's ECDHE public value as an **uncompressed** SEC1 point on
/// `curve`. `BoxedEcdsaPublicKey::from_sec1` also decodes the compressed
/// forms (`0x02`/`0x03`), which the protocol does not allow: RFC 8422
/// §5.4.1 deprecates every point format but `uncompressed` (the only one we
/// advertise in `ec_point_formats`), and RFC 8446 §4.2.8.2 (what DTLS 1.3
/// follows) defines `UncompressedPointRepresentation` only. Pin the form and
/// the length first (`illegal_parameter`); an off-curve point is a decode
/// error, as before.
pub(crate) fn peer_uncompressed_point(
    curve: CurveId,
    bytes: &[u8],
) -> Result<BoxedEcdsaPublicKey, Error> {
    if bytes.len() != 1 + 2 * curve.field_len() || bytes[0] != 0x04 {
        return Err(Error::IllegalParameter);
    }
    BoxedEcdsaPublicKey::from_sec1(curve, bytes).map_err(|_| Error::Decode)
}

/// Looks up the parameters for a wire suite, if it's one we offer.
///
/// Exposed at `pub(crate)` so the DTLS 1.2 client/server can pin a suite
/// from the peer's ServerHello / ClientHello using the same table.
pub(crate) fn lookup_suite_12(s: CipherSuite) -> Option<SuiteParams12> {
    SUITES_12.iter().copied().find(|p| p.suite == s)
}

/// The largest plaintext fragment a TLS 1.2 record we send may carry: the
/// protocol's 2¹⁴ (RFC 5246 §6.2.1), lowered to the peer's
/// `record_size_limit` when it advertised one (RFC 8449 §4 — for TLS 1.2 the
/// limit is the plaintext fragment length itself; a value above the protocol
/// maximum, which a peer may legally send, is simply capped).
///
/// Never 0, which the callers' `chunks()` would panic on. The extension
/// parser refuses limits below 64, but not every limit comes from there: an
/// imported connection (`tls::handover`) brings its own.
pub(crate) fn record_fragment_cap(peer_limit: Option<u16>) -> usize {
    const PROTOCOL_MAX: usize = 1 << 14;
    peer_limit.map_or(PROTOCOL_MAX, |l| usize::from(l).clamp(1, PROTOCOL_MAX))
}

/// Whether the leaf's public key is compatible with `kind` (matches what the
/// negotiated suite's signature half requires).
fn key_matches_sig_kind(key: &AnyPublicKey, kind: SigKind) -> bool {
    match (key, kind) {
        // A PSS-restricted leaf still authenticates `ECDHE-RSA-*` suites:
        // the ServerKeyExchange signature is verified through the registry
        // under the scheme the server chose, and the `rsa_pss_*` entries
        // honour the restriction while `rsa_pkcs1_*` refuse the key.
        (AnyPublicKey::Rsa(_) | AnyPublicKey::RsaPss(..), SigKind::Rsa) => true,
        // RFC 8422 §2.2 / §5.3: an `ECDHE_ECDSA` suite is authenticated by
        // "an ECDSA- or EdDSA-capable public key".
        (_, SigKind::Ecdsa) => key_fits_ecdhe_ecdsa(key),
        // An ML-DSA leaf fits no TLS 1.2 suite: nothing specifies it for
        // that version (draft-ietf-tls-mldsa is TLS 1.3 only). Reject
        // explicitly so the connection visibly fails rather than
        // misinterpreting the leaf later.
        _ => false,
    }
}

/// Seeds the renegotiation CSPRNG from the construction RNG, only when the
/// policy enables renegotiation (so a default client draws exactly what it
/// always drew).
fn seed_reneg_rng<R: RngCore>(
    config: &ClientConfig12,
    rng: &mut R,
) -> Option<crate::rng::HmacDrbg<Sha256>> {
    if !config.renegotiation.enabled {
        return None;
    }
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let drbg = crate::rng::HmacDrbg::<Sha256>::new(&seed, b"tls12-renegotiation-client", &[]);
    super::wipe(&mut seed);
    Some(drbg)
}

/// The client handshake progress.
#[derive(PartialEq, Eq, Debug)]
enum State {
    WaitServerHello,
    WaitCertificate,
    /// RFC 6066 §8: after `Certificate`, the server emits a
    /// `CertificateStatus` (type 22) iff it echoed `status_request` in SH.
    WaitCertificateStatus,
    WaitServerKeyExchange,
    WaitServerHelloDone,
    /// We've sent our ClientKeyExchange / ChangeCipherSpec / Finished;
    /// expecting the server's [NewSessionTicket] / ChangeCipherSpec then
    /// encrypted Finished.
    WaitServerFinished,
    /// RFC 5077 resumption (RFC 5077 §3.4): after SH we're waiting for the
    /// server's [NewSessionTicket] / ChangeCipherSpec / Finished.
    WaitResumedServerFinished,
    Connected,
    Closed,
}

/// The client's ephemeral ECDH private keys for one handshake, one per
/// supported group: the server only names its pick in the
/// ServerKeyExchange. Each key wipes itself on drop.
struct Ephemerals12 {
    x25519: X25519PrivateKey,
    p256: BoxedEcdhPrivateKey,
    p384: BoxedEcdhPrivateKey,
    p521: BoxedEcdhPrivateKey,
}

impl Ephemerals12 {
    fn generate<R: RngCore>(rng: &mut R) -> Self {
        Ephemerals12 {
            x25519: X25519PrivateKey::generate(rng),
            p256: BoxedEcdhPrivateKey::generate(CurveId::P256, rng),
            p384: BoxedEcdhPrivateKey::generate(CurveId::P384, rng),
            p521: BoxedEcdhPrivateKey::generate(CurveId::P521, rng),
        }
    }
}

/// The system clock, when available; `None` for `no_std`.
#[cfg(feature = "std")]
fn system_now() -> Option<Time> {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| Time::from_unix(d.as_secs()))
}

#[cfg(not(feature = "std"))]
fn system_now() -> Option<Time> {
    None
}

/// The reference time for the server certificate's validity period, the CRL
/// windows and the stapled OCSP response: the configured time, else the
/// system clock.
///
/// Fails closed with [`Error::BadCertificate`] when there is neither. The
/// verifiers take "no time" as "skip every time check", so an expired chain
/// would pass. That is a `no_std` build with nothing configured, but also a
/// `std` one whose system clock reads before 1970.
fn verification_now(configured: Option<&Time>, system: Option<Time>) -> Result<Time, Error> {
    configured.cloned().or(system).ok_or(Error::BadCertificate)
}

/// The session-visible state of the handshake a renegotiation is replacing.
///
/// While a renegotiation is in flight the connection is still the *old*
/// session as far as the application can tell: application data keeps
/// arriving under the old keys until the server's ChangeCipherSpec, so
/// everything an accessor or the exporter reports must keep describing the
/// handshake that authenticated those keys. The new handshake's values are
/// unproven until the server's `Finished` verifies.
///
/// So the old values are parked here when the renegotiation starts; the
/// engine's own fields then hold the in-flight handshake's working state
/// (which the handshake needs for its key derivation and `Finished`), and
/// every accessor reads from this snapshot for as long as it exists. It is
/// dropped — committing the new session — only once the server's `Finished`
/// has verified, and moved back if the renegotiation fails or the server
/// declines it.
struct ReplacedSession {
    suite: Option<SuiteParams12>,
    master: Option<[u8; 48]>,
    client_random: Random,
    server_random: Option<Random>,
    cert_chain: Vec<Vec<u8>>,
    peer_signature_scheme: Option<SignatureScheme>,
    peer_share: Option<(NamedGroup, Vec<u8>)>,
    alpn_negotiated: Option<Vec<u8>>,
    resumed: bool,
    ems_negotiated: bool,
    peer_ocsp_response: Option<Vec<u8>>,
    /// The ticket the replaced handshake was issued (and its lifetime
    /// hint), if the caller has not taken it yet. A ticket seals the
    /// master secret of the handshake that issued it, so it leaves with
    /// that handshake: it comes back only if the renegotiation does not
    /// complete.
    received_ticket: Option<Vec<u8>>,
    received_ticket_lifetime: u32,
}

impl Drop for ReplacedSession {
    fn drop(&mut self) {
        if let Some(m) = self.master.as_mut() {
            super::wipe(m);
        }
    }
}

/// A TLS 1.2 client connection.
///
/// Created by [`ClientConnection12::new`]; drive it with `read_tls` /
/// `write_tls` / `process_new_packets` exactly like the TLS 1.3 client.
pub struct ClientConnection12 {
    config: ClientConfig12,
    server_name: String,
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
    /// True once we have answered a post-handshake `HelloRequest` with a
    /// warning `no_renegotiation` alert. We reply once per connection and
    /// silently ignore any further prompts, so a server streaming them
    /// cannot make us queue an unbounded number of alerts.
    hello_request_warned: bool,
    /// RFC 5746 renegotiation bookkeeping (see [`crate::tls::reneg`]).
    reneg: RenegState,
    /// CSPRNG for the randoms and ephemeral keys of a renegotiation, seeded
    /// once at construction when [`ClientConfig12::renegotiation`] is
    /// enabled (the client otherwise keeps no RNG past its first flight).
    reneg_rng: Option<crate::rng::HmacDrbg<Sha256>>,
    /// The session a renegotiation in flight is replacing — what the
    /// accessors and the exporter report until the server's `Finished`
    /// verifies (see [`ReplacedSession`]). `None` outside a renegotiation.
    replaced: Option<ReplacedSession>,
    /// True once the handshake has actually completed (the server's Finished
    /// verified and the engine entered [`State::Connected`]). Sticky: it stays
    /// set after a later transition to [`State::Closed`], and — unlike
    /// `!is_handshaking()` — is never set by a pre-completion failure or alert.
    handshake_completed: bool,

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
    /// `true` while ChangeCipherSpec is allowed (between CH and the server's
    /// Finished). Closed once we transition to `Connected`.
    ccs_window_open: bool,
    /// Set when the server's ChangeCipherSpec has been processed. A second
    /// CCS in the same handshake direction is a protocol violation (RFC 5246
    /// §7.1 allows exactly one).
    ccs_received: bool,

    /// The ephemeral ECDH private keys, until the key exchange consumes them
    /// (or the handshake turns out not to need any).
    ephemerals: Option<Ephemerals12>,

    /// Our handshake randoms (sent in CH, echoed by SH).
    client_random: Random,
    server_random: Option<Random>,
    /// Our offered suites (preference order).
    offered_suites: Vec<CipherSuite>,
    /// Our offered groups.
    offered_groups: Vec<NamedGroup>,

    /// Negotiated record-layer protocol version (set on SH). Defaults to
    /// TLS 1.2; lowered to TLS 1.0/1.1 only on the opt-in legacy path. Threaded
    /// into record framing and (for CBC suites) the record MAC.
    negotiated_version: ProtocolVersion,
    /// Negotiated suite parameters (set on SH).
    suite: Option<SuiteParams12>,
    /// Negotiated legacy CBC suite (set on SH when the server picked TLS
    /// 1.0/1.1). Mutually exclusive with `suite`.
    #[cfg(feature = "tls-legacy")]
    legacy_suite: Option<LegacyCbcSuite>,
    /// CSPRNG retained for the legacy static-RSA premaster (the TLS 1.2 client
    /// is otherwise stateless w.r.t. the construction RNG). Seeded once at
    /// construction.
    #[cfg(feature = "tls-legacy")]
    legacy_rng: crate::rng::HmacDrbg<crate::hash::Sha256>,
    /// Peer certificate chain (leaf first), populated from `Certificate`.
    cert_chain: Vec<Vec<u8>>,
    /// Peer leaf public key, extracted from the leaf cert (verified or raw).
    leaf_key: Option<AnyPublicKey>,
    /// The server's `ServerKeyExchange` signature has verified under
    /// `leaf_key`, i.e. it holds the key of the chain it presented.
    server_cert_verified: bool,
    /// On a resumed handshake, the stored session's
    /// [`server_leaf_sha256`](StoredSession12::server_leaf_sha256): the
    /// identity pin of a connection that saw no `Certificate` message.
    resumed_leaf_pin: Option<[u8; 32]>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under, for the negotiated-parameter report. `None` until
    /// then.
    peer_signature_scheme: Option<SignatureScheme>,
    /// The `signature_algorithms` our ClientHello actually carried — the
    /// TLS 1.2 list, or the TLS 1.3 one of an adopted version-spanning
    /// ClientHello — which the server's `ServerKeyExchange` scheme must be
    /// one of (RFC 5246 §7.4.3).
    offered_sig_schemes: Vec<SignatureScheme>,
    /// Negotiated ECDHE share from `ServerKeyExchange`: (group, peer point).
    peer_share: Option<(NamedGroup, Vec<u8>)>,
    /// Negotiated ALPN, if any.
    alpn_negotiated: Option<Vec<u8>>,
    /// The server's `record_size_limit` (RFC 8449), bounding the plaintext
    /// fragment of every protected record we send it.
    peer_record_size_limit: Option<u16>,
    /// Our own `record_size_limit`, once the server echoed the extension:
    /// enforced on every record the server sends under the negotiated keys
    /// (RFC 8449 §4 — a larger record is a fatal `record_overflow`).
    inbound_record_size_limit: Option<u16>,

    /// 48-byte master secret derived from the ECDHE premaster + randoms (or
    /// recovered from a stored session under resumption).
    master: Option<[u8; 48]>,
    /// Record-protection state once `client_crypter` is installed.
    client_crypter: Option<RecordProtection>,
    /// Record-protection state for inbound records once the server's CCS has
    /// been received.
    server_crypter: Option<RecordProtection>,
    /// Park the inbound crypter here until the server's CCS arrives. A
    /// plaintext `NewSessionTicket` (fresh handshake) or server `[NST]CCS
    /// Finished` (resumed handshake) may come before that CCS, so we must
    /// not install the read key early or the NST decode would be misread as
    /// encrypted bytes.
    pending_server_crypter: Option<RecordProtection>,

    /// mTLS: set to `true` after we see a server `CertificateRequest`.
    /// Drives whether we emit our own `Certificate` (+ CertificateVerify) in
    /// the client flight that follows ServerHelloDone.
    cert_request_received: bool,
    /// mTLS: the scheme our `CertificateVerify` will carry, settled when the
    /// `CertificateRequest` arrives — our key's own scheme, provided the
    /// request lists it and the key's certificate type (RFC 5246 §7.4.4).
    /// `None` when the configured identity is not "suitable" for the
    /// request, in which case §7.4.6 has us send an empty `Certificate`.
    client_cert_scheme: Option<SignatureScheme>,
    /// RFC 5077 resumption: the most recent ticket we received from the
    /// server (set when a `NewSessionTicket` arrives during the handshake).
    received_ticket: Option<Vec<u8>>,
    /// Lifetime hint from the received NST, in seconds. Held for caller
    /// consumption (currently unused by the state machine).
    #[allow(dead_code)]
    received_ticket_lifetime: u32,
    /// RFC 5077 §3.3 permits exactly one `NewSessionTicket` per handshake.
    /// Set when the first one is consumed; a repeat is `unexpected_message`.
    /// Without this a peer could stream NSTs for as long as it liked — each
    /// is appended to the (uncapped) transcript buffer, so the client's heap
    /// would grow 1:1 with what the peer sent.
    nst_received: bool,
    /// RFC 5077: `true` when this handshake is being resumed (we presented
    /// a non-empty `session_ticket` extension and the server accepted it —
    /// detected by the server echoing our `session_id`, see
    /// [`resume_session_id`](Self::resume_session_id)).
    resumed: bool,
    /// RFC 5077 §3.4: the `session_id` we sent alongside a `session_ticket`.
    /// A server that accepts the ticket MUST echo it in `ServerHello`; a
    /// server that runs a full handshake instead does not. This echo — not
    /// the presence or absence of the SH `session_ticket` extension, which a
    /// resuming server may also send to renew the ticket (§3.3) — is the
    /// only signal that tells the two post-SH flights apart. `None` when no
    /// ticket was offered (the CH `session_id` is then empty).
    resume_session_id: Option<Vec<u8>>,

    /// RFC 7627 §3 — we always offer `extended_master_secret` in our
    /// ClientHello; this flag stays `true` for the connection lifetime
    /// once the CH is built.
    pub(crate) ems_offered: bool,
    /// RFC 7627 §3 — set when the server echoed `extended_master_secret`
    /// in its ServerHello. Drives the master-secret derivation choice
    /// (EMS vs legacy) and the resumption-gating check.
    pub(crate) ems_negotiated: bool,
    /// RFC 7627 §4 — snapshot of `Hash(CH ‖ SH ‖ … ‖ CKE)` captured the
    /// instant the ClientKeyExchange is fed into the transcript. Used as
    /// the `session_hash` input to `extended_master_secret`.
    ems_session_hash: Option<Vec<u8>>,
    /// RFC 6066 §8: server echoed an empty `status_request` in SH. We then
    /// expect a `CertificateStatus` handshake message (type 22) right after
    /// `Certificate`. If the SH echo is absent the server is not stapling,
    /// and the `WaitCertificateStatus` transition is skipped.
    server_echoed_ocsp_staple: bool,
    /// RFC 6066 §8: the OCSP response DER carried in `CertificateStatus`,
    /// captured for caller inspection via [`Self::peer_ocsp_response`] and
    /// for chain-bound verification once the leaf's issuer is known.
    peer_ocsp_response: Option<Vec<u8>>,
    /// RFC 7250: the certificate type the server's `Certificate` carries.
    /// `X509` unless the ServerHello selected `RawPublicKey` from our offer.
    negotiated_server_cert_type: u8,
    /// RFC 7250 §4.4: the certificate type our own `Certificate` must carry
    /// under mTLS. `X509` unless the ServerHello selected `RawPublicKey`.
    negotiated_client_cert_type: u8,
}

// Unlike the TLS 1.3 schedule (whose secrets are consumed as the handshake
// ratchets forward), the TLS 1.2 master secret lives for the whole
// connection — it feeds resumption, exporters and Finished verification.
// Scrub it on drop so it does not linger in freed memory (the crate's
// volatile `zeroize` stores). The same goes for received application data.
impl Drop for ClientConnection12 {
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

impl ClientConnection12 {
    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// `rng` supplies the ephemeral key shares and the client random. Offers
    /// all six AEAD-ECDHE suites and both supported groups.
    ///
    /// Errors with [`Error::NoUsableCipherSuites`] when a non-empty
    /// [`ClientConfig12::cipher_suites`] restriction excludes every suite the
    /// configured version range supports (AEAD table for ≥ 1.2 plus the
    /// `tls-legacy` CBC table below 1.2) — failing closed at construction
    /// instead of silently widening the offer back to the defaults. A
    /// restriction matching only one side of the range simply leaves the
    /// other versions un-negotiable.
    ///
    /// Errors with [`Error::IllegalParameter`] when `server_name` or an ALPN
    /// protocol cannot be encoded (see `check_client_names`).
    pub fn new<R: RngCore>(
        config: ClientConfig12,
        server_name: &str,
        rng: &mut R,
    ) -> Result<Self, Error> {
        // Modern AEAD suites are offered when the client tops out at TLS 1.2
        // (always, unless `tls-legacy` lowered the max); the deprecated CBC
        // suites are appended when the floor was lowered below 1.2.
        #[cfg(feature = "tls-legacy")]
        let suites: Vec<CipherSuite> = {
            let mut v = Vec::new();
            if config.max_version.as_u16() >= ProtocolVersion::TLSv1_2.as_u16() {
                v.extend(SUITES_12.iter().map(|p| p.suite));
            }
            if config.min_version.as_u16() < ProtocolVersion::TLSv1_2.as_u16() {
                v.extend(LEGACY_CBC_SUITES.iter().map(|p| p.suite));
            }
            v
        };
        #[cfg(not(feature = "tls-legacy"))]
        let suites: Vec<CipherSuite> = SUITES_12.iter().map(|p| p.suite).collect();
        // Apply the optional caller cipher-suite restriction (curl --ciphers).
        let suites = super::select_offered_suites(&config.cipher_suites, &suites)?;
        Self::try_new_with_offer(config, server_name, rng, &suites, &GROUPS_12)
    }

    /// Test shorthand for [`Self::try_new_with_offer`] that panics on error.
    #[cfg(test)]
    pub(crate) fn new_with_offer<R: RngCore>(
        config: ClientConfig12,
        server_name: &str,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Self {
        Self::try_new_with_offer(config, server_name, rng, suites, groups)
            .expect("ClientHello encodes")
    }

    /// Like [`new`](Self::new) but with an explicit cipher-suite and
    /// key-exchange-group offer. The given suites are filtered to those we
    /// recognise; unknown codepoints are silently dropped. Fails with
    /// `IllegalParameter` for a name or ALPN list that cannot be encoded,
    /// and with `HandshakeFailure` when the ClientHello as a whole cannot.
    pub(crate) fn try_new_with_offer<R: RngCore>(
        config: ClientConfig12,
        server_name: &str,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Result<Self, Error> {
        super::common::check_client_names(server_name, &config.alpn_protocols)?;
        let mut config = config;
        drop_unusable_session(&mut config, server_name);
        let ephemerals = Some(Ephemerals12::generate(rng));
        let mut random: Random = [0u8; 32];
        rng.fill_bytes(&mut random);

        let offered_suites: Vec<CipherSuite> = suites
            .iter()
            .copied()
            .filter(|s| {
                #[cfg(feature = "tls-legacy")]
                {
                    lookup_suite_12(*s).is_some() || lookup_legacy_cbc(*s).is_some()
                }
                #[cfg(not(feature = "tls-legacy"))]
                {
                    lookup_suite_12(*s).is_some()
                }
            })
            .collect();

        #[cfg(feature = "tls-legacy")]
        let legacy_rng = {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let drbg = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(
                &seed,
                b"tls12-legacy-client",
                &[],
            );
            // The seed determines every later draw (the RSA premaster):
            // scrub it, as `seed_reneg_rng` does.
            super::wipe(&mut seed);
            drbg
        };

        // RFC 5077 §3.4: when presenting a ticket, also send a fresh random
        // `session_id` so the server's echo (or lack of one) tells us whether
        // it resumed. Unpredictable so a third party cannot pre-compute it;
        // it carries no secret.
        let resume_session_id = config
            .session
            .as_ref()
            .filter(|s| !s.ticket.is_empty())
            .map(|_| {
                let mut sid = alloc::vec![0u8; 32];
                rng.fill_bytes(&mut sid);
                sid
            });

        let reneg_rng = seed_reneg_rng(&config, rng);

        // RFC 7627 applies to every TLS version from 1.0 up, so the
        // ClientHello always carries `extended_master_secret` — on the
        // opt-in legacy path too. (An SSL 3.0 peer ignores it: the extension
        // is undefined there and never negotiated.)
        let offers_ems = true;
        let offered_sig_schemes = config.tls12_signature_schemes();
        let mut conn = ClientConnection12 {
            config,
            server_name: String::from(server_name),
            state: State::WaitServerHello,
            received_close_notify: false,
            sent_close_notify: false,
            hello_request_warned: false,
            reneg: RenegState::default(),
            reneg_rng,
            replaced: None,
            handshake_completed: false,
            inbuf: Vec::new(),
            in_off: 0,
            outbuf: Vec::new(),
            hs_pending: Vec::new(),
            app_in: Vec::new(),
            transcript: Transcript::new(),
            ccs_window_open: true,
            ccs_received: false,
            ephemerals,
            client_random: random,
            server_random: None,
            offered_suites: offered_suites.clone(),
            offered_groups: groups.to_vec(),
            negotiated_version: ProtocolVersion::TLSv1_2,
            suite: None,
            #[cfg(feature = "tls-legacy")]
            legacy_suite: None,
            #[cfg(feature = "tls-legacy")]
            legacy_rng,
            cert_chain: Vec::new(),
            leaf_key: None,
            server_cert_verified: false,
            resumed_leaf_pin: None,
            peer_signature_scheme: None,
            offered_sig_schemes,
            peer_share: None,
            alpn_negotiated: None,
            peer_record_size_limit: None,
            inbound_record_size_limit: None,
            master: None,
            client_crypter: None,
            server_crypter: None,
            pending_server_crypter: None,
            cert_request_received: false,
            client_cert_scheme: None,
            received_ticket: None,
            received_ticket_lifetime: 0,
            nst_received: false,
            resumed: false,
            resume_session_id,
            // We offer EMS (RFC 7627 §3) on every non-legacy ClientHello;
            // the flag captures that on both the fresh and resumed paths so
            // resumption-gating can compare it against the stored session's
            // `ems_used`. A pure-legacy client (max < TLS 1.2) emits no EMS
            // extension, so the flag must mirror that — the require-EMS
            // checks key off it.
            ems_offered: offers_ems,
            ems_negotiated: false,
            ems_session_hash: None,
            server_echoed_ocsp_staple: false,
            peer_ocsp_response: None,
            negotiated_server_cert_type: cert_type::X509,
            negotiated_client_cert_type: cert_type::X509,
        };
        let hello = conn.build_client_hello(&offered_suites, groups)?;
        // Update the transcript even though the hash isn't selected yet —
        // `Transcript` buffers the bytes and applies the hash on demand once
        // `set_alg` is called (when we process SH).
        conn.transcript.update(&hello);
        conn.write_plain_record(ContentType::Handshake, &hello)?;
        Ok(conn)
    }

    /// Builds a TLS 1.2 client that ADOPTS a ClientHello already sent by a TLS
    /// 1.3 client engine (version-spanning downgrade): the handshake resumes at
    /// `WaitServerHello` with our transcript seeded by the exact `sent_ch`
    /// bytes — no second ClientHello is built or sent. `sent_ch` is the full
    /// ClientHello handshake message (`type ‖ u24 len ‖ body`).
    ///
    /// The offered cipher suites and `client_random` are recovered from
    /// `sent_ch` (so the server's suite choice validates against what was
    /// actually advertised); fresh ECDHE keypairs are generated for the classic
    /// curves (the 1.2 ECDHE keys never appear in the ClientHello, so they need
    /// not match anything sent). Extended Master Secret is treated as offered —
    /// the hybrid ClientHello always carries it.
    pub(crate) fn adopt_sent_client_hello<R: RngCore>(
        config: ClientConfig12,
        server_name: &str,
        sent_ch: &[u8],
        rng: &mut R,
    ) -> Result<Self, Error> {
        // Strip the 4-byte handshake header and decode the ClientHello body.
        if sent_ch.len() < 4 || sent_ch[0] != hs_type::CLIENT_HELLO {
            return Err(Error::Decode);
        }
        let body_len =
            ((sent_ch[1] as usize) << 16) | ((sent_ch[2] as usize) << 8) | (sent_ch[3] as usize);
        if sent_ch.len() < 4 + body_len {
            return Err(Error::Decode);
        }
        let ch = ClientHello::decode(&sent_ch[4..4 + body_len])?;
        let client_random = ch.random;
        let offered_sig_schemes = ext::find(&ch.extensions, ExtensionType::SIGNATURE_ALGORITHMS)
            .map(ext::parse_signature_algorithms)
            .transpose()?
            .unwrap_or_default();
        let mut config = config;
        drop_unusable_session(&mut config, server_name);
        // RFC 5077 §3.4: the sent hello resumes only if it carried BOTH a
        // ticket and a non-empty `session_id` for the server to echo. A 1.3
        // compat-mode `legacy_session_id` without a ticket never resumes.
        let carried_ticket =
            ext::find(&ch.extensions, ExtensionType::SESSION_TICKET).is_some_and(|t| {
                !t.is_empty() && config.session.as_ref().is_some_and(|s| s.ticket == t)
            });
        let resume_session_id =
            (carried_ticket && !ch.session_id.is_empty()).then(|| ch.session_id.clone());
        // Keep the offered suites the (hybrid) ClientHello actually carried,
        // filtered to those this 1.2 engine recognises — so the server's pick
        // validates against the real advertisement.
        let offered_suites: Vec<CipherSuite> = ch
            .cipher_suites
            .iter()
            .copied()
            .filter(|s| {
                #[cfg(feature = "tls-legacy")]
                {
                    lookup_suite_12(*s).is_some() || lookup_legacy_cbc(*s).is_some()
                }
                #[cfg(not(feature = "tls-legacy"))]
                {
                    lookup_suite_12(*s).is_some()
                }
            })
            .collect();
        // The ECDHE curves the sent hello advertised that this engine can
        // complete: the 1.2 server selects its group from the hello's
        // `supported_groups` in ServerKeyExchange, and the pick is validated
        // against that real advertisement (as the suite is), not against a
        // list of this engine's own — the hybrid hello offers every group
        // the 1.3 engine implements, secp521r1 included.
        let groups: Vec<NamedGroup> =
            match ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS) {
                Some(body) => ext::parse_supported_groups(body)?
                    .into_iter()
                    .filter(|g| GROUPS_12.contains(g))
                    .collect(),
                None => Vec::new(),
            };

        let ephemerals = Some(Ephemerals12::generate(rng));

        #[cfg(feature = "tls-legacy")]
        let legacy_rng = {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let drbg = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(
                &seed,
                b"tls12-legacy-client",
                &[],
            );
            // The seed determines every later draw (the RSA premaster):
            // scrub it, as `seed_reneg_rng` does.
            super::wipe(&mut seed);
            drbg
        };

        let reneg_rng = seed_reneg_rng(&config, rng);

        let mut conn = ClientConnection12 {
            config,
            server_name: String::from(server_name),
            state: State::WaitServerHello,
            received_close_notify: false,
            sent_close_notify: false,
            hello_request_warned: false,
            reneg: RenegState::default(),
            reneg_rng,
            replaced: None,
            handshake_completed: false,
            inbuf: Vec::new(),
            in_off: 0,
            outbuf: Vec::new(), // ClientHello already sent by the 1.3 engine.
            hs_pending: Vec::new(),
            app_in: Vec::new(),
            transcript: Transcript::new(),
            ccs_window_open: true,
            ccs_received: false,
            ephemerals,
            client_random,
            server_random: None,
            offered_suites,
            offered_groups: groups,
            negotiated_version: ProtocolVersion::TLSv1_2,
            suite: None,
            #[cfg(feature = "tls-legacy")]
            legacy_suite: None,
            #[cfg(feature = "tls-legacy")]
            legacy_rng,
            cert_chain: Vec::new(),
            leaf_key: None,
            server_cert_verified: false,
            resumed_leaf_pin: None,
            peer_signature_scheme: None,
            offered_sig_schemes,
            peer_share: None,
            alpn_negotiated: None,
            peer_record_size_limit: None,
            inbound_record_size_limit: None,
            master: None,
            client_crypter: None,
            server_crypter: None,
            pending_server_crypter: None,
            cert_request_received: false,
            client_cert_scheme: None,
            received_ticket: None,
            received_ticket_lifetime: 0,
            nst_received: false,
            resumed: false,
            resume_session_id,
            ems_offered: true,
            ems_negotiated: false,
            ems_session_hash: None,
            server_echoed_ocsp_staple: false,
            peer_ocsp_response: None,
            negotiated_server_cert_type: cert_type::X509,
            negotiated_client_cert_type: cert_type::X509,
        };
        // Seed the transcript with the EXACT bytes the 1.3 engine sent (the
        // 1.2 server hashed these same bytes). The hash alg stays unpinned
        // until ServerHello selects the suite — `Transcript` buffers raw bytes.
        conn.transcript.update(sent_ch);
        Ok(conn)
    }

    /// Builds the ClientHello with all the TLS-1.2-required extensions.
    /// Encodes this engine's ClientHello. Fallible rather than panicking:
    /// the hello carries bytes from outside the engine (a stored session's
    /// ticket, caller-configured lists), and one that would overflow a
    /// wire length prefix is refused with `HandshakeFailure`.
    fn build_client_hello(
        &self,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Result<Vec<u8>, Error> {
        // A client that tops out below TLS 1.2 (opt-in legacy) emits a clean
        // pre-1.2 ClientHello: no `signature_algorithms` (1.2+ only).
        #[cfg(feature = "tls-legacy")]
        let pure_legacy = self.config.max_version.as_u16() < ProtocolVersion::TLSv1_2.as_u16();
        #[cfg(not(feature = "tls-legacy"))]
        let pure_legacy = false;

        let mut extensions: Vec<(crate::tls::codec::ExtensionType, Vec<u8>)> = Vec::new();
        extensions.push(ext::supported_groups_list(groups));
        if !pure_legacy {
            // The TLS 1.2 list: no RFC 8734 Brainpool code points, no
            // ML-DSA; the RFC 5246 PKCS#1 v1.5 pairs after RSA-PSS.
            extensions.push(ext::signature_algorithms_list(
                &self.config.tls12_signature_schemes(),
            ));
        }
        // RFC 4492 §5.1.2: TLS 1.0+ ECDHE peers REQUIRE ec_point_formats.
        extensions.push(ext::ec_point_formats());
        // RFC 5746 §3.5: present `renegotiation_info` — empty on an initial
        // handshake (a strict server rejects a hello without it), the
        // previous handshake's `client_verify_data` on a renegotiation
        // (§3.5).
        if self.reneg.active {
            extensions.push(ext::renegotiation_info(&self.reneg.client_verify_data));
        } else {
            extensions.push(ext::renegotiation_info_empty());
        }
        // RFC 7627 §5.1: offer `extended_master_secret` — on every version,
        // the extension is defined for TLS 1.0 through 1.2.
        extensions.push(ext::extended_master_secret_empty());
        // RFC 6066 §3: SNI carries a host name only. Omit it when there is no
        // server name or the name is an IP literal (still verified against
        // the certificate's iPAddress SAN entries).
        if let Some(host) = super::common::sni_host_name(&self.server_name) {
            extensions.insert(0, ext::server_name(host));
        }
        if !self.config.alpn_protocols.is_empty() {
            let protos: Vec<&[u8]> = self
                .config
                .alpn_protocols
                .iter()
                .map(|v| v.as_slice())
                .collect();
            extensions.push(ext::alpn_protocols(&protos));
        }
        if let Some(limit) = self.config.record_size_limit {
            extensions.push(ext::record_size_limit(limit));
        }
        // RFC 6066 §8: advertise OCSP stapling. The server echoes an empty
        // `status_request` in ServerHello and then sends a
        // `CertificateStatus` handshake message right after `Certificate`.
        extensions.push(ext::status_request_ocsp());
        // RFC 5077 §3.1: present a `session_ticket` extension. Empty body =
        // "I support tickets but have none to resume"; non-empty body =
        // "please resume this ticket". We always advertise support so the
        // server can issue tickets even on fresh handshakes.
        // A renegotiation never resumes: it is there to run a full handshake.
        let ticket_bytes: &[u8] = self
            .config
            .session
            .as_ref()
            .filter(|_| !self.reneg.active)
            .map(|s| s.ticket.as_slice())
            .unwrap_or(&[]);
        extensions.push(ext::session_ticket(ticket_bytes));
        // RFC 7250 §3 server_certificate_type / client_certificate_type,
        // emitted exactly when the TLS 1.3 engine emits them (the preference
        // list names something other than X.509) so a version-spanning
        // ClientHello and this engine's own agree on what was offered.
        if self.offers_server_cert_type() {
            extensions.push(ext::cert_type_list(
                ExtensionType::SERVER_CERTIFICATE_TYPE,
                &self.config.server_cert_type_preference,
            ));
        }
        if self.offers_client_cert_type() {
            extensions.push(ext::cert_type_list(
                ExtensionType::CLIENT_CERTIFICATE_TYPE,
                &self.config.client_cert_type_preference,
            ));
        }

        // RFC 7507 §4: caller opted into emitting `TLS_FALLBACK_SCSV`
        // (`0x5600`) to flag a deliberate downgrade. Prepend it to the wire
        // suite list; it never enters `self.offered_suites` (which is the
        // server-echo whitelist), so a server that mis-echoes 0x5600 in its
        // SH still gets rejected.
        let mut cipher_suites_wire: Vec<CipherSuite> = Vec::with_capacity(suites.len() + 1);
        if self.config.send_fallback_scsv && !self.reneg.active {
            cipher_suites_wire.push(CipherSuite(TLS_FALLBACK_SCSV));
        }
        cipher_suites_wire.extend_from_slice(suites);

        // RFC 5246 §7.4.1.2: the ClientHello `legacy_version` is the client's
        // maximum (0x0303 for TLS 1.2; lowered to 0x0302/0x0301 by an opt-in
        // legacy-only client so a pre-1.2 server negotiates that version).
        #[cfg(feature = "tls-legacy")]
        let legacy_version = self.config.max_version.as_u16().min(0x0303);
        #[cfg(not(feature = "tls-legacy"))]
        let legacy_version = 0x0303u16;
        ClientHello {
            legacy_version,
            random: self.client_random,
            // RFC 5077 §3.4: non-empty only when a ticket is presented, so
            // the server's echo signals resumption (see `resume_session_id`).
            session_id: self.resume_session_id.clone().unwrap_or_default(),
            cipher_suites: cipher_suites_wire,
            extensions,
        }
        .try_encode()
    }

    /// The negotiated cipher-suite wire identifier, available once the
    /// `ServerHello` has been processed.
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        #[cfg(feature = "tls-legacy")]
        if let Some(ls) = self.legacy_suite {
            return Some(ls.suite.0);
        }
        self.visible_suite().map(|s| s.suite.0)
    }

    /// The suite of the session in force: the handshake being replaced
    /// while a renegotiation is in flight (see [`ReplacedSession`]).
    fn visible_suite(&self) -> Option<SuiteParams12> {
        match &self.replaced {
            Some(prev) => prev.suite,
            None => self.suite,
        }
    }

    /// The ECDHE group of the key exchange, once `ServerKeyExchange` fixed
    /// it (`None` for a resumed session, which performs no key exchange).
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        match &self.replaced {
            Some(prev) => prev.peer_share.as_ref(),
            None => self.peer_share.as_ref(),
        }
        .map(|(g, _)| *g)
    }

    /// Protocol version string (`"TLSv1.2"`, or `"TLSv1.1"`/`"TLSv1.0"` on the
    /// opt-in legacy path) once a SH has been processed.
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
    /// ServerHello is processed). `None` while still in the initial state.
    /// Always `TLSv1_2` on the modern path; the real legacy version otherwise.
    pub(crate) fn negotiated_protocol_version(&self) -> Option<ProtocolVersion> {
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return Some(self.negotiated_version);
        }
        self.visible_suite().map(|_| self.negotiated_version)
    }

    /// The peer's certificate chain in wire order (DER), leaf first. Empty
    /// after a handshake that failed, and until the server has proven that
    /// it holds the leaf's key — a chain that merely validates is public
    /// data. That is when the signature of its `ServerKeyExchange` has
    /// verified; the legacy static-RSA suites have none, and prove it with
    /// the server's `Finished`.
    ///
    /// During a renegotiation this — like every other accessor describing
    /// the session — keeps reporting the handshake being replaced until the
    /// new one's `Finished` has verified.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.replaced {
            Some(prev) => &prev.cert_chain,
            None if self.server_cert_verified || self.handshake_completed => &self.cert_chain,
            None => &[],
        }
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature — its `ServerKeyExchange` — once verified.
    pub fn peer_signature_scheme(&self) -> Option<u16> {
        match &self.replaced {
            Some(prev) => prev.peer_signature_scheme,
            None => self.peer_signature_scheme,
        }
        .map(|s| s.0)
    }

    /// The ALPN protocol the server selected, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.replaced {
            Some(prev) => prev.alpn_negotiated.as_deref(),
            None => self.alpn_negotiated.as_deref(),
        }
    }

    /// The client random sent in the ClientHello (matches the wire bytes).
    /// While a renegotiation is in flight, that of the session being
    /// replaced — the one [`Self::master_secret`] pairs with.
    pub fn client_random(&self) -> [u8; 32] {
        match &self.replaced {
            Some(prev) => prev.client_random,
            None => self.client_random,
        }
    }

    /// The TLS 1.2 master secret derived during the handshake. Returns `None`
    /// until the master secret has been computed (i.e. after the
    /// `ServerHelloDone`/`ClientKeyExchange` exchange or after a resumed
    /// session is accepted). Useful for writing the NSS `SSLKEYLOGFILE`
    /// `CLIENT_RANDOM <client_random_hex> <master_secret_hex>` line.
    /// The connection's own copy is scrubbed on drop; the returned copy
    /// is the caller's to wipe.
    pub fn master_secret(&self) -> Option<[u8; 48]> {
        match &self.replaced {
            Some(prev) => prev.master,
            None => self.master,
        }
    }

    /// Returns the latest stored session suitable for RFC 5077 resumption
    /// on the next connection. `None` if the server never sent a NST, or
    /// until the handshake has completed. Combine with
    /// [`ClientConfig12::with_session`].
    ///
    /// RFC 5077 §3.3: the `NewSessionTicket` is a plaintext handshake message
    /// that arrives *before* the server's Finished, and only that Finished
    /// (covering the transcript the ticket is part of) authenticates it.
    /// Handing the ticket out as soon as it was parsed let an on-path
    /// attacker plant a ticket of its choosing in the caller's session cache
    /// by injecting a NST into a handshake it then let fail. Like the TLS 1.3
    /// engine, which only stores a session after the handshake, nothing is
    /// returned before `handshake_completed`.
    ///
    /// The same goes for a renegotiation: `None` while one is in flight
    /// (its master secret and any ticket it brought are unconfirmed until
    /// the server's Finished verifies). A ticket is only ever paired with
    /// the master secret of the handshake that issued it — once a
    /// renegotiation completes, the session returned is the renegotiated
    /// one if that handshake issued a ticket, and there is none to return
    /// if it did not (the previous handshake's ticket seals a master
    /// secret this connection no longer has). A renegotiation the server
    /// declines, or that fails, leaves the previous session's ticket in
    /// place.
    pub fn take_session(&mut self) -> Option<StoredSession12> {
        if !self.handshake_completed || self.reneg.active {
            return None;
        }
        let suite = self.suite?;
        let master = self.master?;
        let ticket = self.received_ticket.take()?;
        Some(StoredSession12 {
            ticket,
            master_secret: master,
            cipher_suite: suite.suite.0,
            alpn: self.alpn_negotiated.clone(),
            received_at: self.config.verification_time.clone().or_else(system_now),
            ems_used: self.ems_negotiated,
            server_name: self.server_name.clone(),
            verify_certificates: self.config.verify_certificates,
            lifetime_seconds: self.received_ticket_lifetime,
            server_leaf_sha256: self.server_leaf_pin(),
        })
    }

    /// The identity pin of the current session's server: SHA-256 of the
    /// leaf its `Certificate` message carried, or — on a resumed session,
    /// which has none — the pin the stored session brought along.
    fn server_leaf_pin(&self) -> Option<[u8; 32]> {
        match self.cert_chain.first() {
            Some(leaf) => Some(crate::tls::reneg::leaf_pin(leaf)),
            None => self.resumed_leaf_pin,
        }
    }

    /// `true` if this handshake resumed a prior session via RFC 5077.
    pub fn did_resume(&self) -> bool {
        match &self.replaced {
            Some(prev) => prev.resumed,
            None => self.resumed,
        }
    }

    /// DER bytes of the OCSP response stapled by the peer (RFC 6066 §8),
    /// when the server emitted a `CertificateStatus` handshake message. The
    /// response has already been validated against the certificate chain
    /// when `verify_certificates` was enabled — `None` here means the server
    /// did not staple.
    pub fn peer_ocsp_response(&self) -> Option<&[u8]> {
        match &self.replaced {
            Some(prev) => prev.peer_ocsp_response.as_deref(),
            None => self.peer_ocsp_response.as_deref(),
        }
    }

    /// Whether the handshake negotiated RFC 7627 Extended Master Secret.
    pub fn ems_negotiated(&self) -> bool {
        match &self.replaced {
            Some(prev) => prev.ems_negotiated,
            None => self.ems_negotiated,
        }
    }

    /// RFC 5705 §4 — TLS 1.2 application-layer Exporter. Derives `out.len()`
    /// bytes of keying material from the negotiated `master_secret` under
    /// `(label, context)`:
    ///
    /// ```text
    ///   PRF(master_secret, label,
    ///       client_random ‖ server_random
    ///       [‖ uint16(len(context)) ‖ context])
    /// ```
    ///
    /// `context = None` matches openssl's `SSL_export_keying_material` with
    /// `use_context = 0`; `context = Some(_)` matches `use_context = 1`. An
    /// empty `Some(&[])` is *not* equivalent to `None`. Returns
    /// `Err(InappropriateState)` until the handshake has completed (and for
    /// good when it failed), and `Err(IllegalParameter)` for a context longer
    /// than 65 535 bytes — the `uint16` length prefix cannot encode it.
    pub fn tls_exporter(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        if context.is_some_and(|c| c.len() > u16::MAX as usize) {
            return Err(Error::IllegalParameter);
        }
        // The master secret is derived when the ServerHelloDone (or a
        // resuming ServerHello) is processed, before the server's Finished
        // has confirmed the handshake. Nothing is exported before that, nor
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
        let sr = sr.ok_or(Error::InappropriateState)?;
        tls12_exporter(suite.hash, master, label, &cr, &sr, context, out);
        Ok(())
    }

    /// Feeds received TLS bytes into the input buffer.
    pub fn read_tls(&mut self, bytes: &[u8]) {
        self.inbuf.extend_from_slice(bytes);
    }

    /// Removes and returns all bytes queued for transmission.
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

    /// True once the handshake has actually completed: the server's Finished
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
        // to the server's `record_size_limit` when it sent one (RFC 8449 §4:
        // in TLS 1.2 the limit is the plaintext fragment length itself).
        let cap = record_fragment_cap(self.peer_record_size_limit);
        // BEAST (TLS 1.0 CBC) mitigation: split the leading byte into its own
        // record so the predictable IV an attacker could exploit only ever
        // covers one chosen byte (the 1/n-1 record split). Applies to every
        // chained-IV version — SSL 3.0 chains exactly like TLS 1.0 — on the
        // opt-in legacy path; TLS 1.1+ uses a fresh explicit IV per record.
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
    /// `record_size_limit` we advertised (and the server echoed) is a fatal
    /// `record_overflow`.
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
        let body = [1u8, AlertDescription::CloseNotify.as_u8()]; // level = warning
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
    /// the server identity it was establishing is dropped.
    fn close(&mut self) {
        self.state = State::Closed;
        self.reneg.active = false;
        self.reneg.solicited = false;
        self.reneg.prev_peer_leaf = None;
        self.reneg.pending_app_out = Vec::new();
        self.reneg.close_pending = false;
        self.restore_replaced_session();
        if !self.handshake_completed {
            self.cert_chain = Vec::new();
            self.leaf_key = None;
            self.resumed = false;
        }
    }

    /// Drops the in-flight renegotiation's session state (wiping its master
    /// secret) and puts the session it was replacing back in the engine's
    /// own fields. A no-op outside a renegotiation.
    fn restore_replaced_session(&mut self) {
        let Some(mut prev) = self.replaced.take() else {
            return;
        };
        if let Some(m) = self.master.as_mut() {
            super::wipe(m);
        }
        self.suite = prev.suite;
        self.master = prev.master.take();
        self.client_random = prev.client_random;
        self.server_random = prev.server_random;
        self.cert_chain = core::mem::take(&mut prev.cert_chain);
        self.peer_signature_scheme = prev.peer_signature_scheme;
        self.peer_share = prev.peer_share.take();
        self.alpn_negotiated = prev.alpn_negotiated.take();
        self.resumed = prev.resumed;
        self.ems_negotiated = prev.ems_negotiated;
        self.peer_ocsp_response = prev.peer_ocsp_response.take();
        // A ticket the abandoned handshake delivered is as unconfirmed as
        // the rest of it; the replaced session gets its own back.
        self.received_ticket = prev.received_ticket.take();
        self.received_ticket_lifetime = prev.received_ticket_lifetime;
        self.pending_server_crypter = None;
    }

    /// Processes all buffered records, advancing the handshake. On a protocol
    /// error it queues a fatal alert and returns the error.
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
                    // RFC 5246 §7.2.1: in TLS 1.2 only a subset of alerts are
                    // fatal. `close_notify` ends the connection cleanly;
                    // `user_canceled` and `no_renegotiation` are warning-level
                    // and we accept (logging via the consumer) rather than
                    // tear the connection down.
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
                        // RFC 5746 §4.4 / RFC 5246 §7.2.2: the server declined
                        // the renegotiation we asked for. Nothing has changed
                        // yet (no ServerHello), so the session carries on.
                        AlertDescription::NoRenegotiation
                            if !alert.fatal
                                && self.reneg.active
                                && self.state == State::WaitServerHello =>
                        {
                            self.abandon_renegotiation()?;
                            continue;
                        }
                        // Only at warning level: RFC 5246 §7.2.2 makes every
                        // fatal-level alert fatal, whatever its description.
                        AlertDescription::UserCanceled | AlertDescription::NoRenegotiation
                            if !alert.fatal =>
                        {
                            // Non-fatal warning — stay connected.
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
        let body = [2u8, alert_for(error).as_u8()]; // level = fatal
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
    /// current write keys: once a `client_crypter` is installed, every
    /// record written here — the new handshake's messages and our
    /// ChangeCipherSpec — is protected under it instead, fragmented to the
    /// server's `record_size_limit`. A protection failure (the record
    /// sequence cap) is returned, and ends the handshake like any other
    /// error in it: the caller must not carry on with a flight the
    /// server will not see all of.
    fn write_plain_record(&mut self, ct: ContentType, payload: &[u8]) -> Result<(), Error> {
        if self.client_crypter.is_some() {
            let cap = record_fragment_cap(self.peer_record_size_limit);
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

    /// Encrypts `payload` under the installed `client_crypter` and frames it.
    /// Returns `Err(InappropriateState)` if write keys aren't installed yet.
    fn emit_encrypted(&mut self, ct: ContentType, payload: &[u8]) -> Result<(), Error> {
        let version = self.negotiated_version;
        let crypter = self
            .client_crypter
            .as_mut()
            .ok_or(Error::InappropriateState)?;
        crypter.encrypt_into(ct, version, payload, &mut self.outbuf)
    }

    /// Queues an alert (plaintext if keys aren't installed yet, encrypted
    /// otherwise).
    fn emit_alert(&mut self, body: &[u8; 2]) -> Result<(), Error> {
        if self.client_crypter.is_some() {
            self.emit_encrypted(ContentType::Alert, body)
        } else {
            self.write_plain_record(ContentType::Alert, body)
        }
    }

    /// Ceiling on an inbound record's fragment length: `2^14 + 2048` once a
    /// CBC suite's read key is installed (RFC 5246 §6.2.3 — IV, MAC and up
    /// to 256 bytes of padding on a full fragment), `2^14 + 256` for AEAD
    /// suites and for the plaintext records before the server's CCS.
    fn inbound_fragment_cap(&self) -> usize {
        self.server_crypter
            .as_ref()
            .map_or(crate::tls::codec::MAX_FRAGMENT, |c| c.max_fragment_len())
    }

    /// Pulls the next decoded message from the inbound buffer, or `Ok(None)`
    /// if more bytes are needed.
    fn next_message(&mut self) -> Result<Option<Incoming>, Error> {
        loop {
            // A complete buffered handshake message takes priority.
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
            // RFC 5246 §6.2.1 / RFC 8446 §5.1: the record `legacy_version`
            // field is `0x0301..=0x0303`. SSL 3.0 (`0x0300`) and unknown
            // versions are downgrade attempts — reject with `protocol_version`.
            if !is_legal_record_version(version) {
                return Err(Error::UnsupportedVersion);
            }
            // Snapshot the 5-byte header for the decrypt AAD before we drain.
            let mut header = [0u8; 5];
            header.copy_from_slice(&self.inbuf[self.in_off..self.in_off + 5]);
            // The fragment stays in `inbuf` (at `frag`) and is decrypted
            // there, in place; the read cursor moves past it now, so an
            // error below leaves nothing to re-read.
            let frag = self.in_off + 5..self.in_off + len;
            self.in_off += len;

            match content_type {
                ContentType::ChangeCipherSpec => {
                    // RFC 5246 §7.1: the only legal body is `[0x01]`, and we
                    // only accept it in the middlebox-compat window. The
                    // server's CCS installs the read crypter; subsequent
                    // records on the wire are encrypted.
                    //
                    // During a renegotiation the CCS itself is protected
                    // under the current read keys (RFC 5246 §6.1: it is an
                    // ordinary record of the connection state in force).
                    if !self.ccs_window_open {
                        return Err(Error::UnexpectedMessage);
                    }
                    let body = if let Some(c) = self.server_crypter.as_mut() {
                        let (_ct, r) =
                            c.decrypt_in_place(&header, &mut self.inbuf[frag.clone()])?;
                        frag.start + r.start..frag.start + r.end
                    } else {
                        frag.clone()
                    };
                    if self.inbuf[body] != [0x01] {
                        return Err(Error::UnexpectedMessage);
                    }
                    // RFC 5246 §7.1: exactly one CCS per direction. A second
                    // CCS here is a protocol violation regardless of state.
                    if self.ccs_received {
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
                    // Both fresh and resumed paths park the inbound crypter
                    // in `pending_server_crypter`; the server's CCS arrives
                    // AFTER any plaintext `NewSessionTicket`, so we only
                    // install the read key once we see the CCS.
                    match self.state {
                        State::WaitServerFinished | State::WaitResumedServerFinished => {
                            let crypter = self
                                .pending_server_crypter
                                .take()
                                .ok_or(Error::UnexpectedMessage)?;
                            self.server_crypter = Some(crypter);
                        }
                        _ => return Err(Error::UnexpectedMessage),
                    }
                    self.ccs_received = true;
                    continue;
                }
                ContentType::Handshake => {
                    // Handshake bytes are plaintext until the server's CCS
                    // arrives (the server's first encrypted record is its
                    // Finished). After that they're encrypted under
                    // `server_crypter` and reach us via ApplicationData
                    // record type? No — in TLS 1.2 the record header keeps
                    // its real content type (`Handshake`) even when the
                    // fragment is encrypted. So we need to branch on whether
                    // a server crypter is installed.
                    let plain = if let Some(c) = self.server_crypter.as_mut() {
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
                        .server_crypter
                        .as_mut()
                        .ok_or(Error::UnexpectedMessage)?;
                    let (_ct, r) = c.decrypt_in_place(&header, &mut self.inbuf[frag.clone()])?;
                    self.check_inbound_record_size_limit(r.len())?;
                    // Application data is only acceptable once the
                    // handshake has completed: before the server's
                    // Finished the peer is not authenticated, so the
                    // plaintext must never reach `take_received_plaintext`
                    // — not even transiently on the error path. Mirrors
                    // `ConnectionCore::app_data_allowed` on the 1.3 path.
                    // A renegotiation keeps accepting it under the
                    // authenticated keys still in force (RFC 5246 §7.4.1.1
                    // lets data interleave with the new handshake).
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
                    let payload = if let Some(c) = self.server_crypter.as_mut() {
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

    /// Removes one complete handshake message (header + body) from the
    /// reassembly buffer, if present.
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

        // RFC 5246 §7.4.1.1: `HelloRequest` is a renegotiation prompt (it is
        // not part of any transcript). With renegotiation enabled and the
        // session eligible (see `renegotiation_eligible`) we answer it with a
        // new ClientHello. Otherwise the client "MAY ignore" it, and RFC 5746
        // §4.2 recommends answering with a warning-level `no_renegotiation`
        // alert so the server learns the request was declined without the
        // connection being torn down. A server that emits it during the
        // initial handshake is misbehaving, and that stays a fatal
        // `unexpected_message`; during a renegotiation it is ignored
        // (§7.4.1.1: "ignored by the client if the client is currently
        // negotiating a session").
        if msg_type == hs_type::HELLO_REQUEST {
            if self.reneg.active {
                if !body.is_empty() {
                    return Err(Error::Decode);
                }
                return Ok(());
            }
            if self.state != State::Connected {
                return Err(Error::UnexpectedMessage);
            }
            // `struct { } HelloRequest`: a non-empty body is malformed.
            if !body.is_empty() {
                return Err(Error::Decode);
            }
            // A server that asks for renegotiations and then declines them
            // gets a bounded number of ClientHellos (and of the ephemeral
            // key generations behind each) out of us; after that its
            // prompts are treated like those of a session we do not
            // renegotiate.
            if self.config.renegotiation.enabled
                && self.renegotiation_eligible()
                && self.reneg.solicited_declines < crate::tls::reneg::MAX_SOLICITED_DECLINES
            {
                self.reneg.solicited = true;
                return self.start_renegotiation();
            }
            // One warning per connection; further prompts are ignored so a
            // stream of them cannot make us queue an unbounded backlog.
            if !self.hello_request_warned {
                self.hello_request_warned = true;
                let alert = [1u8, AlertDescription::NoRenegotiation.as_u8()]; // level = warning
                self.emit_alert(&alert)?;
            }
            return Ok(());
        }

        match self.state {
            State::WaitServerHello => self.on_server_hello(msg_type, body, &msg),
            State::WaitCertificate => self.on_certificate(msg_type, body, &msg),
            State::WaitCertificateStatus => self.on_certificate_status(msg_type, body, &msg),
            State::WaitServerKeyExchange => self.on_server_key_exchange(msg_type, body, &msg),
            State::WaitServerHelloDone => self.on_server_hello_done(msg_type, body, &msg),
            State::WaitServerFinished | State::WaitResumedServerFinished => {
                self.on_server_finished(msg_type, body, &msg)
            }
            State::Connected => Err(Error::UnexpectedMessage),
            State::Closed => Err(Error::UnexpectedMessage),
        }
    }

    /// Whether application data may be delivered now: once connected, and
    /// during a renegotiation until the server's ChangeCipherSpec switches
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
    /// Extended Master Secret (RFC 7627 §6.2 — the triple-handshake defence
    /// this engine requires of every renegotiation), with no renegotiation
    /// already in flight and our side still open.
    ///
    /// And one whose server identity is on record, unless the policy
    /// allows the certificate to change: a session resumed from a ticket
    /// ran no `Certificate` message, so the same-certificate check a
    /// renegotiation owes the application (RFC 7627 §6.2) rests on the pin
    /// its [`StoredSession12`] carried. Without one there is nothing to
    /// compare the new leaf against, and the session is not renegotiated
    /// rather than renegotiated unchecked.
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
            && self.reneg_rng.is_some()
            && (self.config.renegotiation.allow_peer_certificate_change
                || self.server_leaf_pin().is_some())
    }

    /// Starts a client-initiated TLS 1.2 renegotiation (RFC 5746): queues a
    /// new ClientHello, protected under the current keys and bound to this
    /// session by `renegotiation_info`. Application data keeps flowing in
    /// from the server meanwhile; data sent through
    /// [`Self::send_application_data`] is queued until the new handshake
    /// completes.
    ///
    /// Errors with [`Error::InappropriateState`] unless
    /// [`ClientConfig12::renegotiation`] is enabled and the session is
    /// eligible: connected, TLS 1.2 with an AEAD suite (not a `tls-legacy`
    /// version), Extended Master Secret negotiated, no renegotiation
    /// already in flight, and no `close_notify` sent. A session resumed
    /// from a ticket is held to the certificate of the handshake that
    /// issued the ticket; one whose stored form carries no such pin is
    /// eligible only when the policy sets
    /// [`allow_peer_certificate_change`](crate::tls::RenegotiationPolicy::allow_peer_certificate_change).
    /// Any other error (the record cap of the current keys, say) means the
    /// ClientHello could not be sent, and ends the connection.
    pub fn renegotiate(&mut self) -> Result<(), Error> {
        if !self.config.renegotiation.enabled || !self.renegotiation_eligible() {
            return Err(Error::InappropriateState);
        }
        self.reneg.solicited = false;
        let started = self.start_renegotiation();
        if let Err(e) = &started {
            self.fail(e);
        }
        started
    }

    /// Completed renegotiations on this connection.
    pub fn renegotiation_count(&self) -> u32 {
        self.reneg.completed
    }

    /// Whether a renegotiation handshake is in flight.
    pub fn is_renegotiating(&self) -> bool {
        self.reneg.active
    }

    /// Resets the per-handshake state and sends the renegotiating
    /// ClientHello. The session-visible state (suite, master secret,
    /// randoms, certificates, ALPN) is parked in `replaced`, which the
    /// accessors and the exporter keep reporting until the new handshake's
    /// server Finished verifies (see [`ReplacedSession`]); the record keys
    /// change only at the ChangeCipherSpecs.
    fn start_renegotiation(&mut self) -> Result<(), Error> {
        let rng = self.reneg_rng.as_mut().ok_or(Error::InappropriateState)?;
        self.ephemerals = Some(Ephemerals12::generate(rng));
        let mut random: Random = [0u8; 32];
        rng.fill_bytes(&mut random);
        // What the new handshake's certificate is held to.
        let pin = self.server_leaf_pin();
        let prev = ReplacedSession {
            suite: self.suite,
            master: self.master.take(),
            client_random: self.client_random,
            server_random: self.server_random.take(),
            cert_chain: core::mem::take(&mut self.cert_chain),
            peer_signature_scheme: self.peer_signature_scheme.take(),
            peer_share: self.peer_share.take(),
            alpn_negotiated: self.alpn_negotiated.take(),
            resumed: self.resumed,
            ems_negotiated: self.ems_negotiated,
            peer_ocsp_response: self.peer_ocsp_response.take(),
            // Leaves with the handshake that issued it: if the new one
            // completes without a NewSessionTicket there is no session to
            // store, rather than the old ticket with the new master secret.
            received_ticket: self.received_ticket.take(),
            received_ticket_lifetime: core::mem::take(&mut self.received_ticket_lifetime),
        };
        self.client_random = random;

        self.reneg.active = true;
        self.reneg.prev_peer_leaf = pin;
        self.replaced = Some(prev);
        self.state = State::WaitServerHello;
        self.transcript = Transcript::new();
        self.ccs_window_open = true;
        self.ccs_received = false;
        self.pending_server_crypter = None;
        self.server_cert_verified = false;
        self.cert_request_received = false;
        self.client_cert_scheme = None;
        self.nst_received = false;
        self.resumed = false;
        self.resume_session_id = None;
        self.ems_session_hash = None;
        // The renegotiating hello is this engine's own TLS 1.2 one (an
        // adopted version-spanning hello may have carried the 1.3 list).
        self.offered_sig_schemes = self.config.tls12_signature_schemes();

        let suites: Vec<CipherSuite> = self
            .offered_suites
            .iter()
            .copied()
            .filter(|s| lookup_suite_12(*s).is_some())
            .collect();
        let groups = self.offered_groups.clone();
        let hello = self.build_client_hello(&suites, &groups)?;
        self.transcript.update(&hello);
        self.write_plain_record(ContentType::Handshake, &hello)?;
        Ok(())
    }

    /// The server declined our renegotiation (`no_renegotiation` before any
    /// ServerHello): keep the current session, flushing what was queued.
    fn abandon_renegotiation(&mut self) -> Result<(), Error> {
        if self.reneg.solicited {
            self.reneg.solicited_declines = self.reneg.solicited_declines.saturating_add(1);
        }
        self.restore_replaced_session();
        self.state = State::Connected;
        self.transcript.seal();
        self.ephemerals = None;
        self.ccs_window_open = false;
        self.end_renegotiation()
    }

    /// Leaves renegotiation mode: sends the application data (and any
    /// `close_notify`) the caller queued meanwhile.
    fn end_renegotiation(&mut self) -> Result<(), Error> {
        self.reneg.active = false;
        self.reneg.solicited = false;
        self.reneg.prev_peer_leaf = None;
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
            let body = [1u8, AlertDescription::CloseNotify.as_u8()]; // level = warning
            self.emit_alert(&body)?;
        }
        Ok(())
    }

    /// Whether the ClientHello carries `server_certificate_type` (RFC 7250
    /// §3): only when the preference list names something other than X.509.
    fn offers_server_cert_type(&self) -> bool {
        self.config
            .server_cert_type_preference
            .iter()
            .any(|t| *t != cert_type::X509)
    }

    /// Whether the ClientHello carries `client_certificate_type`.
    fn offers_client_cert_type(&self) -> bool {
        self.config
            .client_cert_type_preference
            .iter()
            .any(|t| *t != cert_type::X509)
    }

    /// RFC 7250 §4.2: settles both certificate types from the ServerHello
    /// extensions. A selection must answer an offer (RFC 5246 §7.4.1.4 —
    /// `unsupported_extension` otherwise) and name a type we offered
    /// (`illegal_parameter` otherwise). A server that stays silent on
    /// `server_certificate_type` is using X.509 for its own identity; when
    /// our offer did not include X.509 that cannot be honoured, so the
    /// handshake fails closed (`handshake_failure`) rather than proceed to
    /// a chain the caller never agreed to accept — a pinned raw key with
    /// X.509 verification off would otherwise leave the peer
    /// unauthenticated. Silence on `client_certificate_type` only concerns
    /// our own identity: X.509 is assumed, as the RFC prescribes.
    fn negotiate_cert_types(
        &mut self,
        extensions: &[(ExtensionType, Vec<u8>)],
    ) -> Result<(), Error> {
        let sct = ext::find(extensions, ExtensionType::SERVER_CERTIFICATE_TYPE);
        let cct = ext::find(extensions, ExtensionType::CLIENT_CERTIFICATE_TYPE);
        if !self.offers_server_cert_type() && sct.is_some() {
            return Err(Error::UnsupportedExtension);
        }
        if !self.offers_client_cert_type() && cct.is_some() {
            return Err(Error::UnsupportedExtension);
        }
        match sct {
            Some(body) => {
                let selected = ext::parse_cert_type_selection(body)?;
                if !self.config.server_cert_type_preference.contains(&selected) {
                    return Err(Error::IllegalParameter);
                }
                self.negotiated_server_cert_type = selected;
            }
            None => {
                if self.offers_server_cert_type()
                    && !self
                        .config
                        .server_cert_type_preference
                        .contains(&cert_type::X509)
                {
                    return Err(Error::HandshakeFailure);
                }
                self.negotiated_server_cert_type = cert_type::X509;
            }
        }
        match cct {
            Some(body) => {
                let selected = ext::parse_cert_type_selection(body)?;
                if !self.config.client_cert_type_preference.contains(&selected) {
                    return Err(Error::IllegalParameter);
                }
                self.negotiated_client_cert_type = selected;
            }
            None => self.negotiated_client_cert_type = cert_type::X509,
        }
        Ok(())
    }

    fn on_server_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_HELLO {
            return Err(Error::UnexpectedMessage);
        }
        // The legacy build accepts a pre-1.2 `server_version` (0x0301/0x0302)
        // here; the modern decoder keeps the strict 0x0303 check.
        #[cfg(feature = "tls-legacy")]
        let (sh, sh_version) = ServerHello::decode_relaxed(body)?;
        #[cfg(not(feature = "tls-legacy"))]
        let sh = ServerHello::decode(body)?;

        // What we still need to guard against is the server selecting TLS 1.3
        // via the `supported_versions` extension. If we see that, the server
        // thinks it's doing 1.3 — bail.
        if ext::find(&sh.extensions, ExtensionType::SUPPORTED_VERSIONS).is_some() {
            return Err(Error::UnsupportedVersion);
        }

        // A renegotiation keeps TLS 1.2 (we only renegotiate 1.2 sessions,
        // and RFC 5246 §7.4.1.2 gives no way to change version there).
        #[cfg(feature = "tls-legacy")]
        if self.reneg.active && sh_version != 0x0303 {
            return Err(Error::HandshakeFailure);
        }
        // Opt-in TLS 1.0/1.1: the server signalled a pre-1.2 version in
        // `server_version`. Take the legacy path (separate from the 1.2 flow).
        #[cfg(feature = "tls-legacy")]
        if sh_version < 0x0303 {
            return self.on_server_hello_legacy(sh, raw, sh_version);
        }
        // A client pinned below TLS 1.2 (opt-in legacy) must not be pulled
        // UP to 1.2 by the server either: it never offered 1.2 suites or
        // `signature_algorithms`, so a 1.2 ServerHello is a protocol
        // violation, not a negotiation.
        #[cfg(feature = "tls-legacy")]
        if self.config.max_version.as_u16() < ProtocolVersion::TLSv1_2.as_u16() {
            return Err(Error::UnsupportedVersion);
        }

        // RFC 8446 §4.1.3: a TLS-1.3-aware server that downgraded to TLS 1.2
        // (or 1.1) sets the last 8 bytes of `server_random` to a sentinel.
        // Our default 1.2 client never offers TLS 1.3, so seeing a sentinel
        // here means we're either talking to a misconfigured server or are
        // part of a fallback chain that hasn't opted in. Reject unless the
        // caller explicitly enabled `accept_downgrade_sentinel`.
        let tail: &[u8] = &sh.random[24..];
        let sentinel_seen =
            tail == DOWNGRADE_SENTINEL_TLS12 || tail == DOWNGRADE_SENTINEL_TLS11_OR_BELOW;
        if sentinel_seen && !self.config.accept_downgrade_sentinel {
            return Err(Error::IllegalParameter);
        }

        // Selected suite must be one we offered AND one we recognise. (The
        // SCSV pseudo-suite 0x5600 is never in `offered_suites`, so a server
        // echoing it as the selected suite gets rejected here.)
        if !self.offered_suites.contains(&sh.cipher_suite) {
            return Err(Error::HandshakeFailure);
        }
        let suite = lookup_suite_12(sh.cipher_suite).ok_or(Error::HandshakeFailure)?;

        // RFC 5746 §3.4: if the client included `renegotiation_info` (which
        // we always do), the server MUST echo it with an empty body in SH.
        // Anything else is a protocol violation. On a renegotiation (§3.5)
        // the echo MUST be `client_verify_data || server_verify_data` of the
        // handshake being replaced — the binding that defeats the RFC 5746
        // prefix-injection attack.
        let reneg = ext::find(&sh.extensions, ExtensionType::RENEGOTIATION_INFO)
            .ok_or(Error::HandshakeFailure)?;
        let inner = ext::parse_renegotiation_info(reneg)?;
        let expected = if self.reneg.active {
            self.reneg.server_binding()
        } else {
            Vec::new()
        };
        if !RenegState::binding_matches(&expected, &inner) {
            return Err(Error::HandshakeFailure);
        }
        if self.reneg.active {
            // The session's negotiated extensions are re-decided by this
            // ServerHello; reset those an absent echo leaves untouched
            // (the record-size limits included: without an echo the new
            // session has none, RFC 8449 §4).
            self.alpn_negotiated = None;
            self.peer_record_size_limit = None;
            self.inbound_record_size_limit = None;
            self.server_echoed_ocsp_staple = false;
            self.peer_ocsp_response = None;
        }

        // ALPN echo: at most one protocol, drawn from our offer.
        if let Some(alpn_body) = ext::find(&sh.extensions, ExtensionType::ALPN) {
            let names = ext::parse_alpn(alpn_body)?;
            if names.len() != 1 {
                return Err(Error::IllegalParameter);
            }
            if !self.config.alpn_protocols.iter().any(|p| p == &names[0]) {
                return Err(Error::IllegalParameter);
            }
            self.alpn_negotiated = Some(names.into_iter().next().unwrap());
        }
        // Optional record_size_limit echo (RFC 8449): the server's value
        // bounds what we send; the value we offered now binds what the server
        // sends under the keys this handshake establishes. An echo we never
        // solicited is an unsupported extension (RFC 5246 §7.4.1.4).
        if let Some(rsl) = ext::find(&sh.extensions, ExtensionType::RECORD_SIZE_LIMIT) {
            let limit = ext::parse_record_size_limit(rsl)?;
            let ours = self
                .config
                .record_size_limit
                .ok_or(Error::UnsupportedExtension)?;
            self.peer_record_size_limit = Some(limit);
            self.inbound_record_size_limit = Some(ours);
        }
        // RFC 6066 §8: server commits to sending a `CertificateStatus`
        // handshake message right after `Certificate` iff it echoes an empty
        // `status_request` here.
        if let Some(sr_body) = ext::find(&sh.extensions, ExtensionType::STATUS_REQUEST) {
            ext::parse_status_request_sh_ack(sr_body)?;
            self.server_echoed_ocsp_staple = true;
        }
        // RFC 7250 §4.2: certificate-type selection. Settled on the resumed
        // path too — a ServerHello that mishandles our offer is a protocol
        // error whether or not a Certificate follows.
        self.negotiate_cert_types(&sh.extensions)?;

        // RFC 5077 §3.4: a server that accepts our ticket MUST echo the
        // `session_id` we sent alongside it; one that falls back to a full
        // handshake does not. This is the only reliable discriminator: the SH
        // `session_ticket` extension is absent both when the server resumes
        // (without renewing) and when it simply does not do tickets, and
        // present both when it issues a first ticket and when it renews one
        // on resumption (§3.3). Comparing against what we generated (never
        // against an empty id) keeps a server from claiming resumption we
        // never offered.
        let server_resumed = self
            .resume_session_id
            .as_deref()
            .is_some_and(|sid| !sh.session_id.is_empty() && sh.session_id == sid);

        // RFC 7627 §5.1: server echoes `extended_master_secret` iff it
        // supports EMS. A server that echoes it MUST also have seen our
        // offer (which we always send) — if not, that's a server bug and
        // we reject with `IllegalParameter`. Empty body is mandatory; a
        // non-empty body is a protocol violation (`Decode` → decode_error).
        if let Some(ems_body) = ext::find(&sh.extensions, ExtensionType::EXTENDED_MASTER_SECRET) {
            ext::parse_extended_master_secret(ems_body)?;
            if !self.ems_offered {
                // We always offer; this branch is defensive in case a
                // future caller suppresses the offer.
                return Err(Error::IllegalParameter);
            }
            self.ems_negotiated = true;
        } else {
            self.ems_negotiated = false;
            // RFC 7627 §5.3: when the server doesn't echo our offer,
            // the connection MUST abort if EMS is required (the
            // default). Without EMS the master secret is not bound to
            // the handshake transcript, opening the triple-handshake
            // family of cross-protocol attacks (TLS-3 audit finding).
            // A renegotiation requires it whatever the setting (RFC 7627
            // §6.2 / `renegotiation_eligible`).
            if (self.config.require_ems || self.reneg.active) && self.ems_offered {
                return Err(Error::HandshakeFailure);
            }
        }

        // Pin the negotiated hash on the transcript now that we know it.
        self.transcript.set_alg(suite.hash);
        self.transcript.update(raw);

        self.suite = Some(suite);
        self.server_random = Some(sh.random);

        if server_resumed {
            // The echo is only ever generated for a stored session, so this
            // lookup cannot fail; treat a miss as a server-side protocol error
            // rather than silently running a full handshake against a peer
            // that will send Finished next.
            let stored = self.config.session.clone().ok_or(Error::IllegalParameter)?;
            // RFC 5246 §7.4.1.3 / RFC 5077 §3.4: a resumed session keeps the
            // original cipher suite. A server that echoes our id under a
            // different suite is resuming something else.
            if stored.cipher_suite != sh.cipher_suite.0 {
                return Err(Error::IllegalParameter);
            }
            // RFC 7627 §5.3: a session that used EMS MUST resume with EMS,
            // and a session that did NOT use EMS MUST NOT resume with EMS.
            // Cross-EMS resumption is forbidden — abort the handshake with
            // `IllegalParameter` to keep an active downgrader from
            // recombining a non-EMS handshake with an EMS-bound ticket.
            if stored.ems_used != self.ems_negotiated {
                return Err(Error::IllegalParameter);
            }

            // Resumed path: master_secret recovered from the ticket; derive a
            // fresh key block from the new randoms and wait for the server's
            // [NewSessionTicket] / CCS / Finished. We do NOT touch ECDHE — no
            // SKE, no CKE.
            let cr = self.client_random;
            let sr = sh.random;
            self.master = Some(stored.master_secret);
            self.resumed = true;
            self.ephemerals = None;
            // No Certificate on this path: the identity a renegotiation
            // will be held to is the one the stored session remembers.
            self.resumed_leaf_pin = stored.server_leaf_sha256;

            if let Some(kl) = self.config.key_log.as_ref() {
                kl.log("CLIENT_RANDOM", &cr, &stored.master_secret);
            }

            // Only the server (read) crypter is kept up-front; the client
            // (write) crypter is re-derived in `on_server_finished` from the
            // same master_secret + randoms once we send our CCS.
            let (_client_crypter, server_crypter) = RecordCrypter12::derive_pair(
                suite.hash,
                suite.aead,
                suite.key_len,
                &stored.master_secret,
                &sr,
                &cr,
            );
            self.pending_server_crypter = Some(server_crypter.into());
            self.state = State::WaitResumedServerFinished;
        } else {
            self.state = State::WaitCertificate;
        }
        Ok(())
    }

    fn on_certificate(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE {
            return Err(Error::UnexpectedMessage);
        }
        let (chain, leaf_key) = if self.negotiated_server_cert_type == cert_type::RAW_PUBLIC_KEY {
            // RFC 7250 §3: the message carries one bare
            // `SubjectPublicKeyInfo` in place of the chain. There is no PKI
            // behind it — trust is the configured allowlist (shared with the
            // TLS 1.3 engine) — and no host name to match. A server that
            // negotiated a raw key and then sent none has nothing to
            // authenticate with.
            let spki = decode_raw_public_key_certificate(body)?;
            if spki.is_empty() {
                return Err(Error::BadCertificate);
            }
            let key = crate::tls::pki::spki_key(&spki, &self.config.signature_policy)
                .map_err(|_| Error::BadCertificate)?;
            super::common::check_raw_public_key(
                self.config.verify_certificates,
                &self.config.expected_raw_public_keys,
                &spki,
            )?;
            (alloc::vec![spki], key)
        } else {
            let chain = parse_certificate_list_12(body)?;
            if chain.is_empty() {
                return Err(Error::BadCertificate);
            }

            // Reject malformed leaves regardless of policy.
            let leaf =
                Certificate::from_der(chain[0].clone()).map_err(|_| Error::BadCertificate)?;
            leaf.check_well_formed()
                .map_err(|_| Error::BadCertificate)?;

            let key = if self.config.verify_certificates {
                let now = verification_now(self.config.verification_time.as_ref(), system_now())?;
                let key = verify_chain_with_crls(
                    &self.config.roots,
                    &self.config.crls,
                    &chain,
                    Some(&now),
                    &self.config.signature_policy,
                )?;
                verify_hostname(&leaf, &self.server_name)?;
                key
            } else {
                crate::tls::pki::cert_key(&leaf, &self.config.signature_policy)
                    .map_err(|_| Error::BadCertificate)?
            };
            super::common::run_certificate_verifier(
                &self.config.certificate_verifier,
                &chain,
                Some(&self.server_name),
                self.config.verify_certificates,
                true,
            )?;
            (chain, key)
        };

        // Legacy: every supported legacy CBC suite is RSA-authenticated. The
        // next message is ServerKeyExchange (ECDHE) or ServerHelloDone (static
        // RSA, no SKE).
        #[cfg(feature = "tls-legacy")]
        if let Some(ls) = self.legacy_suite {
            let AnyPublicKey::Rsa(rsa) = &leaf_key else {
                return Err(Error::HandshakeFailure);
            };
            // Static RSA encrypts the premaster secret to the leaf key with
            // no handshake signature, so no `SignaturePolicy::permits` call
            // ever sees the leaf's size. Keep the 1024-bit floor the key
            // parser enforces by default, lowered only as far as an explicit
            // `min_rsa_key_bits` below 1024 asks.
            let floor = self.config.signature_policy.min_rsa_bits.min(1024);
            if (rsa.modulus().bit_len() as u64) < u64::from(floor) {
                return Err(Error::BadCertificate);
            }
            self.cert_chain = chain;
            self.leaf_key = Some(leaf_key);
            self.transcript.update(raw);
            // RFC 6066 §8: a `status_request` echo in the ServerHello means
            // a `CertificateStatus` comes next; otherwise ServerKeyExchange
            // (ECDHE) or ServerHelloDone (static RSA, no SKE).
            self.state = if self.server_echoed_ocsp_staple {
                State::WaitCertificateStatus
            } else {
                self.state_after_certificate_status()
            };
            let _ = ls;
            return Ok(());
        }

        // The leaf's key family must match the suite's signature half.
        let suite = self.suite.expect("suite set in on_server_hello");
        if !key_matches_sig_kind(&leaf_key, suite.sig_kind) {
            return Err(Error::HandshakeFailure);
        }
        // A renegotiation must not switch the server's identity (RFC 7627
        // §6.2's application-level triple-handshake defence) unless the
        // policy allows it.
        // A server is never anonymous: with no leaf (or, for a resumed
        // session, stored pin) on record for the replaced session there
        // is nothing to compare, and the check fails closed (see
        // `renegotiation_eligible`).
        self.reneg.check_peer_leaf(
            &self.config.renegotiation,
            chain.first().map(Vec::as_slice),
            false,
        )?;

        self.cert_chain = chain;
        self.leaf_key = Some(leaf_key);
        self.transcript.update(raw);
        // RFC 6066 §8: when the server echoed `status_request` in SH it owes
        // us a `CertificateStatus` message next; otherwise jump straight to
        // ServerKeyExchange.
        self.state = if self.server_echoed_ocsp_staple {
            State::WaitCertificateStatus
        } else {
            State::WaitServerKeyExchange
        };
        Ok(())
    }

    /// Opt-in TLS 1.0/1.1 ServerHello handler: validate the offered legacy
    /// suite + negotiated version, pin them, and await the server's
    /// `Certificate`.
    #[cfg(feature = "tls-legacy")]
    fn on_server_hello_legacy(
        &mut self,
        sh: crate::tls::codec::ServerHello,
        raw: &[u8],
        sh_version: u16,
    ) -> Result<(), Error> {
        if sh_version < self.config.min_version.as_u16()
            || sh_version > self.config.max_version.as_u16().min(0x0303)
        {
            return Err(Error::UnsupportedVersion);
        }
        // RFC 8446 §4.1.3: a server capable of TLS 1.2/1.3 that negotiates
        // TLS 1.1 or below marks `server_random` with `DOWNGRD\x00`
        // (`DOWNGRD\x01` for a 1.3→1.2 downgrade). Apply the same policy the
        // TLS 1.2 path does — reject unless the caller opted into accepting
        // downgrade markers.
        let tail: &[u8] = &sh.random[24..];
        if (tail == DOWNGRADE_SENTINEL_TLS12 || tail == DOWNGRADE_SENTINEL_TLS11_OR_BELOW)
            && !self.config.accept_downgrade_sentinel
        {
            return Err(Error::IllegalParameter);
        }
        if !self.offered_suites.contains(&sh.cipher_suite) {
            return Err(Error::HandshakeFailure);
        }
        // RFC 5077 §3.4 / RFC 5246 §E.1: every stored session is a TLS 1.2
        // one, and a resumed session keeps its protocol version. A pre-1.2
        // ServerHello that echoes our resumption `session_id` is resuming it
        // at the wrong version; abort rather than wait for a Certificate that
        // will never come.
        if self
            .resume_session_id
            .as_deref()
            .is_some_and(|sid| !sh.session_id.is_empty() && sh.session_id == sid)
        {
            return Err(Error::IllegalParameter);
        }
        // RFC 5746 §3.4: our ClientHello always carries `renegotiation_info`,
        // so the ServerHello MUST echo it with an empty body — exactly as the
        // TLS 1.2 path requires. Its absence is the pre-RFC-5746 renegotiation
        // hole; a non-empty body would only be valid mid-renegotiation, which
        // we never initiate.
        let reneg = ext::find(&sh.extensions, ExtensionType::RENEGOTIATION_INFO)
            .ok_or(Error::HandshakeFailure)?;
        if !ext::parse_renegotiation_info(reneg)?.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        // RFC 6066 §8 predates TLS 1.2: a TLS 1.0/1.1 server that echoes an
        // empty `status_request` will send a `CertificateStatus` right after
        // its `Certificate`, exactly as on the 1.2 path.
        if let Some(sr_body) = ext::find(&sh.extensions, ExtensionType::STATUS_REQUEST) {
            ext::parse_status_request_sh_ack(sr_body)?;
            self.server_echoed_ocsp_staple = true;
        }
        // RFC 7250 is defined for every extension-capable version, so the
        // certificate types are settled exactly as on the 1.2 path.
        self.negotiate_cert_types(&sh.extensions)?;
        // RFC 7627 applies to TLS 1.0/1.1 as well (§3/§4: the session hash
        // is `MD5 || SHA-1` and the derivation uses the version's PRF). An
        // echo is accepted exactly as on the 1.2 path; the extension is
        // undefined for SSL 3.0, so an echo there is `illegal_parameter`.
        // Without the echo `require_ems` (the default) aborts with
        // `handshake_failure` — the master secret would otherwise not be
        // bound to the transcript (triple-handshake exposure, §5.3).
        if let Some(ems_body) = ext::find(&sh.extensions, ExtensionType::EXTENDED_MASTER_SECRET) {
            ext::parse_extended_master_secret(ems_body)?;
            if !self.ems_offered || sh_version == ProtocolVersion::SSLv3.as_u16() {
                return Err(Error::IllegalParameter);
            }
            self.ems_negotiated = true;
        } else {
            self.ems_negotiated = false;
            if self.ems_offered && self.config.require_ems {
                return Err(Error::HandshakeFailure);
            }
        }
        let ls = lookup_legacy_cbc(sh.cipher_suite).ok_or(Error::HandshakeFailure)?;
        self.negotiated_version = ProtocolVersion::from_u16(sh_version);
        // Mirror the server's filter (`server12::on_client_hello_legacy`):
        // SSL 3.0 has no SHA-256 CBC suites — those are a TLS 1.2 addition.
        // Accepting the pair would derive full keys and then wedge the
        // connection on every record, because the SSL 3.0 MAC is 20 bytes
        // while the suite says 32 (`bad_record_mac` forever). Reject at
        // negotiation instead.
        if self.negotiated_version == ProtocolVersion::SSLv3 && ls.mac == CbcMacAlg::Sha256 {
            return Err(Error::IllegalParameter);
        }
        self.legacy_suite = Some(ls);
        // Legacy Finished hashes MD5||SHA1 of the raw transcript; pin a defined
        // alg anyway so any incidental `current_hash()` cannot panic.
        self.transcript.set_alg(HashAlg::Sha256);
        self.transcript.update(raw);
        self.server_random = Some(sh.random);
        self.state = State::WaitCertificate;
        Ok(())
    }

    /// TLS 1.0/1.1 ECDHE `ServerKeyExchange`: verify the raw PKCS#1 v1.5
    /// signature over `MD5(params) || SHA1(params)` against the leaf RSA key.
    #[cfg(feature = "tls-legacy")]
    fn on_server_key_exchange_legacy(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_KEY_EXCHANGE {
            return Err(Error::UnexpectedMessage);
        }
        let ske = ServerKeyExchange::decode_legacy(body)?;
        if !self.offered_groups.contains(&ske.group) {
            return Err(Error::IllegalParameter);
        }
        let cr = self.client_random;
        let sr = self.server_random.expect("server_random set");
        let to_verify = signed_message(&cr, &sr, ske.group, &ske.point);
        let mut t = Vec::with_capacity(36);
        t.extend_from_slice(Md5::digest(&to_verify).as_ref());
        t.extend_from_slice(Sha1::digest(&to_verify).as_ref());
        match self.leaf_key.as_ref().ok_or(Error::InappropriateState)? {
            AnyPublicKey::Rsa(k) => k
                .verify_pkcs1v15_prehashed(&t, &ske.signature)
                .map_err(|_| Error::DecryptError)?,
            _ => return Err(Error::HandshakeFailure),
        }
        self.server_cert_verified = true;
        self.peer_share = Some((ske.group, ske.point.clone()));
        self.transcript.update(raw);
        self.state = State::WaitServerHelloDone;
        Ok(())
    }

    /// TLS 1.0/1.1 client final flight: build the premaster (ECDHE shared
    /// secret or a fresh static-RSA-encrypted premaster), emit
    /// `ClientKeyExchange` + CCS, derive the legacy keys, and send `Finished`.
    #[cfg(feature = "tls-legacy")]
    fn finish_client_legacy(&mut self, ls: LegacyCbcSuite) -> Result<(), Error> {
        let cr = self.client_random;
        let sr = self.server_random.expect("server_random set");

        // mTLS (RFC 5246 §7.3): when the server sent a CertificateRequest, our
        // `Certificate` MUST precede the `ClientKeyExchange`, and a
        // `CertificateVerify` (over CH..CKE) follows it — but only when we
        // actually present a key. An empty `Certificate` (no client cert
        // configured) is allowed; the server then decides per its policy.
        let send_cert_verify = self.cert_request_received && self.send_client_certificate()?;

        let premaster: Vec<u8> = match ls.kx {
            LegacyKx::EcdheRsa => {
                let (group, peer_point) = self
                    .peer_share
                    .as_ref()
                    .cloned()
                    .ok_or(Error::InappropriateState)?;
                let (pm, our_point) = self.ecdhe(group, &peer_point)?;
                let cke = ClientKeyExchange { point: our_point }.encode();
                self.transcript.update(&cke);
                self.write_plain_record(ContentType::Handshake, &cke)?;
                pm
            }
            LegacyKx::Rsa => {
                // Key transport: the ephemeral keys go unused.
                self.ephemerals = None;
                // RFC 5246 §7.4.7.1: premaster = client_version(2) || 46 random.
                // The version is the client's offered maximum (rollback guard).
                let cv = self.config.max_version.as_u16().min(0x0303);
                let mut pm = alloc::vec![0u8; 48];
                pm[0] = (cv >> 8) as u8;
                pm[1] = cv as u8;
                self.legacy_rng.fill_bytes(&mut pm[2..]);
                let leaf_key = self.leaf_key.clone().ok_or(Error::InappropriateState)?;
                let ct = match leaf_key {
                    AnyPublicKey::Rsa(k) => k
                        .encrypt_pkcs1v15(&pm, &mut self.legacy_rng)
                        .map_err(|_| Error::HandshakeFailure)?,
                    _ => return Err(Error::HandshakeFailure),
                };
                let cke = RsaClientKeyExchange {
                    encrypted_premaster: ct,
                }
                .encode(self.negotiated_version == ProtocolVersion::SSLv3);
                self.transcript.update(&cke);
                self.write_plain_record(ContentType::Handshake, &cke)?;
                pm
            }
        };

        // RFC 7627 §3: the EMS `session_hash` covers the handshake messages
        // through `ClientKeyExchange` — snapshot it now, before a
        // `CertificateVerify` lands in the transcript.
        if self.ems_negotiated {
            self.ems_session_hash =
                Some(legacy_session_hash(self.transcript.buffered_bytes()).to_vec());
        }

        // The master secret is derived before a `CertificateVerify` goes out:
        // SSL 3.0's CertificateVerify digest is keyed by it (RFC 6101
        // §5.6.8). The inputs are complete at this point on every version —
        // the EMS session hash was snapshotted above, through CKE, as RFC
        // 7627 §3 requires.
        let mut premaster = premaster;
        let master = self.legacy_master_secret(&premaster, &cr, &sr);
        // The raw ECDHE/static-RSA premaster is no longer needed once the
        // master secret is derived; scrub it so it does not linger.
        super::wipe(&mut premaster);

        // CertificateVerify (RFC 5246 §7.4.8) signs CH..CKE; emit it now, after
        // the ClientKeyExchange is in the transcript.
        if send_cert_verify {
            self.send_client_certificate_verify_legacy(&master)?;
        }

        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log("CLIENT_RANDOM", &cr, &master);
        }
        let crypters = build_legacy_crypters(ls, self.negotiated_version, &master, &cr, &sr);
        self.write_plain_record(ContentType::ChangeCipherSpec, &[0x01])?;
        self.client_crypter = Some(crypters.client.into());
        self.pending_server_crypter = Some(crypters.server.into());
        self.master = Some(master);

        let verify_data = self.legacy_verify_data(&master, true);
        let finished = build_finished_var(&verify_data);
        self.transcript.update(&finished);
        self.emit_encrypted(ContentType::Handshake, &finished)?;
        self.state = State::WaitServerFinished;
        Ok(())
    }

    /// mTLS on the legacy path: emit a TLS 1.0/1.1 or SSL 3.0
    /// `CertificateVerify`. Unlike TLS 1.2 there is no
    /// `SignatureAndHashAlgorithm` prefix — under TLS 1.0/1.1 an RSA signature
    /// is raw PKCS#1 v1.5 over `MD5(handshake) || SHA1(handshake)` (no
    /// DigestInfo) and ECDSA signs `SHA1(handshake)`, over the transcript
    /// through `ClientKeyExchange`; under SSL 3.0 (RFC 6101 §5.6.8) RSA signs
    /// the master-keyed cascade [`ssl3::ssl3_certificate_verify`] instead,
    /// which is why `master` is needed here, and ECDSA — which RFC 6101 never
    /// defined — is refused. PKCS#1 v1.5 signing is deterministic, so —
    /// unlike the TLS 1.2 RSA-PSS path — no RNG is needed here.
    #[cfg(feature = "tls-legacy")]
    fn send_client_certificate_verify_legacy(&mut self, master: &[u8; 48]) -> Result<(), Error> {
        let cc = self
            .config
            .client_cert
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let buf = self.transcript.buffered_bytes().to_vec();
        let is_ssl3 = self.negotiated_version == ProtocolVersion::SSLv3;
        let signature: Vec<u8> = match cc.key() {
            ClientKey::Rsa(k) => {
                let t: Vec<u8> = if is_ssl3 {
                    ssl3::ssl3_certificate_verify(&buf, master).to_vec()
                } else {
                    let mut t = Vec::with_capacity(36);
                    t.extend_from_slice(Md5::digest(&buf).as_ref());
                    t.extend_from_slice(Sha1::digest(&buf).as_ref());
                    t
                };
                k.sign_pkcs1v15_prehashed(&t)
                    .map_err(|_| Error::HandshakeFailure)?
            }
            ClientKey::Ecdsa(k) if !is_ssl3 => k
                .sign::<Sha1>(&buf)
                .map_err(|_| Error::HandshakeFailure)?
                .to_der(k.curve()),
            // Ed25519 / Ed448 / ML-DSA have no TLS 1.0/1.1 CertificateVerify
            // encoding (no IANA SignatureScheme without the 1.2 algorithm
            // negotiation), and ECDSA has none under SSL 3.0, so they cannot
            // be used for legacy client auth.
            _ => return Err(Error::HandshakeFailure),
        };
        // TLS 1.0/1.1 CertificateVerify body: just `opaque signature<0..2^16-1>`.
        let mut msg = alloc::vec![hs_type::CERTIFICATE_VERIFY];
        with_len_u24(&mut msg, |b| {
            with_len_u16(b, |s| s.extend_from_slice(&signature));
        });
        self.transcript.update(&msg);
        self.write_plain_record(ContentType::Handshake, &msg)?;
        Ok(())
    }

    /// Version-aware legacy master secret: the SSL 3.0 cascade, or the
    /// TLS 1.0/1.1 PRF — over the RFC 7627 session hash when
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

    /// Test-only: corrupts the `client_verify_data` the next renegotiation
    /// binds to, as a man in the middle splicing two connections would see
    /// it.
    #[cfg(test)]
    pub(super) fn test_corrupt_renegotiation_binding(&mut self) {
        if let Some(b) = self.reneg.client_verify_data.first_mut() {
            *b ^= 1;
        }
    }

    /// Test-only: fast-forwards the write sequence number, to reach the
    /// per-key record cap.
    #[cfg(test)]
    pub(super) fn test_set_write_seq(&mut self, seq: u64) {
        if let Some(RecordProtection::Aead(c)) = self.client_crypter.as_mut() {
            c.set_seq(seq);
        }
    }

    /// Test-only: whether any ephemeral key-exchange secret is still held.
    #[cfg(test)]
    pub(super) fn test_holds_ephemeral_keys(&self) -> bool {
        self.ephemerals.is_some()
    }

    /// Test-only: handshake bytes the engine still holds on to — the
    /// buffered transcript and the reassembly buffer's allocation.
    #[cfg(test)]
    pub(super) fn test_retained_handshake_bytes(&self) -> usize {
        self.transcript.buffered_len() + self.hs_pending.capacity()
    }

    /// Test-only: encrypt and emit an attacker-shaped record (any content
    /// type, any payload) under the client's outbound crypter, bypassing
    /// the state machine — a hostile client's hand-rolled handshake
    /// messages, or application data sent mid-renegotiation.
    #[cfg(test)]
    pub(super) fn test_emit_encrypted(
        &mut self,
        ct: ContentType,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.emit_encrypted(ct, payload)
    }

    /// Test hook: the derived 48-byte master secret, once the key exchange
    /// has completed.
    #[cfg(all(test, feature = "tls-legacy"))]
    pub(crate) fn master_secret_for_test(&self) -> Option<[u8; 48]> {
        self.master
    }

    /// Version-aware Finished `verify_data` over the current transcript bytes.
    /// `client_sender` selects the role: SSL 3.0 tags it with CLNT/SRVR and
    /// returns 36 bytes; TLS 1.0/1.1 returns the 12-byte legacy PRF value.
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

    /// RFC 6066 §8: a `CertificateStatus` carries the server's stapled OCSP
    /// response. We capture the bytes for caller inspection and defer
    /// signature/freshness validation against the chain to a higher layer
    /// (the OCSP response is only meaningful relative to an issuer cert,
    /// which the caller already validated as part of the chain).
    fn on_certificate_status(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE_STATUS {
            // RFC 6066 §8: a server "MAY also choose not to send a
            // CertificateStatus message, even if [it] has sent a
            // status_request extension in the server hello message". The
            // flight then simply continues with the message that would have
            // followed the staple.
            self.state = self.state_after_certificate_status();
            return match self.state {
                State::WaitServerHelloDone => self.on_server_hello_done(msg_type, body, raw),
                _ => self.on_server_key_exchange(msg_type, body, raw),
            };
        }
        let ocsp = ext::parse_certificate_status(body)?;
        // Validate the staple against the chain (already verified by
        // `on_certificate`) — against the leaf's ACTUAL issuer within the
        // validated path (the matched trust anchor when the leaf anchors
        // directly, else the in-chain signer), never `cert_chain[1]`, which
        // is peer-chosen and unvalidated when the path closed at the leaf.
        // With `verify_certificates` off (pinned-key flows), skip the check
        // entirely — the caller has opted out of PKI altogether. A raw
        // public key (RFC 7250) has no issuer to bind a staple to: the
        // response is not authoritative for anything and is not retained.
        if self.negotiated_server_cert_type == cert_type::RAW_PUBLIC_KEY {
            self.transcript.update(raw);
            self.state = self.state_after_certificate_status();
            return Ok(());
        }
        if self.config.verify_certificates {
            let leaf_der = self.cert_chain.first().ok_or(Error::BadCertificate)?;
            let leaf = crate::x509::Certificate::from_der(leaf_der.clone())
                .map_err(|_| Error::BadCertificate)?;
            // As for the chain: a staple checked with no reference time has
            // no thisUpdate / nextUpdate window at all.
            let now = verification_now(self.config.verification_time.as_ref(), system_now())?;
            crate::tls::pki::check_stapled_ocsp(
                &self.config.roots,
                &self.cert_chain,
                &leaf,
                &ocsp,
                &self.config.signature_policy,
                Some(&now),
            )?;
        }
        self.peer_ocsp_response = Some(ocsp);
        self.transcript.update(raw);
        self.state = self.state_after_certificate_status();
        Ok(())
    }

    /// The message expected once the server's `Certificate` (and optional
    /// `CertificateStatus`) is in: `ServerKeyExchange` for every ECDHE suite,
    /// `ServerHelloDone` for legacy static-RSA key transport, which has no
    /// SKE.
    fn state_after_certificate_status(&self) -> State {
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some_and(|ls| ls.kx == LegacyKx::Rsa) {
            return State::WaitServerHelloDone;
        }
        State::WaitServerKeyExchange
    }

    fn on_server_key_exchange(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            return self.on_server_key_exchange_legacy(msg_type, body, raw);
        }
        if msg_type != hs_type::SERVER_KEY_EXCHANGE {
            return Err(Error::UnexpectedMessage);
        }
        let ske = ServerKeyExchange::decode(body)?;

        // Group must be one we offered.
        if !self.offered_groups.contains(&ske.group) {
            return Err(Error::IllegalParameter);
        }
        // RFC 5246 §7.4.3: the signature's (hash, signature) pair "MUST be
        // one of those present in the signature_algorithms extension" of our
        // ClientHello — `signature_algorithms_tls12()`, or the TLS 1.3 list
        // of an adopted version-spanning ClientHello, whose extra entries
        // (Brainpool-TLS-1.3, ML-DSA) have no TLS 1.2 meaning and are
        // refused by the verifier below. A server signing under a
        // scheme it was not offered is choosing our verifier for us:
        // `illegal_parameter`.
        if !self.offered_sig_schemes.contains(&ske.scheme) {
            return Err(Error::IllegalParameter);
        }

        // Verify the SKE signature: `signed_message(cr, sr, group, point)`
        // signed under the leaf key per scheme `ske.scheme`.
        let cr = self.client_random;
        let sr = self.server_random.expect("server_random set");
        let msg = signed_message(&cr, &sr, ske.group, &ske.point);
        let leaf_key = self
            .leaf_key
            .as_ref()
            .ok_or(Error::InappropriateState)?
            .clone();
        verify_signature_tls12(
            ske.scheme,
            &leaf_key,
            &msg,
            &ske.signature,
            &self.config.signature_policy,
        )?;
        self.peer_signature_scheme = Some(ske.scheme);

        self.server_cert_verified = true;
        self.peer_share = Some((ske.group, ske.point.clone()));
        self.transcript.update(raw);
        self.state = State::WaitServerHelloDone;
        Ok(())
    }

    fn on_server_hello_done(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        // Legacy TLS 1.0/1.1: no CertificateRequest/mTLS on this path; the only
        // message we accept here is ServerHelloDone, which triggers the client
        // final flight.
        #[cfg(feature = "tls-legacy")]
        if let Some(ls) = self.legacy_suite {
            // mTLS: a `CertificateRequest` (RFC 5246 §7.4.4) MAY appear before
            // `ServerHelloDone`. The TLS 1.0/1.1 form has no
            // `signature_algorithms` field (a TLS 1.2 addition), so we don't
            // strict-decode it — we only record that a client certificate was
            // requested and feed it into the transcript.
            if msg_type == hs_type::CERTIFICATE_REQUEST {
                // RFC 5246 §7.4.4 permits exactly one. Accepting a repeat
                // keeps us in `WaitServerHelloDone` while every copy is
                // appended to the transcript, which buffers forever and has
                // no total cap — a server could grow our heap 1:1 with what
                // it sends, indefinitely.
                if self.cert_request_received {
                    return Err(Error::UnexpectedMessage);
                }
                self.cert_request_received = true;
                // No `SignatureAndHashAlgorithm` before TLS 1.2: the
                // legacy CertificateVerify carries none, and the signer
                // applies the version's fixed rule (`MD5 || SHA-1` for
                // RSA, SHA-1 for ECDSA). An identity of any other key type
                // has no legacy encoding, so it is not "suitable" (RFC
                // 4346 §7.4.6) and an empty Certificate goes out.
                self.client_cert_scheme = self.config.client_cert.as_ref().and_then(|cc| match cc
                    .key()
                {
                    ClientKey::Rsa(_) | ClientKey::Ecdsa(_) => Some(SignatureScheme(0)),
                    _ => None,
                });
                self.transcript.update(raw);
                return Ok(());
            }
            if msg_type != hs_type::SERVER_HELLO_DONE {
                return Err(Error::UnexpectedMessage);
            }
            let _ = ServerHelloDone::decode(body)?;
            self.transcript.update(raw);
            return self.finish_client_legacy(ls);
        }

        // mTLS: a `CertificateRequest` (RFC 5246 §7.4.4) MAY appear between
        // ServerKeyExchange and ServerHelloDone. Parse for structure, record
        // the request, and stay in `WaitServerHelloDone`.
        if msg_type == hs_type::CERTIFICATE_REQUEST {
            // RFC 5246 §7.4.4 permits exactly one. Accepting a repeat keeps
            // us in `WaitServerHelloDone` while every copy is appended to the
            // transcript, which buffers forever and has no total cap — a
            // server could grow our heap 1:1 with what it sends,
            // indefinitely.
            if self.cert_request_received {
                return Err(Error::UnexpectedMessage);
            }
            let cr = CertificateRequest12::decode(body)?;
            self.cert_request_received = true;
            self.client_cert_scheme = self.suitable_client_cert_scheme(&cr)?;
            self.transcript.update(raw);
            return Ok(());
        }
        if msg_type != hs_type::SERVER_HELLO_DONE {
            return Err(Error::UnexpectedMessage);
        }
        let _ = ServerHelloDone::decode(body)?;
        self.transcript.update(raw);

        // Complete ECDHE and compute the premaster.
        let (group, peer_point) = self
            .peer_share
            .as_ref()
            .cloned()
            .ok_or(Error::InappropriateState)?;
        let (premaster, our_point) = self.ecdhe(group, &peer_point)?;

        // RFC 5246 §7.4.7.1 — the CKE goes into the transcript next. We need
        // its hash captured BEFORE we feed any further messages so the EMS
        // `session_hash` exactly matches `Hash(CH..CKE)` (RFC 7627 §4).
        // mTLS: if the server asked for a client cert, we MUST emit our
        // Certificate FIRST (RFC 5246 §7.3) — feed it into the transcript
        // before the CKE so the EMS session_hash includes it.
        let suite = self.suite.expect("suite set");
        let presented = self.cert_request_received && self.send_client_certificate()?;

        // Emit ClientKeyExchange.
        let cke = ClientKeyExchange { point: our_point }.encode();
        self.transcript.update(&cke);
        // Snapshot the EMS session_hash AFTER feeding CKE (and any earlier
        // client `Certificate`) into the transcript; this is exactly
        // `Hash(CH..CKE)`.
        if self.ems_negotiated {
            self.ems_session_hash = Some(self.transcript.current_hash().as_slice().to_vec());
        }
        self.write_plain_record(ContentType::Handshake, &cke)?;

        // Derive master_secret. RFC 7627 §4 vs RFC 5246 §8.1 — the choice
        // depends on whether both peers offered/echoed EMS.
        let cr = self.client_random;
        let sr = self.server_random.expect("server_random set");
        let mut premaster = premaster;
        let master = if self.ems_negotiated {
            let session_hash = self
                .ems_session_hash
                .as_ref()
                .expect("EMS session_hash snapshot taken just above");
            extended_master_secret(suite.hash, &premaster, session_hash)
        } else {
            master_secret(suite.hash, &premaster, &cr, &sr)
        };
        // The raw ECDHE premaster is no longer needed once the master secret is
        // derived; scrub it so it does not linger in freed memory.
        super::wipe(&mut premaster);

        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log("CLIENT_RANDOM", &cr, &master);
        }

        // key_block (RFC 5246 §6.3): the two write keys and the two write
        // IVs, laid out per the suite's AEAD (RFC 5288 §3 / RFC 7905 §2) by
        // `derive_pair`, which also scrubs the expansion buffer.
        let (client_crypter, server_crypter) =
            RecordCrypter12::derive_pair(suite.hash, suite.aead, suite.key_len, &master, &sr, &cr);

        // The client Certificate (under mTLS) and ClientKeyExchange were
        // emitted ABOVE so the EMS session_hash snapshot covers them
        // exactly. CertificateVerify follows next because it is signed over
        // the transcript through CKE.
        if presented {
            self.send_client_certificate_verify()?;
        }

        // Emit ChangeCipherSpec (plaintext, outside the transcript).
        self.write_plain_record(ContentType::ChangeCipherSpec, &[0x01])?;

        // Install the client crypter — subsequent outbound records are
        // encrypted (starting with our Finished).
        self.client_crypter = Some(client_crypter.into());
        // Park the server crypter; we install it on the server's CCS. The
        // server's NewSessionTicket (if any) arrives BEFORE its CCS as a
        // plaintext handshake message, so we must not pre-install the
        // inbound crypter or NST decoding would corrupt it.
        self.pending_server_crypter = Some(server_crypter.into());
        self.master = Some(master);

        // Compute and emit our Finished.
        let th = self.transcript.current_hash();
        let verify_data =
            finished_verify_data(suite.hash, &master, b"client finished", th.as_slice());
        let finished = build_finished(&verify_data);
        // Transcript update BEFORE encrypting — the server's Finished
        // verify_data is over `Hash(CH..client_Finished)`.
        self.transcript.update(&finished);
        self.emit_encrypted(ContentType::Handshake, &finished)?;
        // RFC 5746 §3.1: kept for the next renegotiation's binding (the
        // server's half is recorded once its Finished verifies).
        self.reneg.client_verify_data = verify_data.to_vec();

        self.state = State::WaitServerFinished;
        Ok(())
    }

    /// mTLS: the scheme our identity signs the `CertificateVerify` under, if
    /// the server's `CertificateRequest` admits it (RFC 5246 §7.4.4 and
    /// §7.4.8: the scheme "MUST be one of those present in the
    /// supported_signature_algorithms field", and the key must be of a
    /// listed `certificate_types` entry — `rsa_sign` (1) for RSA,
    /// `ecdsa_sign` (64) for ECDSA and, per RFC 8422 §3 / §5.5, EdDSA).
    /// `Ok(None)` when our identity is not "suitable" (§7.4.6): an empty
    /// `Certificate` follows, and the server decides whether that is fatal.
    ///
    /// A key that has no TLS 1.2 scheme at all — ECDSA on secp256k1 / SM2
    /// (no code point), Brainpool (RFC 8734: TLS 1.3 only), ML-DSA (not
    /// specified for TLS 1.2) — is a configuration error rather than a
    /// mismatch with this server: [`Error::UnsupportedKeyType`].
    fn suitable_client_cert_scheme(
        &self,
        cr: &CertificateRequest12,
    ) -> Result<Option<SignatureScheme>, Error> {
        let Some(cc) = self.config.client_cert.as_ref() else {
            return Ok(None);
        };
        let cert_type = match cc.key() {
            ClientKey::Rsa(_) | ClientKey::RsaPss(..) => 1u8,
            _ => 64u8,
        };
        if !cr.cert_types.contains(&cert_type) {
            return Ok(None);
        }
        // An `rsaEncryption` key signs the first of the 1.2 RSA preference
        // (RSA-PSS, then PKCS#1 v1.5 — RFC 5246 §7.4.1.4.1; RFC 8446
        // forbids the latter only in TLS 1.3) that the request lists.
        if let ClientKey::Rsa(k) = cc.key() {
            return Ok(crate::tls::crypto::sign::tls12_rsa_scheme_for(
                k,
                &cr.sig_schemes,
            ));
        }
        let scheme = ClientCertConfig::signature_scheme_for(cc.key())
            .filter(|s| is_tls12_signature_scheme(*s))
            .ok_or(Error::UnsupportedKeyType)?;
        Ok(cr.sig_schemes.contains(&scheme).then_some(scheme))
    }

    /// mTLS: emit our `Certificate` (TLS 1.2 RFC 5246 §7.4.6). The chain is
    /// our configured one, or empty when no client cert is configured or
    /// the server's request does not admit it (the server then decides per
    /// its `required` flag). Under a negotiated
    /// `RawPublicKey` (RFC 7250 §4.4) the message carries the configured
    /// bare SPKI instead — or nothing, when no SPKI is configured. Returns
    /// whether a key was presented, i.e. whether a `CertificateVerify` must
    /// follow the `ClientKeyExchange`.
    fn send_client_certificate(&mut self) -> Result<bool, Error> {
        let rpk = self.negotiated_client_cert_type == cert_type::RAW_PUBLIC_KEY;
        // Nothing to present unless the request admits our key (see
        // `suitable_client_cert_scheme`).
        let client_cert = self
            .config
            .client_cert
            .as_ref()
            .filter(|_| self.client_cert_scheme.is_some());
        let (msg, presented) = if rpk {
            let spki = client_cert.and(self.config.raw_public_key_spki.as_deref());
            (encode_raw_public_key_certificate(spki), spki.is_some())
        } else {
            let mut msg = alloc::vec![hs_type::CERTIFICATE];
            with_len_u24(&mut msg, |b| {
                with_len_u24(b, |list| {
                    if let Some(cc) = client_cert {
                        for cert in cc.chain() {
                            with_len_u24(list, |c| c.extend_from_slice(cert));
                        }
                    }
                });
            });
            (msg, client_cert.is_some())
        };
        self.transcript.update(&msg);
        self.write_plain_record(ContentType::Handshake, &msg)?;
        Ok(presented)
    }

    /// mTLS: emit `CertificateVerify` (RFC 5246 §7.4.8). The signature is
    /// over the raw concatenated handshake messages from CH up to and
    /// including ClientKeyExchange — the signer hashes them internally per
    /// its scheme.
    fn send_client_certificate_verify(&mut self) -> Result<(), Error> {
        let cc = self
            .config
            .client_cert
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        // The signer takes the un-hashed transcript bytes; PSS / ECDSA
        // impls each apply their own hash internally, and EdDSA signs them
        // as they are (RFC 8422 §5.8 / §5.10: "with no hashing").
        let to_sign = self.transcript.buffered_bytes().to_vec();
        // Settled on the CertificateRequest; a `Certificate` was only
        // presented (and this called) when it is `Some`.
        let scheme = self.client_cert_scheme.ok_or(Error::InappropriateState)?;
        let signature: Vec<u8> = match cc.key() {
            // No RNG in the client state machine: the PSS salt is derived
            // from the key and the signed bytes (see
            // `sign_rsa_pss_deterministic`).
            // An `rsaEncryption` key may have settled on PKCS#1 v1.5 (a
            // server listing no RSA-PSS scheme); an `id-RSASSA-PSS` one
            // never does.
            ClientKey::Rsa(k) => {
                crate::tls::crypto::sign::sign_rsa_tls12_deterministic(k, scheme, &to_sign)?
            }
            ClientKey::RsaPss(k, _) => {
                crate::tls::crypto::sign::sign_rsa_pss_deterministic(k, scheme, &to_sign)?
            }
            ClientKey::Ecdsa(k) => {
                let sig = match k.curve() {
                    CurveId::P384 => k.sign::<Sha384>(&to_sign),
                    CurveId::P521 => k.sign::<Sha512>(&to_sign),
                    _ => k.sign::<Sha256>(&to_sign),
                }
                .map_err(|_| Error::HandshakeFailure)?;
                sig.to_der(k.curve())
            }
            // Raw R‖S (64 / 114 bytes); Ed448 under the empty context.
            ClientKey::Ed25519(k) => k.sign(&to_sign).to_bytes().to_vec(),
            ClientKey::Ed448(k) => k.sign(&to_sign).to_bytes().to_vec(),
            // ML-DSA has no TLS 1.2 scheme (`suitable_client_cert_scheme`
            // refused the identity); classic TLS 1.2 client-cert external
            // signing is out of scope.
            #[cfg(feature = "mldsa")]
            ClientKey::MlDsa44(_) | ClientKey::MlDsa65(_) | ClientKey::MlDsa87(_) => {
                return Err(Error::UnsupportedKeyType);
            }
            ClientKey::External { .. } => return Err(Error::HandshakeFailure),
        };
        let mut msg = alloc::vec![hs_type::CERTIFICATE_VERIFY];
        with_len_u24(&mut msg, |b| {
            b.extend_from_slice(&scheme.0.to_be_bytes());
            with_len_u16(b, |s| s.extend_from_slice(&signature));
        });
        self.transcript.update(&msg);
        self.write_plain_record(ContentType::Handshake, &msg)?;
        Ok(())
    }

    fn on_server_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        // Legacy TLS 1.0/1.1: no NewSessionTicket, no resumption. Verify the
        // server's `verify_data` over the legacy MD5||SHA1 transcript and
        // complete the handshake.
        #[cfg(feature = "tls-legacy")]
        if self.legacy_suite.is_some() {
            // RFC 5077: a server that accepted our `session_ticket` offer sends
            // a `NewSessionTicket` (plaintext, transcript-included) just before
            // its CCS+Finished. Consume it and keep waiting for the Finished.
            if msg_type == hs_type::NEW_SESSION_TICKET {
                // RFC 5077 §3.3: exactly one per handshake.
                if self.nst_received {
                    return Err(Error::UnexpectedMessage);
                }
                self.nst_received = true;
                let nst = NewSessionTicket12::decode(body)?;
                // An oversized ticket (the u16 field allows ~64 KiB) is not
                // kept: re-presented in the next ClientHello it would
                // overflow the extensions block. Same bound as TLS 1.3.
                if !nst.ticket.is_empty()
                    && nst.ticket.len() <= super::client::MAX_SESSION_TICKET_LEN
                {
                    self.received_ticket = Some(nst.ticket);
                    self.received_ticket_lifetime = nst.lifetime;
                }
                self.transcript.update(raw);
                return Ok(());
            }
            if msg_type != hs_type::FINISHED {
                return Err(Error::UnexpectedMessage);
            }
            // RFC 5246 §7.4.9: the server's Finished is the first message
            // under the new cipher spec. Without a read crypter installed by
            // its ChangeCipherSpec, this Finished arrived in the clear —
            // refuse it rather than complete an unprotected handshake.
            if self.server_crypter.is_none() {
                return Err(Error::UnexpectedMessage);
            }
            let master = self.master.expect("master set");
            let expected = self.legacy_verify_data(&master, false);
            if body.len() != expected.len() || !bool::from(expected.as_slice().ct_eq(body)) {
                return Err(Error::HandshakeFailure);
            }
            self.transcript.update(raw);
            // No more ChangeCipherSpec allowed, as on the 1.2 path.
            self.ccs_window_open = false;
            self.state = State::Connected;
            self.transcript.seal();
            self.handshake_completed = true;
            return Ok(());
        }

        // RFC 5077 §3.3: a `NewSessionTicket` may arrive between the client's
        // Finished and the server's CCS. It's a plaintext handshake message,
        // included in the transcript, that the server's Finished signs.
        if msg_type == hs_type::NEW_SESSION_TICKET {
            // RFC 5077 §3.3: exactly one per handshake. A second one is a
            // protocol violation — and, since every NST lands in the
            // transcript buffer, an unbounded-memory vector if accepted.
            if self.nst_received {
                return Err(Error::UnexpectedMessage);
            }
            self.nst_received = true;
            let nst = NewSessionTicket12::decode(body)?;
            // RFC 5077 puts the ticket in a u16 field (~64 KiB), but it is
            // re-presented verbatim in a later ClientHello's
            // `session_ticket` extension, so an oversized one is a hello we
            // could not encode. Like the TLS 1.3 client, keep only tickets up
            // to `MAX_SESSION_TICKET_LEN`; the handshake itself is unaffected.
            if !nst.ticket.is_empty() && nst.ticket.len() <= super::client::MAX_SESSION_TICKET_LEN {
                self.received_ticket = Some(nst.ticket);
                self.received_ticket_lifetime = nst.lifetime;
            }
            self.transcript.update(raw);
            return Ok(());
        }
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        if body.len() != 12 {
            return Err(Error::Decode);
        }
        // RFC 5246 §7.4.9: the server's Finished must arrive under the new
        // cipher spec — i.e. after its ChangeCipherSpec installed our read
        // crypter. A plaintext Finished is not a handshake we can complete,
        // nor (on a renegotiation) one protected under the old keys.
        if self.server_crypter.is_none() || !self.ccs_received {
            return Err(Error::UnexpectedMessage);
        }
        let suite = self.suite.expect("suite set");
        let master = self.master.expect("master set");

        // verify_data is computed over the transcript BEFORE this message is
        // appended — exactly what the server signed.
        let th = self.transcript.current_hash();
        let expected = finished_verify_data(suite.hash, &master, b"server finished", th.as_slice());
        if !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::HandshakeFailure);
        }
        // Append the server's Finished.
        self.transcript.update(raw);

        // Resumed path: NOW we send our CCS + Finished. Per RFC 5077 §3.4 the
        // client's final flight comes AFTER the server's Finished on a
        // resumed handshake.
        if self.state == State::WaitResumedServerFinished {
            self.write_plain_record(ContentType::ChangeCipherSpec, &[0x01])?;
            // Re-derive the client crypter from the same master_secret +
            // randoms we computed in `on_server_hello`.
            let cr = self.client_random;
            let sr = self.server_random.expect("server_random set");
            let (client_crypter, _server_crypter) = RecordCrypter12::derive_pair(
                suite.hash,
                suite.aead,
                suite.key_len,
                &master,
                &sr,
                &cr,
            );
            self.client_crypter = Some(client_crypter.into());

            // Our Finished, signed over Hash(CH..server_Finished).
            let th_cf = self.transcript.current_hash();
            let verify_data =
                finished_verify_data(suite.hash, &master, b"client finished", th_cf.as_slice());
            let finished = build_finished(&verify_data);
            self.transcript.update(&finished);
            self.emit_encrypted(ContentType::Handshake, &finished)?;
            self.reneg.client_verify_data = verify_data.to_vec();
        }
        self.reneg.server_verify_data = body.to_vec();

        // The local copy of the master secret derived above is no longer
        // needed; the canonical copy in `self.master` is scrubbed on drop.
        let mut master = master;
        super::wipe(&mut master);

        // No more ChangeCipherSpec allowed.
        self.ccs_window_open = false;
        self.state = State::Connected;
        // The transcript buffers every (peer-sized) handshake message and
        // has no further use: release it. A renegotiation starts a new one.
        self.transcript.seal();
        self.handshake_completed = true;
        if self.reneg.active {
            // The server's Finished verified: commit the new session (the
            // replaced one is dropped, its master secret wiped).
            self.replaced = None;
            self.reneg.completed = self.reneg.completed.saturating_add(1);
            self.end_renegotiation()?;
        }
        Ok(())
    }

    /// Builds the ECDHE shared secret with the server. Returns
    /// `(premaster, our_public_point)`. Consumes the handshake's ephemeral
    /// keys: they have no use past the key exchange.
    fn ecdhe(&mut self, group: NamedGroup, peer_point: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let keys = self.ephemerals.take().ok_or(Error::InappropriateState)?;
        match group {
            NamedGroup::X25519 => {
                let peer: [u8; 32] = peer_point.try_into().map_err(|_| Error::Decode)?;
                // RFC 8446 §7.4.2 / RFC 7748 §6.1: small-order peer rejection.
                let ss = keys
                    .x25519
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                Ok((ss.to_vec(), keys.x25519.public_key().to_vec()))
            }
            NamedGroup::SECP256R1 => {
                let peer = peer_uncompressed_point(CurveId::P256, peer_point)?;
                let ss = keys
                    .p256
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok((ss, keys.p256.public_key().to_sec1()))
            }
            NamedGroup::SECP384R1 => {
                let peer = peer_uncompressed_point(CurveId::P384, peer_point)?;
                let ss = keys
                    .p384
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok((ss, keys.p384.public_key().to_sec1()))
            }
            NamedGroup::SECP521R1 => {
                let peer = peer_uncompressed_point(CurveId::P521, peer_point)?;
                let ss = keys
                    .p521
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                Ok((ss, keys.p521.public_key().to_sec1()))
            }
            _ => Err(Error::HandshakeFailure),
        }
    }
}

/// The ECDHE curves the TLS 1.2 engines implement (RFC 8422 §5.1.1), in
/// the order a client offers them and a server prefers them: X25519 first
/// (fastest), then the NIST curves by size. secp521r1 is last — its scalar
/// multiplication costs about three P-256 ones — and there for peers
/// that accept nothing smaller.
pub(crate) const GROUPS_12: [NamedGroup; 4] = [
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
    NamedGroup::SECP521R1,
];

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

/// Parses a TLS 1.2 `Certificate` message body (RFC 5246 §7.4.2): a single
/// `certificate_list<0..2^24-1>` of `ASN.1Cert<1..2^24-1>`. No per-cert
/// extensions (unlike TLS 1.3).
pub(crate) fn parse_certificate_list_12(body: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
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

/// Builds a `Finished` handshake message body from a 12-byte `verify_data`.
/// Builds a `Finished` handshake message for a variable-length `verify_data`
/// (12 bytes for TLS 1.0–1.2, 36 for SSL 3.0).
#[cfg(feature = "tls-legacy")]
fn build_finished_var(verify_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + verify_data.len());
    out.push(hs_type::FINISHED);
    with_len_u24(&mut out, |b| b.extend_from_slice(verify_data));
    out
}

fn build_finished(verify_data: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 12);
    out.push(hs_type::FINISHED);
    out.extend_from_slice(&[0, 0, 12]); // u24 length
    out.extend_from_slice(verify_data);
    out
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
impl super::stream::ConnectionIo for ClientConnection12 {
    fn read_tls(&mut self, bytes: &[u8]) {
        ClientConnection12::read_tls(self, bytes)
    }
    fn write_tls(&mut self) -> Vec<u8> {
        ClientConnection12::write_tls(self)
    }
    fn process_new_packets(&mut self) -> Result<(), Error> {
        ClientConnection12::process_new_packets(self)
    }
    fn is_handshaking(&self) -> bool {
        ClientConnection12::is_handshaking(self)
    }
    fn is_handshake_complete(&self) -> bool {
        ClientConnection12::is_handshake_complete(self)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        ClientConnection12::send_application_data(self, data)
    }
    fn take_received_plaintext(&mut self) -> Vec<u8> {
        ClientConnection12::take_received_plaintext(self)
    }
    fn received_close_notify(&self) -> bool {
        ClientConnection12::received_close_notify(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::tls::codec::{ClientHello, ExtensionType, hs_type, read_record};

    /// The first emitted bytes are a TLS 1.2 ClientHello carrying our six
    /// ECDHE-AEAD suites and the required extensions.
    #[test]
    fn client12_build_client_hello() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-ch", b"nonce", &[]);
        let cfg = ClientConfig12::new(RootCertStore::new());
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        assert!(c.is_handshaking());

        let out = c.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        assert_eq!(rec.len, out.len());

        let mut cur = ReadCursor::new(rec.fragment);
        assert_eq!(cur.u8().unwrap(), hs_type::CLIENT_HELLO);
        let body = cur.vec_u24().unwrap();
        let ch = ClientHello::decode(body).unwrap();

        // Six AEAD-ECDHE suites — see SUITES_12 order in this module.
        assert_eq!(ch.cipher_suites.len(), 6);
        assert!(ch.session_id.is_empty());

        // The required extension set: SNI, supported_groups,
        // signature_algorithms, ec_point_formats, renegotiation_info,
        // and extended_master_secret (RFC 7627 §5.1 — always offered).
        for ty in [
            ExtensionType::SERVER_NAME,
            ExtensionType::SUPPORTED_GROUPS,
            ExtensionType::SIGNATURE_ALGORITHMS,
            ExtensionType::EC_POINT_FORMATS,
            ExtensionType::RENEGOTIATION_INFO,
            ExtensionType::EXTENDED_MASTER_SECRET,
        ] {
            assert!(
                ext::find(&ch.extensions, ty).is_some(),
                "missing extension {ty:?}",
            );
        }
        // EMS must have an empty body (RFC 7627 §5.1).
        let ems_body = ext::find(&ch.extensions, ExtensionType::EXTENDED_MASTER_SECRET).unwrap();
        assert!(ems_body.is_empty(), "EMS body must be empty");
        // We must NOT send `supported_versions` from a TLS 1.2 client.
        assert!(ext::find(&ch.extensions, ExtensionType::SUPPORTED_VERSIONS).is_none());

        // The `renegotiation_info` body is exactly `[0x00]` (an empty inner
        // `renegotiated_connection` vector).
        let r = ext::find(&ch.extensions, ExtensionType::RENEGOTIATION_INFO).unwrap();
        assert_eq!(r, &[0u8]);
    }

    /// RFC 6066 §3: an IP-literal server name is not sent as SNI (and is
    /// still the identity the certificate is checked against).
    #[test]
    fn client12_omits_sni_for_ip_literals() {
        for (name, sni) in [
            ("example.com", true),
            ("192.0.2.1", false),
            ("2001:db8::1", false),
        ] {
            let mut rng = HmacDrbg::<Sha256>::new(b"c12-sni-ip", b"nonce", &[]);
            let cfg = ClientConfig12::new(RootCertStore::new());
            let mut c = ClientConnection12::new(cfg, name, &mut rng).unwrap();
            let out = c.write_tls();
            let rec = read_record(&out).unwrap().unwrap();
            let ch = ClientHello::decode(&rec.fragment[4..]).unwrap();
            assert_eq!(
                ext::find(&ch.extensions, ExtensionType::SERVER_NAME).is_some(),
                sni,
                "{name}"
            );
            assert_eq!(c.server_name, name);
        }
    }

    /// A `server_name` or ALPN list the ClientHello cannot carry is refused
    /// at construction. Each used to trip an encoder assertion and panic.
    #[test]
    fn client12_unencodable_names_are_an_error_not_a_panic() {
        fn build(name: &str, alpn: Vec<Vec<u8>>) -> Result<(), Error> {
            let cfg = ClientConfig12::new(RootCertStore::new()).with_alpn(alpn);
            let mut rng = HmacDrbg::<Sha256>::new(b"c12-long-names", b"nonce", &[]);
            ClientConnection12::new(cfg, name, &mut rng).map(drop)
        }
        let refused = Err(Error::IllegalParameter);

        assert_eq!(build(&"a".repeat(70_000), Vec::new()), refused);
        assert_eq!(build(&"a".repeat(256), Vec::new()), refused);
        build(&"a".repeat(255), Vec::new()).unwrap();
        build("", Vec::new()).unwrap();

        let h2 = b"h2".to_vec();
        assert_eq!(
            build("h", alloc::vec![h2.clone(), alloc::vec![b'x'; 256]]),
            refused
        );
        assert_eq!(build("h", alloc::vec![h2.clone(), Vec::new()]), refused);
        build("h", alloc::vec![h2, alloc::vec![b'x'; 255]]).unwrap();
        // Entries that are fine one by one, but not as a list.
        assert_eq!(
            build("h", alloc::vec![alloc::vec![b'x'; 255]; 256]),
            refused
        );
        // A list that fits its own extension, but not next to a long name.
        assert_eq!(
            build(&"a".repeat(255), alloc::vec![alloc::vec![b'x'; 255]; 255]),
            Err(Error::HandshakeFailure)
        );
    }

    /// The fragment size we send is the peer's `record_size_limit` capped at
    /// the protocol's 2^14, and never the 0 that `chunks()` panics on.
    #[test]
    fn record_fragment_cap_bounds() {
        for (limit, cap) in [
            (None, 1 << 14),
            (Some(0), 1),
            (Some(64), 64),
            (Some(1 << 14), 1 << 14),
            (Some(u16::MAX), 1 << 14),
        ] {
            assert_eq!(record_fragment_cap(limit), cap, "{limit:?}");
        }
    }

    /// With no usable clock — `system_now` is `None` on `no_std`, and under
    /// `std` when the system clock reads before 1970 — and no configured
    /// time, certificate checks fail closed rather than run without a
    /// reference time. A configured time always wins.
    #[test]
    fn client12_refuses_certificates_without_a_clock() {
        assert!(matches!(
            verification_now(None, None),
            Err(Error::BadCertificate)
        ));
        let pinned = Time::utc(2026, 1, 1, 0, 0, 0);
        let system = Time::utc(2030, 1, 1, 0, 0, 0);
        for clock in [None, Some(system.clone())] {
            assert_eq!(verification_now(Some(&pinned), clock).unwrap(), pinned);
        }
        assert_eq!(
            verification_now(None, Some(system.clone())).unwrap(),
            system
        );
    }

    /// Build a synthetic ServerHello record (handshake type, plaintext) with
    /// the given cipher suite and the given list of extensions; returns the
    /// full record bytes (5-byte header + payload).
    fn synth_sh_record(suite: CipherSuite, exts: Vec<(ExtensionType, Vec<u8>)>) -> Vec<u8> {
        use crate::tls::codec::write_record;
        let sh = crate::tls::codec::ServerHello {
            random: [0x11u8; 32],
            session_id: Vec::new(),
            cipher_suite: suite,
            extensions: exts,
        };
        let body = sh.encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &body,
        )
        .unwrap();
        rec
    }

    /// A peer that claims a giant handshake-message length and then dribbles
    /// fragments that never complete the message must be rejected with
    /// `RecordOverflow` once the reassembly buffer would exceed
    /// `MAX_HANDSHAKE_REASSEMBLY`, rather than growing without bound.
    #[test]
    fn client12_caps_handshake_reassembly() {
        use crate::tls::codec::write_record;
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-reasm", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        // Flush the ClientHello so the client is waiting for a ServerHello.
        let _ = c.write_tls();

        // First fragment: a handshake header claiming a ~16 MiB message, with
        // a small slice of body so `pop_handshake` can never complete.
        let mut first = alloc::vec![hs_type::SERVER_HELLO, 0xFF, 0xFF, 0xFF];
        first.extend_from_slice(&[0u8; 16 * 1024 - 4]);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &first,
        )
        .unwrap();
        c.read_tls(&rec);
        let _ = c.process_new_packets();

        // Dribble plaintext handshake records until we cross the 128 KiB cap.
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
            c.read_tls(&rec);
            if matches!(c.process_new_packets(), Err(Error::RecordOverflow)) {
                hit_overflow = true;
                break;
            }
        }
        assert!(
            hit_overflow,
            "dribbled oversize handshake must be rejected with RecordOverflow"
        );
    }

    /// A ServerHello picking an unsupported cipher suite is rejected with
    /// `HandshakeFailure`.
    #[test]
    fn client12_rejects_unknown_suite() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-bad-suite", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();

        // Carry a `renegotiation_info` empty so we don't trip THAT check;
        // the suite check should fire first.
        let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];
        let sh = synth_sh_record(CipherSuite(0xFEFE), exts);
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));
    }

    /// RFC 5746 §3.4: a ServerHello missing `renegotiation_info` is rejected.
    #[test]
    fn client12_rejects_missing_renegotiation_info() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-no-reneg", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();

        // Pick a suite we offered (AES-128-GCM/SHA256/RSA) but emit NO
        // renegotiation_info — should be rejected.
        let sh = synth_sh_record(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            Vec::new(),
        );
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));
    }

    /// TLS-3 regression (RFC 7627 §5.3): when `require_ems = true` (the
    /// default) and the client offered EMS (always, per RFC 7627 §5.1),
    /// a ServerHello that omits the `extended_master_secret` echo is
    /// rejected with `HandshakeFailure`. Without EMS the master secret
    /// is not bound to the handshake transcript, opening the
    /// triple-handshake family of cross-protocol attacks.
    #[test]
    fn client12_rejects_server_omitting_extended_master_secret_by_default() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-noems", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();

        // SH carries renegotiation_info (passes RFC 5746) but no
        // extended_master_secret echo — must abort.
        let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];
        let sh = synth_sh_record(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, exts);
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));
    }

    /// TLS-3 follow-up: with `with_require_ems(false)` the client accepts
    /// a legacy server that doesn't echo EMS — the SH parses past the
    /// EMS check and fails later for unrelated reasons (no Certificate
    /// emitted, etc.). We assert only that the SH itself is accepted by
    /// not returning `HandshakeFailure` at the SH-processing stage.
    #[test]
    fn client12_accepts_no_ems_when_requirement_disabled() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-noems-opt", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()).with_require_ems(false),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();

        let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];
        let sh = synth_sh_record(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, exts);
        c.read_tls(&sh);
        // process_new_packets may return Ok (waiting for more) or any
        // non-EMS error — but NOT HandshakeFailure on the EMS path.
        let r = c.process_new_packets();
        assert!(
            !matches!(r, Err(Error::HandshakeFailure)),
            "EMS opt-out should not trigger HandshakeFailure, got {:?}",
            r
        );
    }

    /// A ServerHello selecting TLS 1.3 via `supported_versions` from a 1.2
    /// client is rejected (we never offered the extension, so a server
    /// echoing one is misbehaving).
    #[test]
    fn client12_rejects_tls13_supported_versions() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-1.3-downgrade", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();

        let exts = alloc::vec![
            (ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8]),
            (
                ExtensionType::SUPPORTED_VERSIONS,
                alloc::vec![0x03u8, 0x04u8],
            ),
        ];
        let sh = synth_sh_record(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, exts);
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// RFC 7250 §3: `server_certificate_type` rides the ClientHello only
    /// when the preference list names something other than X.509 — the
    /// default configuration leaves the wire format untouched.
    #[test]
    fn client12_offers_server_certificate_type_only_when_configured() {
        fn offered(prefs: Vec<u8>) -> Option<Vec<u8>> {
            let mut rng = HmacDrbg::<Sha256>::new(b"c12-rpk-offer", b"nonce", &[]);
            let cfg =
                ClientConfig12::new(RootCertStore::new()).with_server_cert_type_preference(prefs);
            let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
            let out = c.write_tls();
            let rec = read_record(&out).unwrap().unwrap();
            let mut cur = ReadCursor::new(rec.fragment);
            assert_eq!(cur.u8().unwrap(), hs_type::CLIENT_HELLO);
            let ch = ClientHello::decode(cur.vec_u24().unwrap()).unwrap();
            ext::find(&ch.extensions, ExtensionType::SERVER_CERTIFICATE_TYPE).map(<[u8]>::to_vec)
        }
        assert_eq!(offered(alloc::vec![cert_type::X509]), None);
        // CertificateTypeList: u8 length, then the types in our order.
        assert_eq!(
            offered(alloc::vec![cert_type::RAW_PUBLIC_KEY, cert_type::X509]),
            Some(alloc::vec![2, cert_type::RAW_PUBLIC_KEY, cert_type::X509])
        );
    }

    /// Drives a client that offered `prefs` for `server_certificate_type`
    /// through a synthesised ServerHello carrying `reply` (if any) and
    /// returns the outcome; on success the settled type is checked.
    fn rpk_server_hello_outcome(prefs: Vec<u8>, reply: Option<u8>) -> Result<(), Error> {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-rpk-sh", b"nonce", &[]);
        let cfg = ClientConfig12::new(RootCertStore::new())
            .with_server_cert_type_preference(prefs)
            .add_expected_raw_public_key(alloc::vec![0x30, 0x00]);
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        let _ = c.write_tls();
        let mut exts = alloc::vec![
            ext::renegotiation_info_empty(),
            ext::extended_master_secret_empty(),
        ];
        if let Some(selected) = reply {
            exts.push(ext::cert_type_selection(
                ExtensionType::SERVER_CERTIFICATE_TYPE,
                selected,
            ));
        }
        c.read_tls(&synth_sh_record(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            exts,
        ));
        let outcome = c.process_new_packets();
        if outcome.is_ok() {
            assert_eq!(c.state, State::WaitCertificate);
            assert_eq!(
                c.negotiated_server_cert_type,
                reply.unwrap_or(cert_type::X509)
            );
        }
        outcome
    }

    /// RFC 7250 §4.2 / RFC 5246 §7.4.1.4: a ServerHello
    /// `server_certificate_type` must answer an offer and pick from it. A
    /// server that ignores an offer without X.509 in it is refused — the
    /// client never falls back to a chain it did not agree to accept —
    /// while an offer that lists X.509 proceeds on that assumption.
    #[test]
    fn client12_polices_the_server_certificate_type_reply() {
        use cert_type::{RAW_PUBLIC_KEY, X509};
        // Answering the offer with a type drawn from it.
        rpk_server_hello_outcome(alloc::vec![RAW_PUBLIC_KEY, X509], Some(RAW_PUBLIC_KEY)).unwrap();
        rpk_server_hello_outcome(alloc::vec![RAW_PUBLIC_KEY, X509], Some(X509)).unwrap();
        rpk_server_hello_outcome(alloc::vec![RAW_PUBLIC_KEY], Some(RAW_PUBLIC_KEY)).unwrap();
        // Silence means X.509 — acceptable only when it was offered.
        rpk_server_hello_outcome(alloc::vec![RAW_PUBLIC_KEY, X509], None).unwrap();
        assert!(matches!(
            rpk_server_hello_outcome(alloc::vec![RAW_PUBLIC_KEY], None),
            Err(Error::HandshakeFailure)
        ));
        // A type we did not offer.
        assert!(matches!(
            rpk_server_hello_outcome(alloc::vec![RAW_PUBLIC_KEY], Some(X509)),
            Err(Error::IllegalParameter)
        ));
        assert!(matches!(
            rpk_server_hello_outcome(alloc::vec![RAW_PUBLIC_KEY, X509], Some(1)),
            Err(Error::IllegalParameter)
        ));
        // A reply we never solicited.
        assert!(matches!(
            rpk_server_hello_outcome(alloc::vec![X509], Some(X509)),
            Err(Error::UnsupportedExtension)
        ));
    }

    /// RFC 5246 §6.2.1: a zero-length plaintext Handshake fragment must be
    /// rejected, not silently absorbed into the reassembly buffer (an
    /// attacker could otherwise stream empty records for free).
    #[test]
    fn client12_rejects_empty_handshake_fragment() {
        use crate::tls::codec::write_record;
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-empty-hs", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &[],
        )
        .unwrap();
        c.read_tls(&rec);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
    }

    /// The inbound buffer is compacted once per `process_new_packets` call,
    /// so a partially received record stays buffered while the bytes already
    /// consumed are dropped exactly once.
    #[test]
    fn client12_compacts_the_inbound_buffer_once_per_call() {
        use crate::tls::codec::write_record;
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-compact", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();
        // Two complete (rejected-later) records plus a truncated third.
        let sh = synth_sh_record(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])],
        );
        let mut partial = Vec::new();
        write_record(
            &mut partial,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &[hs_type::SERVER_HELLO, 0, 0, 16],
        )
        .unwrap();
        partial.truncate(7);
        let mut wire = sh.clone();
        wire.extend_from_slice(&partial);
        c.read_tls(&wire);
        // The SH is processed (and fails verification later in the flight);
        // whatever the outcome, the consumed prefix is dropped and the
        // partial record is kept for the next call.
        let _ = c.process_new_packets();
        assert_eq!(c.in_off, 0, "the read cursor is reset by compaction");
        assert_eq!(
            c.inbuf.len(),
            partial.len(),
            "only the incomplete trailing record stays buffered"
        );
    }

    /// A fatal-level `user_canceled` / `no_renegotiation` alert is fatal:
    /// only the warning level is the benign case RFC 5246 §7.2.1 describes.
    #[test]
    fn client12_treats_fatal_level_warning_alerts_as_fatal() {
        use crate::tls::codec::write_record;
        for (level, fatal) in [(1u8, false), (2u8, true)] {
            let mut rng = HmacDrbg::<Sha256>::new(b"c12-alert-level", b"nonce", &[]);
            let mut c = ClientConnection12::new(
                ClientConfig12::new(RootCertStore::new()),
                "example.com",
                &mut rng,
            )
            .unwrap();
            let _ = c.write_tls();
            let mut rec = Vec::new();
            write_record(
                &mut rec,
                ContentType::Alert,
                ProtocolVersion::TLSv1_2,
                &[level, AlertDescription::UserCanceled.as_u8()],
            )
            .unwrap();
            c.read_tls(&rec);
            let r = c.process_new_packets();
            if fatal {
                assert!(matches!(
                    r,
                    Err(Error::AlertReceived(AlertDescription::UserCanceled))
                ));
                assert!(!c.is_handshake_complete());
            } else {
                // Warning level: ignored, the handshake is still running.
                r.unwrap();
                assert!(c.is_handshaking());
            }
        }
    }

    /// RFC 5246 §7.4.9: the server's Finished arrives under the new cipher
    /// spec. A plaintext Finished — no ChangeCipherSpec, so no read crypter
    /// installed — must be refused outright (`unexpected_message`), not run
    /// through the verify_data comparison as if it could complete.
    #[test]
    fn client12_rejects_server_finished_without_change_cipher_spec() {
        use crate::tls::codec::write_record;
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-finished-no-ccs", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();
        // Move the engine to where the server's Finished is expected.
        c.state = State::WaitServerFinished;
        c.suite = lookup_suite_12(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
        c.master = Some([0u8; 48]);
        c.transcript.set_alg(c.suite.expect("suite set").hash);
        assert!(c.server_crypter.is_none());

        let mut msg = alloc::vec![hs_type::FINISHED, 0, 0, 12];
        msg.extend_from_slice(&[0u8; 12]);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &msg,
        )
        .unwrap();
        c.read_tls(&rec);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
        assert!(!c.is_handshake_complete());
    }

    /// RFC 5077 §3.3: the NewSessionTicket arrives in plaintext before the
    /// server's Finished, which is what authenticates it. `take_session`
    /// used to hand the ticket out as soon as it was parsed, so an on-path
    /// attacker could inject a NST into a handshake and have its ticket
    /// cached even though the handshake never completed.
    #[test]
    fn client12_take_session_waits_for_handshake_completion() {
        use crate::tls::codec::write_record;
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-nst-unauth", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();
        c.state = State::WaitServerFinished;
        c.suite = lookup_suite_12(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
        c.master = Some([0u8; 48]);
        c.transcript.set_alg(c.suite.expect("suite set").hash);

        // NewSessionTicket { lifetime_hint = 3600, ticket = 0xEE * 16 }.
        let mut body = 3600u32.to_be_bytes().to_vec();
        body.extend_from_slice(&16u16.to_be_bytes());
        body.extend_from_slice(&[0xEE; 16]);
        let mut msg = alloc::vec![hs_type::NEW_SESSION_TICKET, 0, 0, body.len() as u8];
        msg.extend_from_slice(&body);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &msg,
        )
        .unwrap();
        c.read_tls(&rec);
        c.process_new_packets().unwrap();
        assert!(!c.is_handshake_complete());
        assert!(
            c.take_session().is_none(),
            "an unauthenticated ticket must not be handed out"
        );

        // Once the server's Finished has verified, the ticket is released.
        c.handshake_completed = true;
        let s = c.take_session().expect("session after completion");
        assert_eq!(s.ticket, alloc::vec![0xEE; 16]);
        assert_eq!(s.lifetime_seconds, 3600);
    }

    /// no_std counterpart of the TLS 1.3 check: with no clock and no
    /// configured `verification_time`, the server chain used to be validated
    /// with no reference time (validity never checked). It must be refused
    /// as `bad_certificate`; a configured time (or a std clock) admits it.
    #[test]
    fn client12_chain_verification_without_a_clock_fails_closed() {
        let key = crate::test_util::rsa_test_key_a();
        let validity = crate::x509::Validity::new(
            crate::x509::Time::utc(2024, 1, 1, 0, 0, 0),
            crate::x509::Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let der = crate::x509::Certificate::self_signed(
            &key,
            &crate::x509::DistinguishedName::common_name("loopback.example"),
            &validity,
            1,
            false,
        )
        .unwrap()
        .to_der()
        .to_vec();
        let roots = || {
            let mut r = RootCertStore::new();
            r.add_der(der.clone()).unwrap();
            r
        };
        let verify = |time: Option<crate::x509::Time>| {
            let mut config = ClientConfig12::new(roots());
            config.verification_time = time;
            let mut rng = HmacDrbg::<Sha256>::new(b"no-clock-12", b"nonce", &[]);
            let mut c = ClientConnection12::new(config, "loopback.example", &mut rng).unwrap();
            let _ = c.write_tls();
            c.state = State::WaitCertificate;
            c.suite = lookup_suite_12(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
            c.transcript.set_alg(c.suite.expect("suite set").hash);
            let entry_len = der.len() as u32;
            let list_len = entry_len + 3;
            let mut body = list_len.to_be_bytes()[1..].to_vec();
            body.extend_from_slice(&entry_len.to_be_bytes()[1..]);
            body.extend_from_slice(&der);
            let mut raw = alloc::vec![hs_type::CERTIFICATE];
            raw.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            raw.extend_from_slice(&body);
            c.on_certificate(hs_type::CERTIFICATE, &body, &raw)
        };
        verify(Some(crate::x509::Time::utc(2025, 6, 1, 0, 0, 0))).unwrap();

        let no_time = verify(None);
        #[cfg(not(feature = "std"))]
        assert!(matches!(no_time, Err(Error::BadCertificate)));
        #[cfg(feature = "std")]
        no_time.unwrap();
    }

    // ---- opt-in legacy (TLS 1.0/1.1) ServerHello hardening ---------------

    /// A pre-1.2 ServerHello record with an explicit `server_version`.
    #[cfg(feature = "tls-legacy")]
    fn synth_legacy_sh_record(
        version: u16,
        random: [u8; 32],
        suite: CipherSuite,
        exts: Vec<(ExtensionType, Vec<u8>)>,
    ) -> Vec<u8> {
        use crate::tls::codec::write_record;
        let sh = crate::tls::codec::ServerHello {
            random,
            session_id: Vec::new(),
            cipher_suite: suite,
            extensions: exts,
        };
        let body = sh.encode_versioned(version);
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_0,
            &body,
        )
        .unwrap();
        rec
    }

    #[cfg(feature = "tls-legacy")]
    fn legacy_client(cfg: ClientConfig12, label: &[u8]) -> ClientConnection12 {
        let mut rng = HmacDrbg::<Sha256>::new(label, b"nonce", &[]);
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        let _ = c.write_tls();
        c
    }

    #[cfg(feature = "tls-legacy")]
    fn legacy_only_cfg() -> ClientConfig12 {
        ClientConfig12::new(RootCertStore::new())
            .with_min_version(ProtocolVersion::TLSv1_0)
            .with_max_version(ProtocolVersion::TLSv1_0)
    }

    /// RFC 5746 §3.4 on the legacy path: our ClientHello always carries
    /// `renegotiation_info`, so a pre-1.2 ServerHello that fails to echo it
    /// must be rejected exactly as on the TLS 1.2 path.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_client_rejects_missing_renegotiation_info() {
        let mut c = legacy_client(legacy_only_cfg(), b"c12-legacy-noreneg");
        let sh = synth_legacy_sh_record(
            0x0301,
            [0x11u8; 32],
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            Vec::new(),
        );
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));

        // With the echo present the same ServerHello (from a server that
        // also does RFC 7627, as the default `require_ems` demands) is
        // accepted.
        let mut c = legacy_client(legacy_only_cfg(), b"c12-legacy-reneg-ok");
        let sh = synth_legacy_sh_record(
            0x0301,
            [0x11u8; 32],
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            alloc::vec![
                (ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8]),
                ext::extended_master_secret_empty(),
            ],
        );
        c.read_tls(&sh);
        c.process_new_packets().unwrap();
        assert_eq!(c.state, State::WaitCertificate);
    }

    /// RFC 8446 §4.1.3 on the legacy path: the `DOWNGRD` marker in
    /// `server_random` is honoured the same way the TLS 1.2 path honours it —
    /// rejected when the caller has not opted into accepting downgrades.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_client_honours_the_downgrade_sentinel() {
        let mut random = [0x22u8; 32];
        random[24..].copy_from_slice(&DOWNGRADE_SENTINEL_TLS11_OR_BELOW);
        let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];

        let mut strict = legacy_client(
            legacy_only_cfg().with_accept_downgrade_sentinel(false),
            b"c12-legacy-downgrd",
        );
        let sh = synth_legacy_sh_record(
            0x0301,
            random,
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            exts.clone(),
        );
        strict.read_tls(&sh);
        assert!(matches!(
            strict.process_new_packets(),
            Err(Error::IllegalParameter)
        ));

        // The default (a legacy-only client that never offered 1.2/1.3)
        // accepts the marker, so our own legacy server stays interoperable.
        let mut lenient = legacy_client(legacy_only_cfg(), b"c12-legacy-downgrd-ok");
        let mut exts = exts;
        exts.push(ext::extended_master_secret_empty());
        let sh = synth_legacy_sh_record(
            0x0301,
            random,
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            exts,
        );
        lenient.read_tls(&sh);
        lenient.process_new_packets().unwrap();
    }

    /// A client that offered TLS 1.2 (and therefore `extended_master_secret`)
    /// must not lose the EMS requirement by being pushed onto the legacy
    /// path: RFC 7627 applies to TLS 1.0/1.1, so a legacy ServerHello that
    /// omits the echo is refused unless `require_ems` is off, and one that
    /// echoes it negotiates EMS.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_server_hello_cannot_strip_required_ems() {
        let spanning =
            || ClientConfig12::new(RootCertStore::new()).with_min_version(ProtocolVersion::TLSv1_0);
        let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];

        let mut c = legacy_client(spanning(), b"c12-legacy-ems");
        assert!(c.ems_offered);
        let sh = synth_legacy_sh_record(
            0x0301,
            [0x33u8; 32],
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            exts.clone(),
        );
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));

        // Opting out of the EMS requirement keeps the legacy path usable.
        let mut c = legacy_client(spanning().with_require_ems(false), b"c12-legacy-ems-off");
        let sh = synth_legacy_sh_record(
            0x0301,
            [0x33u8; 32],
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            exts,
        );
        c.read_tls(&sh);
        c.process_new_packets().unwrap();
        assert_eq!(c.state, State::WaitCertificate);
        assert!(!c.ems_negotiated());

        // A legacy-only client offers EMS too (RFC 7627 covers TLS 1.0), and
        // a TLS 1.0 ServerHello echoing it negotiates the extended master
        // secret under the default requirement.
        let mut c = legacy_client(legacy_only_cfg(), b"c12-legacy-ems-pure");
        assert!(c.ems_offered);
        let sh = synth_legacy_sh_record(
            0x0301,
            [0x33u8; 32],
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            alloc::vec![
                (ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8]),
                ext::extended_master_secret_empty(),
            ],
        );
        c.read_tls(&sh);
        c.process_new_packets().unwrap();
        assert_eq!(c.state, State::WaitCertificate);
        assert!(c.ems_negotiated());

        // SSL 3.0 has no extended master secret: an echo there is
        // `illegal_parameter`.
        let ssl3 = || {
            ClientConfig12::new(RootCertStore::new())
                .with_min_version(ProtocolVersion::SSLv3)
                .with_max_version(ProtocolVersion::SSLv3)
        };
        let mut c = legacy_client(ssl3(), b"c12-legacy-ems-ssl3");
        let sh = synth_legacy_sh_record(
            0x0300,
            [0x33u8; 32],
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            alloc::vec![
                (ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8]),
                ext::extended_master_secret_empty(),
            ],
        );
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::IllegalParameter)
        ));
        // ... and without the echo the default requirement refuses SSL 3.0
        // outright; opting out is what an SSL 3.0 deployment must do.
        let mut c = legacy_client(ssl3(), b"c12-legacy-ems-ssl3-none");
        let sh = synth_legacy_sh_record(
            0x0300,
            [0x33u8; 32],
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])],
        );
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::HandshakeFailure)
        ));
        let mut c = legacy_client(ssl3().with_require_ems(false), b"c12-legacy-ems-ssl3-off");
        c.read_tls(&sh);
        c.process_new_packets().unwrap();
        assert_eq!(c.state, State::WaitCertificate);
    }

    /// A client pinned below TLS 1.2 must not be pulled UP to 1.2 either.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn legacy_only_client_rejects_a_tls12_server_hello() {
        let mut c = legacy_client(legacy_only_cfg(), b"c12-legacy-upgrade");
        let sh = synth_sh_record(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])],
        );
        c.read_tls(&sh);
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// RFC 5077 §3.4 — a stored session for the client unit tests below.
    fn stored_session(suite: CipherSuite) -> StoredSession12 {
        StoredSession12 {
            ticket: alloc::vec![0xab; 40],
            master_secret: [0x42; 48],
            cipher_suite: suite.0,
            alpn: None,
            received_at: None,
            ems_used: true,
            server_name: String::from("example.com"),
            verify_certificates: true,
            lifetime_seconds: 0,
            server_leaf_sha256: None,
        }
    }

    /// Parses the `session_id` out of the ClientHello record `out`.
    fn client_hello_session_id(out: &[u8]) -> Vec<u8> {
        let rec = read_record(out).unwrap().unwrap();
        let mut cur = ReadCursor::new(rec.fragment);
        assert_eq!(cur.u8().unwrap(), hs_type::CLIENT_HELLO);
        ClientHello::decode(cur.vec_u24().unwrap())
            .unwrap()
            .session_id
    }

    /// A ServerHello record echoing `session_id` under `suite`, with the
    /// extensions a resuming server sends (reneg info + EMS, no ticket).
    fn synth_sh_record_with_id(suite: CipherSuite, session_id: Vec<u8>) -> Vec<u8> {
        use crate::tls::codec::write_record;
        let sh = crate::tls::codec::ServerHello {
            random: [0x11u8; 32],
            session_id,
            cipher_suite: suite,
            extensions: alloc::vec![
                ext::renegotiation_info_empty(),
                ext::extended_master_secret_empty(),
            ],
        };
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        rec
    }

    /// A cached session whose ticket is too large to re-present (the u16
    /// NewSessionTicket field allows ~64 KiB) used to panic the next
    /// ClientHello build in `with_len_u16`. It is now dropped like an
    /// expired one: the hello goes out without it.
    #[test]
    fn client12_oversized_cached_ticket_is_not_offered() {
        for len in [super::super::client::MAX_SESSION_TICKET_LEN + 1, 65535] {
            let mut rng = HmacDrbg::<Sha256>::new(b"c12-huge-ticket", b"nonce", &[]);
            let mut s = stored_session(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
            s.ticket = alloc::vec![0x41; len];
            let cfg = ClientConfig12::new(RootCertStore::new()).with_session(s);
            let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
            assert!(client_hello_session_id(&c.write_tls()).is_empty());
        }
        // At the bound it is still usable.
        let mut s = stored_session(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
        s.ticket = alloc::vec![0x41; super::super::client::MAX_SESSION_TICKET_LEN];
        assert!(s.usable_for("example.com", true, None));
        s.ticket.push(0x41);
        assert!(!s.usable_for("example.com", true, None));
    }

    /// A NewSessionTicket larger than the client will ever re-present is
    /// not stored, so `take_session` never hands out a session that would
    /// poison the next ClientHello.
    #[test]
    fn client12_oversized_new_session_ticket_is_not_stored() {
        use crate::tls::codec::write_record;
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-nst-huge", b"nonce", &[]);
        let mut c = ClientConnection12::new(
            ClientConfig12::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();
        c.state = State::WaitServerFinished;
        c.suite = lookup_suite_12(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
        c.master = Some([0u8; 48]);
        c.transcript.set_alg(c.suite.expect("suite set").hash);

        let ticket_len = 65535usize;
        let mut body = 3600u32.to_be_bytes().to_vec();
        body.extend_from_slice(&(ticket_len as u16).to_be_bytes());
        body.extend_from_slice(&alloc::vec![0xEE; ticket_len]);
        let n = body.len();
        let mut msg = alloc::vec![
            hs_type::NEW_SESSION_TICKET,
            (n >> 16) as u8,
            (n >> 8) as u8,
            n as u8
        ];
        msg.extend_from_slice(&body);
        let mut rec = Vec::new();
        for frag in msg.chunks(1 << 14) {
            write_record(
                &mut rec,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                frag,
            )
            .unwrap();
        }
        c.read_tls(&rec);
        c.process_new_packets().unwrap();
        c.handshake_completed = true;
        assert!(
            c.take_session().is_none(),
            "an oversized ticket must not be cached"
        );
    }

    /// RFC 5077 §3.4: a ClientHello that presents a ticket also carries a
    /// non-empty `session_id` for the server to echo on resumption; one
    /// without a ticket carries none (there is no session-id cache to hit).
    #[test]
    fn client12_ticket_hello_carries_a_random_session_id() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-sid", b"nonce", &[]);
        let cfg = ClientConfig12::new(RootCertStore::new()).with_session(stored_session(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ));
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        let sid = client_hello_session_id(&c.write_tls());
        assert_eq!(sid.len(), 32, "ticket hello must carry a session_id");
        assert!(sid.iter().any(|&b| b != 0), "session_id must be random");

        let mut rng = HmacDrbg::<Sha256>::new(b"c12-nosid", b"nonce", &[]);
        let cfg = ClientConfig12::new(RootCertStore::new());
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        assert!(client_hello_session_id(&c.write_tls()).is_empty());
    }

    /// A stored session is scoped like a TLS 1.3 one: it is not offered to
    /// another server name, under a config that verifies when the session
    /// was minted without verification, or past its lifetime hint. The
    /// hello then carries no ticket and no `session_id`.
    #[test]
    fn client12_session_scoping() {
        let suite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        let issued = Time::utc(2030, 1, 1, 0, 0, 0);
        let offered = |session: StoredSession12, name: &str, now: Time| {
            let mut rng = HmacDrbg::<Sha256>::new(b"c12-scope", b"nonce", &[]);
            let cfg = ClientConfig12::new(RootCertStore::new())
                .with_verification_time(now)
                .with_session(session);
            let mut c = ClientConnection12::new(cfg, name, &mut rng).unwrap();
            !client_hello_session_id(&c.write_tls()).is_empty()
        };
        let session = |verified: bool, lifetime: u32| {
            let mut s = stored_session(suite);
            s.received_at = Some(issued.clone());
            s.verify_certificates = verified;
            s.lifetime_seconds = lifetime;
            s
        };
        let hour_later = Time::utc(2030, 1, 1, 1, 0, 0);

        assert!(offered(
            session(true, 7200),
            "example.com",
            hour_later.clone()
        ));
        assert!(offered(
            session(true, 7200),
            "EXAMPLE.com",
            hour_later.clone()
        ));
        // No lifetime hint: no client-side expiry.
        assert!(offered(session(true, 0), "example.com", hour_later.clone()));
        assert!(!offered(
            session(true, 7200),
            "other.example",
            hour_later.clone()
        ));
        assert!(!offered(
            session(false, 7200),
            "example.com",
            hour_later.clone()
        ));
        assert!(!offered(session(true, 1800), "example.com", hour_later));
    }

    /// RFC 5077 §3.4: only the echo of OUR `session_id` means "resumed". A
    /// ServerHello that omits the `session_ticket` extension but does not
    /// echo the id is a full handshake (e.g. a server without ticket
    /// support), so the client must wait for `Certificate`, not `Finished`.
    #[test]
    fn client12_no_session_id_echo_means_full_handshake() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-noecho", b"nonce", &[]);
        let suite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        let cfg = ClientConfig12::new(RootCertStore::new()).with_session(stored_session(suite));
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        let _ = c.write_tls();
        c.read_tls(&synth_sh_record_with_id(suite, Vec::new()));
        c.process_new_packets().unwrap();
        assert!(!c.did_resume());
        assert_eq!(c.state, State::WaitCertificate);
    }

    /// RFC 5246 §7.4.1.3 / RFC 5077 §3.4: a resumed session keeps its cipher
    /// suite. A server that echoes our resumption `session_id` under another
    /// (offered) suite is resuming something else — `illegal_parameter`.
    #[test]
    fn client12_rejects_resumption_echo_under_a_different_suite() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-badsuite-echo", b"nonce", &[]);
        let cfg = ClientConfig12::new(RootCertStore::new()).with_session(stored_session(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ));
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        let sid = client_hello_session_id(&c.write_tls());
        c.read_tls(&synth_sh_record_with_id(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            sid,
        ));
        assert!(matches!(
            c.process_new_packets(),
            Err(Error::IllegalParameter)
        ));
    }

    /// The echo of our id under the stored suite IS a resumption: the client
    /// takes the abbreviated path and waits for the server's Finished.
    #[test]
    fn client12_session_id_echo_selects_the_resumed_path() {
        let mut rng = HmacDrbg::<Sha256>::new(b"c12-echo", b"nonce", &[]);
        let suite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        let cfg = ClientConfig12::new(RootCertStore::new()).with_session(stored_session(suite));
        let mut c = ClientConnection12::new(cfg, "example.com", &mut rng).unwrap();
        let sid = client_hello_session_id(&c.write_tls());
        c.read_tls(&synth_sh_record_with_id(suite, sid));
        c.process_new_packets().unwrap();
        assert!(c.did_resume());
        assert_eq!(c.state, State::WaitResumedServerFinished);
    }
}
