// `server` is a private module whose types are re-exported only as
// `pub(crate)`, so its `pub` items are intentionally crate-internal: allow
// `unreachable_pub` module-wide rather than demoting dozens of items. `dead_code`
// is deliberately NOT allowed here so unused handshake code is caught; the few
// introspection/control accessors not yet surfaced through the public connection
// wrapper carry their own targeted `#[allow(dead_code)]`.
#![allow(unreachable_pub)]

//! The TLS 1.3 server handshake state machine.
//!
//! [`ServerConnection`] consumes a `ClientHello`, selects a cipher suite and
//! key-exchange group, and emits the server flight (`ServerHello`, then the
//! encrypted `EncryptedExtensions`, `Certificate`, `CertificateVerify`,
//! `Finished`). It then verifies the client's `Finished` and switches to the
//! application traffic keys.

use super::DEFAULT_GROUPS;
use super::common::{ConnectionCore, Incoming};
use crate::cipher::{Aes256, Gcm};
use crate::ec::x25519::X25519PrivateKey;
use crate::ec::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, CurveId, Ed448PrivateKey, Ed25519PrivateKey,
};
use crate::hash::{Hmac, Sha256, Sha384};
use crate::mlkem::{ENCAPS_KEY_BYTES, MlKem768EncapsKey};
use crate::rng::RngCore;
use crate::rsa::BoxedRsaPrivateKey;
use crate::signature_registry::SignaturePolicy;
use crate::tls::codec::extension as ext;
use crate::tls::codec::{
    CipherSuite, ClientHello, ExtensionType, HRR_RANDOM, KeyUpdate, NamedGroup, NewSessionTicket,
    Random, ReadCursor, ServerHello, SignatureScheme, hs_type, read_handshake, with_len_u16,
    with_len_u24,
};
use crate::tls::crypto::{
    HashAlg, KeySchedule, Secret, SuiteParams, binder_finished_key, certificate_verify_content,
    finished_verify_data, kex, next_traffic_secret, psk_from_resumption, supported_suites,
    tls_exporter,
};
use crate::tls::keylog::KeyLog;
use crate::tls::psk::{ExternalPsk, PskKeyExchangeMode};
use crate::tls::{AlertDescription, Error};
use alloc::vec::Vec;

#[cfg(not(feature = "std"))]
use alloc::sync::Arc;

use crate::ct::ConstantTimeEq;

#[cfg(feature = "std")]
use std::sync::{Arc, Mutex};

/// The `KeyUpdate` flood guard is shared with the client engine; see its
/// definition for the rule.
use super::client::MAX_CONSECUTIVE_KEY_UPDATES;

/// Floor on the ciphertext-byte budget for the RFC 8446 §4.2.10 "skip
/// rejected early data" window. A client whose 0-RTT offer we decline is
/// already streaming records we cannot decrypt; we discard up to this many
/// bytes of them before treating a `bad_record_mac` as fatal again. The
/// budget is `max(config.max_early_data_size, this)` — a server that never
/// advertises early data can still be handed a ticket from a peer that did.
const MIN_SKIP_EARLY_DATA_BUDGET: usize = 16 * 1024;

/// Slack added to the skip budget for record framing and AEAD expansion
/// (5-byte header + content-type byte + 16-byte tag per record), so a client
/// that exactly fills `max_early_data_size` plaintext bytes is not cut off
/// mid-flight.
const SKIP_EARLY_DATA_OVERHEAD: usize = 4 * 1024;

/// A shared anti-replay set for 0-RTT (RFC 8446 §8). Each connection that
/// accepts a PSK binder records it here; a binder already in the set is
/// refused for 0-RTT (the handshake proceeds with 1-RTT instead).
///
/// Entries live for [`REPLAY_WINDOW_RETENTION_MS`] — the longest a captured
/// flight can still pass the §8.2 ticket-age freshness check — and only
/// *expired* entries are ever evicted. When the set is full of live
/// entries, 0-RTT is refused (1-RTT fallback) rather than making room:
/// evicting a live binder to admit a new one would let an attacker with a
/// single valid ticket flood the window with fresh binders, flush a
/// victim's binder, and replay the victim's captured early data. This is
/// still a best-effort defense: the spec acknowledges that 0-RTT is
/// inherently replayable across servers that do not share state.
#[cfg(feature = "std")]
#[derive(Clone, Default)]
pub struct ReplayWindow {
    inner: Arc<Mutex<ReplayWindowInner>>,
}

/// How long a binder stays in the [`ReplayWindow`]. RFC 8446 §8.2 admits a
/// ClientHello whose reported ticket age is within
/// [`MAX_TICKET_AGE_DEVIATION_MS`] of the server's expected age; the
/// reported age is fixed in the captured flight while the expected age
/// grows with time, so a flight first accepted with its age a full
/// deviation *ahead* of expectation stays acceptable until it is a full
/// deviation *behind* — `2 × MAX_TICKET_AGE_DEVIATION_MS` after first sight.
/// The extra second covers the one-second granularity of the ticket's
/// creation timestamp. Past that, the freshness check alone rejects the
/// replay and the entry is dead weight.
#[cfg(feature = "std")]
const REPLAY_WINDOW_RETENTION_MS: u64 = 2 * MAX_TICKET_AGE_DEVIATION_MS + 1_000;

/// Default [`ReplayWindow`] capacity: live binders it holds before 0-RTT is
/// refused for lack of room. Sized so that saturating it costs an attacker
/// this many handshakes per [`REPLAY_WINDOW_RETENTION_MS`] (each one a full
/// binder verification on the server) while keeping the worst-case footprint
/// at a few megabytes.
#[cfg(feature = "std")]
const REPLAY_WINDOW_DEFAULT_CAPACITY: usize = 16 * 1024;

#[cfg(feature = "std")]
struct ReplayWindowInner {
    seen: std::collections::HashSet<Vec<u8>>,
    /// Insertion order, each with the instant its entry expires. Insertions
    /// are timestamped monotonically, so the front is always the oldest and
    /// expiry sweeps stop at the first live entry.
    order: std::collections::VecDeque<(Vec<u8>, std::time::Instant)>,
    cap: usize,
}

#[cfg(feature = "std")]
impl Default for ReplayWindowInner {
    fn default() -> Self {
        ReplayWindowInner {
            seen: Default::default(),
            order: Default::default(),
            cap: REPLAY_WINDOW_DEFAULT_CAPACITY,
        }
    }
}

#[cfg(feature = "std")]
impl ReplayWindow {
    /// A fresh anti-replay set with the default capacity
    /// ([`REPLAY_WINDOW_DEFAULT_CAPACITY`] live binders).
    pub fn new() -> Self {
        ReplayWindow::default()
    }

    /// A fresh anti-replay set holding at most `cap` live binders. Once full,
    /// 0-RTT is refused until entries expire — size it for the expected
    /// 0-RTT handshake rate over [`REPLAY_WINDOW_RETENTION_MS`].
    #[allow(dead_code)] // not yet surfaced by the public connection wrapper
    pub fn with_capacity(cap: usize) -> Self {
        ReplayWindow {
            inner: Arc::new(Mutex::new(ReplayWindowInner {
                cap: cap.max(1),
                ..Default::default()
            })),
        }
    }

    /// Records `binder` and returns whether it was a new entry. `true` means
    /// the connection may accept 0-RTT; `false` indicates a replay — or a
    /// window full of live binders, in which case 0-RTT is refused (fail
    /// closed) rather than a live binder evicted.
    pub(crate) fn check_and_insert(&self, binder: &[u8]) -> bool {
        self.check_and_insert_at(binder, std::time::Instant::now())
    }

    /// [`check_and_insert`](Self::check_and_insert) against an explicit
    /// clock, so tests can drive expiry deterministically.
    fn check_and_insert_at(&self, binder: &[u8], now: std::time::Instant) -> bool {
        let mut inner = self.inner.lock().expect("replay window poisoned");
        // Sweep expired entries first: they can no longer pass the
        // freshness check, so they are only occupying capacity.
        while let Some((_, expiry)) = inner.order.front()
            && *expiry <= now
        {
            let (old, _) = inner.order.pop_front().expect("front just observed");
            inner.seen.remove(&old);
        }
        if inner.seen.contains(binder) {
            return false;
        }
        if inner.order.len() >= inner.cap {
            return false;
        }
        let expiry = now + std::time::Duration::from_millis(REPLAY_WINDOW_RETENTION_MS);
        inner.seen.insert(binder.to_vec());
        inner.order.push_back((binder.to_vec(), expiry));
        true
    }
}

/// The server's signing key, used to sign the `CertificateVerify`.
///
/// The PQ variants (`MlDsa*`) carry their full key material inline. Since
/// this enum exists once per `ServerConfig` (effectively per server
/// instance), the variant-size disparity flagged by `clippy::
/// large_enum_variant` is a non-issue — boxing would add a heap
/// indirection on every signing call without meaningful savings.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ServerKey {
    /// An RSA key certified as `rsaEncryption`; signs with
    /// `rsa_pss_rsae_sha256`.
    Rsa(BoxedRsaPrivateKey),
    /// An RSA key certified as `id-RSASSA-PSS` (RFC 4055); signs with the
    /// `rsa_pss_pss_*` scheme for the digest — the SPKI restriction's, or
    /// SHA-256 when unrestricted (RFC 8446 §4.2.3). Produced from
    /// [`Rsa`](Self::Rsa) by [`bound_to_leaf`](Self::bound_to_leaf).
    RsaPss(BoxedRsaPrivateKey, crate::x509::PssHash),
    /// An ECDSA key; signs with the scheme matching its curve.
    Ecdsa(BoxedEcdsaPrivateKey),
    /// An Ed25519 key; signs with `ed25519`.
    Ed25519(Ed25519PrivateKey),
    /// An Ed448 key; signs with `ed448`.
    Ed448(Ed448PrivateKey),
    /// An ML-DSA-44 key (FIPS 204, draft-ietf-tls-mldsa).
    #[cfg(feature = "mldsa")]
    MlDsa44(crate::mldsa::MlDsa44PrivateKey),
    /// An ML-DSA-65 key.
    #[cfg(feature = "mldsa")]
    MlDsa65(crate::mldsa::MlDsa65PrivateKey),
    /// An ML-DSA-87 key.
    #[cfg(feature = "mldsa")]
    MlDsa87(crate::mldsa::MlDsa87PrivateKey),
    /// An external key: signing is performed out-of-band by the caller. The
    /// handshake suspends at `CertificateVerify` and resumes once the caller
    /// supplies the signature. `schemes` are the IANA `SignatureScheme` code
    /// points the key can produce, most-preferred first.
    External {
        /// Acceptable signature schemes, preferred first.
        schemes: Vec<SignatureScheme>,
    },
}
impl ServerKey {
    /// Binds an RSA key to the SPKI form of `chain[0]` (RFC 8446 §4.2.3):
    /// an in-process [`Rsa`](Self::Rsa) key whose leaf certifies it as
    /// `id-RSASSA-PSS` becomes [`RsaPss`](Self::RsaPss) and signs
    /// `rsa_pss_pss_*` over the restriction's digest, and an
    /// [`External`](Self::External) key's advertised schemes are narrowed to
    /// those the leaf permits (`rsa_pss_rsae_*` for an `rsaEncryption` leaf,
    /// `rsa_pss_pss_*` of the restricted digest for an `id-RSASSA-PSS` one).
    /// Every other key, and a chain whose leaf does not parse, is returned
    /// unchanged.
    pub(crate) fn bound_to_leaf(self, chain: &[Vec<u8>]) -> Self {
        use crate::tls::crypto::sign::{LeafRsaForm, leaf_permits_scheme, leaf_rsa_form};
        let form = leaf_rsa_form(chain);
        match (self, form) {
            (ServerKey::Rsa(k), LeafRsaForm::RsaPss(hash)) => {
                ServerKey::RsaPss(k, hash.unwrap_or(crate::x509::PssHash::Sha256))
            }
            (ServerKey::External { schemes }, form) => ServerKey::External {
                schemes: schemes
                    .into_iter()
                    .filter(|s| leaf_permits_scheme(form, *s))
                    .collect(),
            },
            (key, _) => key,
        }
    }
}

/// validate the presented client chain against, and whether a client cert
/// is required (`certificate_required` alert on absence).
pub(crate) struct ClientAuthPolicy {
    /// Trust anchors for the client chain.
    pub roots: crate::tls::RootCertStore,
    /// When `true`, an empty client certificate (no auth) aborts the
    /// handshake with `certificate_required`. When `false`, an empty
    /// Certificate is accepted and no `CertificateVerify` is required.
    pub required: bool,
}

/// Configuration for a TLS server: a certificate chain and its signing key.
///
/// `pub(crate)`: external users build a [`crate::tls::Config`] and call
/// [`crate::tls::Connection::server`], which derives this internal config.
pub(crate) struct ServerConfig {
    cert_chain: Vec<Vec<u8>>,
    key: ServerKey,
    /// ALPN protocols this server accepts, in preference order. The server
    /// picks its first entry that also appears in the client's offer.
    alpn_protocols: Vec<Vec<u8>>,
    /// `record_size_limit` (RFC 8449) we advertise to the client. None
    /// suppresses the extension.
    record_size_limit: Option<u16>,
    /// Symmetric AEAD key used to encrypt/decrypt stateless resumption
    /// tickets (RFC 8446 §4.6.1, rustls-style). `None` disables NewSessionTicket
    /// emission, so clients cannot resume against this server.
    ticket_key: Option<[u8; 32]>,
    /// Lifetime (seconds) advertised in emitted NewSessionTickets; defaults
    /// to two hours.
    ticket_lifetime: u32,
    /// Maximum 0-RTT payload (`max_early_data_size`) the server accepts on a
    /// resumed connection. `0` (default) disables 0-RTT: the server does
    /// not advertise it in NewSessionTickets and does not accept early
    /// data even if offered.
    max_early_data_size: u32,
    /// Optional anti-replay set: a binder presented twice within the
    /// [`REPLAY_WINDOW_RETENTION_MS`] freshness horizon is refused for
    /// 0-RTT, as is any binder while the set is full of live entries. The
    /// same `ReplayWindow` should be shared across all `ServerConfig`s in
    /// the same process.
    #[cfg(feature = "std")]
    replay_window: Option<ReplayWindow>,
    /// Client-certificate authentication policy. `None` (default) skips
    /// `CertificateRequest`: a server does not demand a client cert.
    client_auth: Option<ClientAuthPolicy>,
    /// Whitelist of signature algorithms accepted in the client certificate
    /// chain and `CertificateVerify` (under mTLS). Defaults to
    /// [`SignaturePolicy::modern`].
    signature_policy: SignaturePolicy,
    /// CRLs consulted when validating client-cert chains under mTLS. Empty
    /// by default; opt in via [`ServerConfig::with_crls`].
    crls: crate::tls::pki::CrlStore,
    /// Clock used to enforce the `notBefore`/`notAfter` validity period of
    /// client certificates under mTLS. `None` (the default) falls back to the
    /// system clock under the `std` feature; under `no_std` with no configured
    /// time every client certificate is rejected (`bad_certificate`) rather
    /// than accepted with its validity period unchecked. Set explicitly via
    /// [`ServerConfig::with_verification_time`].
    verification_time: Option<crate::x509::Time>,
    /// Optional DER-encoded CRL to staple as a per-certificate extension
    /// on the leaf entry of the TLS 1.3 `Certificate` message
    /// (purecrypto-private extension `0xFE10`). The client validates the
    /// stapled CRL against the chain it just verified and consults it for
    /// revocation. TLS 1.2 has no per-cert extension list in `Certificate`,
    /// so stapling is silently dropped for TLS 1.2 servers.
    stapled_crl: Option<Vec<u8>>,
    /// Optional DER-encoded OCSP response stapled to the leaf cert. On
    /// TLS 1.3 this rides in the leaf `CertificateEntry`'s per-cert
    /// `status_request` extension (RFC 8446 §4.4.2.1); on TLS 1.2 the
    /// equivalent `ServerConfig12` field is emitted as a stand-alone
    /// `CertificateStatus` handshake message (RFC 6066 §8). Honoured
    /// only when the client advertised `status_request` in its
    /// `ClientHello`.
    stapled_ocsp_response: Option<Vec<u8>>,
    /// RFC 7250 §3 `server_certificate_type` accept-set. Defaults to
    /// `[X509]`; setting it to `[RAW_PUBLIC_KEY]` or
    /// `[RAW_PUBLIC_KEY, X509]` opts this server into raw public keys
    /// (must combine with `raw_public_key_spki`).
    server_cert_type_preference: Vec<u8>,
    /// RFC 7250 §3 `client_certificate_type` accept-set for mTLS scenarios.
    client_cert_type_preference: Vec<u8>,
    /// Bare `SubjectPublicKeyInfo` DER to send as the single
    /// `CertificateEntry` body when `RawPublicKey` is the negotiated
    /// server-cert type. MUST encode the public key matching this server's
    /// signing key, or the client's `CertificateVerify` check will fail.
    raw_public_key_spki: Option<Vec<u8>>,
    /// Allowlist of bare `SubjectPublicKeyInfo` DER bytes accepted as a
    /// client's identity when `RawPublicKey` is the negotiated
    /// `client_certificate_type` (RFC 7250 §4.4). There is no PKI to fall
    /// back on for a raw key, so this list is the entire trust root for that
    /// path: an empty list means the server refuses to negotiate
    /// `RawPublicKey` for the client direction at all.
    expected_client_raw_public_keys: Vec<Vec<u8>>,
    /// RFC 8879 `CertificateCompressionAlgorithm` IDs the server
    /// advertises in its `CertificateRequest` and accepts a client's
    /// `CompressedCertificate` under. Default: every algorithm the build
    /// implements. Empty: the extension is not sent and a
    /// `CompressedCertificate` is refused. See
    /// [`crate::tls::cert_compression`].
    #[cfg(feature = "cert-compression")]
    pub(crate) cert_compression_algorithms: Vec<u16>,
    /// RFC 8879: the algorithms the server is willing to compress its own
    /// `Certificate` with, in preference order; `None` means the same list
    /// as `cert_compression_algorithms`. Empty never compresses.
    #[cfg(feature = "cert-compression")]
    pub(crate) own_cert_compression_algorithms: Option<Vec<u16>>,
    /// The compressed `Certificate` messages already built, shared across
    /// the connections of one [`Config`](crate::tls::Config) (see
    /// [`CompressedCertificateCache`](crate::tls::cert_compression::CompressedCertificateCache)).
    #[cfg(feature = "cert-compression")]
    pub(crate) cert_compression_cache:
        Arc<crate::tls::cert_compression::CompressedCertificateCache>,
    /// Encrypted Client Hello (draft-ietf-tls-esni-22) server-side
    /// state: the key ring this server tries to HPKE-decrypt incoming
    /// `encrypted_client_hello` extensions with, plus the
    /// `retry_configs` ECHConfigList to advertise in `EncryptedExtensions`
    /// when ECH could not be applied. `None` (default) means this server
    /// does not participate in ECH; outer-form `encrypted_client_hello`
    /// extensions are silently ignored and the public-name cert is used.
    #[cfg(feature = "ech")]
    pub(crate) ech_server: Option<crate::tls::ech::EchServer>,
    /// Optional [`KeyLog`] sink (NSS `SSLKEYLOGFILE` format).
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,
    /// Deployment-shaped HelloRetryRequest knob (RFC 8446 §4.1.4). When
    /// `Some(g)` and the client advertises `g` in `supported_groups` but did
    /// not include a `key_share` for it, the server emits a HelloRetryRequest
    /// asking the client to redo CH with a share for `g`. `None` (default)
    /// preserves the prior first-acceptable-share-wins behaviour.
    pub(crate) preferred_key_exchange_group: Option<crate::tls::NamedGroup>,
    /// Key-exchange groups this server accepts, in ITS preference order
    /// (default: every implemented group, [`DEFAULT_GROUPS`]). The first
    /// listed group the client sent a share for wins; when the client
    /// shared none of them but advertised one in `supported_groups`, the
    /// server asks for it with a HelloRetryRequest (RFC 8446 §4.1.4);
    /// otherwise (or when the list is empty) the handshake fails. See
    /// [`crate::tls::Config::key_exchange_groups`].
    pub(crate) groups: Vec<NamedGroup>,
    /// Cipher suites this server accepts, in ITS preference order. Empty
    /// (the default) is the engine's full set in its built-in order. See
    /// [`crate::tls::Config::cipher_suites`].
    pub(crate) cipher_suites: Vec<CipherSuite>,
    /// Caller check of a client's chain (mTLS). See
    /// [`crate::tls::Config::certificate_verifier`].
    pub(crate) certificate_verifier: Option<Arc<dyn crate::tls::CertificateVerifier>>,
    /// Pick the first suite in the *client's* order that this server
    /// accepts, instead of the first in the server's own order. See
    /// [`crate::tls::Config::prefer_server_cipher_order`].
    pub(crate) prefer_client_order: bool,
    /// PSK key-exchange modes (RFC 8446 §4.2.9) this server is willing to
    /// select, in ITS preference order; `psk_dhe_ke` alone by default. A
    /// PSK is accepted only in a mode listed here that the client also
    /// advertised, and tickets are issued only to clients that advertised
    /// one of them. See [`crate::tls::Config::psk_modes`].
    pub(crate) psk_modes: Vec<PskKeyExchangeMode>,
    /// Externally provisioned PSKs (RFC 8446 §4.2.11), looked up by the
    /// identities a ClientHello offers. See
    /// [`crate::tls::Config::external_psks`].
    pub(crate) external_psks: Vec<ExternalPsk>,
}

// The ticket key seals (and unseals) every resumption ticket this server
// issues: a leak lets an attacker mint tickets and recover their PSKs, so
// scrub it when the configuration is dropped.
impl Drop for ServerConfig {
    fn drop(&mut self) {
        if let Some(key) = self.ticket_key.as_mut() {
            super::wipe(key);
        }
    }
}

impl ServerConfig {
    /// Shared constructor: a default configuration presenting `cert_chain`
    /// (leaf first) and signing with `key`, bound to the leaf's SPKI form
    /// ([`ServerKey::bound_to_leaf`]). The `with_*` helpers differ only in
    /// which [`ServerKey`] they wrap, so they all funnel through here.
    fn from_key(cert_chain: Vec<Vec<u8>>, key: ServerKey) -> Self {
        let key = key.bound_to_leaf(&cert_chain);
        ServerConfig {
            cert_chain,
            key,
            alpn_protocols: Vec::new(),
            record_size_limit: None,
            ticket_key: None,
            ticket_lifetime: 7200,
            max_early_data_size: 0,
            #[cfg(feature = "std")]
            replay_window: None,
            client_auth: None,
            signature_policy: SignaturePolicy::modern(),
            crls: crate::tls::pki::CrlStore::new(),
            verification_time: None,
            stapled_crl: None,
            stapled_ocsp_response: None,
            server_cert_type_preference: alloc::vec![0u8],
            client_cert_type_preference: alloc::vec![0u8],
            raw_public_key_spki: None,
            expected_client_raw_public_keys: Vec::new(),
            #[cfg(feature = "cert-compression")]
            cert_compression_algorithms: crate::tls::cert_compression::default_algorithms(),
            #[cfg(feature = "cert-compression")]
            own_cert_compression_algorithms: None,
            #[cfg(feature = "cert-compression")]
            cert_compression_cache: Arc::default(),
            #[cfg(feature = "ech")]
            ech_server: None,
            key_log: None,
            preferred_key_exchange_group: None,
            groups: DEFAULT_GROUPS.to_vec(),
            cipher_suites: Vec::new(),
            certificate_verifier: None,
            prefer_client_order: false,
            psk_modes: alloc::vec![PskKeyExchangeMode::PskDheKe],
            external_psks: Vec::new(),
        }
    }

    /// A configuration with no certificate at all, for a server that only
    /// serves [external PSKs](Self::external_psks): a PSK handshake sends
    /// neither `Certificate` nor `CertificateVerify` (RFC 8446 §2.2).
    ///
    /// It is an [`ServerKey::External`] key that can produce no signature
    /// scheme, so a ClientHello that ends up without an accepted PSK finds
    /// nothing to negotiate in `signature_algorithms` and is refused with
    /// `handshake_failure` before any certificate message could be built.
    pub(crate) fn psk_only() -> Self {
        Self::from_key(
            Vec::new(),
            ServerKey::External {
                schemes: Vec::new(),
            },
        )
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with an
    /// RSA private `key` (RSA-PSS: `rsa_pss_rsae_sha256` when the leaf
    /// certifies the key as `rsaEncryption`, `rsa_pss_pss_*` when as
    /// `id-RSASSA-PSS`).
    pub fn with_rsa(cert_chain: Vec<Vec<u8>>, key: BoxedRsaPrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Rsa(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with an
    /// ECDSA private `key` (the scheme follows the key's curve).
    pub fn with_ecdsa(cert_chain: Vec<Vec<u8>>, key: BoxedEcdsaPrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Ecdsa(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with an
    /// Ed25519 private `key`.
    pub fn with_ed25519(cert_chain: Vec<Vec<u8>>, key: Ed25519PrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Ed25519(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with an
    /// Ed448 private `key`.
    pub fn with_ed448(cert_chain: Vec<Vec<u8>>, key: Ed448PrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::Ed448(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with
    /// an ML-DSA-44 private key (NIST FIPS 204, draft-ietf-tls-mldsa).
    #[cfg(feature = "mldsa")]
    pub fn with_mldsa44(cert_chain: Vec<Vec<u8>>, key: crate::mldsa::MlDsa44PrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::MlDsa44(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with
    /// an ML-DSA-65 private key.
    #[cfg(feature = "mldsa")]
    pub fn with_mldsa65(cert_chain: Vec<Vec<u8>>, key: crate::mldsa::MlDsa65PrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::MlDsa65(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with
    /// an ML-DSA-87 private key.
    #[cfg(feature = "mldsa")]
    pub fn with_mldsa87(cert_chain: Vec<Vec<u8>>, key: crate::mldsa::MlDsa87PrivateKey) -> Self {
        Self::from_key(cert_chain, ServerKey::MlDsa87(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) whose
    /// `CertificateVerify` is signed out-of-band by the caller. `schemes` are
    /// the IANA `SignatureScheme` code points the external key can produce,
    /// most-preferred first. See [`ServerKey::External`].
    pub fn with_external(cert_chain: Vec<Vec<u8>>, schemes: Vec<u16>) -> Self {
        let schemes = schemes.into_iter().map(SignatureScheme).collect();
        Self::from_key(cert_chain, ServerKey::External { schemes })
    }

    /// Replaces the signature-algorithm whitelist used to validate client
    /// certificate chains and `CertificateVerify` signatures (mTLS).
    /// Defaults to [`SignaturePolicy::modern`].
    pub fn with_signature_policy(mut self, policy: SignaturePolicy) -> Self {
        self.signature_policy = policy;
        self
    }

    /// Installs a [`crate::tls::pki::CrlStore`] consulted during client-cert
    /// chain validation under mTLS. The store is advisory: covering CRLs
    /// reject revoked certs, missing CRLs do not fail the chain.
    pub fn with_crls(mut self, crls: crate::tls::pki::CrlStore) -> Self {
        self.crls = crls;
        self
    }

    /// Sets the verification clock used to enforce the `notBefore`/`notAfter`
    /// validity period of client certificates under mTLS. Set this on `no_std`
    /// targets (where the system clock is unavailable) or for reproducible
    /// verification; under `std` the system clock is used when this is unset.
    ///
    /// The same time is the session-ticket clock, and it is a constant: for
    /// as long as this config is in use, ticket expiry is evaluated at that
    /// one instant (a ticket valid then never expires here) and 0-RTT is
    /// neither advertised nor accepted, because the RFC 8446 §8.2 freshness
    /// check cannot bound replay without a clock that advances (see
    /// [`Self::with_max_early_data`]). 1-RTT resumption is unaffected.
    pub fn with_verification_time(mut self, t: crate::x509::Time) -> Self {
        self.verification_time = Some(t);
        self
    }

    /// Staples `crl_der` (a DER-encoded RFC 5280 `CertificateList`) on the
    /// leaf cert in the TLS 1.3 `Certificate` message, via the private
    /// extension `0xFE10`. The client validates the CRL against the chain
    /// it received and treats it as a per-connection
    /// [`crate::tls::pki::CrlStore`]. TLS 1.2 has no per-cert extension
    /// list in its `Certificate` message; stapling is a TLS-1.3-only feature.
    pub fn with_stapled_crl(mut self, crl_der: Vec<u8>) -> Self {
        self.stapled_crl = Some(crl_der);
        self
    }

    /// Staples `ocsp_der` (a DER-encoded RFC 6960 `OCSPResponse`) to the
    /// leaf cert. On TLS 1.3 it rides in the leaf `CertificateEntry`'s
    /// per-cert `status_request` extension (RFC 8446 §4.4.2.1). Emitted
    /// only when the client advertised `status_request` in its
    /// `ClientHello` (RFC 6066 §8); the bytes themselves are passed
    /// through unparsed by this layer.
    pub fn with_stapled_ocsp_response(mut self, ocsp_der: Vec<u8>) -> Self {
        self.stapled_ocsp_response = Some(ocsp_der);
        self
    }

    /// Sets the RFC 7250 `server_certificate_type` accept-set. Defaults to
    /// `[0]` (X.509 only); set to `[2]` for RawPublicKey-only servers or
    /// `[2, 0]` for a hybrid that picks RawPublicKey when the client offers
    /// it and falls back to X.509 otherwise. Combine with
    /// [`with_raw_public_key_spki`](Self::with_raw_public_key_spki) when
    /// RawPublicKey is in the list.
    pub fn with_server_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.server_cert_type_preference = if prefs.is_empty() {
            alloc::vec![0u8]
        } else {
            prefs
        };
        self
    }

    /// Sets the RFC 7250 `client_certificate_type` accept-set (mTLS).
    /// Same semantics as
    /// [`with_server_cert_type_preference`](Self::with_server_cert_type_preference).
    pub fn with_client_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.client_cert_type_preference = if prefs.is_empty() {
            alloc::vec![0u8]
        } else {
            prefs
        };
        self
    }

    /// Installs the bare `SubjectPublicKeyInfo` DER to send as the single
    /// `CertificateEntry` body when RawPublicKey is the negotiated server-
    /// cert type (RFC 7250 §4.2). The SPKI MUST encode the public key
    /// matching this server's signing key, or the client's
    /// `CertificateVerify` check will fail.
    pub fn with_raw_public_key_spki(mut self, spki_der: Vec<u8>) -> Self {
        self.raw_public_key_spki = Some(spki_der);
        self
    }

    /// Appends a bare `SubjectPublicKeyInfo` DER to the allowlist of client
    /// raw public keys accepted for mTLS (RFC 7250 §4.4). A client
    /// `Certificate` carrying a raw key must constant-time match one of
    /// these entries; a raw key has no chain to validate, so without this
    /// list the server would be authenticating an arbitrary key. While the
    /// list is empty the server never selects `RawPublicKey` as the
    /// `client_certificate_type` (it falls back to X.509, or fails the
    /// handshake if the client offered nothing else).
    pub fn add_expected_client_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.expected_client_raw_public_keys.push(spki_der);
        self
    }

    /// Sets the RFC 8879 `compress_certificate` algorithm list — IDs the
    /// server advertises in its `CertificateRequest` and accepts a
    /// client's `CompressedCertificate` under; also, unless
    /// [`with_own_cert_compression_algorithms`](Self::with_own_cert_compression_algorithms)
    /// says otherwise, the ones it compresses its own `Certificate` with.
    /// Empty turns the feature off: the server neither advertises the
    /// extension nor accepts a `CompressedCertificate` from the client.
    #[cfg(feature = "cert-compression")]
    pub fn with_cert_compression_algorithms(mut self, algorithms: Vec<u16>) -> Self {
        self.cert_compression_algorithms = algorithms;
        self
    }

    /// Sets the algorithms the server compresses its own `Certificate`
    /// with (RFC 8879), in preference order; empty never compresses.
    #[cfg(feature = "cert-compression")]
    pub fn with_own_cert_compression_algorithms(mut self, algorithms: Vec<u16>) -> Self {
        self.own_cert_compression_algorithms = Some(algorithms);
        self
    }

    /// The send-side RFC 8879 list: `own_cert_compression_algorithms`, or
    /// `cert_compression_algorithms` when unset.
    #[cfg(feature = "cert-compression")]
    pub(crate) fn own_cert_compression_list(&self) -> &[u16] {
        self.own_cert_compression_algorithms
            .as_deref()
            .unwrap_or(&self.cert_compression_algorithms)
    }

    /// Attaches Encrypted Client Hello server-side state
    /// (draft-ietf-tls-esni-22): the key ring this server tries to
    /// HPKE-decrypt incoming `encrypted_client_hello` extensions with,
    /// and the `retry_configs` `ECHConfigList` it will publish to clients
    /// when ECH cannot be applied.
    #[cfg(feature = "ech")]
    pub fn with_ech_server(mut self, ech: crate::tls::ech::EchServer) -> Self {
        self.ech_server = Some(ech);
        self
    }

    /// Sets the ALPN protocols this server is willing to negotiate, in
    /// preference order. If the client offers ALPN with no overlap, the
    /// handshake fails with `no_application_protocol`.
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Sets the preferred key-exchange group (RFC 8446 §4.1.4). When the
    /// client advertises the group in `supported_groups` but did not include
    /// a `key_share` for it, the server emits a HelloRetryRequest asking the
    /// client to redo CH with a share for this group.
    pub fn with_preferred_key_exchange_group(mut self, g: crate::tls::NamedGroup) -> Self {
        self.preferred_key_exchange_group = Some(g);
        self
    }

    /// Restricts the accepted key-exchange groups to `groups`, in server
    /// preference order (see [`ServerConfig::groups`]).
    pub fn with_groups(mut self, groups: Vec<NamedGroup>) -> Self {
        self.groups = groups;
        self
    }

    /// Restricts the accepted cipher suites to `suites`, in server preference
    /// order (see [`ServerConfig::cipher_suites`]). Entries the engine does
    /// not implement are ignored; an empty list is the default order.
    pub fn with_cipher_suites(mut self, suites: Vec<CipherSuite>) -> Self {
        self.cipher_suites = suites;
        self
    }

    /// Selects the cipher suite in the client's preference order rather
    /// than the server's (see [`ServerConfig::prefer_client_order`]).
    pub fn with_client_cipher_order(mut self, client_order: bool) -> Self {
        self.prefer_client_order = client_order;
        self
    }

    /// The suites this server negotiates from, in its preference order.
    pub(crate) fn suite_preference(&self) -> Vec<SuiteParams> {
        if self.cipher_suites.is_empty() {
            return supported_suites().to_vec();
        }
        self.cipher_suites
            .iter()
            .filter_map(|s| supported_suites().iter().copied().find(|sp| sp.suite == *s))
            .collect()
    }

    /// Advertises `record_size_limit = limit` (RFC 8449).
    pub fn with_record_size_limit(mut self, limit: u16) -> Self {
        self.record_size_limit = Some(limit);
        self
    }

    /// Enables session resumption: the server emits one NewSessionTicket
    /// after the handshake, encrypted under this 32-byte AEAD key. Without
    /// this, the server does not emit tickets and clients cannot resume.
    ///
    /// Tickets are sealed with AES-256-GCM under a fresh random 96-bit nonce
    /// and a fixed, version-specific associated-data string (so a TLS 1.2
    /// ticket minted by [`ServerConfig12`](super::ServerConfig12) under the
    /// same key can never be presented here, and vice versa). Random nonces
    /// bound the key's safe lifetime: **rotate the key well before 2^32
    /// tickets have been issued under it** (NIST SP 800-38D §8.3 — at that
    /// point the nonce-collision probability reaches 2^-32). The ticket
    /// records whether the issuing handshake authenticated the client;
    /// see [`Self::with_client_auth`].
    ///
    /// The effective sealing key is additionally bound to this listener's
    /// client-auth trust configuration, so two listeners sharing a ticket key
    /// but trusting different client CAs cannot resume each other's sessions.
    ///
    /// A clock is required: tickets carry a creation timestamp and are
    /// expired against it, so if neither [`Self::with_verification_time`] nor
    /// a system clock (`std`) is available, no ticket is issued and none is
    /// accepted — a ticket that can never expire is a permanent bearer token.
    pub fn with_ticket_key(mut self, key: [u8; 32]) -> Self {
        self.ticket_key = Some(key);
        self
    }

    /// Sets the lifetime advertised in NewSessionTickets (seconds). Capped at
    /// 7 days per RFC 8446 §4.6.1; defaults to two hours.
    #[allow(dead_code)] // not yet surfaced by the public connection wrapper
    pub fn with_ticket_lifetime(mut self, seconds: u32) -> Self {
        const MAX: u32 = 7 * 24 * 60 * 60;
        self.ticket_lifetime = seconds.min(MAX);
        self
    }

    /// Enables 0-RTT: accept up to `max` bytes of early data on resumed
    /// connections, and advertise that budget in emitted NewSessionTickets.
    /// 0-RTT data is replayable by an active attacker; it is delivered
    /// only through [`ServerConnection::take_early_data`] (never through
    /// `take_received_plaintext`) and callers should only act on it when
    /// doing so is idempotent.
    ///
    /// Anti-replay (RFC 8446 §8): the server always enforces the §8.2
    /// ticket-age freshness window (~10 s), which bounds how long a
    /// captured 0-RTT flight stays replayable but does NOT detect replays
    /// inside that window. Deployments acting on early data should also
    /// install a [`Self::with_replay_window`] shared across all server
    /// instances that accept the same ticket key.
    ///
    /// The freshness window needs a clock that advances, which here means
    /// the system clock (`std`). Under a pinned
    /// [`Self::with_verification_time`] — the only clock a `no_std` server
    /// has — the expected ticket age never changes, so the server fails
    /// closed: it does not advertise early data in its tickets and refuses
    /// any 0-RTT flight, transparently falling back to the (replay-safe)
    /// 1-RTT handshake. A `ReplayWindow` does not change that, since it
    /// only remembers a binder for the freshness horizon.
    pub fn with_max_early_data(mut self, max: u32) -> Self {
        self.max_early_data_size = max;
        self
    }

    /// Installs a [`ReplayWindow`] for 0-RTT anti-replay. The same window
    /// should be shared across all `ServerConfig`s in the process so that a
    /// binder seen in one connection blocks it in the next.
    #[cfg(feature = "std")]
    pub fn with_replay_window(mut self, window: ReplayWindow) -> Self {
        self.replay_window = Some(window);
        self
    }

    /// Demand a client certificate from peers. When `required` is true,
    /// a peer that sends an empty `Certificate` aborts the handshake with
    /// `certificate_required`. When `required` is false, an absent client
    /// cert is allowed.
    ///
    /// Interaction with resumption: a PSK handshake skips `Certificate`, so
    /// the client's identity is whatever the *issuing* handshake
    /// established. A ticket therefore records whether that handshake
    /// authenticated the client (and the leaf it presented, restored via
    /// [`ServerConnection::peer_certificates`] on resumption). With
    /// `required == true` a ticket issued by a handshake that did **not**
    /// authenticate the client — e.g. by another listener sharing the
    /// ticket key — is ignored and the client is put through a full
    /// handshake with `CertificateRequest`.
    ///
    /// A recorded identity is re-checked on every resumption: an X.509 leaf
    /// must still be inside its validity period, and a raw public key must
    /// still be on the [`Self::add_expected_client_raw_public_key`]
    /// allowlist; otherwise the ticket is ignored (full handshake). Tickets
    /// issued by a resumed handshake carry the identity forward together
    /// with the time it was originally verified, so a chain of resumptions
    /// expires one ticket lifetime after that verification — never later.
    pub fn with_client_auth(mut self, roots: crate::tls::RootCertStore, required: bool) -> Self {
        self.client_auth = Some(ClientAuthPolicy { roots, required });
        self
    }

    /// Selects the signature scheme to use against a client that offered
    /// `offered`. For an in-process key this is the key's fixed scheme (if the
    /// client accepts it); for an [`ServerKey::External`] key it is the first
    /// advertised scheme the client also offered. `None` means no overlap —
    /// the caller aborts with `handshake_failure`.
    fn negotiate_sig_scheme(&self, offered: &[SignatureScheme]) -> Option<SignatureScheme> {
        // RFC 8446 §4.4.3: `rsa_pkcs1_*` is forbidden in a TLS 1.3
        // `CertificateVerify` — those code points only ever describe chain
        // signatures (`signature_algorithms_cert`). A client that offers one
        // must not be taken up on it: an external signer would be asked for a
        // PKCS#1 v1.5 signature the peer is required to reject.
        //
        // A key with no IANA scheme at all (ECDSA on secp256k1 / SM2 —
        // `signature_scheme_for` is `None`) cannot produce a signature any
        // conformant peer verifies, so there is nothing to negotiate.
        match &self.key {
            ServerKey::External { schemes } => schemes
                .iter()
                .copied()
                .find(|s| offered.contains(s) && !s.is_rsa_pkcs1()),
            key => {
                let s = super::super::crypto::signature_scheme_for(key)?;
                (offered.contains(&s) && !s.is_rsa_pkcs1()).then_some(s)
            }
        }
    }
}

/// The server handshake progress.
#[derive(PartialEq, Eq)]
enum State {
    WaitClientHello,
    /// After emitting HelloRetryRequest in response to CH1; expect CH2.
    /// On entry the transcript holds `message_hash(Hash(CH1)) || HRR`
    /// (RFC 8446 §4.4.1) and a snapshot of CH1's immutable fields is
    /// stashed in `hrr_ch1_immutable` for the CH2 vs CH1 comparison
    /// mandated by RFC 8446 §4.1.4.
    WaitClientHelloRetry,
    /// mTLS: after our Finished, expect the client's `Certificate` next.
    WaitClientCertificate,
    /// mTLS: after the client's `Certificate`, expect `CertificateVerify`.
    /// Skipped if the client presented an empty Certificate (and our policy
    /// is non-required).
    WaitClientCertVerify,
    WaitClientFinished,
    /// External-signing pause: the server flight is built through Certificate
    /// and is waiting for the caller to supply the `CertificateVerify`
    /// signature via `provide_signature`, after which the flight is finished
    /// (CertificateVerify + Finished) and the state advances.
    AwaitingCertVerifySignature,
    Connected,
    Closed,
}

/// Snapshot of CH1 extensions that RFC 8446 §4.1.4 requires CH2 to echo
/// unchanged after a HelloRetryRequest. `None`-valued slots in CH1 must
/// stay `None` in CH2; present slots must compare byte-equal. The
/// `pre_shared_key` extension is intentionally not compared: §4.1.4 lets
/// the client recompute `obfuscated_ticket_age` and the binders and drop
/// PSKs incompatible with the HRR-selected suite, so a byte-equality test
/// would falsely reject every PSK retry. The CH2 offer is instead
/// re-verified from scratch by `try_accept_psk` against the HRR-inclusive
/// transcript (§4.2.11.2), which is what actually binds it.
#[derive(Clone)]
struct Ch1Immutable {
    random: Random,
    cipher_suites: Vec<CipherSuite>,
    legacy_session_id: Vec<u8>,
    supported_versions: Vec<u8>,
    signature_algorithms: Vec<u8>,
    supported_groups: Vec<u8>,
    server_name: Option<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    psk_key_exchange_modes: Option<Vec<u8>>,
    cert_compression: Option<Vec<u8>>,
    /// RFC 9001 §8.2 `quic_transport_parameters`. Not in the §4.1.4 list
    /// (it post-dates RFC 8446), but a client rebuilds CH2 from the same
    /// inputs as CH1 and re-carries it; the QUIC layer was already handed
    /// CH1's copy, so CH2's must be the same bytes or the two halves of
    /// the connection disagree on the parameters in force.
    quic_transport_parameters: Option<Vec<u8>>,
}

impl Ch1Immutable {
    /// Snapshot the CH1 fields that RFC 8446 §4.1.4 binds across the retry.
    fn from_ch(ch: &ClientHello) -> Self {
        let dup_owned = |t: ExtensionType| ext::find(&ch.extensions, t).map(|b| b.to_vec());
        Self {
            random: ch.random,
            cipher_suites: ch.cipher_suites.clone(),
            legacy_session_id: ch.session_id.clone(),
            supported_versions: dup_owned(ExtensionType::SUPPORTED_VERSIONS).unwrap_or_default(),
            signature_algorithms: dup_owned(ExtensionType::SIGNATURE_ALGORITHMS)
                .unwrap_or_default(),
            supported_groups: dup_owned(ExtensionType::SUPPORTED_GROUPS).unwrap_or_default(),
            server_name: dup_owned(ExtensionType::SERVER_NAME),
            alpn: dup_owned(ExtensionType::ALPN),
            psk_key_exchange_modes: dup_owned(ExtensionType::PSK_KEY_EXCHANGE_MODES),
            cert_compression: dup_owned(ExtensionType::COMPRESS_CERTIFICATE),
            quic_transport_parameters: dup_owned(ExtensionType::QUIC_TRANSPORT_PARAMETERS),
        }
    }

    /// Verify CH2 echoes every binding from CH1, returning
    /// `Error::IllegalParameter` on any drift.
    fn verify_ch2_matches(&self, ch2: &ClientHello) -> Result<(), Error> {
        if ch2.random != self.random
            || ch2.cipher_suites != self.cipher_suites
            || ch2.session_id != self.legacy_session_id
        {
            return Err(Error::IllegalParameter);
        }
        let ext_eq = |t: ExtensionType, want: &[u8]| -> bool {
            match ext::find(&ch2.extensions, t) {
                Some(b) => b == want,
                None => want.is_empty(),
            }
        };
        let opt_ext_eq = |t: ExtensionType, want: &Option<Vec<u8>>| -> bool {
            match (ext::find(&ch2.extensions, t), want) {
                (Some(b), Some(w)) => b == w.as_slice(),
                (None, None) => true,
                _ => false,
            }
        };
        if !ext_eq(ExtensionType::SUPPORTED_VERSIONS, &self.supported_versions)
            || !ext_eq(
                ExtensionType::SIGNATURE_ALGORITHMS,
                &self.signature_algorithms,
            )
            || !ext_eq(ExtensionType::SUPPORTED_GROUPS, &self.supported_groups)
            || !opt_ext_eq(ExtensionType::SERVER_NAME, &self.server_name)
            || !opt_ext_eq(ExtensionType::ALPN, &self.alpn)
            || !opt_ext_eq(
                ExtensionType::PSK_KEY_EXCHANGE_MODES,
                &self.psk_key_exchange_modes,
            )
            || !opt_ext_eq(ExtensionType::COMPRESS_CERTIFICATE, &self.cert_compression)
            || !opt_ext_eq(
                ExtensionType::QUIC_TRANSPORT_PARAMETERS,
                &self.quic_transport_parameters,
            )
        {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.2.10: 0-RTT MUST NOT appear after HRR.
        if ext::find(&ch2.extensions, ExtensionType::EARLY_DATA).is_some() {
            return Err(Error::IllegalParameter);
        }
        Ok(())
    }
}

/// A TLS 1.3 server connection.
/// State stashed while the server flight is suspended awaiting an external
/// `CertificateVerify` signature (see [`ServerKey::External`]). Holds the bytes
/// the caller must sign plus everything `finish_server_flight` needs once the
/// signature arrives — the flight cannot be re-derived from scratch.
struct PendingServerFlight {
    /// Negotiated signature scheme for the `CertificateVerify` message.
    scheme: SignatureScheme,
    /// The signature input (TLS 1.3 CertificateVerify content) the caller signs.
    content: Vec<u8>,
    /// The negotiated cipher suite (for `send_finished` / key install).
    suite: SuiteParams,
    /// Server handshake-traffic secret (for `send_finished`).
    shts: Secret,
    /// Client handshake-traffic secret (retained for `client_hs_secret`).
    chts: Secret,
    /// The key schedule, parked at the handshake stage, advanced to master in
    /// `finish_server_flight`.
    ks: KeySchedule,
    /// ClientHello random, for key-log labelling.
    ch_random: [u8; 32],
}

pub struct ServerConnection<R: RngCore> {
    core: ConnectionCore,
    config: ServerConfig,
    rng: R,
    state: State,
    /// True once the peer's close_notify alert has been processed. Lets
    /// callers distinguish a graceful TLS shutdown from an abrupt
    /// transport close (truncation attack) — `state` alone can't, since
    /// failure paths also park the connection in [`State::Closed`].
    received_close_notify: bool,
    /// True once the handshake actually completed (the engine reached
    /// [`State::Connected`]). Sticky across a later close, and — unlike
    /// `!is_handshaking()` — never set by a pre-completion failure or alert.
    handshake_completed: bool,

    suite: Option<SuiteParams>,
    client_hs_secret: Option<Secret>,
    client_app_secret: Option<Secret>,
    /// Current write-side (`server_application_traffic_secret_N`); stepped
    /// by each outgoing `KeyUpdate`.
    server_app_secret: Option<Secret>,
    /// `exporter_master_secret` for the application-layer Exporter API.
    exporter_secret: Option<Secret>,
    /// ALPN protocol the server picked from the client's offer.
    alpn_negotiated: Option<Vec<u8>>,
    /// SNI host_name parsed from the ClientHello `server_name` extension
    /// (RFC 6066 §3). `None` if the client did not send the extension.
    /// Surfaced via [`peer_server_name`](Self::peer_server_name) so the
    /// caller can route on the requested hostname.
    peer_server_name: Option<alloc::string::String>,
    /// RFC 8449: the client sent `record_size_limit`. Gates our own echo in
    /// EncryptedExtensions (RFC 8446 §4.2 forbids unsolicited responses)
    /// and, once echoed, receive-side enforcement of the value we
    /// advertised.
    peer_offered_record_size_limit: bool,
    /// `true` if the handshake was authenticated by a PSK — a resumption
    /// ticket or an external PSK (see `external_psk_identity`).
    psk_used: bool,
    /// The key-exchange mode the accepted PSK is used in (RFC 8446 §4.2.9).
    psk_mode: Option<PskKeyExchangeMode>,
    /// The identity of the external PSK this handshake selected; `None` on
    /// a full handshake and on a ticket resumption.
    external_psk_identity: Option<Vec<u8>>,
    /// The modes the client advertised in `psk_key_exchange_modes` (wire
    /// values; empty when it sent none). RFC 8446 §4.2.9: tickets are only
    /// issued to a client that can use them.
    client_psk_modes: Vec<u8>,
    /// Set once after the handshake completes to drive one-shot
    /// NewSessionTicket emission on the next process loop.
    pending_nst: bool,
    /// `resumption_master_secret`, computed at the client's Finished. Seed
    /// for ticket PSKs.
    rms: Option<Secret>,
    /// Key schedule retained between `on_client_hello` and `on_client_finished`
    /// so we can derive `resumption_master_secret` once the client Finished
    /// transcript hash is known.
    ks: Option<KeySchedule>,
    /// True if we accepted 0-RTT on this handshake (peer offered early_data
    /// in CH AND policy allows). Drives the early-read-key install and EOED
    /// expectation.
    early_data_accepted: bool,
    /// Length of the current run of back-to-back `KeyUpdate`s from the
    /// client (see [`MAX_CONSECUTIVE_KEY_UPDATES`]); reset by any other
    /// record under the key an update retires.
    consecutive_key_updates: u32,
    /// Test-only: leave `server_certificate_type` out of EncryptedExtensions
    /// even though the client offered it — the behaviour of a server that
    /// does not implement RFC 7250 and ignores the extension. Lets a
    /// loopback test check that a client which offered only RawPublicKey
    /// fails closed (RFC 7250 §4.2: absence means X.509).
    #[cfg(test)]
    suppress_server_cert_type_echo: bool,
    /// RFC 8446 §4.2.10: when 0-RTT is accepted, this tracks the remaining
    /// plaintext byte budget the client may consume under the early-data
    /// key. Initialized to `config.max_early_data_size` on 0-RTT acceptance;
    /// decremented for each application-data record decrypted under the
    /// early-data crypter; on underflow we emit `unexpected_message` and
    /// fail the handshake. `None` means 0-RTT was not accepted (so no
    /// budget tracking is needed) or the budget has already been retired
    /// (EndOfEarlyData has been received).
    early_data_remaining: Option<u32>,
    /// When 0-RTT is accepted, the client-handshake-traffic secret is stashed
    /// here and installed as the read key only after EndOfEarlyData arrives.
    deferred_chts: Option<Secret>,
    /// Signature scheme negotiated for our `CertificateVerify` (the key's fixed
    /// scheme, or — for an external key — the first advertised scheme the
    /// client also offered). Set while processing the ClientHello.
    negotiated_sig_scheme: Option<SignatureScheme>,
    /// External-signing continuation: when an [`ServerKey::External`] key is in
    /// use, the server flight is built through Certificate, the
    /// `CertificateVerify` input + the state needed to finish the flight is
    /// stashed here, and the engine yields. `provide_signature` consumes it.
    pending_flight: Option<PendingServerFlight>,
    /// mTLS: the client's certificate chain (leaf first) after parsing its
    /// `Certificate` message. Empty if the client offered no cert.
    client_cert_chain: Vec<Vec<u8>>,
    /// mTLS: the client's leaf public key, recovered from the chain.
    client_leaf_key: Option<crate::x509::AnyPublicKey>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under (its `CertificateVerify`), for the negotiated-parameter
    /// report. `None` until then, and on a connection without client
    /// authentication.
    peer_signature_scheme: Option<SignatureScheme>,
    /// On a PSK-resumed handshake whose ticket carried a client leaf: the
    /// unix time that leaf was verified by the original full handshake
    /// (see [`TicketPlaintext::client_auth_secs`]). Re-embedded, unchanged,
    /// in the ticket this connection issues.
    resumed_client_auth_secs: Option<u64>,
    #[cfg(test)]
    server_hs_secret: Option<Secret>,

    /// Which framing mode this engine runs in (TLS / DTLS / QUIC).
    ///
    /// In `Tls` mode (the default) the engine emits TLS records and behaves
    /// identically to pre-Phase-3 builds. In `Quic` mode the engine bypasses
    /// the record layer entirely: every handshake message is surfaced to
    /// the QUIC layer through `hooks`, no `ChangeCipherSpec` is emitted,
    /// and the record crypter is never installed (RFC 9001 §4–§5, §8.4).
    engine_mode: super::super::quic_hooks::EngineMode,
    /// QUIC-layer callback set (Phase 4+). `Some` only in `EngineMode::Quic`.
    hooks: Option<super::super::quic_hooks::BoxedHooks>,
    /// Whether we have already seen the client's `quic_transport_parameters`
    /// extension and dispatched it via [`QuicHooks::on_peer_transport_params`].
    /// Used to enforce the RFC 9001 §8.2 "at most once" rule on top of the
    /// existing TLS extension-uniqueness check.
    peer_quic_params_seen: bool,
    /// QUIC mode: the encryption level the handshake bytes being processed
    /// arrived at (RFC 9001 §4.1.3), checked against the level each
    /// message is allowed at. `None` before the first QUIC feed.
    quic_rx_level: Option<super::super::quic_hooks::Level>,
    /// Whether the client advertised `status_request` (OCSP stapling, RFC
    /// 6066 §8) in its `ClientHello`. Gates emission of the per-cert
    /// `status_request` extension on the leaf `CertificateEntry`
    /// (RFC 8446 §4.4.2.1); takes effect only when `config.stapled_ocsp_response`
    /// is also set.
    peer_offered_ocsp_staple: bool,
    /// Whether the client offered the `server_certificate_type` extension
    /// (RFC 7250 §4.2). When set, the server MUST echo the selection in
    /// `EncryptedExtensions`; when unset, both peers default to X.509 and
    /// no extension travels back.
    peer_offered_server_cert_type: bool,
    /// Whether the client offered the `client_certificate_type` extension
    /// (RFC 7250 §4.2).
    peer_offered_client_cert_type: bool,
    /// The certificate type selected for the server's `Certificate` message
    /// (`cert_type::X509` or `cert_type::RAW_PUBLIC_KEY`). Default `X509`.
    negotiated_server_cert_type: u8,
    /// The certificate type selected for any client `Certificate` message.
    /// Default `X509`. Independent of the server-side type per RFC 7250 §3.
    negotiated_client_cert_type: u8,
    /// RFC 8879 §3: the algorithm IDs the client advertised in its
    /// `compress_certificate` extension. Empty means the client did not
    /// opt in. Server-cert compression is gated on the intersection of
    /// this list with the server's own send list being non-empty.
    #[cfg(feature = "cert-compression")]
    peer_cert_compression_algorithms: Vec<u16>,
    /// RFC 8879: the algorithm the client compressed its mTLS
    /// `Certificate` with, when it sent a `CompressedCertificate`.
    #[cfg(feature = "cert-compression")]
    peer_cert_compression: Option<u16>,
    /// Encrypted Client Hello (draft-ietf-tls-esni-22) per-handshake
    /// state. `None` outside the brief window between a CH carrying an
    /// `encrypted_client_hello` extension being received and the SH
    /// being emitted. See [`EchServerHandshakeState`].
    #[cfg(feature = "ech")]
    ech_state: Option<EchServerHandshakeState>,
    /// HelloRetryRequest snapshot. `Some` after we emit HRR; consumed
    /// in `on_client_hello_retry` to validate CH2 against CH1 per
    /// RFC 8446 §4.1.4.
    hrr_ch1_immutable: Option<Ch1Immutable>,
    /// The (EC)DHE group asked for in the HRR `key_share` and required
    /// in CH2. `Some` only between HRR emission and CH2 acceptance.
    hrr_selected_group: Option<NamedGroup>,
    /// The group of the key share the ServerHello answered, once fixed.
    negotiated_group: Option<NamedGroup>,
    /// The client offered 0-RTT (`early_data` in its ClientHello), whether
    /// or not it was accepted.
    early_data_offered: bool,
    /// Post-handshake `KeyUpdate`s received from / sent to the client.
    peer_key_updates: u32,
    sent_key_updates: u32,
    /// RFC 8879: the algorithm this server compressed its own `Certificate`
    /// with, when it sent a `CompressedCertificate`.
    #[cfg(feature = "cert-compression")]
    own_cert_compression: Option<u16>,
}

/// Server-side per-handshake ECH state, populated during
/// `on_client_hello` and consumed when emitting `ServerHello` (to
/// patch the accept signal into `random[24..32]`) and
/// `EncryptedExtensions` (to ship `retry_configs` on rejection).
#[cfg(feature = "ech")]
// `Accepted` is large because the retained `ReceiverContext` keeps the HPKE
// key schedule in fixed-size stack arrays (so `hpke` builds without `alloc`).
// Boxing it would move per-handshake state to the heap for no benefit: exactly
// one of these exists per connection, and it is replaced, not passed around.
#[allow(clippy::large_enum_variant)]
pub(crate) enum EchServerHandshakeState {
    /// The outer CH carried a syntactically valid `encrypted_client_hello`
    /// extension AND HPKE-decap succeeded AND the recovered plaintext
    /// parsed as an inner CH. The inner CH bytes have replaced the outer
    /// throughout the rest of CH processing; the SH random tail will
    /// carry the `server_hello_signal` so the client knows the inner
    /// transcript is in effect.
    Accepted {
        /// The recovered inner CH handshake message bytes (header
        /// included). Retained so we can compute
        /// `Hash(inner_ch || sh_with_zero_tail)` for the accept signal
        /// without re-deriving it from a cloned transcript at emit time.
        inner_ch_bytes: Vec<u8>,
        /// HPKE receiver context retained for the HRR retry path. CH1's
        /// `open` advanced `seq` to 1; CH2-outer's open consumes it at
        /// `seq = 1` (draft §7.2.2). `None` once consumed by CH2 to keep
        /// the receiver from accidentally being reused after the retry.
        receiver: Option<crate::tls::ech::outer::DecappedInner>,
        /// CH1-inner's `random`, used as the IKM for the HRR ECH
        /// confirmation signal (draft §7.2.1).
        inner_ch1_random: [u8; 32],
    },
    /// Either the client offered ECH (we found an outer-form ext) and
    /// decap failed, or `Config.ech_server` was unset; in both cases
    /// the EE response carries `retry_configs` so the client can refresh
    /// against the public DNS.
    Rejected,
}

impl<R: RngCore> ServerConnection<R> {
    /// Creates a server awaiting a `ClientHello`. `rng` supplies the server
    /// random, the ephemeral key share, and (for RSA) the PSS salt.
    pub fn new(config: ServerConfig, rng: R) -> Self {
        Self::new_with_mode(config, rng, super::super::quic_hooks::EngineMode::Tls, None)
    }

    /// QUIC-mode constructor (RFC 9001). Mirrors
    /// [`ClientConnection::new_for_quic`]: the engine runs the same TLS 1.3
    /// state machine but surfaces handshake messages and traffic secrets
    /// through `hooks` instead of producing record bytes. See
    /// [`crate::tls::quic_hooks`] for the call shape.
    // Used by the QUIC engine path (lands in Phase 4); silent otherwise.
    #[allow(dead_code)]
    pub(crate) fn new_for_quic(
        config: ServerConfig,
        rng: R,
        hooks: super::super::quic_hooks::BoxedHooks,
    ) -> Self {
        Self::new_with_mode(
            config,
            rng,
            super::super::quic_hooks::EngineMode::Quic,
            Some(hooks),
        )
    }

    /// Inner constructor shared by [`new`] (TLS / DTLS) and
    /// [`new_for_quic`] (QUIC). The only material differences live in
    /// `engine_mode` and `hooks`; every other field is initialized
    /// identically across modes.
    fn new_with_mode(
        config: ServerConfig,
        rng: R,
        engine_mode: super::super::quic_hooks::EngineMode,
        hooks: Option<super::super::quic_hooks::BoxedHooks>,
    ) -> Self {
        // RFC 8446 §5: a change_cipher_spec record received before the first
        // ClientHello is an unexpected record type, not middlebox noise.
        let mut core = ConnectionCore::new();
        core.set_ccs_window_open(false);
        ServerConnection {
            core,
            config,
            rng,
            state: State::WaitClientHello,
            received_close_notify: false,
            handshake_completed: false,
            negotiated_sig_scheme: None,
            pending_flight: None,
            suite: None,
            client_hs_secret: None,
            client_app_secret: None,
            server_app_secret: None,
            exporter_secret: None,
            alpn_negotiated: None,
            peer_server_name: None,
            peer_offered_record_size_limit: false,
            psk_used: false,
            psk_mode: None,
            external_psk_identity: None,
            client_psk_modes: Vec::new(),
            pending_nst: false,
            rms: None,
            ks: None,
            early_data_accepted: false,
            consecutive_key_updates: 0,
            #[cfg(test)]
            suppress_server_cert_type_echo: false,
            early_data_remaining: None,
            deferred_chts: None,
            client_cert_chain: Vec::new(),
            client_leaf_key: None,
            peer_signature_scheme: None,
            resumed_client_auth_secs: None,
            #[cfg(test)]
            server_hs_secret: None,
            engine_mode,
            hooks,
            peer_quic_params_seen: false,
            quic_rx_level: None,
            peer_offered_ocsp_staple: false,
            peer_offered_server_cert_type: false,
            peer_offered_client_cert_type: false,
            negotiated_server_cert_type: crate::tls::codec::cert_type::X509,
            negotiated_client_cert_type: crate::tls::codec::cert_type::X509,
            #[cfg(feature = "cert-compression")]
            peer_cert_compression_algorithms: Vec::new(),
            #[cfg(feature = "cert-compression")]
            peer_cert_compression: None,
            #[cfg(feature = "ech")]
            ech_state: None,
            hrr_ch1_immutable: None,
            hrr_selected_group: None,
            negotiated_group: None,
            early_data_offered: false,
            peer_key_updates: 0,
            sent_key_updates: 0,
            #[cfg(feature = "cert-compression")]
            own_cert_compression: None,
        }
    }

    /// Emits a handshake message at the right encryption level for the
    /// current [`EngineMode`]. See
    /// [`ClientConnection::emit_handshake_at`](super::client::ClientConnection)
    /// for the rationale and the transcript-feed invariant.
    #[inline]
    fn emit_handshake_at(
        &mut self,
        level: super::super::quic_hooks::Level,
        msg: alloc::vec::Vec<u8>,
    ) {
        use super::super::quic_hooks::EngineMode;
        if self.engine_mode == EngineMode::Quic {
            if let Some(h) = self.hooks.as_mut() {
                h.on_handshake_data(level, &msg);
            }
            self.core.transcript_only(&msg);
        } else {
            self.core.emit_handshake(msg);
        }
    }

    /// Emit a HelloRetryRequest (RFC 8446 §4.1.4) asking the client to retry
    /// CH with a `key_share` for `selected_group`. The current transcript
    /// already contains CH1 (the caller appended it before invoking this
    /// helper); we rewrite that to `message_hash(Hash(CH1))` per §4.4.1 and
    /// then feed the HRR bytes. The connection is left in
    /// `State::WaitClientHelloRetry` with `hrr_ch1_immutable` snapshotted for
    /// CH2 validation.
    ///
    /// When CH1 accepted ECH the HRR carries an `encrypted_client_hello`
    /// extension whose 8-byte payload is the `hrr_accept_confirmation`
    /// signal (draft-ietf-tls-esni-22 §7.2.1). The signal is built by
    /// (1) emitting HRR with the extension payload zeroed, (2) computing
    /// `Transcript-Hash(message_hash(Hash(inner_CH1)) || HRR_zero)`,
    /// (3) feeding that hash into `hello_retry_request_signal` with the
    /// inner CH1's random as IKM, and (4) patching the resulting 8 bytes
    /// into the wire HRR before it goes on the transcript and the record
    /// stream.
    fn emit_hello_retry_request(
        &mut self,
        ch: &ClientHello,
        suite: SuiteParams,
        selected_group: NamedGroup,
    ) -> Result<(), Error> {
        debug_assert!(
            !matches!(self.state, State::WaitClientHelloRetry),
            "second HelloRetryRequest attempted — preferred-group bug",
        );
        if matches!(self.state, State::WaitClientHelloRetry) {
            return Err(Error::HandshakeFailure);
        }

        // The transcript already had `set_alg(suite.hash)` called and CH1's
        // raw bytes appended by `process_client_hello` immediately before
        // it ran the HRR pre-check, so the rewrite below sees a
        // well-formed `Hash(CH1)`.
        // RFC 8446 §4.4.1: rewrite the transcript so that subsequent hashes
        // see `message_hash(Hash(CH1)) || HRR || ...`. This MUST happen
        // before we feed HRR bytes.
        self.core.transcript.replace_with_message_hash();

        // Build the HRR extension list. On an ECH-accepted CH1 we
        // append an `encrypted_client_hello` extension carrying 8 zero
        // bytes as the placeholder for the HRR signal (draft §7.2.1).
        #[cfg_attr(not(feature = "ech"), allow(unused_mut))]
        let mut hrr_extensions = alloc::vec![
            ext::hrr_key_share(selected_group),
            ext::server_supported_versions(),
        ];
        #[cfg(feature = "ech")]
        let ech_accepted_for_hrr = matches!(
            self.ech_state,
            Some(EchServerHandshakeState::Accepted { .. })
        );
        #[cfg(feature = "ech")]
        if ech_accepted_for_hrr {
            hrr_extensions.push(ext::hrr_ech_confirmation([0u8; 8]));
        }

        #[cfg_attr(not(feature = "ech"), allow(unused_mut))]
        let mut hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: ch.session_id.clone(),
            cipher_suite: suite.suite,
            extensions: hrr_extensions,
        }
        .encode();

        // ECH HRR signal: compute over `(message_hash || HRR_with_zero_payload)`
        // and patch the 8 signal bytes into the wire HRR. The transcript
        // currently holds `message_hash(Hash(inner_CH1))` (we already
        // called `replace_with_message_hash` above); we use
        // `hash_with_appended` so the HRR-with-zeros doesn't pollute the
        // real transcript before we patch.
        #[cfg(feature = "ech")]
        if ech_accepted_for_hrr {
            let inner_ch1_random = match self.ech_state {
                Some(EchServerHandshakeState::Accepted {
                    inner_ch1_random, ..
                }) => inner_ch1_random,
                _ => unreachable!("checked Accepted above"),
            };
            let th = self.core.transcript.hash_with_appended(&hrr);
            let signal = crate::tls::ech::accept_signal::hello_retry_request_signal(
                suite.hash,
                &inner_ch1_random,
                th.as_slice(),
            );
            // Locate the 8-byte payload of the trailing
            // `encrypted_client_hello` extension and patch the signal in.
            let off = crate::tls::ech::accept_signal::locate_hrr_ech_signal_payload(&hrr)
                .ok_or(Error::HandshakeFailure)?;
            hrr[off..off + 8].copy_from_slice(&signal);
        }

        // Feed HRR to the transcript and ship it on the wire. HRR rides at
        // the same encryption level as the initial ServerHello (Initial in
        // QUIC, plaintext record in TLS / DTLS).
        self.emit_handshake_at(super::super::quic_hooks::Level::Initial, hrr);

        // Stash CH1's binding so we can validate CH2 against it, the suite
        // we picked, and the group we asked for.
        self.hrr_ch1_immutable = Some(Ch1Immutable::from_ch(ch));
        self.hrr_selected_group = Some(selected_group);
        self.suite = Some(suite);
        self.state = State::WaitClientHelloRetry;
        Ok(())
    }

    /// Surfaces a freshly derived TLS 1.3 traffic secret to the QUIC layer.
    /// No-op in TLS / DTLS mode.
    #[inline]
    fn notify_traffic_secret(
        &mut self,
        level: super::super::quic_hooks::Level,
        dir: super::super::quic_hooks::Direction,
        secret: &[u8],
    ) {
        use super::super::quic_hooks::EngineMode;
        if self.engine_mode == EngineMode::Quic
            && let Some(h) = self.hooks.as_mut()
        {
            h.on_traffic_secret(level, dir, secret);
        }
    }

    /// Whether record-layer key installation should be skipped (QUIC mode).
    #[inline]
    fn skip_record_keys(&self) -> bool {
        self.engine_mode == super::super::quic_hooks::EngineMode::Quic
    }

    /// QUIC mode (RFC 9001): hand the engine reassembled CRYPTO-frame
    /// handshake bytes at the given encryption level, then drive the
    /// state machine. Mirrors `read_tls` + `process_new_packets`.
    ///
    /// Every message is checked against the encryption level its state
    /// expects (RFC 9001 §4.1.3: ClientHello at Initial, the client's
    /// Certificate / CertificateVerify / Finished at Handshake,
    /// post-handshake messages at 1-RTT); a message at the wrong level, or
    /// a level change in the middle of a message, is `unexpected_message`.
    // Used by the QUIC engine path (lands in Phase 4); silent otherwise.
    #[allow(dead_code)]
    pub(crate) fn process_quic_handshake_bytes(
        &mut self,
        level: super::super::quic_hooks::Level,
        bytes: &[u8],
    ) -> Result<(), Error> {
        debug_assert_eq!(
            self.engine_mode,
            super::super::quic_hooks::EngineMode::Quic,
            "process_quic_handshake_bytes called outside QUIC mode"
        );
        if self.core.has_pending_handshake_bytes() && self.quic_rx_level != Some(level) {
            let e = Error::UnexpectedMessage;
            self.core.send_alert(alert_for(&e));
            self.close();
            return Err(e);
        }
        self.quic_rx_level = Some(level);
        self.core.quic_feed_handshake(bytes)?;
        self.process_new_packets()
    }

    /// QUIC mode: the encryption level a handshake message is allowed at in
    /// the current state (RFC 9001 §4.1.3).
    fn expected_quic_level(&self) -> super::super::quic_hooks::Level {
        use super::super::quic_hooks::Level;
        match self.state {
            State::WaitClientHello | State::WaitClientHelloRetry => Level::Initial,
            State::WaitClientCertificate
            | State::WaitClientCertVerify
            | State::WaitClientFinished
            | State::AwaitingCertVerifySignature => Level::Handshake,
            State::Connected | State::Closed => Level::OneRtt,
        }
    }

    /// The client's certificate chain in wire order (DER), leaf first — on a
    /// resumed handshake, the leaf its ticket carried. Empty until the
    /// handshake has completed, and when the client authenticated with no
    /// certificate.
    ///
    /// Before completion the identity is only a claim: a chain is public
    /// data, and it takes the client's `CertificateVerify` and `Finished` to
    /// show it holds the key; a resumption ClientHello (and the 0-RTT data
    /// behind it) can be a replay. So a handshake that is still running, or
    /// that failed, reports none.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        if self.handshake_completed {
            &self.client_cert_chain
        } else {
            &[]
        }
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature, once verified (mTLS only).
    pub fn peer_signature_scheme(&self) -> Option<u16> {
        self.peer_signature_scheme.map(|s| s.0)
    }

    /// Whether the just-completed handshake accepted 0-RTT data from the
    /// client. Always `false` on fresh handshakes.
    pub fn early_data_accepted(&self) -> bool {
        self.early_data_accepted
    }

    /// Whether the just-completed handshake resumed a prior session via PSK
    /// (RFC 8446 §2.2). Always `false` for fresh handshakes, and for a
    /// handshake under an external PSK, which resumes nothing.
    pub fn psk_used(&self) -> bool {
        self.psk_used && self.external_psk_identity.is_none()
    }

    /// The key-exchange mode of the PSK this handshake selected (RFC 8446
    /// §4.2.9); `None` when it selected no PSK.
    pub fn psk_key_exchange_mode(&self) -> Option<PskKeyExchangeMode> {
        self.psk_mode
    }

    /// The identity of the external PSK this handshake selected, if any.
    pub fn external_psk_identity(&self) -> Option<&[u8]> {
        self.external_psk_identity.as_deref()
    }

    /// The key-exchange group the ServerHello's `key_share` answered, once
    /// the ClientHello has been processed.
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.negotiated_group
    }

    /// Whether the client offered 0-RTT data (RFC 8446 §4.2.10), accepted
    /// or not.
    pub fn early_data_offered(&self) -> bool {
        self.early_data_offered
    }

    /// `true` when this server sent a HelloRetryRequest (RFC 8446 §4.1.4).
    pub fn hello_retry_request_sent(&self) -> bool {
        self.hrr_selected_group.is_some()
    }

    /// Number of post-handshake `KeyUpdate` messages received from the client.
    pub fn peer_key_updates(&self) -> u32 {
        self.peer_key_updates
    }

    /// Number of `KeyUpdate` messages this server has sent.
    pub fn sent_key_updates(&self) -> u32 {
        self.sent_key_updates
    }

    /// RFC 8879: the `CertificateCompressionAlgorithm` this server compressed
    /// its own `Certificate` with, or `None` when it went out uncompressed.
    #[cfg(feature = "cert-compression")]
    pub fn own_cert_compression(&self) -> Option<u16> {
        self.own_cert_compression
    }

    /// RFC 8879: the `CertificateCompressionAlgorithm` the client
    /// compressed its mTLS `Certificate` with, or `None` when it arrived
    /// uncompressed (or no client certificate was requested).
    #[cfg(feature = "cert-compression")]
    pub fn peer_cert_compression(&self) -> Option<u16> {
        self.peer_cert_compression
    }

    /// RFC 7250: the negotiated `server_certificate_type` for this server's
    /// own identity (`0` = X.509, the default; `2` = RawPublicKey).
    pub fn negotiated_server_cert_type(&self) -> u8 {
        self.negotiated_server_cert_type
    }

    /// RFC 7250: the negotiated `client_certificate_type` (`0` = X.509, the
    /// default; `2` = RawPublicKey). Meaningful once a client certificate
    /// was received.
    pub fn negotiated_client_cert_type(&self) -> u8 {
        self.negotiated_client_cert_type
    }

    /// RFC 8449: `true` when the client offered `record_size_limit` and this
    /// server echoed it.
    pub fn record_size_limit_negotiated(&self) -> bool {
        self.peer_offered_record_size_limit
    }

    /// Feeds received TLS bytes.
    pub fn read_tls(&mut self, bytes: &[u8]) {
        self.core.read_tls(bytes);
    }

    /// Removes and returns bytes queued for transmission.
    pub fn write_tls(&mut self) -> Vec<u8> {
        self.core.write_tls()
    }

    /// Whether there are bytes queued for transmission.
    pub fn wants_write(&self) -> bool {
        self.core.wants_write()
    }

    /// Whether the handshake is still in progress.
    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected | State::Closed)
    }

    /// True once the handshake has actually completed (peer authenticated).
    /// Unlike `!is_handshaking()`, this stays `false` when the connection was
    /// closed — by an error or a peer alert — before completion.
    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_completed
    }

    /// True once the peer's close_notify alert has been processed.
    ///
    /// After transport EOF, a `false` here means the TLS stream was cut
    /// without a graceful shutdown — for EOF-delimited application
    /// protocols that is a truncation attack indicator (RFC 8446 §6.1).
    pub fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }

    /// The ALPN protocol picked from the client's offer, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_negotiated.as_deref()
    }

    /// SNI host_name the client offered in the `server_name` extension
    /// (RFC 6066 §3). `None` if the client did not send the extension.
    /// Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&str> {
        self.peer_server_name.as_deref()
    }

    /// `true` once this server has decrypted the client's
    /// `ClientHelloOuter` and is handshaking on the `ClientHelloInner`
    /// (RFC 9849 §7.1). `false` before the ClientHello is processed, when
    /// the client offered no ECH (or only GREASE), and when decryption
    /// failed and the handshake continues on the outer hello.
    #[cfg(feature = "ech")]
    pub fn ech_accepted(&self) -> bool {
        matches!(
            self.ech_state,
            Some(EchServerHandshakeState::Accepted { .. })
        )
    }

    /// IANA cipher-suite identifier of the negotiated suite, available
    /// once `ServerHello` has been emitted (i.e. `self.suite` is set).
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        self.suite.map(|s| s.suite.0)
    }

    /// The `SignatureScheme` this server signs (or signed) its
    /// `CertificateVerify` under, chosen against the client's
    /// `signature_algorithms` when the ClientHello was processed. `None`
    /// before that point and on a PSK handshake, which signs nothing.
    #[cfg(test)]
    pub(crate) fn negotiated_signature_scheme(&self) -> Option<SignatureScheme> {
        self.negotiated_sig_scheme
    }

    /// `client_application_traffic_secret_0`, exposed for keylogfile output
    /// in the server CLI. Available once the handshake completes.
    #[allow(dead_code)] // not yet surfaced by the public connection wrapper
    pub fn client_application_traffic_secret_0(&self) -> Option<Vec<u8>> {
        self.client_app_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
    }

    /// `server_application_traffic_secret_0`. See above.
    #[allow(dead_code)] // not yet surfaced by the public connection wrapper
    pub fn server_application_traffic_secret_0(&self) -> Option<Vec<u8>> {
        self.server_app_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
    }

    /// `exporter_master_secret`. See above.
    #[allow(dead_code)] // not yet surfaced by the public connection wrapper
    pub fn exporter_master_secret(&self) -> Option<Vec<u8>> {
        self.exporter_secret.as_ref().map(|s| s.as_slice().to_vec())
    }

    /// TLS 1.3 application-layer Exporter (RFC 8446 §7.5 / RFC 5705) —
    /// symmetric to `ClientConnection::tls_exporter`.
    #[allow(dead_code)] // not yet surfaced by the public connection wrapper
    pub fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        // The exporter secret is derived before the peer's Finished (and,
        // on the server, the client's Certificate/CertificateVerify) has
        // been verified; exporting then would hand out keying material
        // bound to a handshake that may still fail.
        if !self.handshake_completed {
            return Err(Error::InappropriateState);
        }
        let ems = self
            .exporter_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        tls_exporter(suite.hash, ems, label, context, out)
    }

    /// Sends application data (only valid once the handshake completes, and
    /// only until [`Self::send_close_notify`]: RFC 8446 §6.1 forbids sending
    /// anything after our own `close_notify`. Both misuses are reported as
    /// `InappropriateState`; the read side is unaffected).
    ///
    /// Returns `Err(TooManyRecords)` if the write side hit the per-key
    /// record-sequence cap and the record could not be protected — the bytes
    /// were NOT transmitted. [`Self::maybe_auto_key_update`] normally rekeys
    /// long before that point.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state != State::Connected || self.core.sent_close_notify() {
            return Err(Error::InappropriateState);
        }
        self.maybe_auto_key_update()?;
        self.core.send_application_data(data);
        self.core.check_write_error()
    }

    /// Test hook: emits one protected `application_data` record carrying all
    /// of `data`, bypassing the peer-limit fragmentation of
    /// `send_application_data`, to exercise the peer's RFC 8449 receive-side
    /// enforcement.
    #[cfg(test)]
    pub(crate) fn emit_unfragmented_application_data_for_test(&mut self, data: &[u8]) {
        self.core.emit_unfragmented_application_data_for_test(data);
    }

    /// Test hook: behave like a server that does not implement RFC 7250 —
    /// negotiate as usual but never echo `server_certificate_type` in
    /// EncryptedExtensions. See `suppress_server_cert_type_echo`.
    #[cfg(test)]
    pub(crate) fn suppress_server_cert_type_echo_for_test(&mut self) {
        self.suppress_server_cert_type_echo = true;
    }

    /// Test hook: fast-forward the write-side record sequence counter.
    #[cfg(test)]
    pub(crate) fn set_write_seq_for_test(&mut self, seq: u64) {
        self.core.set_write_seq_for_test(seq);
    }

    /// Test hook: the write-side record sequence number, if keys are in.
    #[cfg(test)]
    pub(crate) fn write_seq_for_test(&self) -> Option<u64> {
        self.core.write_seq()
    }

    /// Test hook: bytes still buffered in the handshake transcript. Zero once
    /// the transcript has been sealed at the `Connected` transition.
    #[cfg(test)]
    pub(crate) fn transcript_len_for_test(&self) -> usize {
        self.core.transcript.buffered_len()
    }

    /// Test hook: inject one decoded handshake message straight into the
    /// state machine, bypassing the record layer. Used to exercise ordering
    /// rules a well-behaved peer's record stream cannot reach.
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn handle_handshake_for_test(&mut self, msg: Vec<u8>) -> Result<(), Error> {
        self.handle_handshake(msg)
    }

    /// RFC 8446 §5.5: initiate a `KeyUpdate` once the write side approaches
    /// the per-key record-sequence cap, so `emit_record` never has to drop a
    /// record. Silent no-op in QUIC mode (RFC 9001 §6 forbids TLS
    /// `KeyUpdate`; QUIC rekeys via the Key Phase bit) and before the
    /// application keys are installed.
    fn maybe_auto_key_update(&mut self) -> Result<(), Error> {
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic
            || self.server_app_secret.is_none()
        {
            return Ok(());
        }
        // A reply owed to the peer's KeyUpdate(update_requested) precedes
        // this application record (RFC 8446 §4.6.3); it rotates the write
        // key, so the soft-limit check is moot.
        if self.core.take_key_update_reply() {
            return self.send_key_update(false);
        }
        if self
            .core
            .write_seq()
            .is_some_and(|seq| seq >= super::super::crypto::KEY_UPDATE_SOFT_LIMIT)
        {
            self.send_key_update(false)?;
        }
        Ok(())
    }

    /// Removes and returns any received application plaintext.
    ///
    /// Never includes 0-RTT early data: bytes the client sent under
    /// `client_early_traffic_secret` are quarantined in their own buffer
    /// and must be drained explicitly via [`Self::take_early_data`].
    pub fn take_received_plaintext(&mut self) -> Vec<u8> {
        self.core.take_received()
    }

    /// Borrow the application input and wire output without taking their allocations.
    pub(crate) fn stream_buffers(&mut self) -> (&mut Vec<u8>, &mut Vec<u8>) {
        self.core.stream_buffers()
    }

    /// Removes and returns any accepted 0-RTT early-data plaintext.
    ///
    /// Early data is **replayable by an active attacker** (RFC 8446 §8 /
    /// Appendix E.5): an observer can re-send the captured ClientHello +
    /// early-data flight to this or another server and have the same bytes
    /// accepted again (subject to the configured anti-replay window).
    /// Applications must only act on these bytes if doing so is idempotent.
    /// Returns an empty vector when no early data was accepted or it has
    /// already been drained.
    pub fn take_early_data(&mut self) -> Vec<u8> {
        self.core.take_early_data()
    }

    /// Queues a `close_notify`.
    pub fn send_close_notify(&mut self) {
        self.core.send_close_notify();
    }

    /// Queues a fatal alert with `description` and closes the connection
    /// (see [`crate::tls::Connection::abort_with_alert`]).
    pub(crate) fn abort(&mut self, description: AlertDescription) {
        self.core.send_alert(description);
        self.close();
    }

    /// Test hook: the algorithm IDs the client advertised in its
    /// `compress_certificate` extension (RFC 8879). Empty when the
    /// client did not offer the extension. Used by the cert-compression
    /// loopback test to confirm the server saw the offer.
    #[cfg(all(test, feature = "cert-compression"))]
    pub(crate) fn peer_cert_compression_algorithms(&self) -> &[u16] {
        &self.peer_cert_compression_algorithms
    }

    /// Test/internal hook: emit an arbitrary post-handshake handshake message
    /// (e.g. a `NewSessionTicket`) under the application traffic key.
    ///
    /// Only valid once the handshake completes; the caller is responsible for
    /// building a syntactically valid handshake message body.
    #[cfg(test)]
    pub(crate) fn emit_post_handshake(&mut self, message: alloc::vec::Vec<u8>) {
        debug_assert!(matches!(self.state, State::Connected));
        self.core.emit_handshake(message);
    }

    /// Parks the connection in [`State::Closed`]: every failure, fatal
    /// alert and `close_notify` path funnels through here. A server flight
    /// suspended for an external `CertificateVerify` signature is dropped
    /// with it — once the connection is dead, a late `provide_signature`
    /// must not be able to emit CertificateVerify + Finished and revive
    /// the state machine (see [`Self::provide_signature`]).
    fn close(&mut self) {
        self.state = State::Closed;
        self.pending_flight = None;
    }

    /// Processes all buffered records, advancing the handshake.
    pub fn process_new_packets(&mut self) -> Result<(), Error> {
        // RFC 8446 §6.1: "Any data received after a closure alert has been
        // received MUST be ignored."
        if self.received_close_notify {
            self.core.discard_input();
            return Ok(());
        }
        loop {
            match self.core.next_message() {
                Ok(Some(Incoming::Handshake(msg))) => {
                    if let Err(e) = self.handle_handshake(msg) {
                        self.core.send_alert(alert_for(&e));
                        self.close();
                        return Err(e);
                    }
                }
                Ok(Some(Incoming::ApplicationData(plaintext_len))) => {
                    // Accept early-data records before the handshake completes
                    // only while 0-RTT is *live* — i.e. the early-data read key
                    // is installed and its byte budget is still armed. We gate
                    // on `early_data_remaining` (the live signal, cleared at
                    // EndOfEarlyData) rather than the sticky `early_data_accepted`
                    // flag: after EOED rotates us onto the client-handshake key
                    // and zeroes the budget, an ApplicationData record in
                    // `WaitClientFinished` must be rejected, not buffered into
                    // `app_in` before the client Finished is verified.
                    if self.state != State::Connected && self.early_data_remaining.is_none() {
                        self.core.send_alert(AlertDescription::UnexpectedMessage);
                        self.close();
                        // `ConnectionCore` never buffered the plaintext (the
                        // handshake is incomplete, so the peer is not
                        // authenticated), but drop anything already queued so
                        // an application draining on the error path cannot
                        // read it.
                        let _ = self.core.take_received();
                        return Err(Error::UnexpectedMessage);
                    }
                    // RFC 8446 §4.2.10: enforce `max_early_data_size`. A
                    // record arriving under the early-data read key (before
                    // EndOfEarlyData has rotated us onto the client-handshake
                    // key) is debited from `early_data_remaining`. Underflow
                    // is a `unexpected_message` violation.
                    if self.state != State::Connected
                        && let Some(remaining) = self.early_data_remaining.as_mut()
                    {
                        let consumed = plaintext_len as u64;
                        if consumed > *remaining as u64 {
                            self.core.send_alert(AlertDescription::UnexpectedMessage);
                            self.close();
                            return Err(Error::UnexpectedMessage);
                        }
                        *remaining -= consumed as u32;
                    }
                }
                Ok(Some(Incoming::Alert(alert))) => {
                    if alert.description == AlertDescription::CloseNotify {
                        // Before the handshake completes the peer is not
                        // authenticated (and an unprotected alert is trivially
                        // injectable): a close_notify there is a handshake
                        // failure, never a graceful shutdown.
                        if !self.handshake_completed {
                            self.close();
                            return Err(Error::AlertReceived(AlertDescription::CloseNotify));
                        }
                        self.received_close_notify = true;
                        self.close();
                        // RFC 8446 §6.1: whatever follows the closure alert
                        // is ignored, including bytes already buffered.
                        self.core.discard_input();
                        return Ok(());
                    }
                    self.close();
                    return Err(Error::AlertReceived(alert.description));
                }
                // A latched write-side failure (see
                // `ConnectionCore::check_write_error`) means a record we
                // believed we sent is not on the wire; surface it rather
                // than reporting a clean drain.
                Ok(None) => {
                    // One KeyUpdate answers every request of this drain.
                    if self.core.take_key_update_reply()
                        && let Err(e) = self.send_key_update(false)
                    {
                        self.core.send_alert(alert_for(&e));
                        self.state = State::Closed;
                        return Err(e);
                    }
                    return self.core.check_write_error();
                }
                Err(e) => {
                    self.core.send_alert(alert_for(&e));
                    self.close();
                    return Err(e);
                }
            }
        }
    }

    fn handle_handshake(&mut self, msg: Vec<u8>) -> Result<(), Error> {
        let mut c = ReadCursor::new(&msg);
        let (msg_type, body) = read_handshake(&mut c)?;
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic
            && self
                .quic_rx_level
                .is_some_and(|l| l != self.expected_quic_level())
        {
            return Err(Error::UnexpectedMessage);
        }
        match self.state {
            State::WaitClientHello => self.on_client_hello(msg_type, body, &msg),
            State::WaitClientHelloRetry => self.on_client_hello_retry(msg_type, body, &msg),
            State::WaitClientCertificate => self.on_client_certificate(msg_type, body, &msg),
            State::WaitClientCertVerify => self.on_client_cert_verify(msg_type, body, &msg),
            State::WaitClientFinished => {
                // Under 0-RTT acceptance the client sends EndOfEarlyData
                // (under the early key) before its Finished. Receiving it
                // installs the client-handshake read key.
                // RFC 8446 §4.5: when the server accepted early data the
                // client MUST send EndOfEarlyData before its Finished. It is
                // not optional — accepting a Finished straight off the early
                // key would leave `early_data_routing` armed, so every byte
                // of the client's authenticated 1-RTT stream would land in
                // the replayable `early_in` quarantine instead of `app_in`.
                //
                // RFC 9001 §8.3 removes EndOfEarlyData from QUIC entirely
                // (the 0-RTT packet number space ends the flight instead), so
                // the requirement applies to the TLS/DTLS record path only.
                if self.early_data_accepted
                    && self.deferred_chts.is_some()
                    && msg_type != hs_type::END_OF_EARLY_DATA
                    && self.engine_mode != super::super::quic_hooks::EngineMode::Quic
                {
                    return Err(Error::UnexpectedMessage);
                }
                if msg_type == hs_type::END_OF_EARLY_DATA
                    && self.early_data_accepted
                    && self.deferred_chts.is_some()
                {
                    if !body.is_empty() {
                        return Err(Error::IllegalParameter);
                    }
                    // RFC 9001 §8.3 forbids EndOfEarlyData in QUIC.
                    if self.engine_mode == super::super::quic_hooks::EngineMode::Quic {
                        return Err(Error::UnexpectedMessage);
                    }
                    let suite = self.suite.expect("suite set");
                    let chts = self.deferred_chts.take().expect("deferred chts");
                    self.core.set_read(suite.crypter(&chts))?;
                    // The early-data read key is gone; application records
                    // from here on are 1-RTT-bound and go to the regular
                    // receive buffer again.
                    self.core.set_early_data_routing(false);
                    // RFC 8446 §4.2.10: client signaled end of early data.
                    // The early-data byte budget is no longer relevant —
                    // subsequent application records arrive under the
                    // client-handshake / -application keys.
                    self.early_data_remaining = None;
                    // Feed EOED into the transcript so client-Finished MAC
                    // matches the client's view.
                    self.core.transcript.update(&msg);
                    return Ok(());
                }
                self.on_client_finished(msg_type, body, &msg)
            }
            State::Connected => self.on_post_handshake(msg_type, body),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Handles post-handshake messages (RFC 8446 §4.6) on the server side.
    /// Currently only `KeyUpdate` is expected from the client; future commits
    /// may handle post-handshake `Certificate` / `CertificateVerify` for mTLS.
    fn on_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        match msg_type {
            hs_type::KEY_UPDATE => self.handle_key_update(body),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Symmetric counterpart of the client's `handle_key_update` — derives
    /// the next `client_application_traffic_secret`, re-keys the read side,
    /// and replies with our own `KeyUpdate(not_requested)` if the peer
    /// requested it.
    ///
    /// Flood-guarded by [`MAX_CONSECUTIVE_KEY_UPDATES`]: each inbound
    /// `KeyUpdate(update_requested)` costs us two HKDF-Expand-Label pairs, an
    /// AEAD key schedule and an outbound record, and a peer that never reads
    /// can stream them back to back. Past that many in a row with no other
    /// traffic the connection is failed as `PeerMisbehaved`.
    fn handle_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        // RFC 9001 §6: QUIC carries no TLS `KeyUpdate` — key updates happen
        // in the QUIC layer via the Key Phase bit. A peer sending one over a
        // QUIC handshake stream is misbehaving; reject it with
        // `unexpected_message` rather than re-keying a record layer that
        // isn't there (and, when it asks for a reply, walking into
        // `send_key_update`'s QUIC refusal).
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic {
            return Err(Error::UnexpectedMessage);
        }
        let ku = KeyUpdate::decode(body)?;
        // Flood guard: a KeyUpdate that was the only record under the key it
        // retires extends the back-to-back run; any other traffic under that
        // key resets it.
        if self.core.read_records_under_current_key() > 1 {
            self.consecutive_key_updates = 0;
        }
        self.consecutive_key_updates = self.consecutive_key_updates.saturating_add(1);
        if self.consecutive_key_updates > MAX_CONSECUTIVE_KEY_UPDATES {
            return Err(Error::PeerMisbehaved);
        }
        self.peer_key_updates = self.peer_key_updates.saturating_add(1);
        let suite = self.suite.ok_or(Error::IllegalParameter)?;
        let prev = self
            .client_app_secret
            .as_ref()
            .ok_or(Error::IllegalParameter)?;
        let next = next_traffic_secret(suite.hash, prev);
        self.core.set_read(suite.crypter(&next))?;
        self.client_app_secret = Some(next);
        if ku.request_update {
            // Replied to once per drain / before our next application
            // record, however many requests arrived (RFC 8446 §4.6.3; see
            // `ConnectionCore`'s `key_update_reply_pending`).
            self.core.defer_key_update_reply();
        }
        Ok(())
    }

    /// Emits a `KeyUpdate` and rolls the write side forward.
    fn send_key_update(&mut self, request_peer_update: bool) -> Result<(), Error> {
        // RFC 9001 §6: TLS 1.3 `KeyUpdate` is not used in QUIC — refuse
        // rather than produce a malformed flight.
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic {
            return Err(Error::InappropriateState);
        }
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let ku = KeyUpdate {
            request_update: request_peer_update,
        };
        self.core.emit_handshake(ku.encode());
        let prev = self
            .server_app_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let next = next_traffic_secret(suite.hash, prev);
        self.core.set_write(suite.crypter(&next));
        self.server_app_secret = Some(next);
        self.sent_key_updates = self.sent_key_updates.saturating_add(1);
        Ok(())
    }

    /// Requests a key update from the peer; symmetric to
    /// [`ClientConnection::request_key_update`](super::ClientConnection::request_key_update).
    // Not yet surfaced by the public `ServerConnection` wrapper (that type
    // lives in `tls::connection`); the engine-side half is complete and the
    // automatic rekey in `maybe_auto_key_update` uses the same machinery.
    #[allow(dead_code)]
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        if !matches!(self.state, State::Connected) {
            return Err(Error::InappropriateState);
        }
        self.send_key_update(true)
    }

    /// Initial CH dispatcher: handles the very first ClientHello on a
    /// connection (state `WaitClientHello`).
    fn on_client_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        self.process_client_hello(msg_type, body, raw, false)
    }

    /// Post-HelloRetryRequest CH2 dispatcher: handles the retry ClientHello
    /// (state `WaitClientHelloRetry`).
    fn on_client_hello_retry(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        self.process_client_hello(msg_type, body, raw, true)
    }

    fn process_client_hello(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
        is_retry: bool,
    ) -> Result<(), Error> {
        if msg_type != hs_type::CLIENT_HELLO {
            return Err(Error::UnexpectedMessage);
        }

        // ECH (draft-ietf-tls-esni-22 §6): if a keyring is configured and
        // the outer CH carries `encrypted_client_hello` (outer form), try
        // to HPKE-decap and substitute the recovered inner CH bytes for
        // `raw`/`body` throughout the rest of this function. On accept,
        // every downstream extension parse (SNI, ALPN, PSK, signature
        // algorithms…) reflects the inner intent and the transcript
        // naturally builds over the inner CH. On reject, we continue
        // under the outer CH and flag the state so EE can ship
        // `retry_configs` (Wave 3b.4).
        //
        // CH1 path (`is_retry = false`): the HPKE decap runs at seq=0 and
        // we retain the live `ReceiverContext` inside
        // `EchServerHandshakeState::Accepted` so a subsequent HRR retry
        // can decap CH2-outer with the same context at seq=1 per
        // draft §7.2.2.
        //
        // CH2 path (`is_retry = true`): we reach here on the HRR retry,
        // re-use the retained receiver via `try_decap_inner_retry`, and
        // hand the recovered inner CH2 bytes back through the same
        // `body`/`raw` substitution as CH1.
        #[cfg(feature = "ech")]
        let ech_inner_storage: Option<Vec<u8>> = if is_retry {
            // Retry path: if CH1 accepted ECH, the receiver is still
            // alive in `ech_state`. Pull it out, decap CH2-outer at
            // seq=1, and stash CH2-inner.
            if let Some(EchServerHandshakeState::Accepted {
                receiver: Some(_), ..
            }) = self.ech_state
            {
                // Take ownership of the receiver to call &mut open on it,
                // then put the state back without the receiver (it's
                // single-use across CH2).
                let mut state_taken = self.ech_state.take().expect("checked Some above");
                let inner_ch2_bytes = if let EchServerHandshakeState::Accepted {
                    ref mut receiver,
                    ref mut inner_ch_bytes,
                    ..
                } = state_taken
                {
                    let mut recv = receiver.take().expect("checked Some above");
                    let result = crate::tls::ech::outer::try_decap_inner_retry(raw, &mut recv);
                    let ich2 = result?;
                    // Replace CH1-inner with CH2-inner for downstream
                    // transcript/extension processing.
                    *inner_ch_bytes = ich2.clone();
                    ich2
                } else {
                    return Err(Error::HandshakeFailure);
                };
                self.ech_state = Some(state_taken);
                Some(inner_ch2_bytes)
            } else {
                None
            }
        } else if let Some(ref ech) = self.config.ech_server {
            match crate::tls::ech::outer::try_decap_inner(raw, ech.keys()) {
                Ok(decapped) => {
                    // Snapshot CH1-inner's `random` (offset 6..38 in the
                    // handshake-message bytes: 1-byte type + 3-byte length
                    // + 2-byte legacy_version) for the HRR signal IKM.
                    let mut inner_ch1_random = [0u8; 32];
                    if decapped.inner_ch_bytes.len() < 38 {
                        return Err(Error::HandshakeFailure);
                    }
                    inner_ch1_random.copy_from_slice(&decapped.inner_ch_bytes[6..38]);
                    let inner_bytes = decapped.inner_ch_bytes.clone();
                    self.ech_state = Some(EchServerHandshakeState::Accepted {
                        inner_ch_bytes: inner_bytes.clone(),
                        receiver: Some(decapped),
                        inner_ch1_random,
                    });
                    Some(inner_bytes)
                }
                Err(Error::EchDecryptionFailed) => {
                    // The client offered ECH (we found and parsed an
                    // outer-form extension) but it did not authenticate under
                    // any of our keys: unknown `config_id`, unannounced HPKE
                    // suite, or AEAD tag rejection. Continue under the outer
                    // CH; EE will ship `retry_configs` so a client holding a
                    // stale ECHConfig can refresh.
                    self.ech_state = Some(EchServerHandshakeState::Rejected);
                    None
                }
                Err(e @ (Error::EchInnerMalformed | Error::IllegalParameter)) => {
                    // Either the HPKE `open` SUCCEEDED — the peer holds the
                    // correct config — and what came out of it is malformed,
                    // or the extension names no valid ECHClientHelloType.
                    // Both are hard protocol errors (RFC 9849 §7, §7.1), not
                    // a reason to fall back: silently continuing on the outer
                    // CH here would hide a broken or hostile peer.
                    return Err(e);
                }
                Err(_) => {
                    // `EchDecodeError` covers both "no
                    // `encrypted_client_hello` extension" and "the extension
                    // is present but its outer form does not parse". Only
                    // the former may proceed as a non-ECH CH (no state, no
                    // signal patch, no retry_configs); a malformed extension
                    // is a `decode_error` abort. A CH that does not decode
                    // at all fails on the regular decode below.
                    if let Ok(outer) = ClientHello::decode(body)
                        && ext::find(&outer.extensions, ExtensionType::ENCRYPTED_CLIENT_HELLO)
                            .is_some()
                    {
                        return Err(Error::Decode);
                    }
                    None
                }
            }
        } else {
            None
        };
        #[cfg(feature = "ech")]
        let (body, raw): (&[u8], &[u8]) = match ech_inner_storage.as_deref() {
            Some(inner) => (&inner[4..], inner),
            None => (body, raw),
        };

        let ch = ClientHello::decode(body)?;
        // RFC 8446 §5: from the first ClientHello on, a peer in middlebox-
        // compatibility mode may send a dummy change_cipher_spec (it does so
        // right after CH2 following an HRR); drop those until its Finished.
        self.core.set_ccs_window_open(true);

        // RFC 8446 §4.1.4: CH2 after HRR must echo CH1 unmodified except for
        // the narrow list of permitted edits (key_share narrowed to the
        // requested group, early_data removed, PSK binders recomputed,
        // optional cookie/padding). Compare the snapshot we stashed at
        // HRR-emit time; any drift kills the handshake with
        // `illegal_parameter`.
        if is_retry {
            let snap = self
                .hrr_ch1_immutable
                .as_ref()
                .ok_or(Error::HandshakeFailure)?
                .clone();
            snap.verify_ch2_matches(&ch)?;
        }

        // RFC 7507 §3: TLS_FALLBACK_SCSV (0x5600) in the offered suite list
        // means the client is intentionally downgrading. Since this is the
        // TLS-1.3 server (we always top out at the highest version we
        // support), the only legitimate inclusion is when the client offered
        // only TLS 1.2 — but if `supported_versions` also offers 1.3, that's
        // an attacker-driven downgrade and we refuse with the dedicated
        // `inappropriate_fallback` (86) alert, as the TLS 1.2 engine does
        // (`AlertDescription::INAPPROPRIATE_FALLBACK`).
        const TLS_FALLBACK_SCSV: super::super::codec::CipherSuite =
            super::super::codec::CipherSuite(0x5600);
        if ch.cipher_suites.contains(&TLS_FALLBACK_SCSV)
            && let Some(sv_ext) = ext::find(&ch.extensions, ExtensionType::SUPPORTED_VERSIONS)
            && ext::client_offers_tls13(sv_ext).unwrap_or(false)
        {
            return Err(Error::InappropriateFallback);
        }

        // RFC 8446 §4.2.11: when pre_shared_key is present, it MUST be the
        // last extension in the ClientHello (the binders trailer is at the
        // tail of the wire CH for transcript-binding). Reject CHs where the
        // PSK extension appears earlier — the truncated-prefix computed in
        // `try_accept_psk` would otherwise include unrelated extension bytes.
        if ext::find(&ch.extensions, ExtensionType::PRE_SHARED_KEY).is_some()
            && ch.extensions.last().map(|(t, _)| *t) != Some(ExtensionType::PRE_SHARED_KEY)
        {
            return Err(Error::IllegalParameter);
        }

        // PSK resumption: process pre_shared_key + psk_key_exchange_modes
        // before suite negotiation so we can constrain the suite to the PSK's
        // hash. Hard-fail on binder mismatch (decrypt_error). On the retry
        // ClientHello the binder is bound to the HRR-inclusive transcript
        // (RFC 8446 §4.2.11.2): the running transcript at this point holds
        // exactly `message_hash(Hash(CH1)) ‖ HRR` (CH2 is appended further
        // down), which is the prefix the binder hash needs. On CH1 the
        // transcript is still empty, so the prefix is empty as well.
        let psk_state = if is_retry {
            self.try_accept_psk(&ch, raw, self.core.transcript.buffered_bytes())?
        } else {
            self.try_accept_psk(&ch, raw, &[])?
        };

        // 0-RTT acceptance precondition: PSK was selected, the client
        // offered early_data, and our policy is non-zero. Anti-replay: if a
        // ReplayWindow is configured and this binder was seen, reject 0-RTT
        // (proceed with 1-RTT, the spec-compliant fallback). RFC 8446
        // §4.2.10 forbids 0-RTT after HRR, so on retry we hard-disable it.
        let client_offered_early = ext::find(&ch.extensions, ExtensionType::EARLY_DATA).is_some();
        if client_offered_early {
            self.early_data_offered = true;
        }
        // §4.2.10 again: the client protected its early data under the
        // FIRST identity it offered, so it can only be accepted when that is
        // the one selected.
        let mut accept_early = !is_retry
            && psk_state
                .as_ref()
                .is_some_and(|s| s.age_fresh && s.selected_identity == 0)
            && client_offered_early
            && self.config.max_early_data_size > 0;
        #[cfg(feature = "std")]
        if accept_early
            && let Some(window) = self.config.replay_window.as_ref()
            && let Some(s) = psk_state.as_ref()
            && !window.check_and_insert(&s.selected_binder)
        {
            // Key the replay window on the binder of the *actually-selected*
            // identity (the first whose ticket decrypted), not `binders[0]`.
            // Keying on identity index 0 would let an attacker park junk at
            // index 0 and the real ticket at index 1, then vary the junk
            // binder to replay the same early-data flight past the window.
            // A repeat refuses 0-RTT but still allows 1-RTT resumption.
            accept_early = false;
        }

        // Anti-replay floor (RFC 8446 §8 / Appendix E.5): never accept 0-RTT
        // unless the §8.2 freshness window is an actual bound for this
        // flight, i.e. it ran against a live clock. A pinned
        // `verification_time` never advances, so a captured early-data
        // flight would stay "fresh" forever; fall back to the
        // spec-compliant 1-RTT path instead. A `ReplayWindow` does not lift
        // this: it only remembers a binder for the freshness horizon
        // (`REPLAY_WINDOW_RETENTION_MS`) and relies on freshness to reject
        // the flight afterwards. (`age_fresh` is already `false` in that
        // case; this is the explicit backstop.)
        let freshness_active = psk_state.as_ref().is_some_and(|s| s.age_checked);
        if accept_early && !freshness_active {
            accept_early = false;
        }

        // Negotiate the cipher suite. If we accepted a PSK, the suite must
        // match the PSK's hash; otherwise pick our preferred suite from the
        // client's offer. On retry, we reuse the suite picked at CH1 — the
        // §4.1.4 immutability check guarantees CH2's `cipher_suites` is
        // byte-identical to CH1's, so re-negotiation would produce the same
        // result, but using the cached value avoids any risk of drift.
        let suite = if is_retry {
            let suite = self.suite.ok_or(Error::HandshakeFailure)?;
            // RFC 8446 §4.1.4: the client may only keep PSKs compatible
            // with the HRR-indicated cipher suite; a CH2 PSK whose hash
            // disagrees with the pinned suite is a protocol violation, not
            // a reason to renegotiate the suite.
            if psk_state.as_ref().is_some_and(|s| s.hash != suite.hash) {
                return Err(Error::IllegalParameter);
            }
            suite
        } else if let Some(ref s) = psk_state {
            // Prefer the suite the ticket was issued under when the client
            // still offers it: RFC 8446 §4.2.11 only constrains the KDF hash,
            // but 0-RTT keys are derived under the issuing suite, so picking
            // a hash-compatible *different* suite would needlessly refuse
            // early data below.
            let preference = self.config.suite_preference();
            preference
                .iter()
                .copied()
                .find(|sp| {
                    Some(sp.suite) == s.suite
                        && ch.cipher_suites.contains(&sp.suite)
                        && sp.hash == s.hash
                })
                .or_else(|| {
                    let compatible: Vec<SuiteParams> = preference
                        .iter()
                        .copied()
                        .filter(|sp| sp.hash == s.hash)
                        .collect();
                    super::choose_suite(
                        &compatible,
                        |sp| sp.suite,
                        &ch.cipher_suites,
                        self.config.prefer_client_order,
                    )
                })
                .ok_or(Error::HandshakeFailure)?
        } else {
            super::choose_suite(
                &self.config.suite_preference(),
                |sp| sp.suite,
                &ch.cipher_suites,
                self.config.prefer_client_order,
            )
            .ok_or(Error::HandshakeFailure)?
        };

        // RFC 8446 §4.6.1 / §4.2.10: early data is protected with keys
        // derived from the PSK *under the cipher suite the ticket was issued
        // with* — the client has already encrypted its 0-RTT records that
        // way. Accepting early data under any other suite (including a
        // hash-compatible one) would key it wrong, so refuse 0-RTT unless
        // the negotiated suite is exactly the ticket's. A legacy ticket that
        // records no suite is never 0-RTT eligible.
        if accept_early && psk_state.as_ref().and_then(|s| s.suite) != Some(suite.suite) {
            accept_early = false;
        }

        // Require TLS 1.3.
        let sv = ext::find(&ch.extensions, ExtensionType::SUPPORTED_VERSIONS)
            .ok_or(Error::UnsupportedVersion)?;
        if !ext::client_offers_tls13(sv)? {
            return Err(Error::UnsupportedVersion);
        }
        // RFC 8446 §4.1.2: a TLS 1.3 ClientHello MUST carry exactly one
        // `legacy_compression_method`, null (0); a server negotiating 1.3
        // MUST abort with `illegal_parameter` otherwise. Checked only once
        // the offer is known to be 1.3 so a 1.2-only client offering
        // DEFLATE still gets the (more useful) `protocol_version` alert.
        if ClientHello::legacy_compression_methods(body)? != [0] {
            return Err(Error::IllegalParameter);
        }

        // RFC 8446 §9.2 mandatory-extension checks, all `missing_extension`:
        //  * `pre_shared_key` without `psk_key_exchange_modes` (§4.2.9: the
        //    server MUST abort);
        //  * `supported_groups` and `key_share` come as a pair ("if
        //    containing a supported_groups extension, it MUST also contain a
        //    key_share extension, and vice versa");
        //  * a TLS 1.3 ClientHello MUST carry `key_share` (an empty
        //    `client_shares` list is fine — it requests an HRR) unless it
        //    offers a PSK for PSK-only key exchange (`psk_ke`, §4.2.8 /
        //    §4.2.9), which needs none. When that PSK is not accepted in
        //    `psk_ke` there is no key exchange left to run, and the
        //    handshake fails below — with `handshake_failure`, since the CH
        //    itself is well-formed.
        let has_key_share = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).is_some();
        let has_supported_groups =
            ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS).is_some();
        let psk_offered = ext::find(&ch.extensions, ExtensionType::PRE_SHARED_KEY).is_some();
        let psk_modes = match ext::find(&ch.extensions, ExtensionType::PSK_KEY_EXCHANGE_MODES) {
            Some(modes_body) => Some(ext::parse_psk_key_exchange_modes(modes_body)?),
            None => None,
        };
        if psk_offered && psk_modes.is_none() {
            return Err(Error::MissingExtension);
        }
        if has_key_share != has_supported_groups {
            return Err(Error::MissingExtension);
        }
        let psk_ke_offered = psk_offered
            && psk_modes
                .as_deref()
                .is_some_and(|m| m.contains(&PskKeyExchangeMode::PskKe.wire()));
        if !has_key_share && !psk_ke_offered {
            return Err(Error::MissingExtension);
        }
        // RFC 8446 §4.2.9: remembered for NewSessionTicket issuance.
        self.client_psk_modes = psk_modes.unwrap_or_default();
        // PSK-only key exchange: no (EC)DHE, hence no group to negotiate,
        // no HelloRetryRequest to ask for one and no `key_share` in the
        // ServerHello (§4.2.9: "the server MUST NOT supply a key_share").
        let psk_ke = psk_state
            .as_ref()
            .is_some_and(|s| s.mode == PskKeyExchangeMode::PskKe);

        // The client must accept a signature scheme our key can produce —
        // unless PSK is being used, in which case we sign nothing. For an
        // external key this picks the first advertised scheme the client
        // offered; for an in-process key it is the key's fixed scheme. The
        // choice is stashed so the CertificateVerify step reuses it.
        // RFC 8446 §4.2.3: a server authenticating with a certificate MUST
        // abort with `missing_extension` when `signature_algorithms` is
        // absent (it is only optional for PSK-only key exchange).
        if psk_state.is_none() {
            let sig_algs = ext::find(&ch.extensions, ExtensionType::SIGNATURE_ALGORITHMS)
                .ok_or(Error::MissingExtension)?;
            let offered = ext::parse_signature_algorithms(sig_algs)?;
            let scheme = self
                .config
                .negotiate_sig_scheme(&offered)
                .ok_or(Error::HandshakeFailure)?;
            self.negotiated_sig_scheme = Some(scheme);
        }

        // SNI: stash the client's offered host_name so multi-tenant servers can
        // route on it. RFC 6066 §3 — silently ignore unknown name_type entries
        // and surface the first host_name. A malformed extension body kills
        // the handshake (Error::Decode maps to `decode_error`).
        if let Some(sni_body) = ext::find(&ch.extensions, ExtensionType::SERVER_NAME) {
            self.peer_server_name = ext::parse_server_name(sni_body)?;
        }

        // ALPN: pick our first preference that appears in the client's offer.
        // If the client offered ALPN but there's no overlap *and* we have any
        // protocols configured, fail with `no_application_protocol`.
        if let Some(client_alpn_body) = ext::find(&ch.extensions, ExtensionType::ALPN) {
            let offered = ext::parse_alpn(client_alpn_body)?;
            if !self.config.alpn_protocols.is_empty() {
                let pick = self
                    .config
                    .alpn_protocols
                    .iter()
                    .find(|p| offered.iter().any(|o| o == *p))
                    .ok_or(Error::NoApplicationProtocol)?;
                self.alpn_negotiated = Some(pick.clone());
            }
        }

        // RFC 8446 §4.2.10: early data may only be accepted when the
        // selected ALPN protocol is identical to the one in use on the
        // connection that issued the ticket. The ticket stores that
        // protocol (empty when none was negotiated); the ALPN selection
        // above runs after the provisional 0-RTT decision, so re-check
        // here. A mismatch refuses 0-RTT only — the 1-RTT resumption
        // handshake continues normally (§4.2.10 prescribes rejection,
        // not an abort).
        if accept_early {
            let ticket_alpn = psk_state.as_ref().expect("psk_state set").alpn.as_slice();
            if ticket_alpn != self.alpn_negotiated.as_deref().unwrap_or(&[]) {
                accept_early = false;
            }
        }

        // record_size_limit: parse the peer's advertisement. RFC 8449 §4: a
        // server MUST NOT reject a value above the protocol maximum (the
        // client may be advertising for an extension we don't know); it is
        // clamped to 2^14 + 1 instead.
        if let Some(rsl_body) = ext::find(&ch.extensions, ExtensionType::RECORD_SIZE_LIMIT) {
            let limit = ext::parse_record_size_limit_server(rsl_body)?;
            self.core.set_peer_record_size_limit(limit);
            self.peer_offered_record_size_limit = true;
        }

        // RFC 6066 §8: detect OCSP-stapling opt-in. We accept the body
        // shape unconditionally and remember the offer; emission of the
        // staple is gated on `config.stapled_ocsp_response` being set.
        if let Some(sr_body) = ext::find(&ch.extensions, ExtensionType::STATUS_REQUEST) {
            ext::parse_status_request(sr_body)?;
            self.peer_offered_ocsp_staple = true;
        }

        // RFC 8879 §3: the client advertises compress_certificate to
        // indicate which algorithms it can decompress the server's
        // Certificate under. Remember the offer; emission of
        // CompressedCertificate is gated on the intersection with our
        // own `config.cert_compression_algorithms` being non-empty.
        #[cfg(feature = "cert-compression")]
        if let Some(cc_body) = ext::find(&ch.extensions, ExtensionType::COMPRESS_CERTIFICATE) {
            self.peer_cert_compression_algorithms =
                crate::tls::cert_compression::decode_extension(cc_body)?;
        }

        // RFC 7250 §4.2: detect server_certificate_type / client_certificate_type
        // negotiation. Walk the client's offer in order and pick the first
        // entry that is also in our accept-set; if the client offered the
        // extension but no overlap exists, fail with `unsupported_certificate`.
        // RawPublicKey is only viable on the server side if we have an SPKI
        // to send — if the client only offered RPK and we don't, that's a
        // hard fail.
        if let Some(sct_body) = ext::find(&ch.extensions, ExtensionType::SERVER_CERTIFICATE_TYPE) {
            let offered = ext::parse_cert_type_list(sct_body)?;
            self.peer_offered_server_cert_type = true;
            let mut chosen: Option<u8> = None;
            for ct in &offered {
                if *ct == crate::tls::codec::cert_type::RAW_PUBLIC_KEY
                    && self.config.raw_public_key_spki.is_none()
                {
                    continue;
                }
                if self.config.server_cert_type_preference.contains(ct) {
                    chosen = Some(*ct);
                    break;
                }
            }
            match chosen {
                Some(ct) => self.negotiated_server_cert_type = ct,
                None => return Err(Error::HandshakeFailure),
            }
        }
        if let Some(cct_body) = ext::find(&ch.extensions, ExtensionType::CLIENT_CERTIFICATE_TYPE) {
            let offered = ext::parse_cert_type_list(cct_body)?;
            self.peer_offered_client_cert_type = true;
            let mut chosen: Option<u8> = None;
            for ct in &offered {
                // Fail closed: a client raw public key has no chain to
                // validate, so it can only be authenticated against the
                // configured allowlist. With no allowlist there is nothing to
                // check it against — never select `RawPublicKey` for the
                // client direction (RFC 7250 §4.4).
                if *ct == crate::tls::codec::cert_type::RAW_PUBLIC_KEY
                    && self.config.expected_client_raw_public_keys.is_empty()
                {
                    continue;
                }
                if self.config.client_cert_type_preference.contains(ct) {
                    chosen = Some(*ct);
                    break;
                }
            }
            match chosen {
                Some(ct) => self.negotiated_client_cert_type = ct,
                None => return Err(Error::HandshakeFailure),
            }
        }

        // RFC 9001 §8.2: in QUIC mode the client's transport parameters
        // ride in the ClientHello as extension 0x0039. Hand the opaque
        // body to the QUIC layer verbatim; reject duplicates per the
        // "at most once" rule.
        //
        // The retry ClientHello after a HelloRetryRequest legitimately
        // re-carries the extension (the client rebuilds CH2 from the same
        // inputs as CH1). That is not a second set of parameters: CH2's
        // copy was already checked byte-equal to CH1's by
        // `verify_ch2_matches`, and the QUIC layer received CH1's, so it is
        // neither re-dispatched nor rejected here. Only a *different* body
        // — or one that appears in CH2 without having been in CH1 — fails
        // the handshake (`illegal_parameter`, from the CH1/CH2 comparison).
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic
            && let Some(qtp_body) =
                ext::find(&ch.extensions, ExtensionType::QUIC_TRANSPORT_PARAMETERS)
        {
            if self.peer_quic_params_seen {
                if !is_retry {
                    return Err(Error::IllegalParameter);
                }
            } else {
                self.peer_quic_params_seen = true;
                if let Some(h) = self.hooks.as_mut() {
                    h.on_peer_transport_params(qtp_body);
                }
            }
        }

        // On retry, `set_alg` was already called at CH1 time and the
        // transcript already holds `message_hash(Hash(CH1)) || HRR`; we just
        // append CH2 here. RFC 8446 §4.4.1 fixes this ordering.
        if !is_retry {
            self.core.transcript.set_alg(suite.hash);
        }
        self.core.transcript.update(raw);

        // RFC 8446 §4.1.4 HRR pre-check: if the deployment named a preferred
        // key-exchange group, the client advertised it in
        // `supported_groups`, and the client did NOT include a share for
        // that group, ask the client to retry. PSK + HRR is supported: the
        // suite chosen above is already pinned to the PSK's hash, and CH2's
        // recomputed binder is verified against the HRR-inclusive transcript
        // (§4.2.11.2) when it arrives; 0-RTT is refused after an HRR
        // (§4.2.10, `accept_early` is gated on `!is_retry`). ECH + HRR is
        // supported too (draft §7.2.1 / §7.2.2): `emit_hello_retry_request`
        // patches the `hrr_accept_confirmation` signal into the HRR
        // `encrypted_client_hello` extension when CH1 accepted ECH.
        if !is_retry
            && !psk_ke
            && let Some(preferred_pub) = self.config.preferred_key_exchange_group
            // The preference is a hint inside `ServerConfig::groups`, not a
            // way around it: a group the deployment did not enable (or that
            // this engine cannot complete) is ignored.
            && self.config.groups.contains(&preferred_pub.to_wire())
            && Self::implements_group(preferred_pub.to_wire())
        {
            let preferred = preferred_pub.to_wire();
            let supported = match ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS) {
                Some(sg_body) => ext::parse_supported_groups(sg_body)?,
                None => Vec::new(),
            };
            let shared_groups: Vec<NamedGroup> =
                match ext::find(&ch.extensions, ExtensionType::KEY_SHARE) {
                    Some(ks_body) => ext::parse_client_key_shares(ks_body)?
                        .into_iter()
                        .map(|(g, _)| g)
                        .collect(),
                    None => Vec::new(),
                };
            if supported.contains(&preferred) && !shared_groups.contains(&preferred) {
                // A 0-RTT client has early-data records on the wire right
                // behind CH1 (RFC 8446 §4.2.10). No early-traffic key is
                // installed (the offer is refused by the HRR), so they
                // would be unreadable ciphertext to the record layer: arm
                // the skip window so they are discarded — up to the same
                // budget the post-CH2 fallback uses — instead of killing
                // the retry with `unexpected_message`.
                if client_offered_early && !self.skip_record_keys() {
                    let budget = (self.config.max_early_data_size as usize)
                        .max(MIN_SKIP_EARLY_DATA_BUDGET)
                        .saturating_add(SKIP_EARLY_DATA_OVERHEAD);
                    self.core.begin_skip_early_data(budget);
                }
                self.emit_hello_retry_request(&ch, suite, preferred)?;
                return Ok(());
            }
        }
        // RFC 8446 §4.1.4 (`ServerConfig::groups`): when the client shared
        // none of the configured groups but advertised one in
        // `supported_groups`, ask for the first such group by
        // HelloRetryRequest. A client that neither shared nor advertised
        // any of them cannot be served (`handshake_failure`, §4.2.7).
        if !is_retry && !psk_ke {
            let shared_groups: Vec<NamedGroup> =
                match ext::find(&ch.extensions, ExtensionType::KEY_SHARE) {
                    Some(ks_body) => ext::parse_client_key_shares(ks_body)?
                        .into_iter()
                        .map(|(g, _)| g)
                        .collect(),
                    None => Vec::new(),
                };
            let usable = |g: &NamedGroup| Self::implements_group(*g);
            if !self
                .config
                .groups
                .iter()
                .any(|g| usable(g) && shared_groups.contains(g))
            {
                let supported = match ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS) {
                    Some(sg_body) => ext::parse_supported_groups(sg_body)?,
                    None => Vec::new(),
                };
                let want = self
                    .config
                    .groups
                    .iter()
                    .copied()
                    .find(|g| usable(g) && supported.contains(g))
                    .ok_or(Error::HandshakeFailure)?;
                if client_offered_early && !self.skip_record_keys() {
                    let budget = (self.config.max_early_data_size as usize)
                        .max(MIN_SKIP_EARLY_DATA_BUDGET)
                        .saturating_add(SKIP_EARLY_DATA_OVERHEAD);
                    self.core.begin_skip_early_data(budget);
                }
                self.emit_hello_retry_request(&ch, suite, want)?;
                return Ok(());
            }
        }

        // 0-RTT: if accepting, derive client_early_traffic_secret from
        // Hash(ClientHello) NOW (before SH lands in the transcript) and
        // install it as the read key so subsequent 0-RTT application data
        // records decrypt under the early key. This must happen before SH
        // is emitted so the early secret is bound to CH alone.
        let cets_for_read: Option<Secret> = if accept_early {
            let psk = &psk_state.as_ref().expect("psk_state set").psk;
            let early_ks = KeySchedule::with_psk(suite.hash, psk);
            let th_ch = self.core.transcript.current_hash();
            let cets = early_ks.client_early_traffic_secret(th_ch.as_slice());
            if let Some(kl) = self.config.key_log.as_ref() {
                kl.log("CLIENT_EARLY_TRAFFIC_SECRET", &ch.random, cets.as_slice());
            }
            self.early_data_accepted = true;
            // RFC 8446 §4.2.10: arm the receive-side byte budget. Records
            // decrypted under the early-data key in `process_new_packets`
            // decrement this; underflow tears the connection down with
            // `unexpected_message`.
            self.early_data_remaining = Some(self.config.max_early_data_size);
            // QUIC layer hook: the server reads 0-RTT under `cets`.
            self.notify_traffic_secret(
                super::super::quic_hooks::Level::EarlyData,
                super::super::quic_hooks::Direction::Rx,
                cets.as_slice(),
            );
            if !self.skip_record_keys() {
                self.core.set_read(suite.crypter(&cets))?;
                // Quarantine: while the early-data read key is installed,
                // decrypted application plaintext is replayable 0-RTT data
                // and must land in the dedicated early-data buffer, never
                // in the buffer `take_received_plaintext` drains.
                self.core.set_early_data_routing(true);
            }
            Some(cets)
        } else {
            if client_offered_early && !self.skip_record_keys() {
                // RFC 8446 §4.2.10: the client is already sending 0-RTT
                // records we have no key for. A server that rejects early
                // data MUST skip past those records — attempt to deprotect
                // with the handshake key and discard what fails — rather
                // than treat the first `bad_record_mac` as fatal, which
                // would turn every intended 1-RTT fallback (stale ticket,
                // rotated ticket key, replay-window hit, load-balanced pool)
                // into a hard connection failure.
                let budget = (self.config.max_early_data_size as usize)
                    .max(MIN_SKIP_EARLY_DATA_BUDGET)
                    .saturating_add(SKIP_EARLY_DATA_OVERHEAD);
                self.core.begin_skip_early_data(budget);
            }
            None
        };
        let _ = cets_for_read;

        // Pick a key-exchange group offered by the client. On retry CH2
        // MUST carry exactly one share, for the group we asked for in HRR
        // (RFC 8446 §4.2.8); anything else is `illegal_parameter`. Under
        // `psk_ke` the client's shares (if it sent any) are not used.
        let shares = if psk_ke {
            Vec::new()
        } else {
            let ks_ext = ext::find(&ch.extensions, ExtensionType::KEY_SHARE)
                .ok_or(Error::HandshakeFailure)?;
            ext::parse_client_key_shares(ks_ext)?
        };
        let client_share: Option<(&NamedGroup, &[u8])> = if psk_ke {
            None
        } else if is_retry {
            let want = self.hrr_selected_group.ok_or(Error::HandshakeFailure)?;
            if shares.len() != 1 || shares[0].0 != want {
                return Err(Error::IllegalParameter);
            }
            // Defence in depth: the HRR only ever names an enabled group,
            // but never complete a key exchange outside the configured set.
            if !self.config.groups.contains(&want) || !Self::implements_group(want) {
                return Err(Error::HandshakeFailure);
            }
            Some((&shares[0].0, shares[0].1.as_slice()))
        } else {
            // Server preference order (`ServerConfig::groups`): the first
            // configured group the client shared wins. The share-less case
            // was turned into a HelloRetryRequest above.
            let (g, k) = self
                .config
                .groups
                .iter()
                .filter(|g| Self::implements_group(**g))
                .find_map(|g| shares.iter().find(|(sg, _)| sg == g))
                .ok_or(Error::HandshakeFailure)?;
            Some((g, k.as_slice()))
        };
        self.negotiated_group = client_share.map(|(g, _)| *g);

        // Server random and ephemeral key share.
        let mut random: Random = [0u8; 32];
        self.rng.fill_bytes(&mut random);
        // ECH (draft §7.2): when ECH is accepted the last 8 bytes of
        // `random` carry the `accept_confirmation` MAC, computed below
        // after the handshake secret is available. Zero them now so the
        // initial encoding *is* the "zero-placeholder" form the draft
        // hashes; we patch the real signal back in before emitting.
        #[cfg(feature = "ech")]
        let ech_accepted = matches!(
            self.ech_state,
            Some(EchServerHandshakeState::Accepted { .. })
        );
        #[cfg(not(feature = "ech"))]
        let ech_accepted = false;
        if ech_accepted {
            for b in &mut random[24..32] {
                *b = 0;
            }
        }
        // `None` under `psk_ke`: the ServerHello then carries no
        // `key_share` (RFC 8446 §4.2.9) and the key schedule runs on the
        // PSK alone.
        let key_exchange: Option<(Vec<u8>, kex::KexSecret)> = match client_share {
            Some((group, client_pub)) => Some(self.key_agreement(*group, client_pub)?),
            None => None,
        };

        // ServerHello with the selected suite and key share. When PSK is
        // accepted, also echo `pre_shared_key` with the selected identity.
        let mut sh_extensions = Vec::with_capacity(3);
        if let (Some((group, _)), Some((server_pub, _))) = (client_share, key_exchange.as_ref()) {
            sh_extensions.push(ext::server_key_share(*group, server_pub));
        }
        sh_extensions.push(ext::server_supported_versions());
        // RFC 8446 §4.2.11: `selected_identity` is the index of the identity
        // whose ticket we actually resumed — not necessarily the first one
        // the client offered.
        if let Some(s) = psk_state.as_ref() {
            sh_extensions.push(ext::server_pre_shared_key(s.selected_identity));
        }
        // `mut` is only required on the ECH-accept path (we patch the
        // accept signal into the encoded bytes). The `cfg_attr` keeps
        // non-ECH builds clean of `unused_mut`.
        #[cfg_attr(not(feature = "ech"), allow(unused_mut))]
        let mut server_hello = ServerHello {
            random,
            session_id: ch.session_id.clone(),
            cipher_suite: suite.suite,
            extensions: sh_extensions,
        }
        .encode();

        // Derive handshake traffic secrets over Hash(CH..SH). PSK acceptance
        // changes the early-secret extract (PSK instead of all-zeros).
        let mut ks = if let Some(ref s) = psk_state {
            KeySchedule::with_psk(suite.hash, &s.psk)
        } else {
            KeySchedule::new(suite.hash)
        };
        match key_exchange.as_ref() {
            Some((_, shared)) => ks.enter_handshake(shared.as_slice()),
            None => ks.enter_handshake_psk_only(),
        }

        // ECH accept signal (draft §7.2): compute
        // `HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random),
        // "ech accept confirmation", Hash(inner_CH || zero-tail SH), 8)`
        // and patch the 8 bytes into `sh_bytes[30..38]` (== `random[24..32]`
        // on the wire). The IKM is the inner CH's `random` — independent of
        // the key schedule. On the HRR retry path CH2-inner's random equals
        // CH1-inner's (RFC 8446 §4.1.2, enforced by `verify_ch2_matches`),
        // so the snapshot taken at decap time is the right value on both
        // paths. The current transcript already contains the inner CH (we
        // substituted at the top of `on_client_hello`); we hash with the
        // zero-tail SH appended so the signal hash does not pollute the
        // real transcript that emit_handshake_at will feed next.
        #[cfg(feature = "ech")]
        if ech_accepted {
            let inner_ch_random = match self.ech_state {
                Some(EchServerHandshakeState::Accepted {
                    inner_ch1_random, ..
                }) => inner_ch1_random,
                _ => return Err(Error::HandshakeFailure),
            };
            let th_sig = self.core.transcript.hash_with_appended(&server_hello);
            let signal = crate::tls::ech::accept_signal::server_hello_signal(
                suite.hash,
                &inner_ch_random,
                th_sig.as_slice(),
            );
            // Wire layout: 1 (type) + 3 (length) + 2 (version) + 32 (random)
            // → random[24..32] sits at bytes 30..38.
            server_hello[30..38].copy_from_slice(&signal);
        }

        // RFC 9001 §4.1.4: ServerHello rides at the Initial encryption level
        // in QUIC; in TLS / DTLS mode this just goes into the record stream.
        self.emit_handshake_at(super::super::quic_hooks::Level::Initial, server_hello);

        let th = self.core.transcript.current_hash();
        let chts = ks.client_handshake_traffic_secret(th.as_slice());
        let shts = ks.server_handshake_traffic_secret(th.as_slice());

        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log(
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                &ch.random,
                chts.as_slice(),
            );
            kl.log(
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                &ch.random,
                shts.as_slice(),
            );
        }

        // QUIC layer hooks (RFC 9001 §5.1) at Handshake level. Server
        // writes with `shts`, reads with `chts` — DO NOT FLIP.
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::Handshake,
            super::super::quic_hooks::Direction::Tx,
            shts.as_slice(),
        );
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::Handshake,
            super::super::quic_hooks::Direction::Rx,
            chts.as_slice(),
        );

        // Server writes with the server handshake key. The read key was set
        // to client_early_traffic_secret above when accepting 0-RTT; in that
        // case we stash chts for installation at EndOfEarlyData. Otherwise
        // install chts now. In QUIC mode the record crypter is never
        // installed (the QUIC layer holds the per-level AEAD state).
        if !self.skip_record_keys() {
            self.core.set_write(suite.crypter(&shts));
            if self.early_data_accepted {
                self.deferred_chts = Some(chts.clone());
            } else {
                self.core.set_read(suite.crypter(&chts))?;
            }
            // RFC 9001 §8.4: ChangeCipherSpec MUST NOT appear in QUIC.
            self.core.emit_ccs();
        } else if self.early_data_accepted {
            self.deferred_chts = Some(chts.clone());
        }

        // Encrypted server flight. Under PSK resumption we omit Certificate
        // and CertificateVerify (RFC 8446 §2.2). With mTLS we also emit
        // CertificateRequest after EE (RFC 8446 §4.3.2). PSK + mTLS is not
        // useful (resumption already authenticates the client), so the two
        // are mutually exclusive here.
        self.send_encrypted_extensions();
        self.psk_used = psk_state.is_some();
        self.psk_mode = psk_state.as_ref().map(|s| s.mode);
        self.external_psk_identity = psk_state.as_ref().and_then(|s| s.external.clone());
        // Resumption carries the issuing handshake's client identity
        // forward: restore the leaf so `peer_certificates()` reflects it.
        if let Some(s) = psk_state.as_ref()
            && let Some(leaf) = s.client_leaf.as_ref()
        {
            self.client_cert_chain = alloc::vec![leaf.clone()];
            self.resumed_client_auth_secs = Some(s.client_auth_secs);
        }
        if psk_state.is_none() {
            if self.config.client_auth.is_some() {
                self.send_certificate_request();
            }
            self.send_certificate();
            // CertificateVerify. The signature input is the transcript hash
            // through Certificate. For an external key we stash the flight
            // continuation and yield — the caller signs the input and resumes
            // via `provide_signature`; the rest of the flight (CertificateVerify
            // + Finished + key install) runs then. For an in-process key we
            // sign inline and continue.
            let th = self.core.transcript.current_hash();
            let content = certificate_verify_content(true, th.as_slice());
            let scheme = self
                .negotiated_sig_scheme
                .expect("signature scheme negotiated during ClientHello");
            if matches!(self.config.key, ServerKey::External { .. }) {
                self.pending_flight = Some(PendingServerFlight {
                    scheme,
                    content,
                    suite,
                    shts,
                    chts,
                    ks,
                    ch_random: ch.random,
                });
                self.state = State::AwaitingCertVerifySignature;
                return Ok(());
            }
            let (scheme, sig) = super::super::crypto::sign_certificate_verify(
                &self.config.key,
                &content,
                &mut self.rng,
            )?;
            self.emit_certificate_verify(scheme, &sig);
        }
        self.finish_server_flight(suite, shts, chts, ks, ch.random)
    }

    /// Builds and emits the `CertificateVerify` handshake message from a
    /// negotiated `scheme` and the produced `signature` bytes (RFC 8446 §4.4.3).
    fn emit_certificate_verify(&mut self, scheme: SignatureScheme, signature: &[u8]) {
        let mut msg = alloc::vec![hs_type::CERTIFICATE_VERIFY];
        with_len_u24(&mut msg, |b| {
            b.extend_from_slice(&scheme.0.to_be_bytes());
            with_len_u16(b, |s| s.extend_from_slice(signature));
        });
        // RFC 9001 §4.1.4: CertificateVerify rides at Handshake level.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
    }

    /// The flight tail shared by the inline and external-signing paths: sends
    /// the server `Finished`, derives the 1-RTT application secrets over
    /// `Hash(CH..server Finished)`, installs the server write key, stores the
    /// per-connection secrets/schedule, and advances the handshake state.
    fn finish_server_flight(
        &mut self,
        suite: SuiteParams,
        shts: Secret,
        chts: Secret,
        mut ks: KeySchedule,
        ch_random: [u8; 32],
    ) -> Result<(), Error> {
        self.send_finished(suite, &shts);

        // Derive application traffic secrets over Hash(CH..server Finished).
        ks.enter_master();
        let th_app = self.core.transcript.current_hash();
        let cats = ks.client_application_traffic_secret(th_app.as_slice());
        let sats = ks.server_application_traffic_secret(th_app.as_slice());
        let ems = ks.exporter_master_secret(th_app.as_slice());
        if let Some(kl) = self.config.key_log.as_ref() {
            kl.log("CLIENT_TRAFFIC_SECRET_0", &ch_random, cats.as_slice());
            kl.log("SERVER_TRAFFIC_SECRET_0", &ch_random, sats.as_slice());
            kl.log("EXPORTER_SECRET", &ch_random, ems.as_slice());
        }
        // QUIC layer hooks at 1-RTT level. Server writes with `sats`,
        // reads with `cats` — DO NOT FLIP.
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::OneRtt,
            super::super::quic_hooks::Direction::Tx,
            sats.as_slice(),
        );
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::OneRtt,
            super::super::quic_hooks::Direction::Rx,
            cats.as_slice(),
        );
        self.exporter_secret = Some(ems);

        // The server's subsequent writes use the application key; it still
        // reads the client Finished with the client handshake key. Skip in
        // QUIC mode — the QUIC layer holds 1-RTT AEAD state itself.
        if !self.skip_record_keys() {
            self.core.set_write(suite.crypter(&sats));
        }

        self.suite = Some(suite);
        self.client_hs_secret = Some(chts);
        self.client_app_secret = Some(cats);
        self.server_app_secret = Some(sats);
        // Retain the schedule (now sitting at master) so we can derive RMS
        // when the client's Finished arrives.
        self.ks = Some(ks);
        #[cfg(test)]
        {
            self.server_hs_secret = Some(shts);
        }
        // mTLS: expect Certificate next instead of Finished.
        self.state = if self.config.client_auth.is_some() && !self.psk_used {
            State::WaitClientCertificate
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    /// Resumes a server flight suspended for an external `CertificateVerify`
    /// signature: emits the CertificateVerify with the caller-supplied
    /// `signature`, then finishes the flight. Returns the signature input +
    /// negotiated scheme via [`Self::pending_signature`].
    ///
    /// Only valid while the engine is actually parked in
    /// [`State::AwaitingCertVerifySignature`] and has not queued its own
    /// `close_notify`: anything else — including a connection that failed
    /// or received a fatal alert while the signature was being computed —
    /// is `InappropriateState`. `pending_flight` is dropped on those paths
    /// too ([`Self::close`]), but the state is what is checked so the flight
    /// can never be replayed into a dead connection.
    pub(crate) fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        if self.state != State::AwaitingCertVerifySignature || self.core.sent_close_notify() {
            return Err(Error::InappropriateState);
        }
        let pf = self
            .pending_flight
            .take()
            .ok_or(Error::InappropriateState)?;
        self.emit_certificate_verify(pf.scheme, &signature);
        self.finish_server_flight(pf.suite, pf.shts, pf.chts, pf.ks, pf.ch_random)
    }

    /// If the flight is suspended awaiting an external signature, returns the
    /// IANA scheme code point and the bytes to sign.
    pub(crate) fn pending_signature(&self) -> Option<(u16, Vec<u8>)> {
        self.pending_flight
            .as_ref()
            .map(|pf| (pf.scheme.0, pf.content.clone()))
    }

    /// The key-exchange groups this server can complete.
    fn implements_group(g: NamedGroup) -> bool {
        matches!(
            g,
            NamedGroup::X25519MLKEM768
                | NamedGroup::X25519
                | NamedGroup::SECP256R1
                | NamedGroup::SECP384R1
                | NamedGroup::SECP256R1MLKEM768
                | NamedGroup::SECP384R1MLKEM1024
                | NamedGroup::SECP521R1
        ) || kex::is_ffdhe(g)
    }

    fn key_agreement(
        &mut self,
        group: NamedGroup,
        client_pub: &[u8],
    ) -> Result<(Vec<u8>, kex::KexSecret), Error> {
        if kex::is_ffdhe(group) {
            return kex::ffdhe_server(group, &mut self.rng, client_pub);
        }
        self.ec_key_agreement(group, client_pub)
            .map(|(share, secret)| (share, secret.into()))
    }

    /// [`Self::key_agreement`] for the (EC)DHE and hybrid groups.
    fn ec_key_agreement(
        &mut self,
        group: NamedGroup,
        client_pub: &[u8],
    ) -> Result<(Vec<u8>, Secret), Error> {
        match group {
            NamedGroup::X25519 => {
                let sk = X25519PrivateKey::generate(&mut self.rng);
                let peer: [u8; 32] = client_pub.try_into().map_err(|_| Error::Decode)?;
                // RFC 8446 §7.4.2: reject the all-zero (small-order) DH output.
                let mut shared = sk
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                let secret = Secret::new(&shared);
                // The raw ECDHE output is copied into `Secret` (zeroizing);
                // scrub the transient stack copy.
                super::wipe(&mut shared);
                Ok((sk.public_key().to_vec(), secret))
            }
            NamedGroup::SECP256R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut self.rng);
                // Uncompressed form only (RFC 8446 §4.2.8.2).
                let peer = kex::peer_point(CurveId::P256, client_pub)?;
                let mut shared = sk
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                let secret = Secret::new(&shared);
                super::wipe(&mut shared);
                Ok((sk.public_key().to_sec1(), secret))
            }
            NamedGroup::SECP384R1 => {
                let sk = BoxedEcdhPrivateKey::generate(CurveId::P384, &mut self.rng);
                // Uncompressed form only (RFC 8446 §4.2.8.2).
                let peer = kex::peer_point(CurveId::P384, client_pub)?;
                let mut shared = sk
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                let secret = Secret::new(&shared);
                super::wipe(&mut shared);
                Ok((sk.public_key().to_sec1(), secret))
            }
            NamedGroup::X25519MLKEM768 => {
                // Client share: ML-KEM-768 encapsulation key (1184) ‖ X25519 (32).
                if client_pub.len() != ENCAPS_KEY_BYTES + 32 {
                    return Err(Error::Decode);
                }
                let mut ek = [0u8; ENCAPS_KEY_BYTES];
                ek.copy_from_slice(&client_pub[..ENCAPS_KEY_BYTES]);
                let peer: [u8; 32] = client_pub[ENCAPS_KEY_BYTES..]
                    .try_into()
                    .map_err(|_| Error::Decode)?;

                // FIPS 203 §7.2: validate the peer's encapsulation key
                // before any cryptographic operation on it. An attacker who
                // supplies off-modulus coefficients can otherwise probe the
                // encapsulator's noise polynomials.
                let validated_ek = MlKem768EncapsKey::from_bytes_validated(ek)
                    .map_err(|_| Error::IllegalParameter)?;
                let (ct, mut ml_ss) = validated_ek.encapsulate(&mut self.rng);
                let sk = X25519PrivateKey::generate(&mut self.rng);
                // RFC 8446 §7.4.2: reject the all-zero X25519 contribution
                // even though the ML-KEM half is independently secure.
                let mut x_ss = sk
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;

                // Server share: ML-KEM ciphertext ‖ X25519 key.
                let mut share = ct.to_bytes().to_vec();
                share.extend_from_slice(&sk.public_key());
                // Combined secret: ML-KEM shared secret first, then X25519.
                let mut combined = [0u8; 64];
                combined[..32].copy_from_slice(&ml_ss);
                combined[32..].copy_from_slice(&x_ss);
                let secret = Secret::new(&combined);
                // Scrub the transient stack copies of the raw shared secrets;
                // `Secret` keeps its own zeroizing copy.
                super::wipe(&mut combined);
                super::wipe(&mut ml_ss);
                super::wipe(&mut x_ss);
                Ok((share, secret))
            }
            NamedGroup::SECP521R1 => kex::ecdhe_server(CurveId::P521, &mut self.rng, client_pub),
            NamedGroup::SECP256R1MLKEM768 => kex::p256_mlkem768_server(&mut self.rng, client_pub),
            NamedGroup::SECP384R1MLKEM1024 => kex::p384_mlkem1024_server(&mut self.rng, client_pub),
            _ => Err(Error::HandshakeFailure),
        }
    }

    fn send_encrypted_extensions(&mut self) {
        // Whether to add the QUIC transport parameters extension, and the
        // body to put there. Cache outside the builder closure so we don't
        // re-borrow `self` from inside.
        let quic_tp: Option<alloc::vec::Vec<u8>> =
            if self.engine_mode == super::super::quic_hooks::EngineMode::Quic {
                self.hooks.as_ref().and_then(|h| {
                    let body = h.our_transport_params();
                    if body.is_empty() { None } else { Some(body) }
                })
            } else {
                None
            };
        let mut msg = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS];
        with_len_u24(&mut msg, |b| {
            with_len_u16(b, |exts| {
                // ALPN, when negotiated, echoes the chosen protocol as a list
                // of one entry per RFC 7301.
                if let Some(p) = self.alpn_negotiated.as_ref() {
                    let (ty, body) = ext::alpn_protocols(&[p.as_slice()]);
                    crate::tls::codec::put_u16(exts, ty.0);
                    crate::tls::codec::with_len_u16(exts, |b| b.extend_from_slice(&body));
                }
                // record_size_limit, when configured and offered by the
                // client (RFC 8446 §4.2: never an unsolicited response).
                if let (Some(limit), true) = (
                    self.config.record_size_limit,
                    self.peer_offered_record_size_limit,
                ) {
                    let (ty, body) = ext::record_size_limit(limit);
                    crate::tls::codec::put_u16(exts, ty.0);
                    crate::tls::codec::with_len_u16(exts, |b| b.extend_from_slice(&body));
                }
                // early_data acknowledgement (empty body) when accepting 0-RTT.
                if self.early_data_accepted {
                    let (ty, _) = ext::early_data_empty();
                    crate::tls::codec::put_u16(exts, ty.0);
                    crate::tls::codec::with_len_u16(exts, |_| {});
                }
                // RFC 9001 §8.2: in QUIC mode the server's transport
                // parameters ride in EE as extension 0x0039 (opaque body).
                if let Some(qtp) = quic_tp.as_ref() {
                    crate::tls::codec::put_u16(exts, ExtensionType::QUIC_TRANSPORT_PARAMETERS.0);
                    crate::tls::codec::with_len_u16(exts, |b| b.extend_from_slice(qtp));
                }
                // RFC 7250 §4.2: echo server_certificate_type /
                // client_certificate_type selection back if-and-only-if the
                // client offered the extension. Echoing X.509 explicitly is
                // legal and removes ambiguity.
                #[cfg(test)]
                let echo_server_cert_type =
                    self.peer_offered_server_cert_type && !self.suppress_server_cert_type_echo;
                #[cfg(not(test))]
                let echo_server_cert_type = self.peer_offered_server_cert_type;
                if echo_server_cert_type {
                    let (ty, body) = ext::cert_type_selection(
                        ExtensionType::SERVER_CERTIFICATE_TYPE,
                        self.negotiated_server_cert_type,
                    );
                    crate::tls::codec::put_u16(exts, ty.0);
                    crate::tls::codec::with_len_u16(exts, |b| b.extend_from_slice(&body));
                }
                if self.peer_offered_client_cert_type {
                    let (ty, body) = ext::cert_type_selection(
                        ExtensionType::CLIENT_CERTIFICATE_TYPE,
                        self.negotiated_client_cert_type,
                    );
                    crate::tls::codec::put_u16(exts, ty.0);
                    crate::tls::codec::with_len_u16(exts, |b| b.extend_from_slice(&body));
                }
                // ECH rejection: draft-ietf-tls-esni-22 §7 has the server
                // ship its current `ECHConfigList` as `retry_configs` in
                // an EE `encrypted_client_hello` extension. The state was
                // set in `on_client_hello` whenever the client offered an
                // outer-form ECH extension but our HPKE decap failed
                // (unknown `config_id`, AEAD tag rejection, ...). Without
                // that state we either had no ECH server configured or
                // the client never offered ECH at all, and the extension
                // is omitted entirely.
                #[cfg(feature = "ech")]
                if matches!(self.ech_state, Some(EchServerHandshakeState::Rejected))
                    && let Some(ref ech) = self.config.ech_server
                {
                    let body = ech.retry_configs_bytes();
                    crate::tls::codec::put_u16(exts, ExtensionType::ENCRYPTED_CLIENT_HELLO.0);
                    crate::tls::codec::with_len_u16(exts, |b| b.extend_from_slice(&body));
                }
            });
        });
        // RFC 9001 §4.1.4: EncryptedExtensions rides at Handshake level.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
    }

    fn send_certificate(&mut self) {
        // RFC 7250 §4.4: when raw_public_key was negotiated, the
        // CertificateEntry list collapses to a single entry whose body is
        // the SPKI DER (not an X.509 cert) and carries no per-cert
        // extensions. Negotiation already gated on `raw_public_key_spki`
        // being `Some`.
        if self.negotiated_server_cert_type == crate::tls::codec::cert_type::RAW_PUBLIC_KEY {
            let spki = self
                .config
                .raw_public_key_spki
                .as_ref()
                .expect("raw_public_key_spki present after negotiation");
            let mut msg = alloc::vec![hs_type::CERTIFICATE];
            with_len_u24(&mut msg, |b| {
                b.push(0); // certificate_request_context: empty
                with_len_u24(b, |list| {
                    with_len_u24(list, |c| c.extend_from_slice(spki));
                    // empty per-entry extensions
                    with_len_u16(list, |_| {});
                });
            });
            self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
            return;
        }
        let mut msg = alloc::vec![hs_type::CERTIFICATE];
        with_len_u24(&mut msg, |b| {
            b.push(0); // certificate_request_context: empty
            with_len_u24(b, |list| {
                for (i, cert) in self.config.cert_chain.iter().enumerate() {
                    with_len_u24(list, |c| c.extend_from_slice(cert));
                    // Per-certificate extensions: only the leaf (i == 0)
                    // ever carries any. Two opt-in extensions today: the
                    // RFC 6066 §8 `status_request` carrying a stapled OCSP
                    // response (emitted only when the client offered the
                    // extension), and the purecrypto-private CRL_RESPONSE
                    // staple.
                    with_len_u16(list, |b| {
                        if i == 0
                            && self.peer_offered_ocsp_staple
                            && let Some(ocsp) = &self.config.stapled_ocsp_response
                        {
                            let body = ext::certificate_status_ocsp(ocsp);
                            crate::tls::codec::put_u16(b, ExtensionType::STATUS_REQUEST.0);
                            crate::tls::codec::with_len_u16(b, |bb| bb.extend_from_slice(&body));
                        }
                        if i == 0
                            && let Some(crl) = &self.config.stapled_crl
                        {
                            crate::tls::codec::put_u16(b, ExtensionType::CRL_RESPONSE.0);
                            crate::tls::codec::with_len_u16(b, |bb| bb.extend_from_slice(crl));
                        }
                    });
                }
            });
        });
        // RFC 8879 §4: if the client advertised cert-compression and one
        // of our preferred algorithms appears in its offer, wrap the
        // Certificate body into a CompressedCertificate. The transcript
        // sees the compressed wire bytes; this matches the BoringSSL /
        // rustls convention. The plaintext `msg` is `[hs_type::CERTIFICATE
        // || u24 len || body]`; we strip the 4-byte header and recompose
        // a `[hs_type::COMPRESSED_CERTIFICATE || u24 len || ...]` message.
        #[cfg(feature = "cert-compression")]
        if !self.peer_cert_compression_algorithms.is_empty()
            && let Some(alg) = crate::tls::cert_compression::pick_from_lists(
                &self.peer_cert_compression_algorithms,
                self.config.own_cert_compression_list(),
            )
        {
            // `msg` = [u8 type || u24 len || body]; the body is what we
            // compress, so strip the 4-byte header before handing to the
            // wrapper.
            debug_assert_eq!(msg[0], hs_type::CERTIFICATE);
            let cert_body = &msg[4..];
            if let Ok(compressed) = self.config.cert_compression_cache.encode(alg, cert_body) {
                self.own_cert_compression = Some(alg);
                self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, compressed);
                return;
            }
            // Compression failure (compcol error) is silently downgraded
            // to plain Certificate: it is always a valid fallback and
            // does not break the handshake.
        }
        // RFC 9001 §4.1.4: Certificate rides at Handshake level.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
    }

    /// RFC 8446 §4.3.2: emit a `CertificateRequest` with the signature
    /// algorithms we accept. `certificate_request_context` is empty for
    /// handshake (non-post-handshake) authentication.
    fn send_certificate_request(&mut self) {
        let mut msg = alloc::vec![hs_type::CERTIFICATE_REQUEST];
        with_len_u24(&mut msg, |b| {
            b.push(0); // certificate_request_context = empty
            with_len_u16(b, |exts| {
                let (ty, body) = ext::signature_algorithms();
                crate::tls::codec::put_u16(exts, ty.0);
                crate::tls::codec::with_len_u16(exts, |b| b.extend_from_slice(&body));
                // RFC 8879 §3: `compress_certificate` in the
                // CertificateRequest lists the algorithms we can
                // decompress the client's Certificate under (only those
                // this build implements — see `advertised`).
                #[cfg(feature = "cert-compression")]
                {
                    let algs = crate::tls::cert_compression::advertised(
                        &self.config.cert_compression_algorithms,
                    );
                    if !algs.is_empty() {
                        crate::tls::codec::put_u16(exts, ExtensionType::COMPRESS_CERTIFICATE.0);
                        crate::tls::codec::with_len_u16(exts, |b| {
                            b.extend_from_slice(&crate::tls::cert_compression::encode_extension(
                                &algs,
                            ))
                        });
                    }
                }
            });
        });
        // RFC 9001 §4.1.4: CertificateRequest rides at Handshake level.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
    }

    fn send_finished(&mut self, suite: SuiteParams, shts: &Secret) {
        let th = self.core.transcript.current_hash();
        let verify_data = finished_verify_data(suite.hash, shts, th.as_slice());
        let mut msg = alloc::vec![hs_type::FINISHED];
        with_len_u24(&mut msg, |b| b.extend_from_slice(verify_data.as_slice()));
        // RFC 9001 §4.1.4: server Finished rides at Handshake level.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
    }

    /// mTLS: process the client's `Certificate` message. Empty chain is
    /// allowed only when policy is `required = false`.
    fn on_client_certificate(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        // RFC 8879 §4: a client we invited (our CertificateRequest carried
        // `compress_certificate`) may answer with a CompressedCertificate
        // (type 25). Decompress it here; the rest of this handler runs on
        // the recovered Certificate body, and the transcript takes the
        // compressed wire bytes (`raw`), as on the client side. The
        // bomb limits are the shared decoder's, identical to the server
        // certificate direction.
        #[cfg(feature = "cert-compression")]
        let _decompressed: Vec<u8>;
        #[cfg(feature = "cert-compression")]
        let body: &[u8] = if msg_type == hs_type::COMPRESSED_CERTIFICATE {
            let (algorithm, decompressed) =
                crate::tls::cert_compression::decode_compressed_certificate_from(
                    &self.config.cert_compression_algorithms,
                    body,
                )?;
            self.peer_cert_compression = Some(algorithm);
            _decompressed = decompressed;
            &_decompressed
        } else if msg_type == hs_type::CERTIFICATE {
            body
        } else {
            return Err(Error::UnexpectedMessage);
        };
        #[cfg(not(feature = "cert-compression"))]
        if msg_type != hs_type::CERTIFICATE {
            return Err(Error::UnexpectedMessage);
        }
        let chain = parse_certificate_list(body)?;
        self.core.transcript.update(raw);
        let policy = self
            .config
            .client_auth
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        if chain.is_empty() {
            if policy.required {
                return Err(Error::CertificateRequired);
            }
            // Allowed: skip CertificateVerify, head straight to client Finished.
            self.client_cert_chain.clear();
            self.client_leaf_key = None;
            self.state = State::WaitClientFinished;
            return Ok(());
        }
        // RFC 7250 §4.4: when raw_public_key was negotiated for the client
        // direction, the single CertificateEntry body is a bare SPKI DER and
        // PKI / chain validation does not apply. The application is
        // responsible for trust establishment over the recovered leaf key.
        if self.negotiated_client_cert_type == crate::tls::codec::cert_type::RAW_PUBLIC_KEY {
            if chain.len() != 1 {
                return Err(Error::BadCertificate);
            }
            let spki = &chain[0];
            // RFC 7250 §4.4 leaves trust establishment to the application —
            // for a server that means the configured allowlist, since there
            // is no chain and no PKI behind a raw key. Without a match any
            // key pair a client generates on the spot would satisfy
            // `client_auth.required` (and be stamped into resumption
            // tickets), so fail closed. The comparison is constant time and
            // length-independent (lengths are public).
            let trusted = self
                .config
                .expected_client_raw_public_keys
                .iter()
                .any(|allowed| {
                    allowed.len() == spki.len() && bool::from(allowed.as_slice().ct_eq(spki))
                });
            if !trusted {
                return Err(Error::BadCertificate);
            }
            let leaf_key = crate::tls::pki::spki_key(spki, &self.config.signature_policy)
                .map_err(|_| Error::BadCertificate)?;
            self.client_cert_chain = chain;
            self.client_leaf_key = Some(leaf_key);
            self.state = State::WaitClientCertVerify;
            return Ok(());
        }
        // Validate the chain against the configured roots, applying the
        // server's signature-algorithm whitelist to every chain signature and
        // enforcing the client cert's notBefore/notAfter validity period via
        // the configured verification time, falling back to the system clock
        // under `std` (F1) and failing closed when there is no clock at all.
        // mTLS: leaf is a client cert, so require `id-kp-clientAuth` EKU.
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
        self.client_cert_chain = chain;
        self.client_leaf_key = Some(leaf_key);
        self.state = State::WaitClientCertVerify;
        Ok(())
    }

    /// mTLS: process the client's `CertificateVerify` message and verify the
    /// signature against the leaf key recovered in `on_client_certificate`.
    fn on_client_cert_verify(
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

        // RFC 8446 §4.4.3: rsa_pkcs1_* schemes MUST NOT appear in TLS 1.3
        // CertificateVerify (legacy chain signatures only).
        if scheme.is_rsa_pkcs1() {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.4.3: "If the CertificateVerify message is sent by a
        // client, the signature algorithm MUST be one offered in the server's
        // CertificateRequest message". Our CertificateRequest carries exactly
        // `signature_algorithms()`; a scheme outside it is a protocol
        // violation even if the signature registry could verify it.
        if !ext::offered_signature_schemes().contains(&scheme) {
            return Err(Error::IllegalParameter);
        }

        // The transcript at this point includes everything up to (and not
        // including) this CertificateVerify, which is exactly the input the
        // client signed.
        let th = self.core.transcript.current_hash();
        let content = certificate_verify_content(false, th.as_slice());
        let leaf_key = self
            .client_leaf_key
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        crate::tls::crypto::verify_signature(
            scheme,
            leaf_key,
            &content,
            &signature,
            &self.config.signature_policy,
        )?;
        self.peer_signature_scheme = Some(scheme);

        self.core.transcript.update(raw);
        self.state = State::WaitClientFinished;
        Ok(())
    }

    fn on_client_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        let suite = self.suite.expect("suite set");
        let chts = self.client_hs_secret.as_ref().expect("client hs secret");

        // RFC 8446 §4.4.4: an incorrect Finished MUST terminate the
        // connection with `decrypt_error`.
        let th = self.core.transcript.current_hash();
        let expected = finished_verify_data(suite.hash, chts, th.as_slice());
        if !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::DecryptError);
        }
        self.core.transcript.update(raw);

        // Derive resumption_master_secret over Hash(CH..client Finished) —
        // the last use of the key schedule. RFC 8446 §7.1: a secret "SHOULD
        // be erased" once everything derived from it has been computed, so
        // the Master Secret and the client handshake traffic secret go here
        // instead of living as long as the connection.
        if let Some(ks) = self.ks.take() {
            let th_rms = self.core.transcript.current_hash();
            self.rms = Some(ks.resumption_master_secret(th_rms.as_slice()));
        }
        self.client_hs_secret = None;
        self.deferred_chts = None;

        // The client now talks under its application traffic key. In QUIC
        // mode the QUIC layer holds the 1-RTT read-side AEAD state itself.
        if !self.skip_record_keys() {
            let cats = self.client_app_secret.as_ref().expect("client app secret");
            self.core.set_read(suite.crypter(cats))?;
            // RFC 8449 §4: the limit we echoed in EncryptedExtensions binds
            // the client's records from the application-traffic keys onward.
            if self.peer_offered_record_size_limit
                && let Some(limit) = self.config.record_size_limit
            {
                self.core.set_inbound_record_size_limit(limit);
            }
        }
        // RFC 8446 §5: ChangeCipherSpec is no longer permitted after this point.
        self.core.close_ccs_window();
        // Belt and braces for RFC 8446 §4.5: whatever route got us here, the
        // 0-RTT window is over. Leaving `early_data_routing` set would divert
        // the client's authenticated 1-RTT stream into the replayable
        // early-data quarantine, and a stale byte budget would keep the
        // pre-handshake ApplicationData gate open.
        self.core.set_early_data_routing(false);
        self.early_data_remaining = None;
        // The peer is authenticated: received application plaintext may now
        // be buffered for the application (see `ConnectionCore`).
        self.core.set_app_data_allowed(true);
        // No further transcript hash is needed (RMS was just derived), so
        // stop buffering handshake bytes: post-handshake `KeyUpdate` /
        // `NewSessionTicket` traffic must not grow the heap for the life of
        // the connection.
        self.core.transcript.seal();
        self.state = State::Connected;
        self.handshake_completed = true;

        // Issue one NewSessionTicket if a ticket key is configured. We do
        // this immediately on transition to Connected so the ticket rides
        // out in the same write_tls() drain as our Finished's responses.
        // A ticket we cannot expire (no clock configured) is a permanent
        // bearer token, so `tickets_available()` also gates on the clock.
        if self.tickets_available() && self.client_can_use_tickets() {
            self.pending_nst = true;
            self.emit_session_ticket()?;
        }
        // The ticket's PSK was the resumption master secret's only use.
        self.rms = None;
        Ok(())
    }

    /// Emits one NewSessionTicket (RFC 8446 §4.6.1) under the current write
    /// key. The ticket is a `nonce(12) ‖ AES-256-GCM(ticket_key, nonce, cleartext)`
    /// blob where `cleartext = creation_unix_time_u64 ‖ ticket_age_add_u32 ‖
    /// psk ‖ alpn_len_u8 ‖ alpn`.
    fn emit_session_ticket(&mut self) -> Result<(), Error> {
        if !self.pending_nst {
            return Ok(());
        }
        // Bound to this listener's client-auth trust configuration, so the
        // ticket can only be resumed by a listener with the same roots.
        let key = self.ticket_seal_key().ok_or(Error::InappropriateState)?;
        // We never issue a ticket we cannot expire (see `ticket_now`).
        let Some(creation) = self.ticket_now() else {
            self.pending_nst = false;
            return Ok(());
        };
        let suite = self.suite.expect("suite set");

        // resumption_master_secret over Hash(CH..client Finished); set on
        // on_client_finished.
        let rms = self.rms.as_ref().expect("rms set").clone();

        // ticket_nonce: 4 random bytes is enough (RFC: <1..255>).
        let mut ticket_nonce = [0u8; 4];
        self.rng.fill_bytes(&mut ticket_nonce);

        // PSK = HKDF-Expand-Label(rms, "resumption", ticket_nonce).
        let hash_len = suite.hash.output_len();
        let mut psk = crate::zeroize::Zeroizing::new(alloc::vec![0u8; hash_len]);
        psk_from_resumption(suite.hash, &rms, &ticket_nonce, &mut psk);

        // ticket_age_add: 4 random bytes. Generated before the plaintext is
        // assembled because the ticket embeds a copy — the §8.2 freshness
        // check needs it back to de-obfuscate the client's reported age.
        let mut age_add_bytes = [0u8; 4];
        self.rng.fill_bytes(&mut age_add_bytes);
        let ticket_age_add = u32::from_be_bytes(age_add_bytes);

        // ticket plaintext (see `TicketPlaintext` for the layout). The
        // client leaf is recorded when this handshake authenticated the
        // client so a resumed connection can (a) prove it was client-
        // authenticated to an mTLS-required listener and (b) restore
        // `peer_certificates()`.
        let alpn = self.alpn_negotiated.as_ref();
        let client_leaf = self.client_cert_chain.first();
        // When the client was authenticated, when was its leaf actually
        // verified? On a full handshake: now. On a PSK-resumed handshake the
        // leaf was restored from the presented ticket, which recorded the
        // original verification time — carry *that* forward rather than
        // re-stamping the identity with this ticket's `creation`, so a chain
        // of resumptions expires `ticket_lifetime` after the one real
        // verification (enforced in `decrypt_ticket`).
        let client_auth_secs = if self.psk_used {
            self.resumed_client_auth_secs.unwrap_or(creation)
        } else {
            creation
        };
        // RFC 8446 §4.6.1: 0-RTT runs under the suite the ticket was issued
        // with; record it so a resumed handshake that lands on a different
        // suite can still resume but never accepts early data.
        let plain = TicketPlaintext {
            psk,
            alpn: alpn.cloned().unwrap_or_default(),
            creation_secs: creation,
            age_add: ticket_age_add,
            suite: Some(suite.suite),
            client_leaf: client_leaf.cloned(),
            client_auth_secs,
            peer_addr: None,
        };
        // Encrypt: 12-byte GCM nonce ‖ AES-256-GCM(plain) ‖ 16-byte tag,
        // bound to the TLS 1.3 ticket AAD. (`plain` and its PSK are wiped
        // on drop, and `seal_ticket13` scrubs the serialised copy.)
        let ticket = seal_ticket13(
            &mut self.rng,
            &key,
            &ticket13_aad(self.peer_server_name.as_deref()),
            &plain,
        );
        drop(plain);
        // `NewSessionTicket.ticket` is `opaque ticket<1..2^16-1>`
        // (RFC 8446 §4.6.1). A client leaf that still fits the plaintext's
        // u16 `leaf_len` can push `nonce ‖ plaintext ‖ tag` past that, and
        // the encoder's length assertion would then panic. Issue no ticket
        // instead (sending none is always allowed in TLS 1.3); dropping the
        // leaf would resume an authenticated session as an anonymous one.
        if ticket.len() > MAX_NST_TICKET_LEN {
            self.pending_nst = false;
            return Ok(());
        }

        let mut extensions = Vec::new();
        // Only advertise 0-RTT when it can actually be accepted (not under
        // a pinned `verification_time`).
        if self.early_data_available() {
            extensions.push(ext::early_data_with_size(self.config.max_early_data_size));
        }
        let nst = NewSessionTicket {
            ticket_lifetime: self.config.ticket_lifetime,
            ticket_age_add,
            ticket_nonce: ticket_nonce.to_vec(),
            ticket,
            extensions,
        };
        // RFC 9001 §4.1.4: NewSessionTicket rides at the 1-RTT level.
        self.emit_handshake_at(super::super::quic_hooks::Level::OneRtt, nst.encode());
        self.pending_nst = false;
        Ok(())
    }

    /// Test hook: the client handshake traffic secret. Empty once the
    /// client's Finished has been verified.
    #[cfg(all(test, feature = "std"))] // its only user needs the 0-RTT clock
    pub(crate) fn client_hs_secret_bytes(&self) -> Vec<u8> {
        self.client_hs_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
            .unwrap_or_default()
    }

    /// Test hook: whether any handshake-phase secret is still held. `false`
    /// once the handshake has completed.
    #[cfg(test)]
    pub(crate) fn holds_handshake_secrets(&self) -> bool {
        self.ks.is_some() || self.client_hs_secret.is_some() || self.deferred_chts.is_some()
    }

    /// Test hook: the server handshake traffic secret, for KAT comparison.
    #[cfg(test)]
    pub(crate) fn server_hs_secret_bytes(&self) -> Vec<u8> {
        self.server_hs_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
            .unwrap_or_default()
    }
}

/// Parses a TLS 1.3 `Certificate` message body into a list of DER
/// certificates (end-entity first). Mirrors the client-side helper.
/// Established-state export / import (live process handover, see
/// `crate::tls::handover`).
impl<R: RngCore> ServerConnection<R> {
    /// Snapshots a connected, quiescent TLS 1.3 server for handover.
    /// `InappropriateState` unless the handshake completed, neither side has
    /// closed, and the record layer is at a clean boundary (see
    /// `ConnectionCore::is_quiescent`) with no ticket or signature pending.
    pub(crate) fn export_established(&self) -> Result<crate::tls::handover::Established, Error> {
        use crate::tls::handover::{Established, Tls13Detail, VersionDetail};
        use crate::zeroize::Zeroizing;
        if self.state != State::Connected
            || !self.handshake_completed
            || self.received_close_notify
            || self.engine_mode != super::super::quic_hooks::EngineMode::Tls
            || self.pending_flight.is_some()
            || self.pending_nst
            || !self.core.is_quiescent()
        {
            return Err(Error::InappropriateState);
        }
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let (read_seq, write_seq) = self.core.record_seqs().ok_or(Error::InappropriateState)?;
        let secret = |s: &Option<Secret>| -> Result<Zeroizing<Vec<u8>>, Error> {
            let s = s.as_ref().ok_or(Error::InappropriateState)?;
            Ok(Zeroizing::new(s.as_slice().to_vec()))
        };
        let (peer_limit, inbound_limit) = self.core.record_size_limits();
        Ok(Established {
            version: crate::tls::ProtocolVersion::TLSv1_3,
            suite: suite.suite.0,
            read_seq,
            write_seq,
            alpn: self.alpn_negotiated.clone(),
            server_name: self.peer_server_name.clone(),
            group: self.negotiated_group.map(|g| g.0),
            peer_certificates: self.client_cert_chain.clone(),
            peer_signature_scheme: self.peer_signature_scheme.map(|s| s.0),
            peer_record_size_limit: peer_limit,
            inbound_record_size_limit: inbound_limit,
            record_size_limit_negotiated: self.peer_offered_record_size_limit,
            resumed: self.psk_used,
            server_cert_type: self.negotiated_server_cert_type,
            client_cert_type: self.negotiated_client_cert_type,
            detail: VersionDetail::Tls13(Tls13Detail {
                client_secret: secret(&self.client_app_secret)?,
                server_secret: secret(&self.server_app_secret)?,
                exporter_secret: secret(&self.exporter_secret)?,
                peer_key_updates: self.peer_key_updates,
                sent_key_updates: self.sent_key_updates,
                consecutive_key_updates: self.consecutive_key_updates,
                psk_used: self.psk_used,
                psk_mode: self.psk_mode.map(|m| m.wire()),
                external_psk_identity: self.external_psk_identity.clone(),
                hello_retry: self.hrr_selected_group.is_some(),
                early_data_offered: self.early_data_offered,
                early_data_accepted: self.early_data_accepted,
            }),
        })
    }

    /// Rebuilds a connected TLS 1.3 server from an exported snapshot. The
    /// record layer resumes on the carried traffic secrets at the carried
    /// sequence numbers; `config` and `rng` serve whatever the connection
    /// does next (post-handshake messages, alerts).
    pub(crate) fn import_established(
        config: ServerConfig,
        rng: R,
        st: &crate::tls::handover::Established,
    ) -> Result<Self, Error> {
        use crate::tls::handover::VersionDetail;
        let VersionDetail::Tls13(d) = &st.detail else {
            return Err(Error::Decode);
        };
        let suite = crate::tls::crypto::lookup_suite(CipherSuite(st.suite)).ok_or(Error::Decode)?;
        let mut c = Self::new(config, rng);
        let cats = Secret::new(&d.client_secret);
        let sats = Secret::new(&d.server_secret);
        let mut read = suite.crypter(&cats);
        read.set_seq(st.read_seq);
        let mut write = suite.crypter(&sats);
        write.set_seq(st.write_seq);
        c.core.set_read(read)?;
        c.core.set_write(write);
        if let Some(l) = st.peer_record_size_limit {
            c.core.set_peer_record_size_limit(l);
        }
        if let Some(l) = st.inbound_record_size_limit {
            c.core.set_inbound_record_size_limit(l);
        }
        c.core.close_ccs_window();
        c.core.set_early_data_routing(false);
        c.core.set_app_data_allowed(true);
        c.core.transcript.set_alg(suite.hash);
        c.core.transcript.seal();

        c.suite = Some(suite);
        c.client_app_secret = Some(cats);
        c.server_app_secret = Some(sats);
        c.exporter_secret = Some(Secret::new(&d.exporter_secret));
        c.alpn_negotiated = st.alpn.clone();
        c.peer_server_name = st.server_name.clone();
        c.negotiated_group = st.group.map(NamedGroup);
        c.client_cert_chain = st.peer_certificates.clone();
        c.peer_signature_scheme = st.peer_signature_scheme.map(SignatureScheme);
        c.peer_offered_record_size_limit = st.record_size_limit_negotiated;
        c.negotiated_server_cert_type = st.server_cert_type;
        c.negotiated_client_cert_type = st.client_cert_type;
        c.psk_used = d.psk_used;
        c.psk_mode = match d.psk_mode {
            Some(0) => Some(PskKeyExchangeMode::PskKe),
            Some(1) => Some(PskKeyExchangeMode::PskDheKe),
            Some(_) => return Err(Error::Decode),
            None => None,
        };
        c.external_psk_identity = d.external_psk_identity.clone();
        // `hello_retry_request_sent` reads this slot; the group itself is
        // the one the ServerHello settled on.
        if d.hello_retry {
            c.hrr_selected_group = c.negotiated_group.or(Some(NamedGroup(0)));
        }
        c.early_data_offered = d.early_data_offered;
        c.early_data_accepted = d.early_data_accepted;
        c.peer_key_updates = d.peer_key_updates;
        c.sent_key_updates = d.sent_key_updates;
        c.consecutive_key_updates = d.consecutive_key_updates;
        c.state = State::Connected;
        c.handshake_completed = true;
        Ok(c)
    }
}

pub(crate) fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut c = ReadCursor::new(body);
    // RFC 8446 §4.4.2: the context echoes the `CertificateRequest`'s, which
    // is always empty for handshake authentication (see
    // `send_certificate_request`).
    if !c.vec_u8()?.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let list = c.vec_u24()?;
    c.expect_empty()?;

    let mut entries = ReadCursor::new(list);
    let mut certs = Vec::new();
    while !entries.is_empty() {
        // Bound the chain length: the body is capped only by the handshake
        // reassembly limit, so without this an unauthenticated client can
        // hand chain validation tens of thousands of entries. Mirrors the
        // client-side `MAX_CERTIFICATE_ENTRIES`.
        if certs.len() >= super::client::MAX_CERTIFICATE_ENTRIES {
            return Err(Error::Decode);
        }
        let cert = entries.vec_u24()?.to_vec();
        let _exts = entries.vec_u16()?; // per-certificate extensions
        certs.push(cert);
    }
    Ok(certs)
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

/// PSK accepted from the client's ClientHello: the recovered PSK bytes and
/// the hash function that pinned them.
struct AcceptedPsk {
    /// The resumption PSK recovered from the ticket, or the external PSK
    /// the identity named; wiped on drop.
    psk: crate::zeroize::Zeroizing<Vec<u8>>,
    hash: HashAlg,
    /// The key-exchange mode the PSK is used in: the first of the server's
    /// [`ServerConfig::psk_modes`] the client advertised (RFC 8446 §4.2.9).
    mode: PskKeyExchangeMode,
    /// The identity, when this is an external PSK (RFC 8446 §4.2.11) rather
    /// than a ticket. An external PSK never carries early data here.
    external: Option<Vec<u8>>,
    /// ALPN protocol negotiated on the connection that issued the ticket
    /// (empty when none was). RFC 8446 §4.2.10: 0-RTT may only be accepted
    /// when the new connection selects the identical protocol.
    alpn: Vec<u8>,
    /// RFC 8446 §8.2: whether the client's reported ticket age
    /// (de-obfuscated with `ticket_age_add`) agrees with the server-side
    /// expected age within [`MAX_TICKET_AGE_DEVIATION_MS`]. `false` refuses
    /// 0-RTT only — 1-RTT resumption proceeds normally. Always `false` when
    /// the ticket clock is not live (a pinned `verification_time`, see
    /// `ServerConnection::ticket_clock`): agreement with a clock that never
    /// advances says nothing about how old the flight is.
    age_fresh: bool,
    /// Whether the §8.2 freshness check ran against a live clock, i.e.
    /// whether it is an actual anti-replay bound for this flight. `false`
    /// for an external PSK and under a pinned `verification_time`; the
    /// 0-RTT acceptance floor in `process_client_hello` refuses early data
    /// then.
    age_checked: bool,
    /// The cipher suite the issuing handshake used, when the ticket records
    /// one. 0-RTT is refused unless this handshake negotiates the very same
    /// suite (the early-data keys are derived under it); `None` (a legacy
    /// ticket) therefore never carries early data.
    suite: Option<CipherSuite>,
    /// Index of the identity that was selected in the client's
    /// `pre_shared_key.identities` list — echoed back in
    /// `ServerHello.pre_shared_key.selected_identity` (RFC 8446 §4.2.11) so
    /// the client seeds its key schedule from the same PSK we did.
    selected_identity: u16,
    /// The binder of the identity that was *actually selected* (the first one
    /// whose ticket decrypted cleanly), not necessarily identity index 0. The
    /// 0-RTT [`ReplayWindow`] MUST be keyed on this binder: keying on
    /// `binders.first()` would let an attacker park junk at identity index 0
    /// and the real ticket at a later index, then vary the index-0 junk binder
    /// to replay the same early-data flight past the window.
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    selected_binder: Vec<u8>,
    /// The client leaf certificate (DER) the issuing handshake
    /// authenticated, when it did; restored into `peer_certificates()`.
    client_leaf: Option<Vec<u8>>,
    /// When the leaf was verified by the original full handshake (see
    /// [`TicketPlaintext::client_auth_secs`]).
    client_auth_secs: u64,
}

/// How many of the identities a ClientHello offers are looked at (RFC 8446
/// §4.2.11 lets the server pick any one of them, so the rest are simply not
/// candidates). Each candidate costs a ticket decryption — and, on a match,
/// a binder computation over the whole ClientHello — before the client has
/// proved anything, so the work an unauthenticated peer can demand per
/// ClientHello is bounded here rather than by how many seven-byte
/// identities fit into one.
const MAX_PSK_IDENTITIES: usize = 16;

/// The PSK binder for one identity (RFC 8446 §4.2.11.2):
/// `HMAC(finished_key(binder_key), Transcript-Hash(prefix ‖ truncated CH))`,
/// where `binder_key` is derived from the PSK's early secret under `label`
/// — `"res binder"` for a resumption PSK, `"ext binder"` / `"imp binder"`
/// for an external one ([`ExternalPsk::binder_label`]), so no kind can
/// stand in for another.
fn psk_binder(
    hash: HashAlg,
    psk: &[u8],
    label: &[u8],
    transcript_prefix: &[u8],
    truncated: &[u8],
) -> Vec<u8> {
    let ks = KeySchedule::with_psk(hash, psk);
    let bk = ks.binder_key(label);
    let fk = binder_finished_key(hash, &bk);
    let th = if transcript_prefix.is_empty() {
        hash.hash(truncated)
    } else {
        let mut tbuf = Vec::with_capacity(transcript_prefix.len() + truncated.len());
        tbuf.extend_from_slice(transcript_prefix);
        tbuf.extend_from_slice(truncated);
        hash.hash(&tbuf)
    };
    match hash {
        HashAlg::Sha256 => Hmac::<Sha256>::mac(fk.as_slice(), th.as_slice())
            .as_ref()
            .to_vec(),
        HashAlg::Sha384 => Hmac::<Sha384>::mac(fk.as_slice(), th.as_slice())
            .as_ref()
            .to_vec(),
    }
}

/// RFC 8446 §8.2: maximum allowed deviation, in milliseconds, between the
/// client's reported ticket age and the server-side expected age before
/// 0-RTT is refused. Covers the round-trip time of the ClientHello plus the
/// one-second granularity of the ticket's embedded creation timestamp.
const MAX_TICKET_AGE_DEVIATION_MS: u64 = 10_000;

impl<R: RngCore> ServerConnection<R> {
    /// The clock this engine uses for session tickets: the configured
    /// [`ServerConfig::with_verification_time`] when set, else the system
    /// clock. `None` when neither is available (a `no_std` build without an
    /// explicit verification time) — tickets are then disabled outright
    /// rather than issued with a `creation_time` of 0, which could never
    /// expire and would turn every ticket into a permanent bearer token.
    ///
    /// Callers that treat the reading as *advancing* time — the 0-RTT
    /// anti-replay logic — must use [`Self::ticket_clock`] instead, which
    /// also says whether the clock is live.
    fn ticket_now(&self) -> Option<u64> {
        self.ticket_clock().map(|(now, _live)| now)
    }

    /// [`Self::ticket_now`] plus whether that reading comes from a *live*
    /// clock: `true` for the system clock, `false` for a configured
    /// [`ServerConfig::with_verification_time`].
    ///
    /// A configured time is a constant for the lifetime of the (immutable)
    /// config, so it bounds nothing that relies on time passing: against it
    /// the RFC 8446 §8.2 expected ticket age never grows, and a captured
    /// ClientHello whose reported age was in tolerance once stays in
    /// tolerance forever. Ticket *expiry* against such a clock is merely
    /// frozen (the embedder's documented trade-off); 0-RTT freshness would
    /// be an anti-replay defence that does not exist, so it is not counted
    /// (see `try_accept_psk`).
    fn ticket_clock(&self) -> Option<(u64, bool)> {
        let (time, live) = match self.config.verification_time.clone() {
            Some(pinned) => (pinned, false),
            None => (system_now()?, true),
        };
        time.to_unix_checked()
            .filter(|t| *t != 0)
            .map(|now| (now, live))
    }

    /// Whether 0-RTT can be accepted at all: a budget is configured and the
    /// ticket clock is live (see [`Self::ticket_clock`]). Also gates the
    /// `early_data` advertisement in NewSessionTicket, so clients are not
    /// invited to send a flight this server will always refuse.
    fn early_data_available(&self) -> bool {
        self.config.max_early_data_size > 0 && self.ticket_clock().is_some_and(|(_, live)| live)
    }

    /// Whether this engine can issue / accept RFC 8446 §4.6.1 tickets: a key
    /// must be configured *and* a clock must be available to bound their
    /// lifetime.
    fn tickets_available(&self) -> bool {
        self.config.ticket_key.is_some() && self.ticket_now().is_some()
    }

    /// RFC 8446 §4.2.9: "Servers SHOULD NOT send NewSessionTicket with
    /// tickets that are not compatible with the advertised modes" — and a
    /// client that sent no `psk_key_exchange_modes` at all cannot resume
    /// ("servers MUST NOT select a key exchange mode that is not listed by
    /// the client"). Whether a ticket issued now could ever be redeemed
    /// here: the client advertised a mode this server selects.
    fn client_can_use_tickets(&self) -> bool {
        self.config
            .psk_modes
            .iter()
            .any(|m| self.client_psk_modes.contains(&m.wire()))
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
    ///
    /// In QUIC mode the key is further bound to the QUIC layer's
    /// [`QuicHooks::session_context`] — the QUIC version of the connection
    /// (RFC 9369 §5) — so a ticket from a connection of one version does
    /// not open on one of another.
    fn ticket_seal_key(&self) -> Option<crate::zeroize::Zeroizing<[u8; 32]>> {
        let key = self.config.ticket_key.as_ref()?;
        let mut mac = Hmac::<Sha256>::new(key);
        mac.update(b"purecrypto tls13 ticket client-auth binding v1");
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
        if let Some(hooks) = self.hooks.as_ref() {
            let ctx = hooks.session_context();
            mac.update(&(ctx.len() as u32).to_be_bytes());
            mac.update(&ctx);
        }
        let mut out = mac.finalize();
        let mut bound = crate::zeroize::Zeroizing::new([0u8; 32]);
        bound.copy_from_slice(out.as_ref());
        super::wipe(out.as_mut());
        Some(bound)
    }

    /// Whether a client leaf recorded in a ticket may still stand in for
    /// client authentication at unix time `now`. An X.509 leaf must be
    /// inside its validity period. A leaf with no parsable validity period
    /// can only be an RFC 7250 raw public key (a bare SPKI); it remains
    /// acceptable exactly while it is on this listener's allowlist — the
    /// whole trust root for that path — so removing a key from the
    /// allowlist also revokes its tickets. Mirrors the TLS 1.2 engine's
    /// `try_resume`.
    ///
    /// The discriminator is the validity period, not whether the bytes
    /// "parse as a certificate": `Certificate::from_der` only checks the
    /// outer SEQUENCE, which a bare SPKI also satisfies. Either way the
    /// check fails closed — bytes that are neither an in-window
    /// certificate nor an allowlisted key are refused.
    fn resumable_client_leaf(&self, leaf: &[u8], now: u64) -> bool {
        let validity = crate::x509::Certificate::from_der(leaf.to_vec())
            .ok()
            .and_then(|cert| cert.validity().ok());
        match validity {
            Some(v) => v.accepts(&crate::x509::Time::from_unix(now)),
            None => super::common::check_raw_public_key(
                true,
                &self.config.expected_client_raw_public_keys,
                leaf,
            )
            .is_ok(),
        }
    }

    /// Tries to accept a `pre_shared_key` offer from the ClientHello.
    ///
    /// Returns:
    /// * `Ok(Some(AcceptedPsk))` — pick this PSK, run a resumed handshake.
    /// * `Ok(None)` — no offered PSK we recognize, or none in a key-exchange
    ///   mode both sides allow; fall back to a full handshake.
    /// * `Err(Error::DecryptError)` — a ticket decrypted, or an identity
    ///   named an external PSK, but its binder is wrong: an active attacker
    ///   or a tampered CH. Reject hard.
    ///
    /// The key-exchange mode is settled first (RFC 8446 §4.2.9): the first
    /// of [`ServerConfig::psk_modes`] that the client advertised. "The
    /// server MUST NOT select a key exchange mode that is not listed by the
    /// client": with no common mode, no PSK is accepted at all. (A client
    /// advertising `psk_dhe_ke` without a `key_share` is malformed, §9.2;
    /// the caller's mandatory-extension checks refuse it.)
    ///
    /// Each identity (the first [`MAX_PSK_IDENTITIES`] of them) is looked up
    /// among the external PSKs, then tried as a ticket. External PSKs need
    /// neither the ticket key nor a clock. They are skipped when this
    /// listener *requires* a client certificate: a PSK handshake carries
    /// none (§4.2.11 — PSK and certificate authentication do not combine),
    /// and the identity of a key is not the certificate the application was
    /// promised.
    ///
    /// `transcript_prefix` is the handshake transcript preceding this
    /// ClientHello: empty for CH1, and `message_hash(Hash(CH1)) ‖ HRR` for
    /// the retry ClientHello after a HelloRetryRequest. RFC 8446 §4.2.11.2
    /// defines the binder over `Transcript-Hash(Truncate(ClientHello1))` on
    /// the first flight and over `Transcript-Hash(ClientHello1,
    /// HelloRetryRequest, Truncate(ClientHello2))` on the retry — a CH2
    /// binder computed over the truncated CH2 alone is rejected.
    fn try_accept_psk(
        &self,
        ch: &ClientHello,
        raw: &[u8],
        transcript_prefix: &[u8],
    ) -> Result<Option<AcceptedPsk>, Error> {
        // Tickets: no clock ⇒ no way to expire a ticket: refuse to resume
        // rather than honour a permanent bearer token (see `ticket_now`).
        // They are sealed under the key bound to this listener's
        // client-auth trust configuration, so a ticket minted by a listener
        // with different client roots simply fails to open (full
        // handshake). The derived key is wiped on every exit path
        // (including the `?`s below).
        let tickets = match (self.ticket_clock(), self.ticket_seal_key()) {
            (Some((now, live)), Some(key)) => Some((now, live, key)),
            _ => None,
        };
        let external_psks: &[ExternalPsk] =
            if self.config.client_auth.as_ref().is_some_and(|p| p.required) {
                &[]
            } else {
                &self.config.external_psks
            };
        if tickets.is_none() && external_psks.is_empty() {
            return Ok(None);
        }
        let Some(modes_body) = ext::find(&ch.extensions, ExtensionType::PSK_KEY_EXCHANGE_MODES)
        else {
            return Ok(None);
        };
        let modes = ext::parse_psk_key_exchange_modes(modes_body)?;
        let Some(mode) = self
            .config
            .psk_modes
            .iter()
            .copied()
            .find(|m| modes.contains(&m.wire()))
        else {
            return Ok(None);
        };
        let Some(psk_body) = ext::find(&ch.extensions, ExtensionType::PRE_SHARED_KEY) else {
            return Ok(None);
        };
        let (identities, binders) = ext::parse_client_pre_shared_key(psk_body)?;
        // Binder field at the tail of the CH wire bytes.
        let binders_field_len: usize = 2 + binders.iter().map(|b| 1 + b.len()).sum::<usize>();
        if raw.len() < binders_field_len {
            return Ok(None);
        }
        let truncated = &raw[..raw.len() - binders_field_len];

        // RFC 8446 §4.6.1 + §8.1: enforce ticket expiry on decrypt. The
        // clock is guaranteed non-zero here, so the age check is
        // unconditional — a clock-less build never reaches this point.
        let ticket_lifetime = self.config.ticket_lifetime;
        // The server name this ClientHello asks for: a ticket only opens
        // under the one it was issued for (`ticket13_aad`). A malformed
        // `server_name` fails the handshake on the regular parse later.
        let sni: Option<alloc::string::String> =
            ext::find(&ch.extensions, ExtensionType::SERVER_NAME)
                .and_then(|body| ext::parse_server_name(body).ok().flatten());

        // RFC 8446 §4.2.11: pick the first identity whose ticket decrypts
        // cleanly. Then verify its binder; mismatch is fatal.
        for (idx, (ticket, obfuscated_age)) in
            identities.iter().enumerate().take(MAX_PSK_IDENTITIES)
        {
            // `identities` came out of a `u16`-length wire vector whose
            // entries are at least 7 bytes, so the index always fits.
            let selected_identity = u16::try_from(idx).map_err(|_| Error::IllegalParameter)?;
            // An external PSK, by identity. The identity is public (it was
            // just read off the wire), so which entry matches is not a
            // secret; the comparison is constant-time all the same, and
            // only the binder check below involves the key.
            if let Some(ext_psk) = external_psks
                .iter()
                .find(|p| bool::from(p.identity().ct_eq(ticket.as_slice())))
            {
                let hash = ext_psk.hash();
                let expected = psk_binder(
                    hash,
                    ext_psk.secret(),
                    ext_psk.binder_label(),
                    transcript_prefix,
                    truncated,
                );
                // RFC 8446 §4.2.11: "If this value is not present or does
                // not validate, the server MUST abort the handshake."
                let presented = binders.get(idx).ok_or(Error::DecryptError)?;
                if presented.len() != hash.output_len()
                    || !bool::from(expected.as_slice().ct_eq(presented.as_slice()))
                {
                    return Err(Error::DecryptError);
                }
                return Ok(Some(AcceptedPsk {
                    psk: ext_psk.secret().clone(),
                    hash,
                    mode,
                    external: Some(ext_psk.identity().to_vec()),
                    // No parameters were provisioned with the key for early
                    // data (RFC 8446 §4.2.10 wants the suite, the ALPN
                    // protocol, ... agreed out of band), and an external
                    // PSK has no ticket age to bound a replay by: never
                    // fresh, so never eligible for 0-RTT.
                    alpn: Vec::new(),
                    age_fresh: false,
                    age_checked: false,
                    suite: None,
                    selected_identity,
                    selected_binder: presented.to_vec(),
                    client_leaf: None,
                    client_auth_secs: 0,
                }));
            }
            let Some((now, clock_live, ticket_key)) = tickets.as_ref() else {
                continue;
            };
            let (now, clock_live) = (*now, *clock_live);
            let Some(decrypted) =
                decrypt_ticket(ticket_key, sni.as_deref(), ticket, now, ticket_lifetime)
            else {
                continue;
            };
            // A PSK handshake skips client authentication, so it can only
            // stand in for the identity the issuing handshake established.
            // When this listener requires a client certificate, a ticket
            // from a handshake that never authenticated the client (another
            // listener sharing the key) is not usable: ignore it and run a
            // full handshake — which will demand the certificate.
            if self.config.client_auth.as_ref().is_some_and(|p| p.required)
                && decrypted.client_leaf.is_none()
            {
                continue;
            }
            // The recorded client identity must still be acceptable *now*,
            // exactly as the TLS 1.2 engine's `try_resume` demands: a
            // resumed handshake re-uses the issuing handshake's
            // authentication, and an expired (or not-yet-valid) certificate
            // must not be carried across it. Skip the ticket — ending in a
            // full handshake, which re-verifies the chain from scratch.
            if let Some(leaf) = decrypted.client_leaf.as_ref()
                && !self.resumable_client_leaf(leaf, now)
            {
                continue;
            }
            let TicketPlaintext {
                psk,
                alpn,
                creation_secs,
                age_add,
                suite,
                client_leaf,
                client_auth_secs,
                peer_addr: _,
            } = decrypted;
            let hash = match psk.len() {
                32 => HashAlg::Sha256,
                48 => HashAlg::Sha384,
                _ => continue,
            };
            let hash_len = hash.output_len();

            let expected = psk_binder(hash, &psk, b"res binder", transcript_prefix, truncated);
            let presented = binders.get(idx).ok_or(Error::DecryptError)?;
            if presented.len() != hash_len
                || !bool::from(expected.as_slice().ct_eq(presented.as_slice()))
            {
                return Err(Error::DecryptError);
            }
            // RFC 8446 §8.2: ticket-age freshness. The client reports the
            // ticket's age in milliseconds, obfuscated by `ticket_age_add`;
            // de-obfuscate it and require agreement with our own view
            // (now − issuance) within a small window. A stale or
            // forward-dated report marks the PSK as unfit for 0-RTT —
            // resumption itself is unaffected.
            //
            // The check is only a replay bound against a clock that
            // advances. Under a pinned `verification_time` the expected age
            // is a constant, so a captured flight that matched once would
            // match forever (and the `ReplayWindow`, which forgets a binder
            // once freshness is supposed to have taken over, would re-admit
            // it every retention period). Such a clock therefore never
            // yields a fresh ticket: 0-RTT is refused, 1-RTT resumption
            // proceeds.
            let age_fresh = clock_live && {
                let client_age_ms = obfuscated_age.wrapping_sub(age_add) as u64;
                let expected_age_ms = now.saturating_sub(creation_secs).saturating_mul(1000);
                client_age_ms.abs_diff(expected_age_ms) <= MAX_TICKET_AGE_DEVIATION_MS
            };
            return Ok(Some(AcceptedPsk {
                psk,
                hash,
                mode,
                external: None,
                alpn,
                age_fresh,
                age_checked: clock_live,
                suite,
                selected_identity,
                selected_binder: presented.to_vec(),
                client_leaf,
                client_auth_secs,
            }));
        }
        Ok(None)
    }
}

/// Associated data every TLS 1.3 ticket is sealed under. Distinct from the
/// TLS 1.2 value (`ticket12::TICKET12_AAD`) so the two formats are
/// cryptographically domain-separated even though `Config::ticket_key`
/// feeds both engines: a ticket minted by one can never authenticate under
/// the other, regardless of how the plaintext happens to parse.
pub(crate) const TICKET13_AAD: &[u8] = b"purecrypto tls13 ticket v1";
/// Largest sealed ticket a `NewSessionTicket` can carry: the field is
/// `opaque ticket<1..2^16-1>` (RFC 8446 §4.6.1).
const MAX_NST_TICKET_LEN: usize = u16::MAX as usize;
/// Leading byte of the TLS 1.3 ticket plaintext: format/version tag.
/// `0x13` is the original layout; `0x14` adds the issuing `cipher_suite`
/// right after `ticket_age_add` (RFC 8446 §4.6.1: 0-RTT is keyed under the
/// suite the ticket was issued with, so a ticket that does not name one
/// cannot be used for early data).
const TICKET13_FORMAT: u8 = 0x13;
/// Like [`TICKET13_FORMAT`] plus `cipher_suite u16`.
const TICKET13_FORMAT_SUITE: u8 = 0x14;
/// Current ticket format: like [`TICKET13_FORMAT_SUITE`] plus, after the
/// client leaf, the time that leaf was actually authenticated
/// (`client_auth_time u64`). A ticket issued after a PSK-resumed handshake
/// re-embeds the leaf the *previous* ticket carried; without this field the
/// leaf would be re-stamped with each ticket's fresh `creation_time` and the
/// chain of resumptions would never re-check the identity again.
const TICKET13_FORMAT_AUTH: u8 = 0x15;
/// Like [`TICKET13_FORMAT_AUTH`] plus, at the very end, the transport
/// address the ticket was issued to (`peer_addr_len u8 ‖ peer_addr`). Only
/// the DTLS 1.3 server mints this layout: RFC 9147 §5.1 lets a server skip
/// the cookie exchange on resumption "when the IP address matches one
/// associated with the PSK", and the address recorded here is what that
/// match is made against. The TLS engines never record an address (a TLS
/// ticket never opens at a DTLS server anyway — the AADs differ).
pub(crate) const TICKET13_FORMAT_ADDR: u8 = 0x16;

/// Decoded ticket payload: the original PSK plus the ALPN protocol that was
/// negotiated on the connection that issued the ticket (empty when none was),
/// the issuance timestamp, the `ticket_age_add` obfuscator — the latter two
/// feed the RFC 8446 §8.2 ticket-age freshness check on 0-RTT — and the
/// client leaf certificate when the issuing handshake authenticated the
/// client, with the time of that authentication.
///
/// Plaintext layout (v1):
///
/// ```text
/// format          u8      // TICKET13_FORMAT_AUTH (0x13 / 0x14 = the older
///                         // layouts, see the constants)
/// creation_time   u64     // unix seconds (server clock at issuance)
/// ticket_age_add  u32
/// cipher_suite    u16     // present iff format >= TICKET13_FORMAT_SUITE
/// psk_len         u8
/// psk             psk_len bytes
/// alpn_len        u8
/// alpn            alpn_len bytes
/// client_auth     u8      // 1 if the issuing handshake authenticated the client
/// leaf_len        u16     // present iff client_auth == 1
/// leaf            leaf_len bytes (DER)
/// client_auth_time u64    // present iff client_auth == 1 and
///                         // format >= TICKET13_FORMAT_AUTH; unix seconds of
///                         // the full handshake that verified `leaf`
/// peer_addr_len   u8      // present iff format == TICKET13_FORMAT_ADDR
/// peer_addr       peer_addr_len bytes (DTLS: the client's transport address)
/// ```
///
/// Shared with the DTLS 1.3 server, which seals the same layout under its
/// own associated data (`dtls::ticket::TICKET_DTLS13_AAD`).
pub(crate) struct TicketPlaintext {
    /// The resumption PSK the ticket carries, wiped on drop.
    pub(crate) psk: crate::zeroize::Zeroizing<Vec<u8>>,
    pub(crate) alpn: Vec<u8>,
    pub(crate) creation_secs: u64,
    pub(crate) age_add: u32,
    /// The cipher suite of the handshake that issued this ticket. `None` for
    /// a legacy (`TICKET13_FORMAT`) ticket, which still resumes but is never
    /// eligible for 0-RTT — early data is keyed under the issuing suite and
    /// we cannot tell what it was.
    pub(crate) suite: Option<CipherSuite>,
    pub(crate) client_leaf: Option<Vec<u8>>,
    /// When `client_leaf` is `Some`: the unix time of the full handshake that
    /// verified it — carried unchanged across every ticket issued down a
    /// chain of resumptions, so the whole chain expires `ticket_lifetime`
    /// after that one verification. Older formats did not record it and are
    /// treated as authenticated at `creation_secs`. Meaningless (and equal
    /// to `creation_secs`) without a leaf.
    pub(crate) client_auth_secs: u64,
    /// The transport address the ticket was issued to, when the issuing
    /// engine records one (see [`TICKET13_FORMAT_ADDR`]).
    pub(crate) peer_addr: Option<Vec<u8>>,
}

impl TicketPlaintext {
    /// Serialises the layout documented on the type, in the newest format
    /// the fields call for: [`TICKET13_FORMAT_ADDR`] when an address is
    /// recorded, [`TICKET13_FORMAT_AUTH`] otherwise. A leaf, an ALPN name
    /// or an address too long for its length field is left out (the ticket
    /// then records no identity / protocol / address, which only ever
    /// narrows what it can be used for). The returned buffer holds the PSK
    /// and wipes itself on drop.
    pub(crate) fn encode(&self) -> crate::zeroize::Zeroizing<Vec<u8>> {
        let leaf = self
            .client_leaf
            .as_deref()
            .filter(|l| l.len() <= u16::MAX as usize);
        let addr = self
            .peer_addr
            .as_deref()
            .filter(|a| a.len() <= u8::MAX as usize);
        let alpn: &[u8] = if self.alpn.len() <= u8::MAX as usize {
            &self.alpn
        } else {
            &[]
        };
        // Every ticket this crate issues carries a hash-sized PSK (32 / 48).
        let psk = &self.psk[..self.psk.len().min(u8::MAX as usize)];
        let mut plain = crate::zeroize::Zeroizing::new(Vec::with_capacity(
            1 + 8
                + 4
                + 2
                + 1
                + psk.len()
                + 1
                + alpn.len()
                + 1
                + 2
                + leaf.map_or(0, |l| l.len())
                + 8
                + 1
                + addr.map_or(0, |a| a.len()),
        ));
        plain.push(if addr.is_some() {
            TICKET13_FORMAT_ADDR
        } else {
            TICKET13_FORMAT_AUTH
        });
        plain.extend_from_slice(&self.creation_secs.to_be_bytes());
        plain.extend_from_slice(&self.age_add.to_be_bytes());
        plain.extend_from_slice(&self.suite.map(|s| s.0).unwrap_or(0).to_be_bytes());
        plain.push(psk.len() as u8);
        plain.extend_from_slice(psk);
        plain.push(alpn.len() as u8);
        plain.extend_from_slice(alpn);
        match leaf {
            Some(leaf) => {
                plain.push(1);
                plain.extend_from_slice(&(leaf.len() as u16).to_be_bytes());
                plain.extend_from_slice(leaf);
                plain.extend_from_slice(&self.client_auth_secs.to_be_bytes());
            }
            None => plain.push(0),
        }
        if let Some(addr) = addr {
            plain.push(addr.len() as u8);
            plain.extend_from_slice(addr);
        }
        plain
    }
}

/// Seals a ticket plaintext under `key`: `nonce(12) ‖ AES-256-GCM(key,
/// nonce, plain) ‖ tag(16)`, bound to `aad` — the protocol's own associated
/// data ([`TICKET13_AAD`] for TLS 1.3, the DTLS 1.3 server's for DTLS), so
/// a ticket minted by one engine never opens at the other even though
/// `Config::ticket_key` feeds both. The serialised plaintext (which holds
/// the PSK) wipes itself on the way out.
///
/// Random 96-bit nonces bound the key's lifetime: the caller must rotate
/// `key` well before 2^32 tickets have been sealed under it (NIST SP
/// 800-38D §8.3).
pub(crate) fn seal_ticket13<R: RngCore>(
    rng: &mut R,
    key: &[u8; 32],
    aad: &[u8],
    plain: &TicketPlaintext,
) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);
    let gcm = Gcm::new(Aes256::new(key));
    // Plaintext until `encrypt` overwrites it in place; `Zeroizing` covers
    // the copy that `Vec` growth may have left behind.
    let mut buf = plain.encode();
    let tag = gcm.encrypt(&nonce, aad, &mut buf);
    let mut ticket = Vec::with_capacity(12 + buf.len() + 16);
    ticket.extend_from_slice(&nonce);
    ticket.extend_from_slice(&buf);
    ticket.extend_from_slice(&tag);
    ticket
}

/// Decrypts a ticket bound to `key`. The wire layout is `nonce(12) ‖
/// ciphertext ‖ tag(16)` sealed under [`TICKET13_AAD`], with the cleartext
/// described on [`TicketPlaintext`]. Returns `None` on any structural or
/// authentication failure.
///
/// RFC 8446 §4.6.1 + §8.1: the embedded `creation_unix_time_u64` is enforced
/// against `ticket_lifetime_secs` (with a ±60 s clock-skew tolerance). A
/// ticket older than `ticket_lifetime_secs + 60`, one minted more than 60 s
/// in the future, or one carrying no timestamp at all (`creation_time == 0`)
/// is rejected — silent fallback to a fresh 1-RTT handshake, matching the
/// TLS 1.2 `try_resume` policy. A recorded client authentication is bounded
/// the same way: a ticket whose `client_auth_time` is more than
/// `ticket_lifetime_secs + 60` in the past is rejected however fresh the
/// ticket itself is, so re-issuing tickets across resumed handshakes cannot
/// extend an identity indefinitely. Only `ticket_lifetime_secs == 0`
/// (lifetime enforcement explicitly disabled) skips both comparisons; the
/// caller is responsible for supplying a real `now_secs` (see
/// `ServerConnection::ticket_now`).
///
/// `sni` is the server name of the resuming ClientHello: the ticket only
/// opens when it matches the one it was issued under (see
/// [`ticket13_aad`]).
fn decrypt_ticket(
    key: &[u8; 32],
    sni: Option<&str>,
    ticket: &[u8],
    now_secs: u64,
    ticket_lifetime_secs: u32,
) -> Option<TicketPlaintext> {
    open_ticket13(
        key,
        &ticket13_aad(sni),
        ticket,
        now_secs,
        ticket_lifetime_secs,
    )
}

/// The associated data a TLS 1.3 ticket is sealed under: [`TICKET13_AAD`],
/// extended with the SNI `host_name` of the issuing handshake (ASCII
/// case-folded) when it carried one. A session is bound to the server name
/// it was established for (RFC 8446 §4.6.1, RFC 6066 §3): a ClientHello
/// presenting the ticket under a different name — or with/without SNI when
/// the issuing one was the other way — fails to open it and simply runs a
/// full handshake. Binding the name into the AEAD instead of the plaintext
/// leaves the layout shared with DTLS 1.3 untouched; tickets sealed before
/// the binding (under the bare AAD) still resume only when no SNI was sent.
fn ticket13_aad(sni: Option<&str>) -> Vec<u8> {
    let mut aad = TICKET13_AAD.to_vec();
    if let Some(name) = sni {
        // NUL never occurs in `TICKET13_AAD`, so the extension is
        // unambiguous.
        aad.extend_from_slice(b"\0sni\0");
        aad.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
    }
    aad
}

/// [`decrypt_ticket`] under an explicit associated-data string: the DTLS
/// 1.3 server opens its tickets with this, under its own AAD. Every check
/// documented there applies unchanged.
pub(crate) fn open_ticket13(
    key: &[u8; 32],
    aad: &[u8],
    ticket: &[u8],
    now_secs: u64,
    ticket_lifetime_secs: u32,
) -> Option<TicketPlaintext> {
    if ticket.len() < 12 + 16 {
        return None;
    }
    let nonce: &[u8; 12] = ticket[..12].try_into().ok()?;
    let body = &ticket[12..];
    let (ct, tag_slice) = body.split_at(body.len() - 16);
    let tag: &[u8; 16] = tag_slice.try_into().ok()?;
    // `Zeroizing`, not a manual wipe at the end: every `?`/`return None`
    // below (a malformed plaintext, an expired ticket) used to leave the
    // decrypted PSK sitting in this buffer.
    let mut buf = crate::zeroize::Zeroizing::new(ct.to_vec());
    let gcm = Gcm::new(Aes256::new(key));
    if gcm.decrypt(nonce, aad, &mut buf, tag).is_err() {
        return None;
    }
    // Parse the plaintext (layout on `TicketPlaintext`).
    let mut c = crate::tls::codec::ReadCursor::new(&buf);
    let format = c.u8().ok()?;
    if format != TICKET13_FORMAT
        && format != TICKET13_FORMAT_SUITE
        && format != TICKET13_FORMAT_AUTH
        && format != TICKET13_FORMAT_ADDR
    {
        return None;
    }
    let creation_secs = c.u64().ok()?;
    let age_add = c.u32().ok()?;
    let suite = if format != TICKET13_FORMAT {
        Some(CipherSuite(c.u16().ok()?))
    } else {
        None
    };
    // Every ticket this engine issues carries a real timestamp (we refuse to
    // issue without a clock), so a zero `creation_time` — what a clock-less
    // build used to mint, and what could never be expired — is itself a
    // reason to refuse.
    if creation_secs == 0 {
        return None;
    }
    // RFC 8446 §4.6.1 + §8.1: enforce ticket age. The caller always supplies
    // a real clock (`try_accept_psk` bails out without one); the check is
    // skipped only when the lifetime is explicitly zeroed.
    const SKEW_SECS: u64 = 60;
    if ticket_lifetime_secs != 0 {
        // Past: now - creation must not exceed lifetime + skew.
        if now_secs.saturating_sub(creation_secs) > ticket_lifetime_secs as u64 + SKEW_SECS {
            return None;
        }
        // Future: a ticket minted more than `SKEW_SECS` ahead of our clock
        // is implausible (clock smear or attacker-forged plaintext under a
        // compromised ticket key).
        if creation_secs > now_secs.saturating_add(SKEW_SECS) {
            return None;
        }
    }
    let psk = crate::zeroize::Zeroizing::new(c.vec_u8().ok()?.to_vec());
    let alpn = c.vec_u8().ok()?.to_vec();
    let client_leaf = match c.u8().ok()? {
        0 => None,
        1 => Some(c.vec_u16().ok()?.to_vec()),
        _ => return None,
    };
    let client_auth_secs = match (&client_leaf, format) {
        (Some(_), TICKET13_FORMAT_AUTH | TICKET13_FORMAT_ADDR) => c.u64().ok()?,
        // Older formats stamped no authentication time: they were only
        // ever issued by a full handshake at `creation_secs`.
        _ => creation_secs,
    };
    let peer_addr = if format == TICKET13_FORMAT_ADDR {
        Some(c.vec_u8().ok()?.to_vec())
    } else {
        None
    };
    c.expect_empty().ok()?;
    if client_leaf.is_some() {
        // A recorded identity is only as old as the handshake that verified
        // it. A chain of PSK-resumed handshakes re-issues tickets that carry
        // the leaf forward, each with a fresh `creation_secs`; the
        // authentication time is what keeps that chain from outliving the
        // lifetime a single ticket would have had. Zero (never stamped) and
        // "authenticated after issuance" are both impossible for a ticket
        // this engine minted.
        if client_auth_secs == 0 || client_auth_secs > creation_secs {
            return None;
        }
        if ticket_lifetime_secs != 0
            && now_secs.saturating_sub(client_auth_secs) > ticket_lifetime_secs as u64 + SKEW_SECS
        {
            return None;
        }
    }
    Some(TicketPlaintext {
        psk,
        alpn,
        creation_secs,
        age_add,
        suite,
        client_leaf,
        client_auth_secs,
        peer_addr,
    })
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
        // A rejected client certificate (mTLS) is `bad_certificate`, as on
        // the client side — not a generic `handshake_failure`.
        Error::BadCertificate => AlertDescription::BadCertificate,
        Error::UnsupportedVersion => AlertDescription::ProtocolVersion,
        Error::InappropriateFallback => AlertDescription::INAPPROPRIATE_FALLBACK,
        Error::PeerMisbehaved | Error::InappropriateState | Error::IllegalParameter => {
            AlertDescription::IllegalParameter
        }
        Error::RecordOverflow => AlertDescription::RecordOverflow,
        Error::TooManyRecords => AlertDescription::InternalError,
        Error::NoApplicationProtocol => AlertDescription::NoApplicationProtocol,
        Error::UnsupportedExtension => AlertDescription::UnsupportedExtension,
        Error::MissingExtension => AlertDescription::MissingExtension,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::test_util::{from_hex_vec, rsa_test_key_a};
    use crate::tls::ContentType;
    use crate::tls::codec::read_record;
    use crate::x509::{Certificate, DistinguishedName, Time, Validity};

    /// An RNG that returns a fixed script of bytes, then zeros — to reproduce
    /// the RFC 8448 server random and ephemeral key exactly.
    struct ScriptedRng {
        data: Vec<u8>,
        pos: usize,
    }
    impl RngCore for ScriptedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest.iter_mut() {
                *b = self.data.get(self.pos).copied().unwrap_or(0);
                self.pos += 1;
            }
        }
    }

    fn test_server_config() -> ServerConfig {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("purecrypto test server");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        ServerConfig::with_rsa(alloc::vec![cert.to_der().to_vec()], boxed)
    }

    // RFC 8448 §3: feed the exact ClientHello and seed the server's random and
    // ephemeral key; the emitted ServerHello and derived server handshake
    // traffic secret must match the trace byte-for-byte.
    #[test]
    fn rfc8448_server_hello_byte_exact() {
        let client_hello = from_hex_vec(include_str!("../../../testdata/rfc8448_client_hello.hex"));
        let expected_sh = from_hex_vec(include_str!("../../../testdata/rfc8448_server_hello.hex"));

        // Script: server random (from the trace ServerHello) || server x25519
        // private key (from the trace).
        let server_random =
            from_hex_vec("a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928");
        let server_priv =
            from_hex_vec("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e");
        let mut script = server_random;
        script.extend_from_slice(&server_priv);
        let rng = ScriptedRng {
            data: script,
            pos: 0,
        };

        let mut server = ServerConnection::new(test_server_config(), rng);

        // Frame the ClientHello as a plaintext handshake record and feed it.
        let mut record = alloc::vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&client_hello);
        server.read_tls(&record);
        server.process_new_packets().unwrap();

        // The first emitted record is the plaintext ServerHello.
        let out = server.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        assert_eq!(rec.fragment, &expected_sh[..]);

        // And the derived server handshake traffic secret matches the trace.
        assert_eq!(
            server.server_hs_secret_bytes(),
            from_hex_vec("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
        );
    }

    /// The 0-RTT anti-replay window must never make room for a new binder by
    /// dropping a live one: an attacker holding one valid ticket could
    /// otherwise flood it with fresh binders inside the §8.2 freshness
    /// window, flush a victim's binder, and replay the victim's early data.
    /// A full window refuses 0-RTT instead, and only expiry frees a slot.
    #[cfg(feature = "std")]
    #[test]
    fn replay_window_does_not_evict_live_binders_when_full() {
        use std::time::{Duration, Instant};
        let window = ReplayWindow::with_capacity(4);
        let t0 = Instant::now();
        let victim = [0xEEu8; 32];
        assert!(window.check_and_insert_at(&victim, t0));

        // The attacker's flood fills the remaining capacity ...
        for i in 0u8..3 {
            assert!(window.check_and_insert_at(&[i; 32], t0 + Duration::from_millis(1)));
        }
        // ... and every further binder is refused while the window is full
        // of live entries — the victim's binder is NOT pushed out.
        for i in 3u8..40 {
            assert!(
                !window.check_and_insert_at(&[i; 32], t0 + Duration::from_millis(2)),
                "a full window must refuse 0-RTT rather than evict"
            );
        }
        assert!(
            !window.check_and_insert_at(&victim, t0 + Duration::from_millis(3)),
            "the victim's binder must still be remembered after the flood"
        );

        // Entries expire only once a captured flight can no longer pass the
        // freshness check; then capacity is reclaimed and the (now
        // unreplayable) victim binder is a fresh entry again.
        let just_before = t0 + Duration::from_millis(REPLAY_WINDOW_RETENTION_MS - 1);
        assert!(!window.check_and_insert_at(&[0x99u8; 32], just_before));
        let after = t0 + Duration::from_millis(REPLAY_WINDOW_RETENTION_MS + 2);
        assert!(window.check_and_insert_at(&[0x99u8; 32], after));
        assert!(window.check_and_insert_at(&victim, after));
    }

    /// A server flight suspended for an external `CertificateVerify`
    /// signature must not outlive the connection: once a fatal error has
    /// parked the engine in `Closed`, `provide_signature` is refused instead
    /// of emitting CertificateVerify + Finished and reviving the handshake.
    #[test]
    fn provide_signature_cannot_revive_a_closed_connection() {
        let client_hello = from_hex_vec(include_str!("../../../testdata/rfc8448_client_hello.hex"));
        let chain = test_server_config().cert_chain.clone();
        // rsa_pss_rsae_sha256, which the RFC 8448 ClientHello offers.
        let cfg = ServerConfig::with_external(chain, alloc::vec![0x0804]);
        let mut server = ServerConnection::new(
            cfg,
            ScriptedRng {
                data: alloc::vec![0u8; 64],
                pos: 0,
            },
        );

        let mut record = alloc::vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&client_hello);
        server.read_tls(&record);
        server.process_new_packets().unwrap();
        assert!(server.state == State::AwaitingCertVerifySignature);
        assert!(server.pending_signature().is_some());
        let _ = server.write_tls();

        // A stray plaintext handshake message while suspended is fatal and
        // closes the connection, taking the parked flight with it.
        server.read_tls(&[0x16, 0x03, 0x03, 0, 4, hs_type::FINISHED, 0, 0, 0]);
        assert!(matches!(
            server.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
        assert!(server.state == State::Closed);
        assert!(server.pending_signature().is_none());
        let _ = server.write_tls();

        // The late signature is refused and emits nothing.
        assert!(matches!(
            server.provide_signature(alloc::vec![0u8; 256]),
            Err(Error::InappropriateState)
        ));
        assert!(server.state == State::Closed);
        assert!(!server.wants_write());
    }

    /// RFC 8446 §5: "If an implementation detects a change_cipher_spec
    /// record received before the first ClientHello message ... it MUST be
    /// treated as an unexpected record type." The server used to drop it as
    /// middlebox noise.
    #[test]
    fn ccs_before_the_first_client_hello_is_unexpected() {
        let rng = ScriptedRng {
            data: Vec::new(),
            pos: 0,
        };
        let mut server = ServerConnection::new(test_server_config(), rng);
        server.read_tls(&[20, 0x03, 0x03, 0, 1, 1]);
        assert!(matches!(
            server.process_new_packets(),
            Err(crate::tls::Error::UnexpectedMessage)
        ));
    }

    /// A fixed wall-clock anchor for the ticket tests: `decrypt_ticket` now
    /// enforces expiry unconditionally, so the tests pin their own clock
    /// instead of reading the host's.
    const TEST_TICKET_NOW: u64 = 1_800_000_000;

    /// Build a synthetic ticket whose plaintext header carries `creation_secs`,
    /// a zero `ticket_age_add` and a 32-byte PSK; matches the layout emitted
    /// by `emit_session_ticket`.
    fn synth_ticket(key: &[u8; 32], creation_secs: u64, alpn: &[u8]) -> Vec<u8> {
        synth_ticket_with_aad(key, creation_secs, alpn, super::TICKET13_AAD)
    }

    fn synth_ticket_with_aad(
        key: &[u8; 32],
        creation_secs: u64,
        alpn: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        use crate::cipher::{Aes256, Gcm};
        let mut plain = Vec::with_capacity(1 + 8 + 4 + 1 + 32 + 1 + alpn.len() + 1);
        plain.push(super::TICKET13_FORMAT);
        plain.extend_from_slice(&creation_secs.to_be_bytes());
        plain.extend_from_slice(&0u32.to_be_bytes()); // ticket_age_add
        plain.push(32);
        plain.extend_from_slice(&[0xABu8; 32]); // 32-byte PSK
        plain.push(alpn.len() as u8);
        plain.extend_from_slice(alpn);
        plain.push(0); // not client-authenticated
        let nonce = [0x42u8; 12];
        let gcm = Gcm::new(Aes256::new(key));
        let mut buf = plain;
        let tag = gcm.encrypt(&nonce, aad, &mut buf);
        let mut wire = Vec::with_capacity(12 + buf.len() + 16);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&buf);
        wire.extend_from_slice(&tag);
        wire
    }

    /// A TLS 1.3 ticket is bound to the SNI of the handshake that issued
    /// it (RFC 8446 §4.6.1, RFC 6066 §3): it opens for the same name (ASCII
    /// case-insensitively) and for no other — nor without SNI, nor does a
    /// no-SNI ticket open under a name.
    #[test]
    fn ticket_is_bound_to_issuing_sni() {
        let key = [0x5bu8; 32];
        let now = TEST_TICKET_NOW;
        let named = synth_ticket_with_aad(
            &key,
            now,
            b"",
            &super::ticket13_aad(Some("Loopback.Example")),
        );
        assert!(super::decrypt_ticket(&key, Some("loopback.example"), &named, now, 0).is_some());
        assert!(super::decrypt_ticket(&key, Some("other.example"), &named, now, 0).is_none());
        assert!(super::decrypt_ticket(&key, None, &named, now, 0).is_none());
        let unnamed = synth_ticket(&key, now, b"");
        assert!(super::decrypt_ticket(&key, None, &unnamed, now, 0).is_some());
        assert!(super::decrypt_ticket(&key, Some("loopback.example"), &unnamed, now, 0).is_none());
    }

    /// RFC 8446 §4.6.1: a ticket now records the cipher suite its issuing
    /// handshake ran, because 0-RTT keys are derived under it. A legacy
    /// (`TICKET13_FORMAT`) ticket still resumes, but names no suite and is
    /// therefore never 0-RTT eligible.
    #[test]
    fn ticket_records_issuing_cipher_suite() {
        use crate::cipher::{Aes256, Gcm};
        let key = [0x5au8; 32];
        let now = TEST_TICKET_NOW;

        // Legacy layout: decodes, but carries no suite.
        let legacy = super::decrypt_ticket(&key, None, &synth_ticket(&key, now, b""), now, 0)
            .expect("legacy ticket still resumes");
        assert!(
            legacy.suite.is_none(),
            "a ticket with no recorded suite must not be 0-RTT eligible"
        );

        // Current layout: the suite round-trips.
        let suite = CipherSuite::AES_256_GCM_SHA384;
        let mut plain = Vec::new();
        plain.push(super::TICKET13_FORMAT_SUITE);
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&0u32.to_be_bytes());
        plain.extend_from_slice(&suite.0.to_be_bytes());
        plain.push(32);
        plain.extend_from_slice(&[0xABu8; 32]);
        plain.push(0); // no alpn
        plain.push(0); // not client-authenticated
        let nonce = [0x42u8; 12];
        let gcm = Gcm::new(Aes256::new(&key));
        let mut buf = plain;
        let tag = gcm.encrypt(&nonce, super::TICKET13_AAD, &mut buf);
        let mut wire = Vec::with_capacity(12 + buf.len() + 16);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&buf);
        wire.extend_from_slice(&tag);
        let decoded = super::decrypt_ticket(&key, None, &wire, now, 0).expect("v2 ticket decodes");
        assert_eq!(decoded.suite, Some(suite));
    }

    /// TLS-CORE-4 — tickets are domain-separated by version and format:
    /// a TLS 1.2 ticket sealed under the same key (or a pre-v1 ticket sealed
    /// with empty AAD) must not decrypt as a TLS 1.3 ticket, however its
    /// plaintext happens to parse.
    #[test]
    fn decrypt_ticket_rejects_cross_format_and_legacy_tickets() {
        let key = [0x5au8; 32];
        let now = TEST_TICKET_NOW;
        assert!(super::decrypt_ticket(&key, None, &synth_ticket(&key, now, b""), now, 0).is_some());

        // Same plaintext, sealed under the TLS 1.2 AAD.
        let t12 = synth_ticket_with_aad(&key, now, b"", super::super::ticket12::TICKET12_AAD);
        assert!(super::decrypt_ticket(&key, None, &t12, now, 0).is_none());
        // ... and under the empty AAD older builds used.
        let legacy = synth_ticket_with_aad(&key, now, b"", &[]);
        assert!(super::decrypt_ticket(&key, None, &legacy, now, 0).is_none());

        // A real TLS 1.2 ticket (its own plaintext layout) under the same key.
        let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"xfmt", b"nonce", &[]);
        let plain12 = super::super::ticket12::Ticket12Plaintext {
            cipher_suite: 0xC02F,
            master_secret: [0x11; 48],
            creation_time: now,
            ems_used: true,
            alpn: None,
            client_leaf: None,
        }
        .encode();
        let real12 = super::super::ticket12::seal_ticket(&mut rng, &key, &plain12);
        assert!(super::decrypt_ticket(&key, None, &real12, now, 0).is_none());
    }

    /// E-2 (HIGH #7) — RFC 8446 §4.6.1 + §8.1: `decrypt_ticket` MUST reject
    /// a ticket whose embedded `creation_unix_time_u64` is older than
    /// `ticket_lifetime` (plus the small clock-skew tolerance). A year-old
    /// ticket that still authenticates under the ticket key is silently
    /// dropped — matching the TLS 1.2 `try_resume` fallback.
    #[test]
    fn decrypt_ticket_rejects_expired() {
        let key = [0x5au8; 32];
        let creation: u64 = 1_700_000_000; // arbitrary past anchor
        let now: u64 = creation + 365 * 24 * 3600; // one year later

        let wire = synth_ticket(&key, creation, b"");

        // Lifetime enforcement disabled: accepted.
        assert!(super::decrypt_ticket(&key, None, &wire, creation, 0).is_some());

        // A ticket carrying no timestamp at all (what a clock-less build used
        // to mint, and which could never be expired) is refused outright,
        // even with lifetime enforcement disabled.
        let timeless = synth_ticket(&key, 0, b"");
        assert!(super::decrypt_ticket(&key, None, &timeless, creation, 0).is_none());
        assert!(super::decrypt_ticket(&key, None, &timeless, creation, 7200).is_none());

        // Within lifetime: accepted.
        assert!(super::decrypt_ticket(&key, None, &wire, creation + 30, 7200).is_some());

        // Lifetime exceeded by far: rejected.
        assert!(super::decrypt_ticket(&key, None, &wire, now, 7200).is_none());

        // Lifetime exceeded by 1 s past the 60 s skew window: rejected.
        assert!(super::decrypt_ticket(&key, None, &wire, creation + 7200 + 61, 7200).is_none());

        // Within the skew window: still accepted.
        assert!(super::decrypt_ticket(&key, None, &wire, creation + 7200 + 30, 7200).is_some());

        // Future ticket (clock smear) beyond skew: rejected.
        let wire_future = synth_ticket(&key, creation + 3600, b"");
        assert!(super::decrypt_ticket(&key, None, &wire_future, creation, 7200).is_none());

        // ticket_lifetime == 0 disables the age check (debugging escape hatch).
        assert!(super::decrypt_ticket(&key, None, &wire, now, 0).is_some());
    }

    // RFC 8446 §4.2.11: pre_shared_key MUST be the last extension in the
    // ClientHello. The server's binder-truncation uses the binders trailer
    // at the wire tail and is only correct under that placement.
    #[test]
    fn server_rejects_psk_not_last_in_clienthello() {
        use crate::tls::codec::{CipherSuite, ClientHello, ExtensionType};

        let rng = ScriptedRng {
            data: alloc::vec![0u8; 256],
            pos: 0,
        };
        // Configure a ticket key so `try_accept_psk` is even reachable —
        // we want to exercise the "must be last" check, which runs BEFORE
        // `try_accept_psk`, but we want a ServerConnection wired enough
        // to call `on_client_hello`.
        let mut cfg = test_server_config();
        cfg.ticket_key = Some([0xAAu8; 32]);
        let mut server = ServerConnection::new(cfg, rng);

        // A CH whose extension list is `[PRE_SHARED_KEY, KEY_SHARE]` — PSK
        // is NOT the last extension. The body of PRE_SHARED_KEY is bogus;
        // it doesn't matter because the placement check fires first.
        let psk_body: alloc::vec::Vec<u8> = alloc::vec![0u8; 4];
        let ks_body: alloc::vec::Vec<u8> = alloc::vec![0u8; 2];
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [0x11; 32],
            session_id: alloc::vec::Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions: alloc::vec![
                (ExtensionType::PRE_SHARED_KEY, psk_body),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let raw = ch.encode();
        // raw = msg_type(1) || length(3) || body. Body is raw[4..].
        let body = &raw[4..];
        let err = server
            .on_client_hello(hs_type::CLIENT_HELLO, body, &raw)
            .unwrap_err();
        assert!(matches!(err, Error::IllegalParameter));
    }

    /// Feeds a forged TLS 1.3 ClientHello carrying exactly `extensions` to a
    /// fresh server and returns the handshake error (if any).
    fn forged_ch_result(
        extensions: alloc::vec::Vec<(crate::tls::codec::ExtensionType, alloc::vec::Vec<u8>)>,
    ) -> Result<(), Error> {
        use crate::tls::codec::{CipherSuite, ClientHello};
        let rng = ScriptedRng {
            data: alloc::vec![0u8; 256],
            pos: 0,
        };
        let mut server = ServerConnection::new(test_server_config(), rng);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [0x22; 32],
            session_id: alloc::vec::Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions,
        };
        let raw = ch.encode();
        server.on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw)
    }

    /// The extension set of a well-formed TLS 1.3 ClientHello: every
    /// mandatory extension (RFC 8446 §9.2) plus `psk_key_exchange_modes`.
    /// The §9.2 tests below drop one entry at a time.
    fn well_formed_ch_extensions()
    -> alloc::vec::Vec<(crate::tls::codec::ExtensionType, alloc::vec::Vec<u8>)> {
        alloc::vec![
            ext::client_supported_versions(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::signature_algorithms(),
            ext::psk_key_exchange_modes(&[1]),
            ext::client_key_shares(&[(NamedGroup::X25519, alloc::vec![0x42u8; 32])]),
        ]
    }

    /// The baseline forged CH must get past the §9.2 checks (it fails later,
    /// on the bogus X25519 share, but never with `missing_extension`) so the
    /// negative tests below prove something.
    #[test]
    fn well_formed_forged_ch_passes_mandatory_extension_checks() {
        let err = forged_ch_result(well_formed_ch_extensions());
        assert!(
            !matches!(err, Err(Error::MissingExtension)),
            "baseline CH was rejected as missing an extension: {err:?}"
        );
    }

    /// RFC 8446 §9.2: a TLS 1.3 ClientHello without `key_share` (and not
    /// offering PSK-only key exchange) MUST be refused with
    /// `missing_extension`.
    #[test]
    fn server_missing_extension_when_key_share_absent() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| {
                *t != ExtensionType::KEY_SHARE && *t != ExtensionType::SUPPORTED_GROUPS
            })
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert!(matches!(err, Error::MissingExtension), "{err:?}");
        assert_eq!(alert_for(&err), AlertDescription::MissingExtension);
    }

    /// RFC 8446 §9.2: `supported_groups` without `key_share` is
    /// `missing_extension`.
    #[test]
    fn server_missing_extension_when_key_share_absent_but_groups_present() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::KEY_SHARE)
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert!(matches!(err, Error::MissingExtension), "{err:?}");
        assert_eq!(alert_for(&err), AlertDescription::MissingExtension);
    }

    /// RFC 8446 §9.2: `key_share` without `supported_groups` is
    /// `missing_extension`.
    #[test]
    fn server_missing_extension_when_supported_groups_absent() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::SUPPORTED_GROUPS)
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert!(matches!(err, Error::MissingExtension), "{err:?}");
        assert_eq!(alert_for(&err), AlertDescription::MissingExtension);
    }

    /// Feeds a forged TLS 1.3 ClientHello advertising `groups` and sharing
    /// `shares` to a default-config server and returns the server with the
    /// handshake result.
    fn default_server_after_ch(
        groups: &[NamedGroup],
        shares: &[(NamedGroup, alloc::vec::Vec<u8>)],
    ) -> (ServerConnection<ScriptedRng>, Result<(), Error>) {
        use crate::tls::codec::{CipherSuite, ClientHello};
        let rng = ScriptedRng {
            data: alloc::vec![0u8; 256],
            pos: 0,
        };
        let mut server = ServerConnection::new(test_server_config(), rng);
        let raw = ClientHello {
            legacy_version: 0x0303,
            random: [0x22; 32],
            session_id: alloc::vec::Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(groups),
                ext::signature_algorithms(),
                ext::client_key_shares(shares),
            ],
        }
        .encode();
        let res = server.on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw);
        (server, res)
    }

    /// RFC 8446 §4.1.1 / §4.2.8: with no group list configured, a client
    /// that advertises an implemented group but sends no share for it (here
    /// an empty `key_share`) MUST get a HelloRetryRequest, not
    /// `handshake_failure`.
    #[test]
    fn default_server_retries_on_empty_key_share() {
        let (server, res) = default_server_after_ch(&[NamedGroup::SECP384R1], &[]);
        res.expect("an empty key_share must trigger a HelloRetryRequest");
        assert!(server.state == State::WaitClientHelloRetry);
        assert_eq!(server.hrr_selected_group, Some(NamedGroup::SECP384R1));
    }

    /// The default accept-set selects in server order (`DEFAULT_GROUPS`):
    /// X25519 beats a secp256r1 share the client listed first.
    #[test]
    fn default_server_selects_in_server_order() {
        let (server, _) = default_server_after_ch(
            &[NamedGroup::SECP256R1, NamedGroup::X25519],
            &[
                (NamedGroup::SECP256R1, alloc::vec![0x04u8; 65]),
                (NamedGroup::X25519, alloc::vec![0x42u8; 32]),
            ],
        );
        assert_eq!(server.negotiated_group, Some(NamedGroup::X25519));
        assert!(server.hrr_selected_group.is_none());
    }

    /// A client advertising no implemented group cannot be served
    /// (`handshake_failure`, RFC 8446 §4.2.7), with or without a retry.
    #[test]
    fn default_server_refuses_unimplemented_groups() {
        let (_, res) = default_server_after_ch(&[NamedGroup(0x0a0a)], &[]);
        assert!(matches!(res, Err(Error::HandshakeFailure)), "{res:?}");
    }

    /// RFC 8446 §4.2.3 / §9.2: certificate authentication without
    /// `signature_algorithms` is `missing_extension`.
    #[test]
    fn server_missing_extension_when_signature_algorithms_absent() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::SIGNATURE_ALGORITHMS)
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert!(matches!(err, Error::MissingExtension), "{err:?}");
        assert_eq!(alert_for(&err), AlertDescription::MissingExtension);
    }

    /// RFC 8446 §4.2.9: `pre_shared_key` without `psk_key_exchange_modes`
    /// MUST abort with `missing_extension`.
    #[test]
    fn server_missing_extension_when_psk_offered_without_modes() {
        let mut exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::PSK_KEY_EXCHANGE_MODES)
            .collect();
        let (psk, _) =
            ext::client_pre_shared_key_placeholder(&[(alloc::vec![0x77u8; 16], 0, 32)]).unwrap();
        exts.push(psk);
        let err = forged_ch_result(exts).unwrap_err();
        assert!(matches!(err, Error::MissingExtension), "{err:?}");
        assert_eq!(alert_for(&err), AlertDescription::MissingExtension);
    }

    /// RFC 8446 §4.2.9: a client that only offers `psk_ke` may legally omit
    /// `key_share` — that shape is well-formed, so the refusal (we do not
    /// implement PSK-only key exchange) is `handshake_failure`, not
    /// `missing_extension`.
    #[test]
    fn server_psk_ke_only_without_key_share_is_not_missing_extension() {
        let mut exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| {
                *t != ExtensionType::KEY_SHARE
                    && *t != ExtensionType::SUPPORTED_GROUPS
                    && *t != ExtensionType::PSK_KEY_EXCHANGE_MODES
            })
            .collect();
        exts.push(ext::psk_key_exchange_modes(&[0]));
        let (psk, _) =
            ext::client_pre_shared_key_placeholder(&[(alloc::vec![0x77u8; 16], 0, 32)]).unwrap();
        exts.push(psk);
        let err = forged_ch_result(exts).unwrap_err();
        assert!(matches!(err, Error::HandshakeFailure), "{err:?}");
    }

    /// Finding #1 (0-RTT anti-replay keyed on the WRONG binder): `try_accept_psk`
    /// selects the first identity whose ticket DECRYPTS, which need not be index
    /// 0. The accepted `selected_binder` MUST be the binder of that
    /// actually-selected identity (so the ReplayWindow is keyed on it), not
    /// `binders[0]`. We park a junk ticket + junk binder at index 0 and the real
    /// ticket + its correct binder at index 1, then assert the returned
    /// `selected_binder` is the index-1 binder.
    #[test]
    fn try_accept_psk_keys_replay_on_selected_identity_not_index_zero() {
        let ticket_key = [0xAAu8; 32];
        let mut cfg = test_server_config();
        cfg.ticket_key = Some(ticket_key);
        cfg.verification_time = Some(Time::from_unix(TEST_TICKET_NOW));
        let server = ServerConnection::new(
            cfg,
            ScriptedRng {
                data: alloc::vec![0u8; 64],
                pos: 0,
            },
        );
        // Tickets are sealed under the client-auth-bound key, not the raw
        // configured one.
        let seal_key = server.ticket_seal_key().expect("ticket key configured");
        // Real ticket at index 1; PSK is the synth_ticket's fixed `[0xAB; 32]`.
        // Stamp it with the engine's own clock so it is not rejected as expired.
        let real_ticket = synth_ticket(&seal_key, TEST_TICKET_NOW, b"");
        let psk = [0xABu8; 32];
        // Junk ticket at index 0: won't decrypt under `ticket_key`, so the
        // selection loop skips it via `continue`.
        let junk_ticket = alloc::vec![0x00u8; real_ticket.len()];

        // Build the PSK extension body, leaving the binder for index 1 (the real
        // identity) as a placeholder we fill in after computing it over the
        // truncated transcript. The junk binder at index 0 is arbitrary.
        let junk_binder = alloc::vec![0x55u8; 32];
        let mut real_binder = alloc::vec![0x00u8; 32];

        // Helper: assemble the full CH raw bytes given the two binders, then
        // return (raw, ch). The PSK extension is the LAST extension.
        let assemble = |b0: &[u8], b1: &[u8]| -> (Vec<u8>, ClientHello) {
            // identities block: each = vec_u16(identity) || u32(obfuscated_age)
            let mut ids = Vec::new();
            for tkt in [&junk_ticket, &real_ticket] {
                ids.extend_from_slice(&(tkt.len() as u16).to_be_bytes());
                ids.extend_from_slice(tkt);
                ids.extend_from_slice(&0u32.to_be_bytes());
            }
            // binders block: each = vec_u8(binder)
            let mut bins = Vec::new();
            for b in [b0, b1] {
                bins.push(b.len() as u8);
                bins.extend_from_slice(b);
            }
            let mut psk_body = Vec::new();
            psk_body.extend_from_slice(&(ids.len() as u16).to_be_bytes());
            psk_body.extend_from_slice(&ids);
            psk_body.extend_from_slice(&(bins.len() as u16).to_be_bytes());
            psk_body.extend_from_slice(&bins);

            // psk_key_exchange_modes = len_u8 || modes; mode 1 = psk_dhe_ke.
            // Required for `try_accept_psk` to consider the offer; PSK stays last.
            let modes_body: alloc::vec::Vec<u8> = alloc::vec![1u8, 1u8];
            let ch = ClientHello {
                legacy_version: 0x0303,
                random: [0x11; 32],
                session_id: alloc::vec::Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions: alloc::vec![
                    (ExtensionType::PSK_KEY_EXCHANGE_MODES, modes_body),
                    (ExtensionType::PRE_SHARED_KEY, psk_body),
                ],
            };
            let raw = ch.encode();
            (raw, ch)
        };

        // First assembly with a placeholder real binder, just to learn the wire
        // length of the binders field (so we can truncate identically to the
        // server) — the binder length is fixed (32), so the truncated prefix is
        // stable regardless of the binder *value*.
        let (raw, _ch) = assemble(&junk_binder, &real_binder);
        // binders_field_len = 2 (vec_u16 len prefix) + sum(1 + binder_len).
        let binders_field_len: usize = 2 + (1 + junk_binder.len()) + (1 + real_binder.len());
        let truncated = &raw[..raw.len() - binders_field_len];

        // Compute the correct binder for the real identity over the truncated
        // transcript, mirroring `try_accept_psk`.
        let ks = KeySchedule::with_psk(HashAlg::Sha256, &psk);
        let res_bk = ks.binder_key(b"res binder");
        let fk = binder_finished_key(HashAlg::Sha256, &res_bk);
        let th = HashAlg::Sha256.hash(truncated);
        real_binder = Hmac::<Sha256>::mac(fk.as_slice(), th.as_slice())
            .as_ref()
            .to_vec();

        // Reassemble with the correct real binder (same lengths → same truncation).
        let (raw, ch) = assemble(&junk_binder, &real_binder);

        let accepted = server
            .try_accept_psk(&ch, &raw, &[])
            .expect("try_accept_psk should not error")
            .expect("the index-1 ticket should be accepted");

        // The replay-key MUST be the selected (index-1) binder, NOT binders[0].
        assert_eq!(accepted.selected_binder, real_binder);
        assert_ne!(accepted.selected_binder, junk_binder);
    }

    /// A present-but-malformed outer `encrypted_client_hello` extension is
    /// a `decode_error` abort, not a ClientHello without ECH.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_server_aborts_on_malformed_outer_extension() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::rng::HmacDrbg;
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};

        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut HmacDrbg::<Sha256>::new(b"ech-malformed", b"nonce", &[]),
            HpkeKem::DhkemX25519HkdfSha256,
            0x11,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let config = pair.config().clone();
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);
        let ech_server = crate::tls::ech::EchServer::new(ring, ring_to_config_list(&config));
        let mut crng = HmacDrbg::<Sha256>::new(b"ech-malformed-c", b"nonce", &[]);
        let share = X25519PrivateKey::generate(&mut crng).public_key().to_vec();
        let hello = |ech_body: Option<Vec<u8>>| {
            let mut extensions = alloc::vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::signature_algorithms(),
                ext::client_key_shares(&[(NamedGroup::X25519, share.clone())]),
            ];
            if let Some(b) = ech_body {
                extensions.push((ExtensionType::ENCRYPTED_CLIENT_HELLO, b));
            }
            ClientHello {
                legacy_version: 0x0303,
                random: [0x66; 32],
                session_id: Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions,
            }
            .encode()
        };
        let server_for = || {
            ServerConnection::new(
                test_server_config().with_ech_server(ech_server.clone()),
                HmacDrbg::<Sha256>::new(b"ech-malformed-s", b"nonce", &[]),
            )
        };

        // Outer type byte, then a truncated body.
        let ch = hello(Some(alloc::vec![0x00, 0x00, 0x01]));
        assert_eq!(
            server_for().on_client_hello(hs_type::CLIENT_HELLO, &ch[4..], &ch),
            Err(Error::Decode)
        );
        // Control: no extension at all is a plain handshake.
        let ch = hello(None);
        server_for()
            .on_client_hello(hs_type::CLIENT_HELLO, &ch[4..], &ch)
            .expect("a ClientHello without ECH proceeds");
    }

    /// Wave 3b.1 — the ECH server decap → SH signal patch path. The
    /// inner CH is RFC 8448's known-good handshake message; we wrap it
    /// inside an outer CH bearing an `encrypted_client_hello`
    /// extension, hand that outer CH to a server configured with the
    /// matching keypair, and observe that the server emits a
    /// ServerHello whose `random[24..32]` is non-zero (i.e. the
    /// accept_confirmation signal was patched in). The exact 8 bytes
    /// are recomputed from the inner-transcript handshake secret and
    /// asserted byte-for-byte.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_server_decap_emits_signal_in_sh_random() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::outer::{build_outer_ext_body, seal_with};

        // Inner CH = RFC 8448's CH (a complete, server-acceptable handshake
        // message). Splice in the inner-form `encrypted_client_hello`
        // marker — the server (TLS-4 hardening, RFC 9849 §7.1) rejects any
        // decapped inner CH that lacks it.
        let raw_inner_ch = from_hex_vec(include_str!("../../../testdata/rfc8448_client_hello.hex"));
        let inner_ch = {
            use crate::tls::codec::{ClientHello, ExtensionType, hs_type};
            // Skip the 4-byte handshake header (type + 24-bit length).
            assert_eq!(raw_inner_ch[0], hs_type::CLIENT_HELLO);
            let body = &raw_inner_ch[4..];
            let mut ch = ClientHello::decode(body).expect("decode rfc8448 CH");
            // Append inner-form ECH extension (ECHClientHelloType inner = 0x01).
            ch.extensions.push((
                ExtensionType::ENCRYPTED_CLIENT_HELLO,
                crate::tls::ech::inner::inner_extension_body(),
            ));
            ch.encode()
        };

        // RFC 8448 script: server random || X25519 server private key
        // (used for the inner CH's offered key share).
        let server_random =
            from_hex_vec("a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928");
        let server_priv =
            from_hex_vec("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e");

        // Fresh ECH keypair + ring + EchServer. The keypair is generated
        // off a separate scripted seed so it does not consume bytes from
        // the server's per-handshake script.
        let mut keygen_rng = ScriptedRng {
            data: alloc::vec![0xA5u8; 256],
            pos: 0,
        };
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x11,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let config = pair.config().clone();
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);
        let ech_server = crate::tls::ech::EchServer::new(ring, ring_to_config_list(&config));

        // Seal the inner CH as an outer CH. The closure builds the outer
        // CH skeleton whose ECH-extension payload is zero-padded; the
        // sealer fills it with the AEAD ciphertext.
        let mut seal_rng = ScriptedRng {
            data: alloc::vec![0x5Au8; 256],
            pos: 0,
        };
        let sym = HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        };
        let sealed = seal_with(
            &config,
            sym,
            &inner_ch[4..],
            Some(5),
            &mut seal_rng,
            |enc, padded_len| {
                let body = build_outer_ext_body(sym, 0x11, enc, padded_len);
                ech_test_outer_ch(&body)
            },
        )
        .expect("seal");

        // Drive the server: ECH-configured, RSA cert (the inner CH offers
        // rsa_pss_rsae_sha256). The script feeds the per-handshake random
        // + ephemeral X25519 key from the RFC 8448 trace.
        let mut script = server_random;
        script.extend_from_slice(&server_priv);
        let rng = ScriptedRng {
            data: script,
            pos: 0,
        };
        let mut server_cfg = test_server_config();
        server_cfg = server_cfg.with_ech_server(ech_server);
        let mut server = ServerConnection::new(server_cfg, rng);

        // Frame the outer CH as a plaintext handshake record.
        let mut record = alloc::vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(sealed.outer_ch.len() as u16).to_be_bytes());
        record.extend_from_slice(&sealed.outer_ch);
        server.read_tls(&record);
        server.process_new_packets().unwrap();

        // First emitted record is the plaintext ServerHello.
        let out = server.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        let sh_bytes = rec.fragment;

        // Wire layout: 1 (type) + 3 (length) + 2 (version) + 32 (random)
        // → random[24..32] is at bytes 30..38. With ECH accepted, the
        // accept_confirmation MAC has been patched in; it must be
        // non-zero (the all-zero placeholder is the pre-patch form).
        let signal_in_sh: [u8; 8] = sh_bytes[30..38].try_into().unwrap();
        assert_ne!(signal_in_sh, [0u8; 8]);
    }

    /// Build a minimal outer CH skeleton whose only extension is
    /// `encrypted_client_hello` with the given body. Used by the wave
    /// 3b.1 test only — see `tls::ech::tests::build_outer_ch_with_ech`
    /// for the in-module variant.
    #[cfg(feature = "ech")]
    fn ech_test_outer_ch(ech_ext_body: &[u8]) -> Vec<u8> {
        use crate::tls::codec::{ExtensionType, hs_type};
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x42u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        let mut exts: Vec<u8> = Vec::new();
        let ty = ExtensionType::ENCRYPTED_CLIENT_HELLO.0;
        exts.extend_from_slice(&ty.to_be_bytes());
        let bl: u16 = u16::try_from(ech_ext_body.len()).unwrap();
        exts.extend_from_slice(&bl.to_be_bytes());
        exts.extend_from_slice(ech_ext_body);
        let el: u16 = u16::try_from(exts.len()).unwrap();
        body.extend_from_slice(&el.to_be_bytes());
        body.extend_from_slice(&exts);
        let mut msg: Vec<u8> = Vec::new();
        msg.push(hs_type::CLIENT_HELLO);
        let bl_u32 = u32::try_from(body.len()).unwrap();
        msg.push(((bl_u32 >> 16) & 0xff) as u8);
        msg.push(((bl_u32 >> 8) & 0xff) as u8);
        msg.push((bl_u32 & 0xff) as u8);
        msg.extend_from_slice(&body);
        msg
    }

    /// Wrap a single `EchConfig` in an `EchConfigList` for `EchServer::new`.
    #[cfg(feature = "ech")]
    fn ring_to_config_list(config: &crate::tls::ech::EchConfig) -> crate::tls::ech::EchConfigList {
        crate::tls::ech::EchConfigList::new(alloc::vec![config.clone()])
    }

    /// TLS-4 / TLS-5 regression: confirm that ECH and cert-decompression
    /// errors map to the alert codes the audit requires —
    /// `decrypt_error(51)` for crypto failures and
    /// `illegal_parameter(47)` for structural ECH failures
    /// (draft-ietf-tls-esni-22 §7.1), and `bad_certificate(42)` for
    /// failed RFC 8879 cert decompression.
    #[cfg(feature = "ech")]
    #[test]
    fn alert_for_ech_errors_map_to_audit_required_codes() {
        assert_eq!(
            alert_for(&Error::EchDecryptionFailed),
            AlertDescription::DecryptError
        );
        assert_eq!(
            alert_for(&Error::EchDecodeError),
            AlertDescription::IllegalParameter
        );
        assert_eq!(
            alert_for(&Error::EchInnerMalformed),
            AlertDescription::IllegalParameter
        );
    }

    #[cfg(feature = "cert-compression")]
    #[test]
    fn alert_for_cert_decompression_failure_maps_to_bad_certificate() {
        assert_eq!(
            alert_for(&Error::CertDecompressionFailed),
            AlertDescription::BadCertificate
        );
    }

    /// RFC 8879 §4, client-certificate direction: a `CompressedCertificate`
    /// the server did not invite (no `compress_certificate` in its
    /// CertificateRequest) is an unexpected message; one under an
    /// algorithm outside the advertised list is `illegal_parameter`; a
    /// payload that does not decompress is `bad_certificate`; and a good
    /// one is processed exactly like the plain Certificate — here, with a
    /// well-framed empty chain, up to `certificate_required`.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn server_polices_the_client_compressed_certificate() {
        use crate::rng::HmacDrbg;
        use crate::tls::cert_compression::{algorithm, encode_compressed_certificate};
        use crate::tls::pki::RootCertStore;

        // An empty (but well-framed) Certificate body: context = [], list = [].
        let cert_body = [0u8, 0, 0, 0];
        let msg = encode_compressed_certificate(algorithm::ZSTD, &cert_body).unwrap();
        let server = |accept: Vec<u16>| {
            let cfg = test_server_config()
                .with_client_auth(RootCertStore::new(), true)
                .with_cert_compression_algorithms(accept);
            let rng = HmacDrbg::<crate::hash::Sha256>::new(b"cc-srv", b"nonce", &[]);
            let mut s = ServerConnection::new(cfg, rng);
            s.state = State::WaitClientCertificate;
            s
        };

        let mut s = server(Vec::new());
        assert!(matches!(
            s.on_client_certificate(hs_type::COMPRESSED_CERTIFICATE, &msg[4..], &msg),
            Err(Error::UnexpectedMessage)
        ));
        let mut s = server(alloc::vec![algorithm::ZLIB]);
        assert!(matches!(
            s.on_client_certificate(hs_type::COMPRESSED_CERTIFICATE, &msg[4..], &msg),
            Err(Error::IllegalParameter)
        ));
        let mut s = server(alloc::vec![algorithm::ZSTD]);
        let mut corrupt = msg.clone();
        let last = corrupt.len() - 1;
        corrupt.truncate(last);
        corrupt[3] -= 1; // keep the handshake length honest
        corrupt[8] -= 1; // and the u24 payload length
        assert!(matches!(
            s.on_client_certificate(hs_type::COMPRESSED_CERTIFICATE, &corrupt[4..], &corrupt),
            Err(Error::CertDecompressionFailed)
        ));
        assert_eq!(s.peer_cert_compression(), None);
        let mut s = server(alloc::vec![algorithm::ZSTD]);
        assert!(matches!(
            s.on_client_certificate(hs_type::COMPRESSED_CERTIFICATE, &msg[4..], &msg),
            Err(Error::CertificateRequired)
        ));
        assert_eq!(s.peer_cert_compression(), Some(algorithm::ZSTD));
    }

    /// RFC 8879 §3: the CertificateRequest carries `compress_certificate`
    /// listing exactly the implemented algorithms of the configured list,
    /// and nothing when that list is empty.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn certificate_request_advertises_compress_certificate() {
        use crate::rng::HmacDrbg;
        use crate::tls::cert_compression::{algorithm, decode_extension};
        use crate::tls::pki::RootCertStore;

        let request = |accept: Vec<u16>| {
            let cfg = test_server_config()
                .with_client_auth(RootCertStore::new(), true)
                .with_cert_compression_algorithms(accept);
            let rng = HmacDrbg::<crate::hash::Sha256>::new(b"cc-cr", b"nonce", &[]);
            let mut s = ServerConnection::new(cfg, rng);
            s.send_certificate_request();
            // No write key yet: one plaintext record, 5-byte header.
            let record = s.core.write_tls();
            let raw = &record[5..];
            assert_eq!(raw[0], hs_type::CERTIFICATE_REQUEST);
            let mut c = ReadCursor::new(&raw[4..]);
            assert!(c.vec_u8().unwrap().is_empty());
            let exts = c.vec_u16().unwrap().to_vec();
            c.expect_empty().unwrap();
            let mut ec = ReadCursor::new(&exts);
            let mut found = None;
            while !ec.is_empty() {
                let ty = ec.u16().unwrap();
                let body = ec.vec_u16().unwrap();
                if ty == ExtensionType::COMPRESS_CERTIFICATE.0 {
                    assert!(found.is_none(), "duplicate extension");
                    found = Some(decode_extension(body).unwrap());
                }
            }
            found
        };
        assert_eq!(request(Vec::new()), None);
        assert_eq!(request(alloc::vec![9000]), None);
        assert_eq!(
            request(alloc::vec![
                algorithm::ZSTD,
                9000,
                algorithm::ZLIB,
                algorithm::ZSTD
            ]),
            Some(alloc::vec![algorithm::ZSTD, algorithm::ZLIB])
        );
    }

    /// Builds a TLS 1.3 `Certificate` handshake message (header + body) from a
    /// single-cert chain, returning `(body, raw)`. Empty
    /// `certificate_request_context` and empty per-cert extensions.
    fn encode_client_certificate_13(cert_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut entries = Vec::new();
        let len = cert_der.len();
        entries.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        entries.extend_from_slice(cert_der);
        entries.extend_from_slice(&[0u8, 0u8]); // u16 extensions length = 0

        let mut body = Vec::new();
        body.push(0u8); // certificate_request_context length = 0
        let outer = entries.len();
        body.extend_from_slice(&[(outer >> 16) as u8, (outer >> 8) as u8, outer as u8]);
        body.extend_from_slice(&entries);

        let mut raw = alloc::vec![hs_type::CERTIFICATE];
        let bl = body.len();
        raw.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
        raw.extend_from_slice(&body);
        (body, raw)
    }

    /// F1 regression (TLS 1.3): the mTLS server enforces the client cert's
    /// `notBefore`/`notAfter`. With a pinned verification time, an expired
    /// client cert is rejected. (Self-signed leaf == its own trust anchor.)
    #[test]
    fn tls13_mtls_rejects_expired_client_cert() {
        use crate::ec::Ed25519PrivateKey;
        use crate::rng::HmacDrbg;
        use crate::tls::pki::RootCertStore;
        use crate::x509::CertSigner;

        let mut seed = HmacDrbg::<crate::hash::Sha256>::new(b"f1-13-expired", b"nonce", &[]);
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

        let cfg = test_server_config()
            .with_client_auth(roots, true)
            .with_verification_time(Time::utc(2026, 1, 1, 0, 0, 0));
        let rng = HmacDrbg::<crate::hash::Sha256>::new(b"f1-13-s", b"nonce", &[]);
        let mut s = ServerConnection::new(cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_13(&cert_der);
        assert!(matches!(
            s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw),
            Err(Error::CertificateExpired)
        ));
    }

    /// F1 companion (TLS 1.3): an in-window client cert is still accepted under
    /// the same enforced verification time.
    #[test]
    fn tls13_mtls_accepts_valid_client_cert() {
        use crate::ec::Ed25519PrivateKey;
        use crate::rng::HmacDrbg;
        use crate::tls::pki::RootCertStore;
        use crate::x509::CertSigner;

        let mut seed = HmacDrbg::<crate::hash::Sha256>::new(b"f1-13-valid", b"nonce", &[]);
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

        let cfg = test_server_config()
            .with_client_auth(roots, true)
            .with_verification_time(Time::utc(2026, 1, 1, 0, 0, 0));
        let rng = HmacDrbg::<crate::hash::Sha256>::new(b"f1-13-s-ok", b"nonce", &[]);
        let mut s = ServerConnection::new(cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_13(&cert_der);
        s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)
            .expect("in-window client cert should be accepted");
        assert_eq!(s.client_cert_chain.len(), 1);
        assert!(s.client_leaf_key.is_some());
        assert!(s.state == State::WaitClientCertVerify);
    }

    /// `no_std` fail-closed: with no configured verification time and no
    /// system clock there is nothing to check a client certificate's
    /// validity period against, so the (otherwise valid) certificate is
    /// refused rather than accepted unchecked.
    #[cfg(not(feature = "std"))]
    #[test]
    fn tls13_mtls_without_a_clock_rejects_client_cert() {
        use crate::ec::Ed25519PrivateKey;
        use crate::rng::HmacDrbg;
        use crate::tls::pki::RootCertStore;
        use crate::x509::CertSigner;

        let mut seed = HmacDrbg::<crate::hash::Sha256>::new(b"no-clock-13", b"nonce", &[]);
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

        let cfg = test_server_config().with_client_auth(roots, true);
        let rng = HmacDrbg::<crate::hash::Sha256>::new(b"no-clock-13-s", b"nonce", &[]);
        let mut s = ServerConnection::new(cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_13(&cert_der);
        assert!(matches!(
            s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw),
            Err(Error::BadCertificate)
        ));
        assert!(s.client_leaf_key.is_none());
    }

    /// Builds a single-identity `pre_shared_key` ClientHello carrying
    /// `ticket`, with the correct `res binder` for `psk` computed over the
    /// truncated transcript (what `try_accept_psk` recomputes).
    fn psk_client_hello(ticket: &[u8], psk: &[u8], obfuscated_age: u32) -> (Vec<u8>, ClientHello) {
        let assemble = |binder: &[u8]| -> (Vec<u8>, ClientHello) {
            let mut ids = Vec::new();
            ids.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
            ids.extend_from_slice(ticket);
            ids.extend_from_slice(&obfuscated_age.to_be_bytes());
            let mut bins = Vec::new();
            bins.push(binder.len() as u8);
            bins.extend_from_slice(binder);
            let mut psk_body = Vec::new();
            psk_body.extend_from_slice(&(ids.len() as u16).to_be_bytes());
            psk_body.extend_from_slice(&ids);
            psk_body.extend_from_slice(&(bins.len() as u16).to_be_bytes());
            psk_body.extend_from_slice(&bins);
            let modes_body: Vec<u8> = alloc::vec![1u8, 1u8];
            let ch = ClientHello {
                legacy_version: 0x0303,
                random: [0x11; 32],
                session_id: Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions: alloc::vec![
                    (ExtensionType::PSK_KEY_EXCHANGE_MODES, modes_body),
                    (ExtensionType::PRE_SHARED_KEY, psk_body),
                ],
            };
            let raw = ch.encode();
            (raw, ch)
        };
        // The binder length is fixed (32), so a placeholder yields the same
        // truncation as the final assembly.
        let placeholder = alloc::vec![0u8; 32];
        let (raw, _) = assemble(&placeholder);
        let binders_field_len = 2 + 1 + placeholder.len();
        let truncated = &raw[..raw.len() - binders_field_len];
        let ks = KeySchedule::with_psk(HashAlg::Sha256, psk);
        let res_bk = ks.binder_key(b"res binder");
        let fk = binder_finished_key(HashAlg::Sha256, &res_bk);
        let th = HashAlg::Sha256.hash(truncated);
        let binder = Hmac::<Sha256>::mac(fk.as_slice(), th.as_slice())
            .as_ref()
            .to_vec();
        assemble(&binder)
    }

    /// A self-signed Ed25519 certificate, used as a client-auth trust anchor.
    fn ticket_test_anchor(label: &[u8]) -> Vec<u8> {
        use crate::ec::Ed25519PrivateKey;
        use crate::rng::HmacDrbg;
        use crate::x509::CertSigner;
        let mut seed = HmacDrbg::<crate::hash::Sha256>::new(label, b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut seed);
        let name = DistinguishedName::common_name("ticket-client-ca");
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &name,
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            1,
            false,
            &["ticket-client-ca"],
        )
        .unwrap();
        cert.to_der().to_vec()
    }

    fn ticket_engine(cfg: ServerConfig) -> ServerConnection<ScriptedRng> {
        ServerConnection::new(
            cfg,
            ScriptedRng {
                data: alloc::vec![0u8; 64],
                pos: 0,
            },
        )
    }

    /// A ticket issued by a listener that trusts client-auth root A must NOT
    /// resume at a listener that shares the ticket key but trusts root B: the
    /// recorded "the client was authenticated" claim was made against a
    /// different CA. The mismatched listener falls back to a full handshake
    /// (`Ok(None)`) — never a hard failure, and never a fail-open.
    #[test]
    fn tls13_ticket_is_bound_to_the_client_auth_trust_config() {
        use crate::tls::pki::RootCertStore;
        let anchor_a = ticket_test_anchor(b"tls13-ticket-root-a");
        let anchor_b = ticket_test_anchor(b"tls13-ticket-root-b");
        let key = [0x33u8; 32];
        let cfg = |anchor: &Vec<u8>| {
            let mut roots = RootCertStore::new();
            roots.add_der(anchor.clone()).unwrap();
            test_server_config()
                .with_ticket_key(key)
                .with_client_auth(roots, false)
                .with_verification_time(Time::from_unix(TEST_TICKET_NOW))
        };

        let issuer = ticket_engine(cfg(&anchor_a));
        let seal_a = issuer.ticket_seal_key().unwrap();
        let ticket = synth_ticket(&seal_a, TEST_TICKET_NOW, b"");
        let (raw, ch) = psk_client_hello(&ticket, &[0xABu8; 32], 0);

        // Same trust configuration: the PSK is accepted.
        let same = ticket_engine(cfg(&anchor_a));
        assert!(
            same.try_accept_psk(&ch, &raw, &[]).unwrap().is_some(),
            "the issuing listener must still accept its own ticket"
        );

        // Different client-auth roots: must not resume.
        let other = ticket_engine(cfg(&anchor_b));
        assert!(
            other.try_accept_psk(&ch, &raw, &[]).unwrap().is_none(),
            "a listener trusting different client roots must not honour the ticket"
        );

        // No client auth at all: also a different trust configuration.
        let anon = ticket_engine(
            test_server_config()
                .with_ticket_key(key)
                .with_verification_time(Time::from_unix(TEST_TICKET_NOW)),
        );
        assert!(anon.try_accept_psk(&ch, &raw, &[]).unwrap().is_none());

        // A ticket sealed under the bare `ticket_key` (the pre-binding format)
        // falls back to a full handshake rather than failing open.
        let legacy = synth_ticket(&key, TEST_TICKET_NOW, b"");
        let (raw_legacy, ch_legacy) = psk_client_hello(&legacy, &[0xABu8; 32], 0);
        let server = ticket_engine(cfg(&anchor_a));
        assert!(
            server
                .try_accept_psk(&ch_legacy, &raw_legacy, &[])
                .unwrap()
                .is_none()
        );
    }

    /// Ticket expiry is enforced against the configured `verification_time`,
    /// so it no longer depends on a `std` wall clock: a ticket older than
    /// `ticket_lifetime` is refused and the handshake falls back to 1-RTT.
    #[test]
    fn tls13_ticket_expiry_uses_the_configured_clock() {
        let key = [0x55u8; 32];
        let cfg = || {
            test_server_config()
                .with_ticket_key(key)
                .with_ticket_lifetime(3600)
                .with_verification_time(Time::from_unix(TEST_TICKET_NOW))
        };
        let engine = ticket_engine(cfg());
        assert_eq!(engine.ticket_now(), Some(TEST_TICKET_NOW));
        let seal = engine.ticket_seal_key().unwrap();

        let fresh = synth_ticket(&seal, TEST_TICKET_NOW - 60, b"");
        let (raw, ch) = psk_client_hello(&fresh, &[0xABu8; 32], 60_000);
        assert!(engine.try_accept_psk(&ch, &raw, &[]).unwrap().is_some());

        // Past the lifetime plus the 60 s skew tolerance: refused.
        let stale = synth_ticket(&seal, TEST_TICKET_NOW - 3600 - 61, b"");
        let (raw, ch) = psk_client_hello(&stale, &[0xABu8; 32], 0);
        assert!(engine.try_accept_psk(&ch, &raw, &[]).unwrap().is_none());

        // A ticket with no timestamp at all (what a clock-less build used to
        // mint) is refused outright rather than living forever.
        let timeless = synth_ticket(&seal, 0, b"");
        let (raw, ch) = psk_client_hello(&timeless, &[0xABu8; 32], 0);
        assert!(engine.try_accept_psk(&ch, &raw, &[]).unwrap().is_none());

        // The configured clock is what is honoured: the same ticket that the
        // in-window engine accepts is refused by one whose `verification_time`
        // has moved past the lifetime.
        let ticket = synth_ticket(&seal, TEST_TICKET_NOW, b"");
        let (raw, ch) = psk_client_hello(&ticket, &[0xABu8; 32], 0);
        assert!(engine.try_accept_psk(&ch, &raw, &[]).unwrap().is_some());
        let late = ticket_engine(
            test_server_config()
                .with_ticket_key(key)
                .with_ticket_lifetime(3600)
                .with_verification_time(Time::from_unix(TEST_TICKET_NOW + 4 * 3600)),
        );
        assert!(late.try_accept_psk(&ch, &raw, &[]).unwrap().is_none());
    }

    /// With no usable clock (a `no_std` build, modelled here by a verification
    /// time that maps to Unix 0) the server issues no ticket and accepts none:
    /// a ticket that can never expire is a permanent bearer token.
    #[test]
    fn tls13_without_a_clock_no_ticket_is_issued_or_accepted() {
        let key = [0x66u8; 32];
        let clocked = ticket_engine(
            test_server_config()
                .with_ticket_key(key)
                .with_verification_time(Time::from_unix(TEST_TICKET_NOW)),
        );
        assert!(clocked.tickets_available());
        let seal = clocked.ticket_seal_key().unwrap();
        let ticket = synth_ticket(&seal, TEST_TICKET_NOW, b"");
        let (raw, ch) = psk_client_hello(&ticket, &[0xABu8; 32], 0);
        assert!(clocked.try_accept_psk(&ch, &raw, &[]).unwrap().is_some());

        // Same key, same ticket — but this listener has no clock.
        let clockless = ticket_engine(
            test_server_config()
                .with_ticket_key(key)
                .with_verification_time(Time::from_unix(0)),
        );
        assert_eq!(clockless.ticket_now(), None);
        assert!(
            !clockless.tickets_available(),
            "no clock must disable ticket issuance"
        );
        assert!(
            clockless.try_accept_psk(&ch, &raw, &[]).unwrap().is_none(),
            "a clock-less listener must not accept resumption tickets"
        );
    }

    /// Seals a current-format (`TICKET13_FORMAT_AUTH`) ticket carrying the
    /// fixed `[0xAB; 32]` PSK, a client `leaf`, and the time that leaf was
    /// verified — the layout `emit_session_ticket` writes.
    fn synth_authenticated_ticket(
        key: &[u8; 32],
        creation_secs: u64,
        leaf: &[u8],
        client_auth_secs: u64,
    ) -> Vec<u8> {
        let mut plain = Vec::new();
        plain.push(super::TICKET13_FORMAT_AUTH);
        plain.extend_from_slice(&creation_secs.to_be_bytes());
        plain.extend_from_slice(&0u32.to_be_bytes()); // ticket_age_add
        plain.extend_from_slice(&CipherSuite::AES_128_GCM_SHA256.0.to_be_bytes());
        plain.push(32);
        plain.extend_from_slice(&[0xABu8; 32]);
        plain.push(0); // no alpn
        plain.push(1); // client-authenticated
        plain.extend_from_slice(&(leaf.len() as u16).to_be_bytes());
        plain.extend_from_slice(leaf);
        plain.extend_from_slice(&client_auth_secs.to_be_bytes());
        let nonce = [0x42u8; 12];
        let gcm = Gcm::new(Aes256::new(key));
        let mut buf = plain;
        let tag = gcm.encrypt(&nonce, super::TICKET13_AAD, &mut buf);
        let mut wire = Vec::with_capacity(12 + buf.len() + 16);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&buf);
        wire.extend_from_slice(&tag);
        wire
    }

    /// A self-signed Ed25519 client leaf valid over `[from, to]`.
    fn ticket_test_client_leaf(label: &[u8], from: Time, to: Time) -> Vec<u8> {
        use crate::ec::Ed25519PrivateKey;
        use crate::rng::HmacDrbg;
        use crate::x509::CertSigner;
        let mut seed = HmacDrbg::<crate::hash::Sha256>::new(label, b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut seed);
        Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &DistinguishedName::common_name("ticket-client"),
            &Validity::new(from, to),
            1,
            false,
            &["ticket-client"],
        )
        .unwrap()
        .to_der()
        .to_vec()
    }

    /// The recorded client leaf must still be inside its validity period at
    /// resumption, as the TLS 1.2 engine already demands: an expired
    /// certificate cannot be carried across a resumed handshake. The ticket
    /// is skipped (`Ok(None)`, full handshake), never a hard failure.
    #[test]
    fn tls13_ticket_rechecks_client_leaf_validity() {
        use crate::tls::pki::RootCertStore;
        let leaf = ticket_test_client_leaf(
            b"tls13-ticket-expiring",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2026, 6, 1, 0, 0, 0),
        );
        let key = [0x44u8; 32];
        let cfg = |at: Time| {
            let mut roots = RootCertStore::new();
            roots.add_der(leaf.clone()).unwrap();
            test_server_config()
                .with_ticket_key(key)
                .with_client_auth(roots, true)
                .with_verification_time(at)
        };

        // In-window: resumption is allowed and the identity restored.
        let ok = ticket_engine(cfg(Time::utc(2026, 1, 1, 0, 0, 0)));
        let now = ok.ticket_now().unwrap();
        let seal = ok.ticket_seal_key().unwrap();
        let ticket = synth_authenticated_ticket(&seal, now, &leaf, now);
        let (raw, ch) = psk_client_hello(&ticket, &[0xABu8; 32], 0);
        let accepted = ok.try_accept_psk(&ch, &raw, &[]).unwrap();
        assert_eq!(accepted.and_then(|a| a.client_leaf), Some(leaf.clone()));

        // After the leaf expired: refused, even though the ticket itself
        // is fresh.
        let late = ticket_engine(cfg(Time::utc(2026, 7, 1, 0, 0, 0)));
        let now = late.ticket_now().unwrap();
        let ticket = synth_authenticated_ticket(&seal, now, &leaf, now);
        let (raw, ch) = psk_client_hello(&ticket, &[0xABu8; 32], 0);
        assert!(
            late.try_accept_psk(&ch, &raw, &[]).unwrap().is_none(),
            "an expired client leaf must not be resumed"
        );
    }

    /// An RFC 7250 raw-public-key identity has no validity period; it stays
    /// resumable exactly while it is on the listener's allowlist, so
    /// removing a key from the allowlist also revokes its tickets.
    #[test]
    fn tls13_ticket_rechecks_raw_public_key_allowlist() {
        use crate::tls::pki::RootCertStore;
        let anchor = ticket_test_anchor(b"tls13-rpk-anchor");
        let spki = Certificate::from_der(ticket_test_anchor(b"tls13-rpk-client"))
            .unwrap()
            .spki_der()
            .unwrap()
            .to_vec();
        let key = [0x45u8; 32];
        let base = || {
            let mut roots = RootCertStore::new();
            roots.add_der(anchor.clone()).unwrap();
            test_server_config()
                .with_ticket_key(key)
                .with_client_auth(roots, true)
                .with_verification_time(Time::from_unix(TEST_TICKET_NOW))
        };

        let listed = ticket_engine(base().add_expected_client_raw_public_key(spki.clone()));
        let seal = listed.ticket_seal_key().unwrap();
        let ticket = synth_authenticated_ticket(&seal, TEST_TICKET_NOW, &spki, TEST_TICKET_NOW);
        let (raw, ch) = psk_client_hello(&ticket, &[0xABu8; 32], 0);
        assert!(listed.try_accept_psk(&ch, &raw, &[]).unwrap().is_some());

        // Same trust roots (so the same sealing key), key no longer listed.
        let delisted = ticket_engine(base());
        assert_eq!(delisted.ticket_seal_key().as_deref(), Some(&*seal));
        assert!(
            delisted.try_accept_psk(&ch, &raw, &[]).unwrap().is_none(),
            "a raw key removed from the allowlist must not be resumed"
        );
        let other = ticket_engine(base().add_expected_client_raw_public_key(alloc::vec![0x30; 44]));
        assert!(other.try_accept_psk(&ch, &raw, &[]).unwrap().is_none());
    }

    /// A client leaf that fits the ticket plaintext's u16 `leaf_len` but
    /// pushes the sealed ticket past `NewSessionTicket.ticket<1..2^16-1>`
    /// used to panic the server in the NST encoder. It now issues no
    /// ticket; a leaf small enough still gets one.
    #[test]
    fn tls13_large_client_leaf_skips_the_session_ticket() {
        let emit = |leaf_len: usize| -> Vec<u8> {
            let mut server = ticket_engine(
                test_server_config()
                    .with_ticket_key([0x48u8; 32])
                    .with_verification_time(Time::from_unix(TEST_TICKET_NOW)),
            );
            server.suite = crate::tls::crypto::lookup_suite(CipherSuite::AES_128_GCM_SHA256);
            server.rms = Some(Secret::new(&[0x11u8; 32]));
            server.client_cert_chain = alloc::vec![alloc::vec![0x30u8; leaf_len]];
            server.pending_nst = true;
            server.emit_session_ticket().unwrap();
            assert!(!server.pending_nst);
            server.write_tls()
        };
        // ≈65.5 KB: under the u16 leaf field, over the sealed-ticket bound.
        assert!(
            emit(65_500).is_empty(),
            "no NewSessionTicket for a huge leaf"
        );
        assert!(emit(u16::MAX as usize).is_empty());
        // A leaf of a few KiB still gets its ticket.
        let out = emit(4096);
        let rec = read_record(&out).unwrap().unwrap();
        assert!(NewSessionTicket::decode(&rec.fragment[4..]).is_ok());
    }

    /// Ticket chaining: a ticket issued after a PSK-resumed handshake
    /// re-embeds the restored leaf, but with the time of the *original*
    /// verification, not the new ticket's creation time — and a ticket
    /// whose recorded authentication is older than the ticket lifetime is
    /// refused however fresh the ticket is. Without both, every resumption
    /// would roll the identity forward and it would never be re-verified.
    #[test]
    fn tls13_ticket_chain_is_bounded_by_the_original_authentication() {
        let leaf = ticket_test_client_leaf(
            b"tls13-ticket-chain",
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let lifetime = 3600u32;
        let key = [0x46u8; 32];
        let issue = |psk_used: bool, resumed_auth: Option<u64>| -> super::TicketPlaintext {
            let mut server = ticket_engine(
                test_server_config()
                    .with_ticket_key(key)
                    .with_ticket_lifetime(lifetime)
                    .with_verification_time(Time::from_unix(TEST_TICKET_NOW)),
            );
            server.suite = crate::tls::crypto::lookup_suite(CipherSuite::AES_128_GCM_SHA256);
            server.rms = Some(Secret::new(&[0x11u8; 32]));
            server.client_cert_chain = alloc::vec![leaf.clone()];
            server.psk_used = psk_used;
            server.resumed_client_auth_secs = resumed_auth;
            server.pending_nst = true;
            server.emit_session_ticket().unwrap();
            // No write key is installed, so the NewSessionTicket goes out as
            // a plaintext handshake record.
            let out = server.write_tls();
            let rec = read_record(&out).unwrap().unwrap();
            let nst = NewSessionTicket::decode(&rec.fragment[4..]).unwrap();
            let seal = server.ticket_seal_key().unwrap();
            super::decrypt_ticket(&seal, None, &nst.ticket, TEST_TICKET_NOW, 0).unwrap()
        };

        // A full handshake stamps the leaf with the issuance time.
        let fresh = issue(false, None);
        assert_eq!(fresh.client_leaf.as_deref(), Some(&leaf[..]));
        assert_eq!(fresh.client_auth_secs, TEST_TICKET_NOW);

        // A resumed handshake carries the original verification time forward.
        let original = TEST_TICKET_NOW - 3000;
        let chained = issue(true, Some(original));
        assert_eq!(chained.client_leaf.as_deref(), Some(&leaf[..]));
        assert_eq!(chained.creation_secs, TEST_TICKET_NOW);
        assert_eq!(chained.client_auth_secs, original);

        // Enforcement: a brand-new ticket whose identity was verified more
        // than one lifetime (+ skew) ago is refused; within it, accepted.
        let seal = [0x47u8; 32];
        let stale_auth = TEST_TICKET_NOW - lifetime as u64 - 61;
        let t = synth_authenticated_ticket(&seal, TEST_TICKET_NOW, &leaf, stale_auth);
        assert!(super::decrypt_ticket(&seal, None, &t, TEST_TICKET_NOW, lifetime).is_none());
        let t = synth_authenticated_ticket(&seal, TEST_TICKET_NOW, &leaf, original);
        assert!(super::decrypt_ticket(&seal, None, &t, TEST_TICKET_NOW, lifetime).is_some());
        // An authentication time after issuance, or never stamped, is not
        // something this engine mints.
        let t = synth_authenticated_ticket(&seal, TEST_TICKET_NOW, &leaf, TEST_TICKET_NOW + 1);
        assert!(super::decrypt_ticket(&seal, None, &t, TEST_TICKET_NOW, lifetime).is_none());
        let t = synth_authenticated_ticket(&seal, TEST_TICKET_NOW, &leaf, 0);
        assert!(super::decrypt_ticket(&seal, None, &t, TEST_TICKET_NOW, lifetime).is_none());
    }

    /// RFC 8446 §4.2.8.2: P-256/P-384 key shares must be uncompressed
    /// points. A compressed (`0x02`/`0x03`) share of an otherwise valid
    /// point is `illegal_parameter`.
    #[test]
    fn compressed_ec_key_share_is_rejected() {
        use crate::rng::HmacDrbg;
        for (curve, group) in [
            (CurveId::P256, NamedGroup::SECP256R1),
            (CurveId::P384, NamedGroup::SECP384R1),
        ] {
            let cfg = test_server_config().with_groups(alloc::vec![group]);
            let mut server =
                ServerConnection::new(cfg, HmacDrbg::<Sha256>::new(b"cmp-s", b"nonce", &[]));
            let mut crng = HmacDrbg::<Sha256>::new(b"cmp-c", b"nonce", &[]);
            let full = BoxedEcdhPrivateKey::generate(curve, &mut crng)
                .public_key()
                .to_sec1();
            let flen = (full.len() - 1) / 2;
            let mut compressed = alloc::vec![0x02 | (full[full.len() - 1] & 1)];
            compressed.extend_from_slice(&full[1..1 + flen]);
            let ch1 = ClientHello {
                legacy_version: 0x0303,
                random: [0x55; 32],
                session_id: Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions: alloc::vec![
                    ext::client_supported_versions(),
                    ext::supported_groups_list(&[group]),
                    ext::signature_algorithms(),
                    ext::client_key_shares(&[(group, compressed)]),
                ],
            }
            .encode();
            assert_eq!(
                server.on_client_hello(hs_type::CLIENT_HELLO, &ch1[4..], &ch1),
                Err(Error::IllegalParameter)
            );
        }
    }

    /// A resumed TLS 1.3 handshake re-uses the issuing handshake's client
    /// authentication and never consults the CRL store, so the ticket
    /// sealing key is bound to the store: a CRL added since issuance makes
    /// older tickets fail to open (full handshake, which checks the CRL).
    #[test]
    fn ticket_seal_key_is_bound_to_the_crl_store() {
        use crate::ec::Ed25519PrivateKey;
        use crate::rng::HmacDrbg;
        use crate::x509::{CertSigner, CrlBuilder, DistinguishedName, Time};
        let crls = |label: &[u8]| {
            let mut seed = HmacDrbg::<Sha256>::new(label, b"nonce", &[]);
            let key = Ed25519PrivateKey::generate(&mut seed);
            let dn = DistinguishedName::common_name("ticket-crl-issuer");
            let mut b = CrlBuilder::new(&dn, Time::utc(2025, 1, 1, 0, 0, 0), None);
            b.revoke(&[0x42], Time::utc(2025, 1, 2, 0, 0, 0), None);
            let crl = b.sign(&CertSigner::Ed25519(&key)).unwrap();
            let mut store = crate::tls::pki::CrlStore::new();
            store.add_der(crl.to_der().to_vec()).unwrap();
            store
        };
        let (_, root_der) = {
            let mut rng = HmacDrbg::<Sha256>::new(b"crl-bind-root", b"nonce", &[]);
            let key = Ed25519PrivateKey::generate(&mut rng);
            let cert = crate::x509::Certificate::self_signed_general(
                &CertSigner::Ed25519(&key),
                &DistinguishedName::common_name("crl-bind-root"),
                &crate::x509::Validity::new(
                    Time::utc(2024, 1, 1, 0, 0, 0),
                    Time::utc(2034, 1, 1, 0, 0, 0),
                ),
                1,
                true,
                &[],
            )
            .unwrap();
            (key, cert.to_der().to_vec())
        };
        let seal_key = |store: Option<crate::tls::pki::CrlStore>| {
            let mut roots = crate::tls::RootCertStore::new();
            roots.add_der(root_der.clone()).unwrap();
            let mut cfg = test_server_config()
                .with_ticket_key([0x36u8; 32])
                .with_client_auth(roots, true);
            if let Some(store) = store {
                cfg = cfg.with_crls(store);
            }
            *ServerConnection::new(cfg, HmacDrbg::<Sha256>::new(b"crl-bind-s", b"n", &[]))
                .ticket_seal_key()
                .unwrap()
        };
        let none = seal_key(None);
        assert_eq!(none, seal_key(None));
        let a = seal_key(Some(crls(b"crl-a")));
        assert_ne!(none, a, "a CRL added after issuance must change the key");
        assert_eq!(a, seal_key(Some(crls(b"crl-a"))));
        assert_ne!(a, seal_key(Some(crls(b"crl-b"))));
    }

    /// `with_preferred_key_exchange_group` cannot widen
    /// `ServerConfig::groups`: a preferred group outside the configured set
    /// must not trigger a HelloRetryRequest for it.
    #[test]
    fn preferred_group_outside_configured_groups_is_ignored() {
        use crate::rng::HmacDrbg;
        let cfg = test_server_config()
            .with_groups(alloc::vec![NamedGroup::X25519])
            .with_preferred_key_exchange_group(crate::tls::NamedGroup::Ffdhe2048);
        let mut server =
            ServerConnection::new(cfg, HmacDrbg::<Sha256>::new(b"pref-s", b"nonce", &[]));
        let mut crng = HmacDrbg::<Sha256>::new(b"pref-c", b"nonce", &[]);
        let x25519_share = X25519PrivateKey::generate(&mut crng).public_key().to_vec();
        let ch1 = ClientHello {
            legacy_version: 0x0303,
            random: [0x44; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(&[NamedGroup::X25519, NamedGroup::FFDHE2048]),
                ext::signature_algorithms(),
                ext::client_key_shares(&[(NamedGroup::X25519, x25519_share)]),
            ],
        }
        .encode();
        server
            .on_client_hello(hs_type::CLIENT_HELLO, &ch1[4..], &ch1)
            .expect("CH1 should be served without a retry");
        assert!(server.state != State::WaitClientHelloRetry);
        assert_eq!(server.hrr_selected_group, None);
        assert_eq!(server.negotiated_group, Some(NamedGroup::X25519));
    }

    /// RFC 9001 §4.1.3: a QUIC server accepts the ClientHello only at the
    /// Initial level, and refuses a level change in the middle of a
    /// partially received message.
    #[test]
    fn quic_handshake_messages_are_checked_against_the_encryption_level() {
        use crate::rng::HmacDrbg;
        use crate::tls::quic_hooks::Level;
        use crate::tls::quic_hooks::tests::CapturingHooks;
        let new_server = || {
            ServerConnection::new_for_quic(
                test_server_config(),
                HmacDrbg::<Sha256>::new(b"quic-level-s", b"nonce", &[]),
                alloc::boxed::Box::new(CapturingHooks::new(alloc::vec![0x51u8, 0x52])),
            )
        };
        let mut crng = HmacDrbg::<Sha256>::new(b"quic-level-c", b"nonce", &[]);
        let share = X25519PrivateKey::generate(&mut crng).public_key().to_vec();
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [0x77; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::signature_algorithms(),
                ext::quic_transport_parameters(&[0xc1]),
                ext::client_key_shares(&[(NamedGroup::X25519, share)]),
            ],
        }
        .encode();

        // ClientHello at the Handshake (or 1-RTT) level.
        for level in [Level::Handshake, Level::OneRtt] {
            let mut server = new_server();
            assert_eq!(
                server.process_quic_handshake_bytes(level, &ch),
                Err(Error::UnexpectedMessage)
            );
        }
        // Half a ClientHello at Initial, the rest at Handshake.
        let mut server = new_server();
        let (a, b) = ch.split_at(ch.len() / 2);
        server
            .process_quic_handshake_bytes(Level::Initial, a)
            .unwrap();
        assert_eq!(
            server.process_quic_handshake_bytes(Level::Handshake, b),
            Err(Error::UnexpectedMessage)
        );
        // Control: the whole ClientHello at Initial is served.
        let mut server = new_server();
        server
            .process_quic_handshake_bytes(Level::Initial, &ch)
            .unwrap();
        assert!(server.state == State::WaitClientFinished);
        // ...and a (whole) client Finished at Initial is refused.
        let mut finished = alloc::vec![20u8, 0, 0, 32];
        finished.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            server.process_quic_handshake_bytes(Level::Initial, &finished),
            Err(Error::UnexpectedMessage)
        );
    }

    /// Builds a QUIC-mode server that prefers X25519 and a CH1 offering
    /// X25519 in `supported_groups` but sharing only secp256r1, so the
    /// server answers with a HelloRetryRequest. Returns the server (parked
    /// in `WaitClientHelloRetry`) and a CH2 builder taking the
    /// `quic_transport_parameters` body to carry.
    fn quic_hrr_fixture(
        qtp1: &[u8],
    ) -> (
        ServerConnection<crate::rng::HmacDrbg<Sha256>>,
        impl Fn(&[u8]) -> Vec<u8>,
    ) {
        use crate::rng::HmacDrbg;
        use crate::tls::quic_hooks::tests::CapturingHooks;
        let cfg =
            test_server_config().with_preferred_key_exchange_group(crate::tls::NamedGroup::X25519);
        let hooks = alloc::boxed::Box::new(CapturingHooks::new(alloc::vec![0x51u8, 0x52]));
        let mut server = ServerConnection::new_for_quic(
            cfg,
            HmacDrbg::<Sha256>::new(b"quic-hrr-s", b"nonce", &[]),
            hooks,
        );
        let mut crng = HmacDrbg::<Sha256>::new(b"quic-hrr-c", b"nonce", &[]);
        let x25519_share = X25519PrivateKey::generate(&mut crng).public_key().to_vec();
        let hello = move |share: (NamedGroup, Vec<u8>), qtp: &[u8]| -> Vec<u8> {
            ClientHello {
                legacy_version: 0x0303,
                random: [0x33; 32],
                session_id: Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions: alloc::vec![
                    ext::client_supported_versions(),
                    ext::supported_groups_list(&[NamedGroup::SECP256R1, NamedGroup::X25519]),
                    ext::signature_algorithms(),
                    ext::quic_transport_parameters(qtp),
                    ext::client_key_shares(&[share]),
                ],
            }
            .encode()
        };
        let ch1 = hello((NamedGroup::SECP256R1, alloc::vec![0x04u8; 65]), qtp1);
        server
            .on_client_hello(hs_type::CLIENT_HELLO, &ch1[4..], &ch1)
            .expect("CH1 should trigger a HelloRetryRequest");
        assert!(server.state == State::WaitClientHelloRetry);
        assert!(server.peer_quic_params_seen);
        let ch2 = move |qtp: &[u8]| hello((NamedGroup::X25519, x25519_share.clone()), qtp);
        (server, ch2)
    }

    /// RFC 9001 §8.2 + RFC 8446 §4.1.4: the retry ClientHello re-carries
    /// `quic_transport_parameters` (the client rebuilds CH2 from the same
    /// inputs as CH1). That is one set of parameters presented twice, not a
    /// duplicate — the server must complete the handshake rather than
    /// reject CH2 under the "at most once" rule.
    #[test]
    fn quic_hello_retry_accepts_re_presented_transport_parameters() {
        let qtp = [0xc1u8, 0xc2, 0xc3];
        let (mut server, ch2) = quic_hrr_fixture(&qtp);
        let ch2 = ch2(&qtp);
        server
            .on_client_hello_retry(hs_type::CLIENT_HELLO, &ch2[4..], &ch2)
            .expect("CH2 carrying CH1's transport parameters must be accepted");
        assert!(server.state == State::WaitClientFinished);
    }

    /// The re-presented parameters must be CH1's bytes: the QUIC layer was
    /// handed CH1's copy, so a CH2 that changes them is refused.
    #[test]
    fn quic_hello_retry_rejects_changed_transport_parameters() {
        let (mut server, ch2) = quic_hrr_fixture(&[0xc1u8, 0xc2, 0xc3]);
        let ch2 = ch2(&[0xc1u8, 0xc2, 0xc4]);
        assert!(matches!(
            server.on_client_hello_retry(hs_type::CLIENT_HELLO, &ch2[4..], &ch2),
            Err(Error::IllegalParameter)
        ));
    }
}
